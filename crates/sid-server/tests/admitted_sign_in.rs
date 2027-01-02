// SPDX-License-Identifier: AGPL-3.0-only
//! A sign-in on a trusted issuer's accepted evidence, on PostgreSQL (54399,
//! `DATABASE_URL`): it completes as every sign-in does, under the sign-in
//! rules and the security policy weighing the attested authentication, and
//! the browser gets the IdP session cookie. The session records the
//! attested methods and authentication time, never a local method.

use crate::common;

use std::sync::Arc;

use jiff::{SignedDuration as Duration, Timestamp};
use sid_core::models::session::{AcceptedEvidence, AuthLevel, ELEVATION_TTL_MINUTES};
use sid_core::models::{AuditEntry, Profile, SecurityPolicy};
use sid_plugin::storage::StorageBackend;

/// The application each sign-in continues to.
const CLIENT: Option<&str> = Some("an-application");

/// An installation of the test's own, removed when the guard drops: its
/// enrollment policy is the open default, whatever other tests store in
/// theirs.
async fn storage() -> (
    Arc<dyn StorageBackend>,
    sid_storage::testing::IsolatedPostgres,
) {
    common::own_pg_installation().await
}

/// The issuer each sign-in completes at: the same one on every call, as a
/// repeated return names it.
fn issuer() -> sid_core::models::OidcIssuer {
    let handle = sid_core::models::IssuerHandle::parse("c33049901234268c3b5523658a5fb92b").unwrap();
    sid_core::models::OidcIssuer {
        id: sid_core::models::IssuerId::generate(),
        canonical_url: format!("https://sid.example.com/i/{handle}"),
        handle,
        authority: sid_core::models::IssuerAuthority::Local,
        recipient_org: common::test_org(),
        created_at: Timestamp::now(),
    }
}

/// The authority over `storage` under a policy requiring `min_acr`.
fn authority(
    storage: Arc<dyn StorageBackend>,
    min_acr: AuthLevel,
) -> Arc<sid_server::grpc::auth_service::AuthServiceImpl> {
    let mut policy = SecurityPolicy::ce_default();
    policy.auth.min_acr = min_acr;
    let cache: Arc<dyn sid_plugin::cache::CacheBackend> =
        Arc::new(sid_plugin::cache::InMemoryCacheBackend::new());
    common::auth_service_over(storage, cache, Some(policy))
}

async fn profile(storage: &dyn StorageBackend) -> Profile {
    let profile = Profile::new(Some(&format!(
        "admitted{}",
        &uuid::Uuid::now_v7().simple().to_string()[16..]
    )));
    storage
        .create_profile(
            &profile,
            AuditEntry::system("profile.create", profile.id.to_string()).into(),
        )
        .await
        .unwrap();
    common::federated_assignment(storage, profile.id).await;
    profile
}

/// The current assignment of `profile`'s trusted issuer subject, as a host
/// resolves it on each return.
async fn assigned(
    storage: &dyn StorageBackend,
    profile: &Profile,
) -> sid_core::models::PrincipalAssignmentFence {
    let principal = storage
        .get_principals_by_profile(profile.id)
        .await
        .unwrap()
        .into_iter()
        .find(|p| p.principal_type == sid_core::models::PrincipalType::FederatedSubject)
        .expect("the Profile's federated subject");
    sid_core::models::PrincipalAssignmentFence::of(&principal.entity())
        .expect("assigned to the Profile")
}

fn evidence(acr: &str, amr: &[&str], age: Duration) -> AcceptedEvidence {
    AcceptedEvidence::new(
        Some(acr),
        amr.iter().map(|m| (*m).to_owned()).collect(),
        Timestamp::now() - age,
    )
}

// Evidence meeting the policy signs the Profile in: the browser gets the IdP
// session cookie and no token, and the stored session carries the attested
// level, methods and authentication time.
#[tokio::test]
async fn sufficient_evidence_signs_in_with_the_cookie() {
    let (storage, _installation) = storage().await;
    let auth = authority(storage.clone(), AuthLevel::Standard);
    let profile = profile(storage.as_ref()).await;
    let accepted = evidence(
        "urn:sid:acr:standard",
        &["pwd", "otp"],
        Duration::from_mins(2),
    );
    let authentication = accepted.authentication(Timestamp::now()).unwrap();

    let mut request = tonic::Request::new(());
    request
        .metadata_mut()
        .insert("user-agent", "test-agent".parse().unwrap());
    let signed_in = auth
        .complete_admitted_sign_in(
            &issuer(),
            &request,
            &profile,
            assigned(storage.as_ref(), &profile).await,
            None,
            &authentication,
            CLIENT,
            None,
        )
        .await
        .unwrap()
        .signed_in;
    let sid_authn::sign_in_delivery::Delivery::Cookie(cookie) = &signed_in.delivery else {
        panic!("the browser gets its cookie");
    };
    let own = sid_authn::browser_session::BrowserCookie::for_issuer(&issuer().handle);
    assert!(cookie.starts_with(&format!("{}=", own.name())), "{cookie}");

    let sessions = storage.list_sessions(&profile.id).await.unwrap();
    let session = sessions
        .iter()
        .find(|s| s.id == signed_in.session_id)
        .expect("the session is stored");
    assert_eq!(session.assurance_level, AuthLevel::Standard);
    assert_eq!(session.amr, ["pwd", "otp"]);
    assert_eq!(
        session.authenticated_at.as_second(),
        accepted.auth_time.as_second()
    );
}

// Regression guard: evidence short of the policy is refused as a local
// sign-in short of it would be, and stores no session; one-factor evidence
// does not pass as MFA.
#[tokio::test]
async fn insufficient_evidence_is_refused() {
    let (storage, _installation) = storage().await;
    let auth = authority(storage.clone(), AuthLevel::Standard);
    let profile = profile(storage.as_ref()).await;
    let authentication = evidence("urn:sid:acr:basic", &["pwd"], Duration::from_mins(1))
        .authentication(Timestamp::now())
        .unwrap();
    let refused = auth
        .complete_admitted_sign_in(
            &issuer(),
            &tonic::Request::new(()),
            &profile,
            assigned(storage.as_ref(), &profile).await,
            None,
            &authentication,
            CLIENT,
            None,
        )
        .await
        .err()
        .expect("refused");
    assert_eq!(
        common::error_reason(&refused).as_deref(),
        Some("STEP_UP_REQUIRED")
    );
    assert!(storage.list_sessions(&profile.id).await.unwrap().is_empty());
}

// A sign-in that continues no application (a page of the host composition)
// is weighed by the organization's requirements: short evidence is refused
// with the same step-up, sufficient evidence signs in. No client stands in
// for the organization, and none is needed.
#[tokio::test]
async fn a_sign_in_for_no_application_is_weighed_by_the_organization() {
    let (storage, _installation) = storage().await;
    let auth = authority(storage.clone(), AuthLevel::Standard);
    let profile = profile(storage.as_ref()).await;
    let short = evidence("urn:sid:acr:basic", &["pwd"], Duration::from_mins(1))
        .authentication(Timestamp::now())
        .unwrap();
    let refused = auth
        .complete_admitted_sign_in(
            &issuer(),
            &tonic::Request::new(()),
            &profile,
            assigned(storage.as_ref(), &profile).await,
            None,
            &short,
            None,
            None,
        )
        .await
        .err()
        .expect("refused under the organization's level");
    assert_eq!(
        common::error_reason(&refused).as_deref(),
        Some("STEP_UP_REQUIRED")
    );
    assert!(storage.list_sessions(&profile.id).await.unwrap().is_empty());

    let sufficient = evidence(
        "urn:sid:acr:standard",
        &["pwd", "otp"],
        Duration::from_mins(1),
    )
    .authentication(Timestamp::now())
    .unwrap();
    let signed_in = auth
        .complete_admitted_sign_in(
            &issuer(),
            &tonic::Request::new(()),
            &profile,
            assigned(storage.as_ref(), &profile).await,
            None,
            &sufficient,
            None,
            None,
        )
        .await
        .unwrap()
        .signed_in;
    assert!(
        storage
            .list_sessions(&profile.id)
            .await
            .unwrap()
            .iter()
            .any(|s| s.id == signed_in.session_id)
    );
}

// An Elevated attestation satisfies an Elevated policy only within the
// step-up window counted from its authentication time: once it has passed,
// the same evidence admitted later is refused.
#[tokio::test]
async fn an_elevated_policy_needs_the_window_of_the_real_authentication() {
    let (storage, _installation) = storage().await;
    let auth = authority(storage.clone(), AuthLevel::Elevated);
    let profile = profile(storage.as_ref()).await;

    let fresh = evidence(
        "urn:sid:acr:elevated",
        &["hwk", "pop", "mfa"],
        Duration::from_mins(1),
    )
    .authentication(Timestamp::now())
    .unwrap();
    let signed_in = auth
        .complete_admitted_sign_in(
            &issuer(),
            &tonic::Request::new(()),
            &profile,
            assigned(storage.as_ref(), &profile).await,
            None,
            &fresh,
            CLIENT,
            None,
        )
        .await
        .unwrap()
        .signed_in;
    let sessions = storage.list_sessions(&profile.id).await.unwrap();
    let session = sessions
        .iter()
        .find(|s| s.id == signed_in.session_id)
        .unwrap();
    let elevation = session.elevation.expect("the step-up");
    assert_eq!(elevation.level, AuthLevel::Elevated);
    assert!(elevation.until <= Timestamp::now() + Duration::from_mins(ELEVATION_TTL_MINUTES));

    let stale = evidence(
        "urn:sid:acr:elevated",
        &["hwk", "pop", "mfa"],
        Duration::from_mins(ELEVATION_TTL_MINUTES + 1),
    )
    .authentication(Timestamp::now())
    .unwrap();
    let refused = auth
        .complete_admitted_sign_in(
            &issuer(),
            &tonic::Request::new(()),
            &profile,
            assigned(storage.as_ref(), &profile).await,
            None,
            &stale,
            CLIENT,
            None,
        )
        .await
        .err()
        .expect("refused past the window");
    assert_eq!(
        common::error_reason(&refused).as_deref(),
        Some("STEP_UP_REQUIRED")
    );
}

// Regression guard: a suspended Profile is not signed in on any evidence.
#[tokio::test]
async fn a_suspended_profile_is_not_signed_in() {
    let (storage, _installation) = storage().await;
    let auth = authority(storage.clone(), AuthLevel::Basic);
    let mut profile = profile(storage.as_ref()).await;
    profile.status = sid_core::models::ProfileStatus::Suspended;
    assert!(
        storage
            .update_profile(
                &profile,
                AuditEntry::system("profile.suspend", profile.id.to_string()).into(),
            )
            .await
            .unwrap()
    );
    let authentication = evidence(
        "urn:sid:acr:standard",
        &["pwd", "otp"],
        Duration::from_mins(1),
    )
    .authentication(Timestamp::now())
    .unwrap();
    let refused = auth
        .complete_admitted_sign_in(
            &issuer(),
            &tonic::Request::new(()),
            &profile,
            assigned(storage.as_ref(), &profile).await,
            None,
            &authentication,
            CLIENT,
            None,
        )
        .await
        .err()
        .expect("refused");
    assert_eq!(
        common::error_reason(&refused).as_deref(),
        Some("AUTHENTICATION_FAILED")
    );
    assert!(storage.list_sessions(&profile.id).await.unwrap().is_empty());
}

/// A host operation's reference, unique per test.
fn operation() -> String {
    format!("entry-{}", uuid::Uuid::now_v7().simple())
}

fn completion(
    operation: &str,
    deadline: Timestamp,
) -> sid_server::grpc::auth_service::AdmittedCompletion<'_> {
    sid_server::grpc::auth_service::AdmittedCompletion {
        operation,
        deadline,
        continuation: "https://sid.example.com/oauth2/authorize?client_id=app&request_uri=r",
        own_profile: true,
        disclosure: None,
        repeat_only: false,
        held_from: None,
        invitation: None,
    }
}

fn cookie(signed_in: &sid_authn::sign_in_delivery::SignedIn) -> String {
    let sid_authn::sign_in_delivery::Delivery::Cookie(cookie) = &signed_in.delivery else {
        panic!("the browser gets its cookie");
    };
    cookie.split(';').next().unwrap().to_owned()
}

fn basic() -> sid_core::models::session::SessionAuthentication {
    evidence("urn:sid:acr:basic", &["pwd"], Duration::from_mins(1))
        .authentication(Timestamp::now())
        .unwrap()
}

// A repeat of the operation an admitted sign-in completed (its response was
// lost) gets the same live session and the same cookie again; no second
// session is created, its authentication time is unchanged.
#[tokio::test]
async fn a_repeated_operation_gets_the_same_session_again() {
    let (storage, _installation) = storage().await;
    let auth = authority(storage.clone(), AuthLevel::Basic);
    let profile = profile(storage.as_ref()).await;
    let op = operation();
    let deadline = Timestamp::now() + Duration::from_mins(10);
    let request = tonic::Request::new(());

    let first = auth
        .complete_admitted_sign_in(
            &issuer(),
            &request,
            &profile,
            assigned(storage.as_ref(), &profile).await,
            None,
            &basic(),
            CLIENT,
            Some(completion(&op, deadline)),
        )
        .await
        .unwrap()
        .signed_in;
    let again = auth
        .complete_admitted_sign_in(
            &issuer(),
            &request,
            &profile,
            assigned(storage.as_ref(), &profile).await,
            None,
            &basic(),
            CLIENT,
            Some(completion(&op, deadline)),
        )
        .await
        .unwrap()
        .signed_in;
    assert_eq!(again.session_id, first.session_id);
    assert_eq!(cookie(&again), cookie(&first));
    let sessions = storage.list_sessions(&profile.id).await.unwrap();
    assert_eq!(sessions.len(), 1);
}

/// The local Federated reference record of a fresh outside identity, with
/// the assignment its sessions commit under.
async fn outside_identity(storage: &dyn StorageBackend) -> sid::federated_record::Record {
    sid::federated_record::record_of(
        storage,
        "https://source.sid.example.com/i/0123456789abcdef0123456789abcdef",
        uuid::Uuid::now_v7(),
        sid_core::models::Origin::Personal,
        sid::federated_record::Creation::Authorized,
        AuditEntry::system("test", "outside identity").into(),
    )
    .await
    .unwrap()
}

/// What a presentation of revision `revision` disclosed, whole or a part.
fn presented(
    revision: u64,
    complete: bool,
    values: &[(&str, &str)],
) -> sid_core::models::admitted_disclosure::Presented {
    sid_core::models::admitted_disclosure::Presented {
        revision,
        complete,
        root: [u8::try_from(revision).unwrap(); 32],
        assurance: 1,
        values: values
            .iter()
            .map(
                |(name, value)| sid_core::models::admitted_disclosure::AdmittedValue {
                    schema_version: "v1".into(),
                    name: (*name).into(),
                    value: Some((*value).into()),
                    verification: None,
                    evidence: Default::default(),
                },
            )
            .collect(),
        decision: None,
        source: None,
        by_reference: false,
    }
}

/// The return `operation` of an outside identity disclosing `disclosure`.
fn outside_return<'a>(
    operation: &'a str,
    deadline: Timestamp,
    disclosure: Option<&'a sid_core::models::admitted_disclosure::Presented>,
) -> sid_server::grpc::auth_service::AdmittedCompletion<'a> {
    sid_server::grpc::auth_service::AdmittedCompletion {
        own_profile: false,
        disclosure,
        ..completion(operation, deadline)
    }
}

/// The names and values kept for `record`, with its revision and whether
/// it is whole.
async fn kept(
    storage: &dyn StorageBackend,
    record: &sid::federated_record::Record,
) -> Option<(u64, bool, Vec<(String, String)>)> {
    storage
        .admitted_disclosure(record.profile.id)
        .await
        .unwrap()
        .map(|kept| {
            (
                kept.revision,
                kept.complete,
                // Every value these entries keep was disclosed with it.
                kept.values
                    .into_iter()
                    .map(|v| (v.name, v.value.expect("a disclosed value")))
                    .collect(),
            )
        })
}

fn pairs(values: &[(&str, &str)]) -> Vec<(String, String)> {
    values
        .iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
        .collect()
}

// An outside identity's return committed its session, but the disclosure
// was not kept before the response was lost: the browser's repeat of the
// same return gets the same session and keeps the disclosure then. A late
// repeat of that return after a newer revision was kept delivers the same
// session again and rolls nothing back. Bug prevented: a lost response
// leaving a committed sign-in without what it disclosed, or an old return
// undoing a newer decision.
#[tokio::test]
async fn a_lost_response_keeps_the_disclosure_with_the_same_session() {
    let (storage, _installation) = storage().await;
    let auth = authority(storage.clone(), AuthLevel::Basic);
    let record = outside_identity(storage.as_ref()).await;
    let deadline = Timestamp::now() + Duration::from_mins(10);
    let request = tonic::Request::new(());
    let whole = presented(
        1,
        true,
        &[("given_name", "Dmitry"), ("phone_number", "+380501234567")],
    );
    let op = operation();
    let authentication = basic();
    let issuer = issuer();
    let complete = |disclosure| {
        auth.complete_admitted_sign_in(
            &issuer,
            &request,
            &record.profile,
            record.assignment,
            None,
            &authentication,
            CLIENT,
            Some(outside_return(&op, deadline, disclosure)),
        )
    };

    // The commit landed; what it disclosed was not kept.
    let first = complete(None).await.unwrap().signed_in;
    assert_eq!(kept(storage.as_ref(), &record).await, None);
    // The repeat: the same session, and now the disclosure.
    let again = complete(Some(&whole)).await.unwrap().signed_in;
    assert_eq!(again.session_id, first.session_id);
    assert_eq!(
        kept(storage.as_ref(), &record).await,
        Some((
            1,
            true,
            pairs(&[("given_name", "Dmitry"), ("phone_number", "+380501234567")])
        ))
    );

    // Revision 2 of another return: a part with the new phone only.
    let newer = presented(2, false, &[("phone_number", "+380507654321")]);
    let other = operation();
    auth.complete_admitted_sign_in(
        &issuer,
        &request,
        &record.profile,
        record.assignment,
        None,
        &basic(),
        CLIENT,
        Some(outside_return(&other, deadline, Some(&newer))),
    )
    .await
    .unwrap();
    let after_newer = Some((2, false, pairs(&[("phone_number", "+380507654321")])));
    assert_eq!(kept(storage.as_ref(), &record).await, after_newer);

    // A late repeat of the first return: its session, nothing rolled back.
    let late = complete(Some(&whole)).await.unwrap().signed_in;
    assert_eq!(late.session_id, first.session_id);
    assert_eq!(kept(storage.as_ref(), &record).await, after_newer);
    assert_eq!(
        storage
            .list_sessions(&record.profile.id)
            .await
            .unwrap()
            .len(),
        2
    );
}

// A part of revision 2 was received first and the whole set of that
// revision followed in a return whose response was lost: the repeat of that
// return gets its session again and the whole set stands, the part's values
// within it. A later whole revision at the same root removes a field the
// holder withdrew. Bug prevented: a lost whole replacement leaving only the
// part, or a removal never reaching the recipient.
#[tokio::test]
async fn a_lost_whole_replacement_completes_the_part_received_first() {
    let (storage, _installation) = storage().await;
    let auth = authority(storage.clone(), AuthLevel::Basic);
    let record = outside_identity(storage.as_ref()).await;
    let deadline = Timestamp::now() + Duration::from_mins(10);
    let request = tonic::Request::new(());
    let complete = |op: String, disclosure: sid_core::models::admitted_disclosure::Presented| {
        let auth = auth.clone();
        let record = record.clone();
        let request = &request;
        async move {
            auth.complete_admitted_sign_in(
                &issuer(),
                request,
                &record.profile,
                record.assignment,
                None,
                &basic(),
                CLIENT,
                Some(outside_return(&op, deadline, Some(&disclosure))),
            )
            .await
            .unwrap()
            .signed_in
        }
    };

    complete(
        operation(),
        presented(2, false, &[("phone_number", "+380501234567")]),
    )
    .await;
    assert_eq!(
        kept(storage.as_ref(), &record).await,
        Some((2, false, pairs(&[("phone_number", "+380501234567")])))
    );

    let whole = presented(
        2,
        true,
        &[("given_name", "Dmitry"), ("phone_number", "+380501234567")],
    );
    let lost = operation();
    let first = complete(lost.clone(), whole.clone()).await;
    let again = complete(lost, whole).await;
    assert_eq!(again.session_id, first.session_id);
    assert_eq!(
        kept(storage.as_ref(), &record).await,
        Some((
            2,
            true,
            pairs(&[("given_name", "Dmitry"), ("phone_number", "+380501234567")])
        ))
    );

    // Revision 3, whole: the given name the holder withdrew is removed.
    let mut withdrawn = presented(3, true, &[("phone_number", "+380501234567")]);
    withdrawn.root = [2; 32];
    complete(operation(), withdrawn).await;
    assert_eq!(
        kept(storage.as_ref(), &record).await,
        Some((3, true, pairs(&[("phone_number", "+380501234567")])))
    );
}

// The sealed delivery an admitted sign-in keeps for a lost response is kept
// no longer than its operation: its completion's retention ends at the
// operation's deadline, after which the store drops it. Before, it stayed
// until a general retention long after any repeat could use it.
#[tokio::test]
async fn the_retained_delivery_ends_with_its_operation() {
    let (storage, _installation) = storage().await;
    let auth = authority(storage.clone(), AuthLevel::Basic);
    let profile = profile(storage.as_ref()).await;
    let op = operation();
    let deadline = Timestamp::now() + Duration::from_mins(10);
    auth.complete_admitted_sign_in(
        &issuer(),
        &tonic::Request::new(()),
        &profile,
        assigned(storage.as_ref(), &profile).await,
        None,
        &basic(),
        CLIENT,
        Some(completion(&op, deadline)),
    )
    .await
    .unwrap();
    let record = storage
        .get_operation_result(
            "admitted-sign-in",
            &sid_core::models::OperationKey::parse(&op).unwrap(),
        )
        .await
        .unwrap()
        .expect("the retained delivery");
    assert_eq!(
        record.completion.retain_until.map(|t| t.as_millisecond()),
        Some(deadline.as_millisecond())
    );
}

// A federated sign-in commits only under the assignment its host resolved:
// one retired between the lookup and the commit, or another Profile's, admits
// nothing and stores no session. Before, the host's lookup alone decided and
// nothing held at the commit.
#[tokio::test]
async fn a_retired_or_foreign_assignment_admits_nothing() {
    let (storage, _installation) = storage().await;
    let auth = authority(storage.clone(), AuthLevel::Basic);
    let other = profile(storage.as_ref()).await;
    let profile = profile(storage.as_ref()).await;

    let foreign = assigned(storage.as_ref(), &other).await;
    let refused = auth
        .complete_admitted_sign_in(
            &issuer(),
            &tonic::Request::new(()),
            &profile,
            foreign,
            None,
            &basic(),
            CLIENT,
            None,
        )
        .await
        .err()
        .expect("another Profile's assignment admits nothing");
    assert_eq!(
        common::error_reason(&refused).as_deref(),
        Some("AUTHENTICATION_FAILED")
    );

    let read = assigned(storage.as_ref(), &profile).await;
    assert!(
        storage
            .unbind_principal(
                read.principal,
                profile.id,
                AuditEntry::system("principal.release", "test").into()
            )
            .await
            .unwrap()
    );
    let refused = auth
        .complete_admitted_sign_in(
            &issuer(),
            &tonic::Request::new(()),
            &profile,
            read,
            None,
            &basic(),
            CLIENT,
            None,
        )
        .await
        .err()
        .expect("a retired assignment admits nothing");
    assert_eq!(
        common::error_reason(&refused).as_deref(),
        Some("AUTHENTICATION_FAILED")
    );
    assert!(storage.list_sessions(&profile.id).await.unwrap().is_empty());
}

// A lost response is delivered again only while the association it was
// admitted under still holds: once retired, the repeat gets nothing.
#[tokio::test]
async fn a_repeat_after_the_assignment_was_retired_is_refused() {
    let (storage, _installation) = storage().await;
    let auth = authority(storage.clone(), AuthLevel::Basic);
    let profile = profile(storage.as_ref()).await;
    let op = operation();
    let deadline = Timestamp::now() + Duration::from_mins(10);
    let read = assigned(storage.as_ref(), &profile).await;
    auth.complete_admitted_sign_in(
        &issuer(),
        &tonic::Request::new(()),
        &profile,
        read,
        None,
        &basic(),
        CLIENT,
        Some(completion(&op, deadline)),
    )
    .await
    .unwrap();
    assert!(
        storage
            .unbind_principal(
                read.principal,
                profile.id,
                AuditEntry::system("principal.release", "test").into()
            )
            .await
            .unwrap()
    );
    let refused = auth
        .complete_admitted_sign_in(
            &issuer(),
            &tonic::Request::new(()),
            &profile,
            read,
            None,
            &basic(),
            CLIENT,
            Some(completion(&op, deadline)),
        )
        .await
        .err()
        .expect("a retired association is not delivered again");
    assert_eq!(
        common::error_reason(&refused).as_deref(),
        Some("AUTHENTICATION_FAILED")
    );
}

// Regression guard: an operation is delivered again only under the
// assignment it committed under. The subject retired and linked to the same
// Profile again is a new assignment: a repeat resolving it is refused, and no
// session of the retired assignment is handed out again.
#[tokio::test]
async fn a_repeat_under_a_relinked_assignment_is_refused() {
    let (storage, _installation) = storage().await;
    let auth = authority(storage.clone(), AuthLevel::Basic);
    let profile = profile(storage.as_ref()).await;
    let op = operation();
    let deadline = Timestamp::now() + Duration::from_mins(10);
    let read = assigned(storage.as_ref(), &profile).await;
    let principal = storage
        .get_principals_by_profile(profile.id)
        .await
        .unwrap()
        .into_iter()
        .find(|p| p.principal_type == sid_core::models::PrincipalType::FederatedSubject)
        .expect("the Profile's federated subject");
    auth.complete_admitted_sign_in(
        &issuer(),
        &tonic::Request::new(()),
        &profile,
        read,
        None,
        &basic(),
        CLIENT,
        Some(completion(&op, deadline)),
    )
    .await
    .unwrap();
    assert!(
        storage
            .unbind_principal(
                read.principal,
                profile.id,
                AuditEntry::system("principal.release", "test").into()
            )
            .await
            .unwrap()
    );
    // Linked again as a confirmation links it: the same value, a new
    // principal.
    let linked = sid_core::models::Principal {
        id: sid_core::models::PrincipalId::new(),
        ..principal
    };
    storage
        .save_principal(&linked, AuditEntry::system("principal.link", "test").into())
        .await
        .unwrap();
    let relinked = assigned(storage.as_ref(), &profile).await;
    assert_ne!(relinked, read, "linking again is a new assignment");

    let refused = auth
        .complete_admitted_sign_in(
            &issuer(),
            &tonic::Request::new(()),
            &profile,
            relinked,
            None,
            &basic(),
            CLIENT,
            Some(completion(&op, deadline)),
        )
        .await
        .err()
        .expect("the operation of the retired assignment is not delivered again");
    assert_eq!(
        common::error_reason(&refused).as_deref(),
        Some("AUTHENTICATION_FAILED")
    );
}

// Concurrent repeats of one operation commit one session; every answer that
// succeeds names it.
#[tokio::test]
async fn concurrent_repeats_commit_one_session() {
    let (storage, _installation) = storage().await;
    let auth = authority(storage.clone(), AuthLevel::Basic);
    let profile = profile(storage.as_ref()).await;
    let op = operation();
    let deadline = Timestamp::now() + Duration::from_mins(10);
    let request = tonic::Request::new(());
    let authentication = basic();
    let assignment = assigned(storage.as_ref(), &profile).await;
    let issuer = issuer();
    let (a, b) = tokio::join!(
        auth.complete_admitted_sign_in(
            &issuer,
            &request,
            &profile,
            assignment,
            None,
            &authentication,
            CLIENT,
            Some(completion(&op, deadline))
        ),
        auth.complete_admitted_sign_in(
            &issuer,
            &request,
            &profile,
            assignment,
            None,
            &authentication,
            CLIENT,
            Some(completion(&op, deadline))
        )
    );
    let sessions = storage.list_sessions(&profile.id).await.unwrap();
    assert_eq!(sessions.len(), 1);
    for answer in [a, b].into_iter().flatten() {
        assert_eq!(answer.signed_in.session_id, sessions[0].id);
    }
}

// An operation repeated for another Profile than the one it signed in gets
// nothing: never the first Profile's session, and no session of its own.
// Before, the retained cookie of the first Profile was delivered.
#[tokio::test]
async fn a_repeat_for_another_profile_gets_nothing() {
    let (storage, _installation) = storage().await;
    let auth = authority(storage.clone(), AuthLevel::Basic);
    let first = profile(storage.as_ref()).await;
    let other = profile(storage.as_ref()).await;
    let op = operation();
    let deadline = Timestamp::now() + Duration::from_mins(10);
    let request = tonic::Request::new(());
    auth.complete_admitted_sign_in(
        &issuer(),
        &request,
        &first,
        assigned(storage.as_ref(), &first).await,
        None,
        &basic(),
        CLIENT,
        Some(completion(&op, deadline)),
    )
    .await
    .unwrap();

    let refused = auth
        .complete_admitted_sign_in(
            &issuer(),
            &request,
            &other,
            assigned(storage.as_ref(), &other).await,
            None,
            &basic(),
            CLIENT,
            Some(completion(&op, deadline)),
        )
        .await
        .err()
        .expect("another Profile's repeat is refused");
    assert_eq!(
        common::error_reason(&refused).as_deref(),
        Some("AUTHENTICATION_FAILED")
    );
    assert!(storage.list_sessions(&other.id).await.unwrap().is_empty());
}

// A sign-in commits the revocation of the sessions it evicts as owed work, so
// a revocation the cache could not publish at once (or a process stopping
// right after the commit) is published later, and the sign-in is the same
// operation throughout: its answer and every repeat deliver the one committed
// session. Before, an unpublished eviction refused the sign-in and, after a
// bound, a repeat ended the committed session and started the entry again,
// while the evicted tokens stayed live all the same.
#[tokio::test]
async fn a_sign_in_owes_the_revocation_of_what_it_evicted() {
    let (storage, _installation) = storage().await;
    let mut policy = SecurityPolicy::ce_default();
    policy.session.max_concurrent_sessions = 1;
    let outage = Arc::new(common::RevocationOutage {
        inner: Arc::new(sid_plugin::cache::InMemoryCacheBackend::new()),
        down: std::sync::atomic::AtomicBool::new(false),
    });
    let revocation = Arc::new(sid_authn::revocation_cache::RevocationCache::new(
        std::time::Duration::from_secs(900),
        outage.clone(),
    ));
    let auth = common::auth_service_revoking(
        storage.clone(),
        Arc::new(sid_plugin::cache::InMemoryCacheBackend::new()),
        Some(policy),
        None,
        revocation,
    );
    let profile = profile(storage.as_ref()).await;
    let request = tonic::Request::new(());
    let evicted = auth
        .complete_admitted_sign_in(
            &issuer(),
            &request,
            &profile,
            assigned(storage.as_ref(), &profile).await,
            None,
            &basic(),
            CLIENT,
            None,
        )
        .await
        .expect("the session to evict")
        .signed_in
        .session_id;

    outage.down.store(true, std::sync::atomic::Ordering::SeqCst);
    let op = operation();
    let deadline = Timestamp::now() + Duration::from_mins(10);
    let signed_in = auth
        .complete_admitted_sign_in(
            &issuer(),
            &request,
            &profile,
            assigned(storage.as_ref(), &profile).await,
            None,
            &basic(),
            CLIENT,
            Some(completion(&op, deadline)),
        )
        .await
        .expect("committed, its eviction owed")
        .signed_in;
    let owed = sid_core::models::SessionRevocation {
        session_id: evicted.to_string(),
    }
    .work();
    let record = storage
        .get_work(owed.id)
        .await
        .unwrap()
        .expect("the evicted session's revocation is owed");
    assert_eq!(record.kind, owed.kind);
    let sessions = storage.list_sessions(&profile.id).await.unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].id, signed_in.session_id);

    // Its answer lost, the repeat gets the same session, outage or not.
    for down in [true, false] {
        outage.down.store(down, std::sync::atomic::Ordering::SeqCst);
        let again = auth
            .complete_admitted_sign_in(
                &issuer(),
                &request,
                &profile,
                assigned(storage.as_ref(), &profile).await,
                None,
                &basic(),
                CLIENT,
                Some(completion(&op, deadline)),
            )
            .await
            .expect("the committed sign-in delivered again");
        assert_eq!(again.signed_in.session_id, signed_in.session_id);
    }
    assert_eq!(storage.list_sessions(&profile.id).await.unwrap().len(), 1);
}

// A repeat is judged by the rules in force now: once the account is locked
// out the retained session is not delivered again. Before, a repeat skipped
// the sign-in rules and got the cookie.
#[tokio::test]
async fn a_repeat_after_a_lockout_is_refused() {
    let (storage, _installation) = storage().await;
    let cache: Arc<dyn sid_plugin::cache::CacheBackend> =
        Arc::new(sid_plugin::cache::InMemoryCacheBackend::new());
    let mut policy = SecurityPolicy::ce_default();
    policy.auth.min_acr = AuthLevel::Basic;
    let auth = common::auth_service_over(storage.clone(), cache.clone(), Some(policy));
    let profile = profile(storage.as_ref()).await;
    let op = operation();
    let deadline = Timestamp::now() + Duration::from_mins(10);
    let request = tonic::Request::new(());
    auth.complete_admitted_sign_in(
        &issuer(),
        &request,
        &profile,
        assigned(storage.as_ref(), &profile).await,
        None,
        &basic(),
        CLIENT,
        Some(completion(&op, deadline)),
    )
    .await
    .unwrap();

    let detector = sid_authn::anomaly::AnomalyDetector::ce_default(storage.clone());
    for _ in 0..5 {
        detector
            .record_failed_attempt(&profile.id.to_string())
            .await
            .unwrap();
    }
    let refused = auth
        .complete_admitted_sign_in(
            &issuer(),
            &request,
            &profile,
            assigned(storage.as_ref(), &profile).await,
            None,
            &basic(),
            CLIENT,
            Some(completion(&op, deadline)),
        )
        .await
        .err()
        .expect("a locked-out account gets nothing again");
    assert_eq!(
        refused.code(),
        tonic::Code::ResourceExhausted,
        "{refused:?}"
    );
}

// Nothing is delivered again for a session that ended, a Profile suspended
// since, or after the operation's deadline; no replacement session appears.
#[tokio::test]
async fn an_ended_suspended_or_late_operation_is_not_delivered_again() {
    let (storage, _installation) = storage().await;
    let auth = authority(storage.clone(), AuthLevel::Basic);
    let request = tonic::Request::new(());

    // Ended.
    let profile_a = profile(storage.as_ref()).await;
    let op = operation();
    let deadline = Timestamp::now() + Duration::from_mins(10);
    let first = auth
        .complete_admitted_sign_in(
            &issuer(),
            &request,
            &profile_a,
            assigned(storage.as_ref(), &profile_a).await,
            None,
            &basic(),
            CLIENT,
            Some(completion(&op, deadline)),
        )
        .await
        .unwrap()
        .signed_in;
    storage
        .delete_session(
            first.session_id,
            &sid_core::models::SessionEnd::new(
                sid_core::models::RevocationReason::UserRequested,
                "test",
            ),
            AuditEntry::system("session.end", "test").into(),
        )
        .await
        .unwrap();
    let refused = auth
        .complete_admitted_sign_in(
            &issuer(),
            &request,
            &profile_a,
            assigned(storage.as_ref(), &profile_a).await,
            None,
            &basic(),
            CLIENT,
            Some(completion(&op, deadline)),
        )
        .await
        .err()
        .expect("an ended session is not delivered again");
    assert_eq!(
        common::error_reason(&refused).as_deref(),
        Some("AUTHENTICATION_FAILED")
    );
    assert!(
        storage
            .list_sessions(&profile_a.id)
            .await
            .unwrap()
            .is_empty()
    );

    // Suspended after the commit; the host still holds the active copy it
    // looked up before.
    let profile_b = profile(storage.as_ref()).await;
    let op = operation();
    auth.complete_admitted_sign_in(
        &issuer(),
        &request,
        &profile_b,
        assigned(storage.as_ref(), &profile_b).await,
        None,
        &basic(),
        CLIENT,
        Some(completion(&op, deadline)),
    )
    .await
    .unwrap();
    let mut suspended = storage.get_profile(profile_b.id).await.unwrap().unwrap();
    suspended.status = sid_core::models::ProfileStatus::Suspended;
    assert!(
        storage
            .update_profile(
                &suspended,
                AuditEntry::system("profile.suspend", "test").into()
            )
            .await
            .unwrap()
    );
    let refused = auth
        .complete_admitted_sign_in(
            &issuer(),
            &request,
            &profile_b,
            assigned(storage.as_ref(), &profile_b).await,
            None,
            &basic(),
            CLIENT,
            Some(completion(&op, deadline)),
        )
        .await
        .err()
        .expect("a suspended Profile's session is not delivered again");
    assert_eq!(
        common::error_reason(&refused).as_deref(),
        Some("AUTHENTICATION_FAILED")
    );
    assert_eq!(storage.list_sessions(&profile_b.id).await.unwrap().len(), 1);

    // Late: the deadline passes between the commit and the repeat. The
    // repeat neither gets the session again nor signs in anew.
    let profile_c = profile(storage.as_ref()).await;
    let op = operation();
    let soon = Timestamp::now() + Duration::from_millis(800);
    auth.complete_admitted_sign_in(
        &issuer(),
        &request,
        &profile_c,
        assigned(storage.as_ref(), &profile_c).await,
        None,
        &basic(),
        CLIENT,
        Some(completion(&op, soon)),
    )
    .await
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
    let refused = auth
        .complete_admitted_sign_in(
            &issuer(),
            &request,
            &profile_c,
            assigned(storage.as_ref(), &profile_c).await,
            None,
            &basic(),
            CLIENT,
            Some(completion(&op, soon)),
        )
        .await
        .err()
        .expect("past its deadline nothing is delivered again");
    assert_eq!(
        common::error_reason(&refused).as_deref(),
        Some("AUTHENTICATION_FAILED")
    );
    assert_eq!(storage.list_sessions(&profile_c.id).await.unwrap().len(), 1);
}
