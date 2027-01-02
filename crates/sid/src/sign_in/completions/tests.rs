use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use sid_authn::sign_in_delivery::{CeremonyClient, Delivery};
use sid_core::models::session::{AuthLevel, SessionAuthentication};
use sid_core::models::{PrincipalAssignmentFence, PrincipalId, ProfileStatus};
use sid_plugin::GrantStore as _;
use sid_plugin::storage::StorageBackend as _;

use super::*;
use crate::test_support::{fixed_policy, sign_in, storage, stored_profile};
use sid_authn::second_factor::pending::FirstFactorFence;

const CLIENT_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));

fn browser() -> Completer<'static> {
    Completer {
        client: CeremonyClient::Browser,
        client_ip: Some(CLIENT_IP),
        context: AttemptContext::default(),
    }
}

fn evidence() -> SessionAuthentication {
    SessionAuthentication {
        assurance_level: AuthLevel::Standard,
        elevation: None,
        authenticated_at: Timestamp::now(),
        amr: vec!["pwd".to_string(), "otp".to_string()],
    }
}

fn assignment_of(profile: ProfileId) -> PrincipalAssignmentFence {
    PrincipalAssignmentFence {
        principal: PrincipalId::new(),
        profile,
        revision: 1,
    }
}

/// An outside account linked to `profile`, as a sign-in reads its link.
async fn linked(
    storage: &sid_storage::sqlite::SqliteBackend,
    profile: ProfileId,
) -> UpstreamLinkFence {
    use sid_core::models::{AuditEntry, UpstreamIdentity, UpstreamProtocol, UpstreamProvider};
    let provider = UpstreamProvider::new(
        "idp",
        UpstreamProtocol::Oidc,
        "client",
        sid_keys::EncryptedField {
            ciphertext: vec![7; 32],
            nonce: [3; 12],
            key_version: 1,
            context: "upstream:test".into(),
        },
    );
    let ctx = || AuditEntry::system("test", "link").into();
    storage
        .create_upstream_provider(&provider, ctx())
        .await
        .unwrap();
    let link = UpstreamIdentity::new(profile, provider.id, "outside-account");
    storage
        .create_upstream_identity(&link, ctx())
        .await
        .unwrap();
    UpstreamLinkFence::of(&link)
}

// An upstream sign-in whose link was removed after it was read signs nobody
// in, and a pending context keeps the link it was started by, so its
// completion commits under it too. Bug prevented: an outside account signing
// in once more after it was unlinked.
#[tokio::test]
async fn upstream_sign_in_ends_with_its_link() {
    use crate::test_support::stored_credential;
    use sid_core::models::{AuditEntry, CredentialType};
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let id = stored_profile(storage.as_ref(), "ivan").await;
    let profile = storage.get_profile(id).await.unwrap().unwrap();
    let link = linked(&storage, id).await;
    stored_credential(storage.as_ref(), id, CredentialType::Totp).await;

    let started = sign_in
        .upstream_sign_in(&fixed_policy(), &profile, &link, browser())
        .await
        .unwrap();
    let pending = storage
        .get_session(started.signed_in.session_id)
        .await
        .unwrap()
        .unwrap();
    assert!(pending.awaits_second_factor());
    let kept = sign_in.first_factor_fence(&pending).await.unwrap();
    assert!(matches!(kept, Some(FirstFactorFence::UpstreamLink(ref l)) if *l == link));

    storage
        .delete_upstream_identity(link.link, AuditEntry::system("test", "unlink").into())
        .await
        .unwrap();
    let refused = sign_in
        .upstream_sign_in(&fixed_policy(), &profile, &link, browser())
        .await;
    assert!(
        matches!(refused, Err(SignInError::Fenced)),
        "{:?}",
        refused.err()
    );
    assert_eq!(storage.list_sessions(&id).await.unwrap().len(), 1);
}

// An upstream sign-in records the provider's verification as basic
// assurance without an `amr` method SID did not verify, from the browser's
// address, and delivers the IdP session cookie.
#[tokio::test]
async fn upstream_sign_in_stores_a_basic_session_without_amr() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let id = stored_profile(storage.as_ref(), "alice").await;
    let profile = storage.get_profile(id).await.unwrap().unwrap();

    let link = linked(&storage, id).await;
    let completed = sign_in
        .upstream_sign_in(&fixed_policy(), &profile, &link, browser())
        .await
        .unwrap();
    assert!(completed.second_factors.is_empty());
    let signed_in = completed.signed_in;

    assert!(matches!(signed_in.delivery, Delivery::Cookie(_)));
    let session = storage
        .get_session(signed_in.session_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(session.profile_id, id);
    assert_eq!(session.assurance_level, AuthLevel::Basic);
    assert!(session.amr.is_empty());
    assert_eq!(session.ip_address, Some(CLIENT_IP));
    // Who signed the user in is kept beside the methods, not among them.
    assert_eq!(
        session.external_sign_in,
        Some(sid_core::models::ExternalSignIn::Upstream)
    );
}

// Regression: an account whose enabled protection asks for its second factor
// gets, after the provider's sign-in, the pending context that factor
// completes, with the CSRF token its browser completes it with. Before, the
// owed factor refused the upstream sign-in outright and the account could
// no longer sign in that way at all.
#[tokio::test]
async fn upstream_sign_in_of_a_protected_account_awaits_its_second_factor() {
    use sid_core::models::{AuditEntry, Credential, CredentialData, CredentialType};
    use sid_plugin::CredentialStore as _;
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let id = stored_profile(storage.as_ref(), "erin").await;
    let profile = storage.get_profile(id).await.unwrap().unwrap();
    storage
        .create_credential(
            &Credential::new(
                id,
                CredentialType::Totp,
                CredentialData::new(vec![7; 32]),
                None,
            ),
            AuditEntry::system("test", "totp").into(),
        )
        .await
        .unwrap();

    let link = linked(&storage, id).await;
    let pending = sign_in
        .upstream_sign_in(&fixed_policy(), &profile, &link, browser())
        .await
        .expect("the pending context, not a refusal");

    assert_eq!(
        pending.second_factors,
        [i32::from(sid_proto::sid::v1::authn::StepUpMethod::Totp)]
    );
    assert!(pending.browser_csrf.is_some());
    let session = storage
        .get_session(pending.signed_in.session_id)
        .await
        .unwrap()
        .unwrap();
    assert!(session.awaits_second_factor());
    assert!(session.amr.is_empty());
    // The pending context keeps who signed the user in, for the session the
    // factor completes it into.
    assert_eq!(
        session.external_sign_in,
        Some(sid_core::models::ExternalSignIn::Upstream)
    );
}

/// A login policy written right after each of its next `writes` reads: the
/// requirements read carry the epoch they were read under, and the write
/// advances it (requiring `then_require` from then on, when set).
struct WrittenAfterRead {
    storage: Arc<sid_storage::sqlite::SqliteBackend>,
    writes: std::sync::Mutex<u32>,
    then_require: std::sync::Mutex<Option<String>>,
    required: std::sync::Mutex<std::collections::BTreeSet<String>>,
}

impl WrittenAfterRead {
    async fn new(storage: Arc<sid_storage::sqlite::SqliteBackend>, writes: u32) -> Self {
        let policy = Self {
            storage,
            writes: std::sync::Mutex::new(0),
            then_require: std::sync::Mutex::default(),
            required: std::sync::Mutex::default(),
        };
        policy.write().await;
        *policy.writes.lock().unwrap() = writes;
        policy
    }

    async fn write(&self) {
        use sid_storage::sqlite::SqliteBackend;
        let mut tx = SqliteBackend::begin_write_on(self.storage.pool())
            .await
            .unwrap();
        SqliteBackend::advance_login_policy_epoch(&mut tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
}

#[async_trait::async_trait]
impl LoginPolicySource for WrittenAfterRead {
    async fn requirements(
        &self,
        client_id: Option<&str>,
    ) -> Result<
        sid_authn::login_policy::LoginRequirements,
        sid_authn::login_policy::LoginPolicyUnavailable,
    > {
        let mut requirements = fixed_policy().requirements(client_id).await?;
        let epoch = sid_storage::sqlite::SqliteBackend::login_policy_epoch(self.storage.pool())
            .await
            .unwrap()
            .expect("a policy was written");
        requirements.fence = Some(sid_core::models::ActorFence::LoginPolicy { epoch });
        requirements.required_amr = self.required.lock().unwrap().clone();
        let write = {
            let mut writes = self.writes.lock().unwrap();
            let write = *writes > 0;
            if write {
                *writes -= 1;
            }
            write
        };
        if write {
            self.write().await;
            if let Some(method) = self.then_require.lock().unwrap().take() {
                self.required.lock().unwrap().insert(method);
            }
        }
        Ok(requirements)
    }
}

/// The sign-ins `id` holds that are not pending contexts.
async fn sessions_of(storage: &sid_storage::sqlite::SqliteBackend, id: ProfileId) -> usize {
    storage
        .list_sessions(&id)
        .await
        .unwrap()
        .iter()
        .filter(|s| !s.awaits_second_factor())
        .count()
}

// Regression: a login policy written between a first factor's decision and
// its session's commit fenced the commit, answered as a failed
// authentication. The sign-in is decided again under the policy in force
// and commits once.
#[tokio::test]
async fn a_policy_written_before_the_commit_decides_the_sign_in_again() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let id = stored_profile(storage.as_ref(), "frank").await;
    let profile = storage.get_profile(id).await.unwrap().unwrap();
    let policy = WrittenAfterRead::new(storage.clone(), 1).await;

    let link = linked(&storage, id).await;
    let signed_in = sign_in
        .upstream_sign_in(&policy, &profile, &link, browser())
        .await
        .expect("decided again under the policy written");
    assert!(
        storage
            .get_session(signed_in.signed_in.session_id)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(sessions_of(&storage, id).await, 1);
}

// A policy written before the commit that no longer admits the sign-in
// refuses it with what it asks, not as a failed authentication.
#[tokio::test]
async fn a_policy_written_before_the_commit_refuses_with_its_own_reason() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let id = stored_profile(storage.as_ref(), "grace").await;
    let profile = storage.get_profile(id).await.unwrap().unwrap();
    let policy = WrittenAfterRead::new(storage.clone(), 1).await;
    *policy.then_require.lock().unwrap() = Some("hwk".to_string());

    let link = linked(&storage, id).await;
    let refused = sign_in
        .upstream_sign_in(&policy, &profile, &link, browser())
        .await;
    assert!(
        matches!(
            refused,
            Err(SignInError::Rules(
                sid_authn::sign_in_security::SignInRefusal::StepUp(_)
            ))
        ),
        "{:?}",
        refused.err()
    );
    assert_eq!(sessions_of(&storage, id).await, 0);
}

// A policy written again before the second commit is not chased: the
// sign-in stays fenced and commits nothing.
#[tokio::test]
async fn a_policy_written_twice_fences_the_sign_in() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let id = stored_profile(storage.as_ref(), "heidi").await;
    let profile = storage.get_profile(id).await.unwrap().unwrap();
    let policy = WrittenAfterRead::new(storage.clone(), 2).await;

    let link = linked(&storage, id).await;
    let refused = sign_in
        .upstream_sign_in(&policy, &profile, &link, browser())
        .await;
    assert!(
        matches!(refused, Err(SignInError::Fenced)),
        "{:?}",
        refused.err()
    );
    assert_eq!(sessions_of(&storage, id).await, 0);
}

// An account that can no longer authenticate gets no upstream session,
// answered as any failed authentication.
#[tokio::test]
async fn upstream_sign_in_refuses_a_suspended_account() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let id = stored_profile(storage.as_ref(), "bob").await;
    let mut profile = storage.get_profile(id).await.unwrap().unwrap();
    profile.status = ProfileStatus::Suspended;

    let link = linked(&storage, id).await;
    let refused = sign_in
        .upstream_sign_in(&fixed_policy(), &profile, &link, browser())
        .await;

    assert!(matches!(refused, Err(SignInError::AuthenticationFailed)));
}

// Admitted evidence signs in only the Profile its assignment resolves: an
// assignment of another Profile admits nothing.
#[tokio::test]
async fn admitted_sign_in_refuses_an_assignment_of_another_profile() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let id = stored_profile(storage.as_ref(), "carol").await;
    let profile = storage.get_profile(id).await.unwrap().unwrap();

    let refused = sign_in
        .admitted_sign_in(
            &fixed_policy(),
            &profile,
            assignment_of(ProfileId::generate()),
            None,
            &evidence(),
            Some("app"),
            None,
            Some(CLIENT_IP),
            AttemptContext::default(),
        )
        .await;

    assert!(matches!(refused, Err(SignInError::AuthenticationFailed)));
}

// An outside identity admitted under one reading of the login settings, whose
// sign-in policy is read after a settings write, commits no session: the
// admission is decided again. Bug prevented: a session created on an
// admission the current settings no longer make.
#[tokio::test]
async fn an_admission_of_older_settings_commits_no_session() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let id = stored_profile(storage.as_ref(), "frank").await;
    let profile = storage.get_profile(id).await.unwrap().unwrap();
    let policy = WrittenAfterRead::new(storage.clone(), 0).await;
    let held = sid_storage::sqlite::SqliteBackend::login_policy_epoch(storage.pool())
        .await
        .unwrap()
        .unwrap();
    // The admission read the settings before the last write.
    policy.write().await;

    let refused = sign_in
        .admitted_sign_in(
            &policy,
            &profile,
            assignment_of(id),
            Some(sid_core::models::ActorFence::LoginPolicy { epoch: held }),
            &evidence(),
            Some("app"),
            None,
            Some(CLIENT_IP),
            AttemptContext::default(),
        )
        .await;

    assert!(
        matches!(refused, Err(SignInError::AdmissionChanged)),
        "{:?}",
        refused.err()
    );
    assert!(storage.list_sessions(&id).await.unwrap().is_empty());
}

const CONTINUATION: &str = "https://sid.example.com/oauth2/authorize?client_id=app&request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Ar";

/// A federated entry's return `operation`, open for a minute, continuing at
/// [`CONTINUATION`].
fn federated_return(operation: &'static str) -> AdmittedCompletion<'static> {
    AdmittedCompletion {
        operation,
        deadline: Timestamp::now() + jiff::SignedDuration::from_secs(60),
        continuation: CONTINUATION,
        own_profile: true,
        disclosure: None,
        repeat_only: false,
        held_from: None,
        invitation: None,
    }
}

/// Evidence of a password alone, as an upstream issuer attests it.
fn password_evidence() -> SessionAuthentication {
    SessionAuthentication {
        assurance_level: AuthLevel::Basic,
        elevation: None,
        authenticated_at: Timestamp::now(),
        amr: vec!["pwd".to_string()],
    }
}

/// A trusted issuer's subject newly assigned to `profile`, as a federated
/// entry's host resolves the Profile its return admits.
async fn stored_assignment(
    storage: &sid_storage::sqlite::SqliteBackend,
    profile: ProfileId,
) -> PrincipalAssignmentFence {
    use sid_core::models::{AuditEntry, Principal, PrincipalType};
    let principal = Principal::new_federated_subject(
        profile,
        "https://central.sid.example.com/i/c",
        &uuid::Uuid::now_v7().to_string(),
    );
    storage
        .save_principal(&principal, AuditEntry::system("test", "principal").into())
        .await
        .unwrap();
    let stored = storage
        .get_principal_by_value(PrincipalType::FederatedSubject, &principal.value)
        .await
        .unwrap()
        .expect("the stored principal");
    PrincipalAssignmentFence::of(&stored).expect("assigned to its Profile")
}

// An answer by reference resolved against one kept snapshot commits its
// session only while that snapshot holds: replaced by a newer revision
// after the admission and before the commit, the sign-in stores no session
// and records no completion (the host then starts a fresh entry); over the
// unchanged snapshot it commits. Bug prevented: a session committed on a
// reference to a copy replaced in between, then repeated as if committed.
#[tokio::test]
async fn a_reference_commits_only_over_the_snapshot_it_was_resolved_against() {
    use sid_core::models::admitted_disclosure::{AdmittedDisclosure, AdmittedValue};
    use sid_core::models::{AuditEntry, Origin};
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let record = crate::federated_record::record_of(
        storage.as_ref(),
        "https://central.sid.example.com/i/c",
        uuid::Uuid::now_v7(),
        Origin::Personal,
        crate::federated_record::Creation::Authorized,
        AuditEntry::system("test", "reference").into(),
    )
    .await
    .unwrap();
    let id = record.profile.id;
    let snapshot = |revision: u64, value: &str| AdmittedDisclosure {
        local_reference: id,
        revision,
        complete: true,
        root: [u8::try_from(revision).unwrap(); 32],
        assurance: 0,
        values: vec![AdmittedValue {
            schema_version: "v1".into(),
            name: "given_name".into(),
            value: Some(value.into()),
            verification: None,
            evidence: Default::default(),
        }],
        decisions: Vec::new(),
        source: None,
    };
    let first = snapshot(1, "Dmitry");
    assert!(
        storage
            .set_admitted_disclosure(&first, None, AuditEntry::system("test", "kept").into())
            .await
            .unwrap()
    );
    let invitation = sid_core::models::InviteId::generate();
    let complete = |operation: &'static str, held_from| {
        let sign_in = &sign_in;
        let profile = &record.profile;
        let assignment = record.assignment;
        async move {
            sign_in
                .admitted_sign_in(
                    &fixed_policy(),
                    profile,
                    assignment,
                    None,
                    &password_evidence(),
                    Some("app"),
                    Some(AdmittedCompletion {
                        own_profile: false,
                        held_from,
                        invitation: Some(invitation),
                        ..federated_return(operation)
                    }),
                    Some(CLIENT_IP),
                    AttemptContext::default(),
                )
                .await
        }
    };
    // Replaced after the admission read `first`, before the commit.
    let second = snapshot(2, "Vasily");
    assert!(
        storage
            .set_admitted_disclosure(
                &second,
                Some(&first),
                AuditEntry::system("test", "replaced").into()
            )
            .await
            .unwrap()
    );
    assert!(complete("reference-stale", Some(&first)).await.is_err());
    assert!(storage.list_sessions(&id).await.unwrap().is_empty());
    assert!(!sign_in.admitted_committed("reference-stale").await.unwrap());
    // Over the snapshot it was resolved against, it commits.
    complete("reference-current", Some(&second)).await.unwrap();
    let sessions = storage.list_sessions(&id).await.unwrap();
    assert_eq!(sessions.len(), 1);
    // What the user's authority confirmed in this return stays with it.
    assert_eq!(sessions[0].invitation, Some(invitation));

    // An answer by reference carrying its disclosure, delivered twice: one
    // session, and the kept snapshot it repeats is left exactly as it was,
    // neither reread nor rewritten after the commit.
    let presented = sid_core::models::admitted_disclosure::Presented {
        revision: second.revision,
        complete: second.complete,
        root: second.root,
        assurance: second.assurance,
        values: second.values.clone(),
        decision: None,
        source: None,
        by_reference: true,
    };
    for _ in 0..2 {
        sign_in
            .admitted_sign_in(
                &fixed_policy(),
                &record.profile,
                record.assignment,
                None,
                &password_evidence(),
                Some("app"),
                Some(AdmittedCompletion {
                    own_profile: false,
                    held_from: Some(&second),
                    disclosure: Some(&presented),
                    ..federated_return("reference-disclosed")
                }),
                Some(CLIENT_IP),
                AttemptContext::default(),
            )
            .await
            .unwrap();
    }
    assert_eq!(storage.list_sessions(&id).await.unwrap().len(), 2);
    assert_eq!(
        storage.admitted_disclosure(id).await.unwrap(),
        Some(second.clone()),
        "the snapshot the reference repeats stands as kept"
    );
}

/// `id`'s enrolled TOTP, the protection its sign-ins owe.
async fn enroll_totp(storage: &sid_storage::sqlite::SqliteBackend, id: ProfileId) {
    use sid_core::models::{AuditEntry, Credential, CredentialData, CredentialType};
    use sid_plugin::CredentialStore as _;
    storage
        .create_credential(
            &Credential::new(
                id,
                CredentialType::Totp,
                CredentialData::new(vec![7; 32]),
                None,
            ),
            AuditEntry::system("test", "totp").into(),
        )
        .await
        .unwrap();
}

// Regression: a confirmed own assignment whose evidence lacks the account's
// own factor was refused with a step-up the returning issuer was then asked
// for, which cannot attest a factor of this account: the entry looped. The
// account's issuer keeps the sign-in pending, with the assignment and the
// continuation it returns to, until its enrolled factor completes it.
#[tokio::test]
async fn an_admitted_sign_in_owing_the_accounts_factor_awaits_it() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let id = stored_profile(storage.as_ref(), "ivan").await;
    let profile = storage.get_profile(id).await.unwrap().unwrap();
    enroll_totp(&storage, id).await;
    let assignment = stored_assignment(&storage, id).await;

    let pending = sign_in
        .admitted_sign_in(
            &fixed_policy(),
            &profile,
            assignment,
            None,
            &password_evidence(),
            Some("app"),
            Some(federated_return("federated-return-2")),
            Some(CLIENT_IP),
            AttemptContext::default(),
        )
        .await
        .expect("the pending sign-in, not a step-up refusal");

    assert_eq!(
        pending.second_factors,
        [i32::from(sid_proto::sid::v1::authn::StepUpMethod::Totp)]
    );
    assert!(pending.browser_csrf.is_some());
    let session = storage
        .get_session(pending.signed_in.session_id)
        .await
        .unwrap()
        .unwrap();
    assert!(session.awaits_second_factor());
    assert_eq!(session.amr, ["pwd"]);
    // The issuer's attested methods stay as they were, and who signed the
    // user in is kept beside them.
    assert_eq!(
        session.external_sign_in,
        Some(sid_core::models::ExternalSignIn::Federated)
    );
    assert!(matches!(
        sign_in.first_factor_fence(&session).await.unwrap(),
        Some(FirstFactorFence::Assignment(kept)) if kept == assignment
    ));
    assert_eq!(
        sign_in
            .admitted_continuation(&session)
            .await
            .unwrap()
            .as_deref(),
        Some(CONTINUATION)
    );
    assert_eq!(sessions_of(&storage, id).await, 0);
}

// Regression: a repeat of the federated return that is kept pending (a lost
// response, or the same return arriving twice) started another pending
// sign-in each time, each of which could complete into its own session.
// The repeat gets the same pending sign-in, under the same cookie.
#[tokio::test]
async fn a_repeated_return_gets_the_same_pending_sign_in() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let id = stored_profile(storage.as_ref(), "liam").await;
    let profile = storage.get_profile(id).await.unwrap().unwrap();
    enroll_totp(&storage, id).await;
    let assignment = stored_assignment(&storage, id).await;
    let policy = fixed_policy();
    let evidence = password_evidence();
    let admit = || {
        sign_in.admitted_sign_in(
            &policy,
            &profile,
            assignment,
            None,
            &evidence,
            Some("app"),
            Some(federated_return("federated-return-4")),
            Some(CLIENT_IP),
            AttemptContext::default(),
        )
    };

    let first = admit().await.expect("the pending sign-in");
    let again = admit().await.expect("the same pending sign-in again");

    assert_eq!(again.signed_in.session_id, first.signed_in.session_id);
    assert_eq!(again.second_factors, first.second_factors);
    assert_eq!(again.browser_csrf, first.browser_csrf);
    let cookie = |s: &FirstFactorSignedIn| match &s.signed_in.delivery {
        Delivery::Cookie(c) => c.split(';').next().unwrap().to_owned(),
        Delivery::Bearer { .. } => panic!("a cookie"),
    };
    assert_eq!(cookie(&again), cookie(&first));
    let pending = storage
        .list_sessions(&id)
        .await
        .unwrap()
        .into_iter()
        .filter(|s| s.awaits_second_factor())
        .count();
    assert_eq!(pending, 1, "one pending sign-in");
}

// Regression: an outside identity's return owing the account's factor was
// kept pending too, and completing that factor later issued a session even
// after its admission was withdrawn meanwhile. Only the organization's own
// Profile is kept pending; an outside identity keeps the step-up refusal.
#[tokio::test]
async fn an_outside_identity_is_not_kept_pending() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let id = stored_profile(storage.as_ref(), "mona").await;
    let profile = storage.get_profile(id).await.unwrap().unwrap();
    enroll_totp(&storage, id).await;

    let refused = sign_in
        .admitted_sign_in(
            &fixed_policy(),
            &profile,
            stored_assignment(&storage, id).await,
            None,
            &password_evidence(),
            Some("app"),
            Some(AdmittedCompletion {
                own_profile: false,
                ..federated_return("federated-return-5")
            }),
            Some(CLIENT_IP),
            AttemptContext::default(),
        )
        .await;

    assert!(
        matches!(
            refused,
            Err(SignInError::Rules(
                sid_authn::sign_in_security::SignInRefusal::StepUp(_)
            ))
        ),
        "{:?}",
        refused.err()
    );
    assert!(storage.list_sessions(&id).await.unwrap().is_empty());
}

// A return whose held answer was lost commits no new session: on an
// operation that never committed it is refused with nothing stored; on one
// that committed (its response lost, the copy replaced since) it delivers
// the same session again. Bug prevented: a reference alone starting a
// second session, or a lost response leaving the holder without the one
// already committed.
#[tokio::test]
async fn a_lost_held_answer_only_repeats_a_committed_operation() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let id = stored_profile(storage.as_ref(), "olga").await;
    let profile = storage.get_profile(id).await.unwrap().unwrap();
    let assignment = stored_assignment(&storage, id).await;
    let complete = |repeat_only: bool| {
        let sign_in = &sign_in;
        let profile = &profile;
        async move {
            sign_in
                .admitted_sign_in(
                    &fixed_policy(),
                    profile,
                    assignment,
                    None,
                    &password_evidence(),
                    Some("app"),
                    Some(AdmittedCompletion {
                        repeat_only,
                        ..federated_return("federated-return-lost")
                    }),
                    Some(CLIENT_IP),
                    AttemptContext::default(),
                )
                .await
        }
    };
    assert!(
        sign_in
            .admitted_committed("federated-return-lost")
            .await
            .is_ok_and(|c| !c)
    );
    let refused = complete(true).await;
    assert!(
        matches!(refused, Err(SignInError::AuthenticationFailed)),
        "{:?}",
        refused.err()
    );
    assert!(storage.list_sessions(&id).await.unwrap().is_empty());

    complete(false).await.unwrap();
    assert!(
        sign_in
            .admitted_committed("federated-return-lost")
            .await
            .unwrap()
    );
    let ids = |sessions: Vec<sid_core::models::session::Session>| {
        sessions.into_iter().map(|s| s.id).collect::<Vec<_>>()
    };
    let committed = ids(storage.list_sessions(&id).await.unwrap());
    assert_eq!(committed.len(), 1);
    complete(true).await.unwrap();
    assert_eq!(
        ids(storage.list_sessions(&id).await.unwrap()),
        committed,
        "the same session, no second one"
    );
}

// Regression: evidence authenticated hours ago was kept pending for a TOTP
// the step-up then refuses at that age, so no proof could ever complete it.
// A factor the completion would not admit at the evidence's age is not
// offered: here none is, and the return keeps its step-up refusal.
#[tokio::test]
async fn a_factor_too_weak_for_the_evidences_age_is_not_offered() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let id = stored_profile(storage.as_ref(), "nils").await;
    let profile = storage.get_profile(id).await.unwrap().unwrap();
    enroll_totp(&storage, id).await;
    let mut evidence = password_evidence();
    evidence.authenticated_at = Timestamp::now() - jiff::SignedDuration::from_hours(5);

    let refused = sign_in
        .admitted_sign_in(
            &fixed_policy(),
            &profile,
            stored_assignment(&storage, id).await,
            None,
            &evidence,
            Some("app"),
            Some(federated_return("federated-return-6")),
            Some(CLIENT_IP),
            AttemptContext::default(),
        )
        .await;

    assert!(
        matches!(
            refused,
            Err(SignInError::Rules(
                sid_authn::sign_in_security::SignInRefusal::StepUp(_)
            ))
        ),
        "{:?}",
        refused.err().map(|e| e.to_string())
    );
    assert!(storage.list_sessions(&id).await.unwrap().is_empty());
}

/// The fixed policy, asking at least `min_acr` and the methods `amr`.
struct Requiring {
    min_acr: AuthLevel,
    amr: &'static [&'static str],
}

#[async_trait::async_trait]
impl LoginPolicySource for Requiring {
    async fn requirements(
        &self,
        client_id: Option<&str>,
    ) -> Result<
        sid_authn::login_policy::LoginRequirements,
        sid_authn::login_policy::LoginPolicyUnavailable,
    > {
        let mut requirements = fixed_policy().requirements(client_id).await?;
        requirements.min_acr = self.min_acr;
        requirements.required_amr = self.amr.iter().map(|m| (*m).to_string()).collect();
        Ok(requirements)
    }
}

// Regression: evidence still holding its elevation, short only of a method
// the account's TOTP adds, lost that elevation in the pending sign-in, so
// the TOTP was not offered under an Elevated requirement and the issuer
// that returned was asked again. The evidence's elevation is kept: the TOTP
// is offered, and the completed session holds that elevation.
#[tokio::test]
async fn the_evidences_elevation_is_kept_through_the_pending_sign_in() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let id = stored_profile(storage.as_ref(), "olga").await;
    let profile = storage.get_profile(id).await.unwrap().unwrap();
    enroll_totp(&storage, id).await;
    let policy = Requiring {
        min_acr: AuthLevel::Elevated,
        amr: &["otp"],
    };
    let until = Timestamp::now() + jiff::SignedDuration::from_mins(10);
    let evidence = SessionAuthentication {
        assurance_level: AuthLevel::Standard,
        elevation: Some(sid_core::models::session::Elevation {
            level: AuthLevel::Elevated,
            until,
        }),
        authenticated_at: Timestamp::now(),
        amr: vec!["pwd".to_string(), "hwk".to_string()],
    };

    let pending = sign_in
        .admitted_sign_in(
            &policy,
            &profile,
            stored_assignment(&storage, id).await,
            None,
            &evidence,
            Some("app"),
            Some(federated_return("federated-return-7")),
            Some(CLIENT_IP),
            AttemptContext::default(),
        )
        .await
        .expect("the TOTP completes it within the evidence's elevation");

    assert_eq!(
        pending.second_factors,
        [i32::from(sid_proto::sid::v1::authn::StepUpMethod::Totp)]
    );
    let session = storage
        .get_session(pending.signed_in.session_id)
        .await
        .unwrap()
        .unwrap();
    // As the store keeps instants: to the microsecond.
    assert_eq!(
        session.elevation.map(|e| e.until.as_microsecond()),
        Some(until.as_microsecond())
    );
}

/// The organization's fixed policy, with the methods the application `app`
/// asks on top of it.
struct AppRequiring(std::sync::Mutex<std::collections::BTreeSet<String>>);

#[async_trait::async_trait]
impl LoginPolicySource for AppRequiring {
    async fn requirements(
        &self,
        client_id: Option<&str>,
    ) -> Result<
        sid_authn::login_policy::LoginRequirements,
        sid_authn::login_policy::LoginPolicyUnavailable,
    > {
        let mut requirements = fixed_policy().requirements(client_id).await?;
        if client_id == Some("app") {
            requirements
                .required_amr
                .extend(self.0.lock().unwrap().iter().cloned());
        }
        Ok(requirements)
    }
}

// A pending admitted sign-in decided under its application's requirements is
// completed under that application's requirements as they stand at the
// completion, not the organization's: a method the application asks since
// is owed. Bug prevented: the completion re-reading only the organization's
// requirements, so an application's stricter policy lapsed between the
// return and its factor.
#[tokio::test]
async fn a_pending_admitted_sign_in_completes_under_its_applications_requirements() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let id = stored_profile(storage.as_ref(), "nina").await;
    let profile = storage.get_profile(id).await.unwrap().unwrap();
    enroll_totp(&storage, id).await;
    let policy = AppRequiring(std::sync::Mutex::new(
        ["otp".to_string()].into_iter().collect(),
    ));

    let first = sign_in
        .admitted_sign_in(
            &policy,
            &profile,
            stored_assignment(&storage, id).await,
            None,
            &password_evidence(),
            Some("app"),
            Some(federated_return("federated-return-9")),
            Some(CLIENT_IP),
            AttemptContext::default(),
        )
        .await
        .expect("kept pending for the account's TOTP");
    let pending = storage
        .get_session(first.signed_in.session_id)
        .await
        .unwrap()
        .expect("the pending context");
    assert!(pending.awaits_second_factor());

    // The application asks a passkey too before the factor is given.
    policy.0.lock().unwrap().insert("hwk".to_string());
    let refused = sign_in
        .complete_second_factor(
            &policy,
            pending,
            "otp",
            sid_authn::sign_in_delivery::CeremonyClient::Browser,
            None,
            None,
        )
        .await;
    assert!(refused.is_err(), "the application's requirement is owed");
    assert_eq!(sessions_of(&storage, id).await, 0);
}

// Evidence no enrolled factor of the account can complete stays refused with
// the step-up it owes, and leaves no pending sign-in behind.
#[tokio::test]
async fn an_admitted_sign_in_no_enrolled_factor_completes_is_refused() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let id = stored_profile(storage.as_ref(), "judy").await;
    let profile = storage.get_profile(id).await.unwrap().unwrap();
    let policy = WrittenAfterRead::new(storage.clone(), 0).await;
    policy.required.lock().unwrap().insert("hwk".to_string());

    let refused = sign_in
        .admitted_sign_in(
            &policy,
            &profile,
            stored_assignment(&storage, id).await,
            None,
            &password_evidence(),
            Some("app"),
            Some(federated_return("federated-return-3")),
            Some(CLIENT_IP),
            AttemptContext::default(),
        )
        .await;

    assert!(
        matches!(
            refused,
            Err(SignInError::Rules(
                sid_authn::sign_in_security::SignInRefusal::StepUp(_)
            ))
        ),
        "{:?}",
        refused.err()
    );
    assert!(storage.list_sessions(&id).await.unwrap().is_empty());
}

/// The installation's policy requiring every account to hold a passkey.
fn passkey_required() -> sid_authn::login_policy::FixedLoginPolicy {
    use sid_core::models::security_policy::{PasskeyPromptMode, SecurityPolicy};
    let mut policy = SecurityPolicy::ce_default();
    policy.passkey_prompt.mode = PasskeyPromptMode::Required;
    sid_authn::login_policy::FixedLoginPolicy::of(&policy)
}

/// The wire values of `methods`.
fn wire(methods: &[StepUpMethod]) -> Vec<i32> {
    methods.iter().map(|m| i32::from(*m)).collect()
}

// Regression: an own Profile returning through a trusted issuer got a full
// session without the passkey its policy requires, because the requirement
// was dropped by the way in. Without a passkey, or with only a revoked one,
// the return is kept pending and owes the registration; its repeat owes the
// same.
#[tokio::test]
async fn an_own_profile_returning_without_a_passkey_registers_one_first() {
    use sid_core::models::credential::CredentialStatus;
    use sid_core::models::{AuditEntry, Credential, CredentialData, CredentialType};
    use sid_plugin::CredentialStore as _;
    let policy = passkey_required();
    let evidence = password_evidence();
    for revoked in [false, true] {
        let storage = storage().await;
        let sign_in = sign_in(storage.clone());
        let id = stored_profile(storage.as_ref(), "nora").await;
        let profile = storage.get_profile(id).await.unwrap().unwrap();
        if revoked {
            let mut passkey = Credential::new(
                id,
                CredentialType::WebAuthn,
                CredentialData::new(b"a removed passkey".to_vec()),
                None,
            );
            passkey.status = CredentialStatus::Revoked;
            storage
                .create_credential(&passkey, AuditEntry::system("test", "passkey").into())
                .await
                .unwrap();
        }
        let assignment = stored_assignment(&storage, id).await;
        let admit = || {
            sign_in.admitted_sign_in(
                &policy,
                &profile,
                assignment,
                None,
                &evidence,
                Some("app"),
                Some(federated_return("federated-return-passkey")),
                Some(CLIENT_IP),
                AttemptContext::default(),
            )
        };

        let first = admit().await.expect("the pending sign-in");
        assert!(first.second_factors.is_empty());
        assert_eq!(first.enrollable_factors, wire(&[StepUpMethod::Webauthn]));
        assert!(first.browser_csrf.is_some());
        assert_eq!(sessions_of(&storage, id).await, 0, "no full session");

        let again = admit().await.expect("the same pending sign-in again");
        assert_eq!(again.signed_in.session_id, first.signed_in.session_id);
        assert_eq!(again.enrollable_factors, first.enrollable_factors);
        assert_eq!(again.browser_csrf, first.browser_csrf);

        let pending = storage
            .get_session(first.signed_in.session_id)
            .await
            .unwrap()
            .unwrap();
        assert!(
            sign_in
                .may_register_passkey(&policy, &pending)
                .await
                .unwrap()
        );
    }
}

// The factor the account's protection asks comes first: until it is given no
// registration is offered, and once it is kept the repeated return owes the
// registration alone. Bug prevented: a passkey bound on the returning
// issuer's word before the account's own factor, or the factor asked again.
#[tokio::test]
async fn a_returning_accounts_factor_comes_before_its_passkey() {
    use sid_authn::second_factor::pending::PendingOutcome;
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let id = stored_profile(storage.as_ref(), "olga").await;
    let profile = storage.get_profile(id).await.unwrap().unwrap();
    enroll_totp(&storage, id).await;
    let assignment = stored_assignment(&storage, id).await;
    let policy = passkey_required();
    let evidence = password_evidence();
    let admit = || {
        sign_in.admitted_sign_in(
            &policy,
            &profile,
            assignment,
            None,
            &evidence,
            Some("app"),
            Some(federated_return("federated-return-factor")),
            Some(CLIENT_IP),
            AttemptContext::default(),
        )
    };

    let first = admit().await.expect("the pending sign-in");
    assert_eq!(first.second_factors, wire(&[StepUpMethod::Totp]));
    assert!(first.enrollable_factors.is_empty());
    let pending = storage
        .get_session(first.signed_in.session_id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        !sign_in
            .may_register_passkey(&policy, &pending)
            .await
            .unwrap()
    );

    let outcome = sign_in
        .complete_second_factor(&policy, pending, "otp", CeremonyClient::Browser, None, None)
        .await
        .expect("the factor is accepted");
    assert!(matches!(outcome, PendingOutcome::RegisterPasskey));

    let again = admit().await.expect("the same pending sign-in again");
    assert_eq!(again.signed_in.session_id, first.signed_in.session_id);
    assert!(again.second_factors.is_empty(), "the factor is kept");
    assert_eq!(again.enrollable_factors, wire(&[StepUpMethod::Webauthn]));
    assert_eq!(sessions_of(&storage, id).await, 0);
}

// The record of an identity another installation vouches for keeps no
// credential here: the policy asks it to register nothing. Bug prevented: a
// recipient demanding a key its visitor can never register.
#[tokio::test]
async fn a_received_identity_owes_no_passkey() {
    use sid_core::models::{AuditEntry, Origin};
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let record = crate::federated_record::record_of(
        storage.as_ref(),
        "https://central.sid.example.com/i/c",
        uuid::Uuid::now_v7(),
        Origin::Personal,
        crate::federated_record::Creation::Authorized,
        AuditEntry::system("test", "reference").into(),
    )
    .await
    .unwrap();

    let signed_in = sign_in
        .admitted_sign_in(
            &passkey_required(),
            &record.profile,
            record.assignment,
            None,
            &password_evidence(),
            Some("app"),
            Some(AdmittedCompletion {
                own_profile: false,
                ..federated_return("federated-return-visitor")
            }),
            Some(CLIENT_IP),
            AttemptContext::default(),
        )
        .await
        .expect("admitted on its issuer's evidence");
    assert!(signed_in.enrollable_factors.is_empty());
    assert_eq!(sessions_of(&storage, record.profile.id).await, 1);
}

// An active passkey meets the requirement whatever the returning sign-in
// used, when that sign-in suffices: nothing is registered or asked again.
#[tokio::test]
async fn a_returning_account_with_a_passkey_registers_nothing_more() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let id = stored_profile(storage.as_ref(), "petra").await;
    let profile = storage.get_profile(id).await.unwrap().unwrap();
    crate::test_support::stored_credential(
        storage.as_ref(),
        id,
        sid_core::models::CredentialType::WebAuthn,
    )
    .await;

    let signed_in = sign_in
        .admitted_sign_in(
            &passkey_required(),
            &profile,
            stored_assignment(&storage, id).await,
            None,
            &evidence(),
            Some("app"),
            Some(federated_return("federated-return-holder")),
            Some(CLIENT_IP),
            AttemptContext::default(),
        )
        .await
        .expect("a sufficient sign-in of an account with a passkey");
    assert!(signed_in.second_factors.is_empty() && signed_in.enrollable_factors.is_empty());
    assert_eq!(sessions_of(&storage, id).await, 1);
}

// An admitted sign-in that is no keyed operation names no place to continue
// after the factor: it stays refused with the step-up it owes.
#[tokio::test]
async fn an_admitted_sign_in_without_an_operation_is_not_kept_pending() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let id = stored_profile(storage.as_ref(), "karl").await;
    let profile = storage.get_profile(id).await.unwrap().unwrap();
    enroll_totp(&storage, id).await;

    let refused = sign_in
        .admitted_sign_in(
            &fixed_policy(),
            &profile,
            stored_assignment(&storage, id).await,
            None,
            &password_evidence(),
            Some("app"),
            None,
            Some(CLIENT_IP),
            AttemptContext::default(),
        )
        .await;

    assert!(
        matches!(
            refused,
            Err(SignInError::Rules(
                sid_authn::sign_in_security::SignInRefusal::StepUp(_)
            ))
        ),
        "{:?}",
        refused.err()
    );
    assert!(storage.list_sessions(&id).await.unwrap().is_empty());
}

// An operation past its deadline admits neither a new sign-in nor a repeat.
#[tokio::test]
async fn admitted_sign_in_refuses_an_operation_past_its_deadline() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let id = stored_profile(storage.as_ref(), "dave").await;
    let profile = storage.get_profile(id).await.unwrap().unwrap();
    let operation = "federated-return-1";

    let refused = sign_in
        .admitted_sign_in(
            &fixed_policy(),
            &profile,
            assignment_of(id),
            None,
            &evidence(),
            Some("app"),
            Some(AdmittedCompletion {
                operation,
                deadline: Timestamp::now() - jiff::SignedDuration::from_secs(1),
                continuation: CONTINUATION,
                own_profile: true,
                disclosure: None,
                repeat_only: false,
                held_from: None,
                invitation: None,
            }),
            Some(CLIENT_IP),
            AttemptContext::default(),
        )
        .await;

    assert!(matches!(refused, Err(SignInError::AuthenticationFailed)));
}
