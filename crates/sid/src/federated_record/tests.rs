// SPDX-License-Identifier: AGPL-3.0-only
use sid_core::models::{
    AuditEntry, EnrollmentMode, Invite, InviteCreator, InviteId, OrgId, PresentedInvite,
    ProfileStatus, SecurityPolicy,
};
use sid_plugin::CredentialStore;

use super::*;
use crate::test_support::{storage, stored_profile};

const ISSUER: &str = "https://central.sid.example.com/i/recipient";

/// Another issuer the same identities return through.
const DIRECT: &str = "https://source.sid.example.com/i/recipient";

fn ctx() -> MutationContext {
    AuditEntry::system("federated_entry", "federated_record").into()
}

fn subject(n: u128) -> Uuid {
    Uuid::from_u128(0x0192_f3a4_7c1e_7b2a_9d4e_3f5a_6b7c_0000 + n)
}

/// An identity registering itself by entering, showing nothing more.
fn entering() -> Creation {
    Creation::SelfRegistration(EnrollmentGate {
        email: None,
        invite: None,
        mailbox_confirmed_by: None,
    })
}

/// An identity entering by the invitation `invite` its holder was confirmed
/// for.
fn invited(invite: InviteId) -> Creation {
    Creation::SelfRegistration(EnrollmentGate {
        email: None,
        invite: Some(PresentedInvite::ConfirmedHolder(invite)),
        mailbox_confirmed_by: None,
    })
}

/// The Personal origin the ordinary cases admit from.
const PERSONAL: Origin = Origin::Personal;

// The first admitted entry creates the record with its assignment, and every
// later entry of the same identity gets that same record: no local login
// name, no credential, no role. Bug prevented: an account per sign-in, or a
// record that looks like one of the installation's own accounts.
#[tokio::test]
async fn the_first_entry_creates_the_record_and_later_ones_reuse_it() {
    let storage = storage().await;
    let first = record_of(
        storage.as_ref(),
        ISSUER,
        subject(1),
        PERSONAL,
        entering(),
        ctx(),
    )
    .await
    .unwrap();
    assert!(first.created);
    assert_eq!(first.profile.profile_type, ProfileType::Federated);
    assert!(!first.profile.profile_type.is_local());
    assert_eq!(first.profile.status, ProfileStatus::Active);
    assert_eq!(first.profile.username, None);
    assert_eq!(first.assignment.profile, first.profile.id);
    assert_eq!(first.origin, PERSONAL);

    let again = record_of(
        storage.as_ref(),
        ISSUER,
        subject(1),
        PERSONAL,
        entering(),
        ctx(),
    )
    .await
    .unwrap();
    assert!(!again.created);
    assert_eq!(again.profile.id, first.profile.id);
    assert_eq!(again.assignment, first.assignment);

    // Its only login handle is the issuer's subject; it holds no credential
    // and no role.
    let principals = storage
        .get_principals_by_profile(first.profile.id)
        .await
        .unwrap();
    assert_eq!(principals.len(), 1);
    assert_eq!(
        principals[0].principal_type,
        PrincipalType::FederatedSubject
    );
    assert!(
        storage
            .get_credentials_by_profile(first.profile.id, None)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(first.profile.roles.is_empty());
}

// The record keeps the origin the identity was first admitted from, with its
// assignment: a Corporate identity of organization A is A's on every later
// entry, and an entry naming another origin for the same issuer and subject
// is refused without rewriting it, Personal included. Bug prevented: a
// withdrawn source escaping by being recorded under another origin, or the
// first entry's origin lost so a narrowed admission cannot find its
// sessions.
#[tokio::test]
async fn a_record_keeps_the_origin_it_was_admitted_from() {
    let storage = storage().await;
    let (a, b) = (OrgId::generate(), OrgId::generate());
    let first = record_of(
        storage.as_ref(),
        ISSUER,
        subject(1),
        Origin::Corporate(a),
        entering(),
        ctx(),
    )
    .await
    .unwrap();
    assert_eq!(first.origin, Origin::Corporate(a));
    let stored = storage
        .get_principal_by_value(
            PrincipalType::FederatedSubject,
            &federated_subject_value(ISSUER, &subject(1).to_string()),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.issuing_organization, Some(a.into_uuid()));
    for other in [Origin::Corporate(b), PERSONAL] {
        assert!(matches!(
            record_of(
                storage.as_ref(),
                ISSUER,
                subject(1),
                other,
                entering(),
                ctx()
            )
            .await,
            Err(RecordError::AnotherOrigin)
        ));
    }
    let again = record_of(
        storage.as_ref(),
        ISSUER,
        subject(1),
        Origin::Corporate(a),
        entering(),
        ctx(),
    )
    .await
    .unwrap();
    assert_eq!(again.profile.id, first.profile.id);
    assert_eq!(again.origin, Origin::Corporate(a));
}

// Each identity has its own record: different subjects, of one issuer or of
// two, never share an account here. Bug prevented: two identities answering
// to one account.
#[tokio::test]
async fn each_subject_has_its_own_record() {
    let storage = storage().await;
    let a = record_of(
        storage.as_ref(),
        ISSUER,
        subject(1),
        PERSONAL,
        entering(),
        ctx(),
    )
    .await
    .unwrap();
    let other_subject = record_of(
        storage.as_ref(),
        ISSUER,
        subject(2),
        PERSONAL,
        entering(),
        ctx(),
    )
    .await
    .unwrap();
    let other_issuer = record_of(
        storage.as_ref(),
        "https://other.sid.example.com/i/recipient",
        subject(3),
        PERSONAL,
        entering(),
        ctx(),
    )
    .await
    .unwrap();
    assert_ne!(a.profile.id, other_subject.profile.id);
    assert_ne!(a.profile.id, other_issuer.profile.id);
    assert!(other_subject.created && other_issuer.created);
}

// One identity has one record whichever issuer its return came through: the
// second route, in either order, reaches the record, assignment and origin
// the first one made, a suspended record included. Bug prevented: a
// Corporate Profile that entered through the platform refused when it came
// from its own organization, or a ban escaped by taking the other route.
#[tokio::test]
async fn an_identity_has_one_record_over_every_route() {
    let storage = storage().await;
    let source = Origin::Corporate(OrgId::generate());
    for (n, origin, routes) in [
        (1, source, [ISSUER, DIRECT]),
        (2, source, [DIRECT, ISSUER]),
        (3, PERSONAL, [ISSUER, DIRECT]),
    ] {
        let first = record_of(
            storage.as_ref(),
            routes[0],
            subject(n),
            origin,
            entering(),
            ctx(),
        )
        .await
        .unwrap();
        assert!(first.created);
        let mut suspended = first.profile.clone();
        suspended.status = ProfileStatus::Suspended;
        assert!(storage.update_profile(&suspended, ctx()).await.unwrap());
        for route in routes {
            let again = record_of(
                storage.as_ref(),
                route,
                subject(n),
                origin,
                entering(),
                ctx(),
            )
            .await
            .unwrap();
            assert!(!again.created);
            assert_eq!(again.profile.id, first.profile.id);
            assert_eq!(again.profile.status, ProfileStatus::Suspended);
            assert_eq!(again.assignment, first.assignment);
            assert_eq!(again.origin, origin);
        }
        let principals = storage
            .get_principals_by_profile(first.profile.id)
            .await
            .unwrap();
        assert_eq!(principals.len(), 1);
    }
}

// The received subject is the one the installation's own applications get
// for the record, so it names one identity only: another organization's, or
// one of the other kind, naming it over any route is refused, and so is one
// equal to a local account's id. Nothing is created or rewritten. Bug
// prevented: accounts linked by a bare subject, or one `sub` at the
// installation's applications standing for two identities.
#[tokio::test]
async fn a_subject_held_by_another_identity_is_refused() {
    let storage = storage().await;
    let (a, b) = (
        Origin::Corporate(OrgId::generate()),
        Origin::Corporate(OrgId::generate()),
    );
    for (n, held, others) in [(1, a, [b, PERSONAL]), (2, PERSONAL, [a, b])] {
        let first = record_of(
            storage.as_ref(),
            ISSUER,
            subject(n),
            held,
            entering(),
            ctx(),
        )
        .await
        .unwrap();
        for route in [ISSUER, DIRECT] {
            for other in others {
                let refused = record_of(
                    storage.as_ref(),
                    route,
                    subject(n),
                    other,
                    entering(),
                    ctx(),
                )
                .await;
                assert!(
                    matches!(refused, Err(RecordError::AnotherOrigin)),
                    "{refused:?}"
                );
            }
        }
        assert_eq!(
            storage.issued_subject_owner(subject(n)).await.unwrap(),
            Some(first.profile.id)
        );
        let kept = record_of(
            storage.as_ref(),
            ISSUER,
            subject(n),
            held,
            entering(),
            ctx(),
        )
        .await
        .unwrap();
        assert!(!kept.created);
        assert_eq!(kept.assignment, first.assignment);
    }

    let local = stored_profile(storage.as_ref(), "alice").await;
    let refused = record_of(
        storage.as_ref(),
        ISSUER,
        local.into_uuid(),
        a,
        entering(),
        ctx(),
    )
    .await;
    assert!(
        matches!(refused, Err(RecordError::SubjectHeld)),
        "{refused:?}"
    );
}

// Entries of one new identity arriving together, over one route or two, end
// at one record, with the one origin they all name. Bug prevented: a
// duplicate account per concurrent first sign-in, each with its own
// permissions later.
#[tokio::test]
async fn concurrent_first_entries_end_at_one_record() {
    let storage = storage().await;
    let source = Origin::Corporate(OrgId::generate());
    let mut entries = tokio::task::JoinSet::new();
    for n in 0..8 {
        let storage = storage.clone();
        let route = if n % 2 == 0 { ISSUER } else { DIRECT };
        entries.spawn(async move {
            record_of(
                storage.as_ref(),
                route,
                subject(1),
                source,
                entering(),
                ctx(),
            )
            .await
        });
    }
    let mut records = Vec::new();
    while let Some(entry) = entries.join_next().await {
        records.push(entry.unwrap().unwrap());
    }
    let id = records[0].profile.id;
    assert!(
        records
            .iter()
            .all(|r| r.profile.id == id && r.origin == source)
    );
    assert_eq!(records.iter().filter(|r| r.created).count(), 1);
}

/// Store the enrollment policy `mode`, allowing the domain `acme.example`.
async fn enrollment(storage: &dyn StorageBackend, mode: EnrollmentMode) {
    let mut policy = SecurityPolicy::ce_default().enrollment;
    policy.mode = mode;
    policy.allowed_domains = vec!["acme.example".into()];
    storage.set_enrollment_policy(&policy, ctx()).await.unwrap();
}

// Whoever enters for the first time registers here, so the installation's
// switch and enrollment policy decide it; an identity that already has its
// record returns to it under any of them. Bug prevented: an installation
// that closed registration, or takes invited users only, creating an account
// for every outside identity its login settings let sign in.
#[tokio::test]
async fn a_first_entry_registers_only_as_the_enrollment_policy_allows() {
    let storage = storage().await;
    let known = record_of(
        storage.as_ref(),
        ISSUER,
        subject(1),
        PERSONAL,
        entering(),
        ctx(),
    )
    .await
    .unwrap();

    let closed = record_of(
        storage.as_ref(),
        ISSUER,
        subject(2),
        PERSONAL,
        Creation::Closed,
        ctx(),
    )
    .await;
    assert!(
        matches!(closed, Err(RecordError::RegistrationClosed)),
        "{closed:?}"
    );
    for (mode, reason) in [
        (EnrollmentMode::AdminOnly, EnrollmentDenialReason::AdminOnly),
        (
            EnrollmentMode::InviteOnly,
            EnrollmentDenialReason::InviteRequired,
        ),
        (
            EnrollmentMode::DomainRestricted,
            EnrollmentDenialReason::EmailRequired,
        ),
    ] {
        enrollment(storage.as_ref(), mode).await;
        let refused = record_of(
            storage.as_ref(),
            ISSUER,
            subject(2),
            PERSONAL,
            entering(),
            ctx(),
        )
        .await;
        assert!(
            matches!(&refused, Err(RecordError::NotEnrolled(r)) if *r == reason),
            "{refused:?}"
        );
        for creation in [entering(), Creation::Closed] {
            let back = record_of(
                storage.as_ref(),
                DIRECT,
                subject(1),
                PERSONAL,
                creation,
                ctx(),
            )
            .await
            .unwrap();
            assert_eq!(back.profile.id, known.profile.id);
        }
    }
    assert_eq!(
        storage.issued_subject_owner(subject(2)).await.unwrap(),
        None
    );

    // The disclosed address proves its domain, and only that domain's.
    let holding = |email: &str| {
        Creation::SelfRegistration(EnrollmentGate {
            email: Some(email.into()),
            invite: None,
            mailbox_confirmed_by: None,
        })
    };
    let other = record_of(
        storage.as_ref(),
        ISSUER,
        subject(2),
        PERSONAL,
        holding("kim@other.example"),
        ctx(),
    )
    .await;
    assert!(
        matches!(
            other,
            Err(RecordError::NotEnrolled(
                EnrollmentDenialReason::DomainNotAllowed { .. }
            ))
        ),
        "{other:?}"
    );
    let admitted = record_of(
        storage.as_ref(),
        ISSUER,
        subject(2),
        PERSONAL,
        holding("kim@acme.example"),
        ctx(),
    )
    .await
    .unwrap();
    assert!(admitted.created);
    // The address admitted it and is not kept as a contact of the record.
    assert!(
        storage
            .list_profile_emails(admitted.profile.id)
            .await
            .unwrap()
            .is_empty()
    );
}

// An invitation registers one identity and is spent once: its entries
// arriving together over both routes, and its later returns, all reach the
// one record without another use, and another identity showing the same
// invitation gets none. Bug prevented: the second of two concurrent returns
// refused because the first one had just spent the invitation, or a
// repeated return spending a second use.
#[tokio::test]
async fn an_invited_identity_spends_its_invitation_once() {
    let storage = storage().await;
    let admin = stored_profile(storage.as_ref(), "admin").await;
    let invite = Invite {
        id: InviteId::generate(),
        code: sid_core::models::generate_invite_code(),
        created_by: InviteCreator::Profile(admin),
        created_by_name: "Admin".into(),
        metadata: Default::default(),
        max_uses: 1,
        use_count: 0,
        expires_at: None,
        active: true,
        page: None,
        receiver: None,
        display: None,
        mailbox_confirmed_at: None,
        created_at: jiff::Timestamp::now(),
    };
    storage
        .create_invites(std::slice::from_ref(&invite), ctx())
        .await
        .unwrap();
    enrollment(storage.as_ref(), EnrollmentMode::InviteOnly).await;

    let mut entries = tokio::task::JoinSet::new();
    for n in 0..6 {
        let storage = storage.clone();
        let route = if n % 2 == 0 { ISSUER } else { DIRECT };
        let id = invite.id;
        entries.spawn(async move {
            record_of(
                storage.as_ref(),
                route,
                subject(1),
                PERSONAL,
                invited(id),
                ctx(),
            )
            .await
        });
    }
    let mut records = Vec::new();
    while let Some(entry) = entries.join_next().await {
        records.push(entry.unwrap().unwrap());
    }
    assert!(
        records
            .iter()
            .all(|r| r.profile.id == records[0].profile.id)
    );
    let again = record_of(
        storage.as_ref(),
        DIRECT,
        subject(1),
        PERSONAL,
        invited(invite.id),
        ctx(),
    )
    .await
    .unwrap();
    assert!(!again.created);

    let stranger = record_of(
        storage.as_ref(),
        ISSUER,
        subject(2),
        PERSONAL,
        invited(invite.id),
        ctx(),
    )
    .await;
    assert!(
        matches!(
            stranger,
            Err(RecordError::NotEnrolled(
                EnrollmentDenialReason::InviteInvalid
            ))
        ),
        "{stranger:?}"
    );
    let spent = storage.get_invite(invite.id).await.unwrap().unwrap();
    assert_eq!(spent.use_count, 1);
}

// A subject the installation's organization assigned to one of its own
// Profiles is not an outside identity: it gets no reference record. A
// record the installation suspended stays that same suspended record, so a
// ban is not escaped by signing in again; only a record that was deleted
// outright is forgotten, and its identity then starts anew with nothing.
// Bug prevented: an own account shadowed by a reference, or a banned
// visitor given a fresh active record.
#[tokio::test]
async fn an_own_identity_gets_no_record_and_a_ban_stays() {
    let storage = storage().await;
    let own = stored_profile(storage.as_ref(), "alice").await;
    storage
        .save_principal(
            &Principal::new_federated_subject(own, ISSUER, &subject(1).to_string()),
            ctx(),
        )
        .await
        .unwrap();
    assert!(matches!(
        record_of(
            storage.as_ref(),
            ISSUER,
            subject(1),
            PERSONAL,
            entering(),
            ctx()
        )
        .await,
        Err(RecordError::OwnProfile)
    ));

    let visitor = record_of(
        storage.as_ref(),
        ISSUER,
        subject(2),
        PERSONAL,
        entering(),
        ctx(),
    )
    .await
    .unwrap();
    let mut banned = visitor.profile.clone();
    banned.status = ProfileStatus::Suspended;
    assert!(storage.update_profile(&banned, ctx()).await.unwrap());
    let returned = record_of(
        storage.as_ref(),
        ISSUER,
        subject(2),
        PERSONAL,
        entering(),
        ctx(),
    )
    .await
    .unwrap();
    assert!(!returned.created);
    assert_eq!(returned.profile.id, visitor.profile.id);
    assert_eq!(returned.profile.status, ProfileStatus::Suspended);
    assert!(!returned.profile.status.can_authenticate());

    // Deleting the record's only assignment forgets the identity.
    assert!(
        storage
            .unbind_principal(visitor.assignment.principal, visitor.profile.id, ctx())
            .await
            .unwrap()
    );
    let anew = record_of(
        storage.as_ref(),
        ISSUER,
        subject(2),
        PERSONAL,
        entering(),
        ctx(),
    )
    .await
    .unwrap();
    assert!(anew.created);
    assert_ne!(anew.profile.id, visitor.profile.id);
    assert!(anew.profile.roles.is_empty());
}
