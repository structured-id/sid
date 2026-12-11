// SPDX-License-Identifier: AGPL-3.0-only
//! Issued subjects: the subject the installation's base issuer gives its own
//! applications names exactly one account. A local Profile is issued under
//! its id; a federated record under the subject its trusted issuer named,
//! while its assignment stands. One subject never names two accounts,
//! whichever is written first and however writers race.

use sid_core::models::{
    NewRegistration, Principal, PrincipalBindingId, PrincipalId, PrincipalType, Profile, ProfileId,
    ProfileType, RegistrationTarget, SourceRecording, StoredPrincipal, federated_subject_value,
};
use sid_plugin::storage::StorageBackend;
use uuid::Uuid;

use super::{create_test_profile, test_audit};

fn issuer() -> String {
    format!(
        "https://issuer{}.sid.example.com/i/r",
        Uuid::now_v7().simple()
    )
}

/// The registration of the federated record `issuer` names `subject` here.
fn reference(issuer: &str, subject: Uuid) -> NewRegistration {
    let mut profile = Profile::new(None::<&str>);
    profile.profile_type = ProfileType::Federated;
    let principal = Principal::new_federated_subject(profile.id, issuer, &subject.to_string());
    NewRegistration {
        profile,
        principal,
        email: None,
        phone: None,
        credential: None,
        source: None,
        target: RegistrationTarget::NewProfile,
        history: None,
        enrollment: None,
        source_recording: SourceRecording::AsGiven,
        webauthn_user_handle: None,
    }
}

async fn local(backend: &dyn StorageBackend, tag: &str) -> Profile {
    let profile = create_test_profile(tag);
    backend
        .create_profile(&profile, test_audit())
        .await
        .unwrap();
    profile
}

async fn owner(backend: &dyn StorageBackend, subject: Uuid) -> Option<ProfileId> {
    backend.issued_subject_owner(subject).await.unwrap()
}

/// A local Profile is issued under its own id from its creation, and its
/// deletion releases it; an id no account was issued under has no owner.
pub async fn test_local_profile_is_issued_under_its_id(backend: &dyn StorageBackend) {
    let profile = local(backend, "issued_local").await;
    assert_eq!(
        owner(backend, *profile.id.as_uuid()).await,
        Some(profile.id)
    );
    assert_eq!(owner(backend, Uuid::now_v7()).await, None);

    backend
        .delete_profile(profile.id, test_audit())
        .await
        .unwrap();
    assert_eq!(owner(backend, *profile.id.as_uuid()).await, None);
}

/// A federated record is issued under the subject its trusted issuer named,
/// never under its own row id, and the lookup in both directions agrees
/// with the assignment that routes the subject to it.
pub async fn test_federated_record_owns_its_received_subject(backend: &dyn StorageBackend) {
    let issuer = issuer();
    let subject = Uuid::now_v7();
    let visitor = reference(&issuer, subject);
    backend
        .register_profile(&visitor, test_audit())
        .await
        .unwrap();
    let record = visitor.profile.id;

    assert_eq!(owner(backend, subject).await, Some(record));
    assert_eq!(owner(backend, *record.as_uuid()).await, None);
    let routed = backend
        .get_profile_by_principal(
            PrincipalType::FederatedSubject,
            &federated_subject_value(&issuer, &subject.to_string()),
        )
        .await
        .unwrap()
        .expect("the assignment routes to the record");
    assert_eq!(routed.id, record);
}

/// Releasing a federated record's assignment ends its ownership of the
/// subject in the same commit: the record no longer stands for it.
pub async fn test_released_assignment_releases_its_subject(backend: &dyn StorageBackend) {
    let subject = Uuid::now_v7();
    let visitor = reference(&issuer(), subject);
    backend
        .register_profile(&visitor, test_audit())
        .await
        .unwrap();
    let record = visitor.profile.id;
    let assignment = backend
        .get_principals_by_profile(record)
        .await
        .unwrap()
        .into_iter()
        .next()
        .expect("the record's assignment");

    assert!(
        backend
            .unbind_principal(assignment.id, record, test_audit())
            .await
            .unwrap()
    );
    assert_eq!(owner(backend, subject).await, None);
}

/// Only a federated record's assignment brings its subject: a local
/// Profile's own federated assignment (whatever subject it names, its own id
/// included) neither reserves nor, when released, frees anything, and the
/// Profile stays issued under its id.
/// Bug prevented: releasing a local account's federated association freed
/// the subject the account itself is issued under.
pub async fn test_local_profile_keeps_its_id_when_unlinked(backend: &dyn StorageBackend) {
    let profile = local(backend, "issued_unlinked").await;
    let own = *profile.id.as_uuid();
    let association = Principal::new_federated_subject(profile.id, &issuer(), &own.to_string());
    backend
        .save_principal(&association, test_audit())
        .await
        .unwrap();
    let stored = backend
        .get_principal_by_value(PrincipalType::FederatedSubject, &association.value)
        .await
        .unwrap()
        .expect("the association");

    assert!(
        backend
            .unbind_principal(stored.id, profile.id, test_audit())
            .await
            .unwrap()
    );
    assert_eq!(owner(backend, own).await, Some(profile.id));
}

/// A subject issued for one account refuses another, in either order and
/// from either source: a received subject equal to a local Profile's id, a
/// local Profile whose id is a received subject, and a second issuer naming
/// a subject another issuer's record holds. Each refusal is `Conflict` and
/// writes nothing of the refused account.
pub async fn test_held_subject_refuses_a_second_owner(backend: &dyn StorageBackend) {
    // Local first.
    let held = local(backend, "issued_held").await;
    let taken = *held.id.as_uuid();
    let issuer = issuer();
    let late = reference(&issuer, taken);
    let refused = backend.register_profile(&late, test_audit()).await;
    assert!(
        matches!(refused, Err(sid_core::Error::Conflict(_))),
        "{refused:?}"
    );
    assert!(
        backend
            .get_profile(late.profile.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        backend
            .get_principal_by_value(
                PrincipalType::FederatedSubject,
                &federated_subject_value(&issuer, &taken.to_string()),
            )
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(owner(backend, taken).await, Some(held.id));

    // Received first.
    let subject = Uuid::now_v7();
    let first = reference(&self::issuer(), subject);
    backend
        .register_profile(&first, test_audit())
        .await
        .unwrap();
    let mut colliding = create_test_profile("issued_colliding");
    colliding.id = ProfileId::from_uuid(subject).unwrap();
    let refused = backend.create_profile(&colliding, test_audit()).await;
    assert!(
        matches!(refused, Err(sid_core::Error::Conflict(_))),
        "{refused:?}"
    );
    assert!(backend.get_profile(colliding.id).await.unwrap().is_none());

    // Another issuer naming the same subject.
    let second = reference(&self::issuer(), subject);
    let refused = backend.register_profile(&second, test_audit()).await;
    assert!(
        matches!(refused, Err(sid_core::Error::Conflict(_))),
        "{refused:?}"
    );
    assert!(
        backend
            .get_profile(second.profile.id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(owner(backend, subject).await, Some(first.profile.id));
}

/// Writers racing for one subject converge on one owner: two entries of the
/// same identity, and two issuers naming the same subject, each end with
/// exactly one record committed and the subject issued for it.
pub async fn test_racing_writers_of_one_subject_converge(backend: &dyn StorageBackend) {
    for same_issuer in [true, false] {
        let subject = Uuid::now_v7();
        let shared = issuer();
        let a = reference(&shared, subject);
        let b = reference(
            &if same_issuer {
                shared.clone()
            } else {
                issuer()
            },
            subject,
        );
        let (left, right) = tokio::join!(
            backend.register_profile(&a, test_audit()),
            backend.register_profile(&b, test_audit()),
        );
        let committed: Vec<ProfileId> = [(left, a.profile.id), (right, b.profile.id)]
            .into_iter()
            .filter_map(|(outcome, id)| match outcome {
                Ok(()) => Some(id),
                Err(sid_core::Error::Conflict(_)) => None,
                Err(e) => panic!("a racing registration failed otherwise: {e:?}"),
            })
            .collect();
        assert_eq!(committed.len(), 1, "same issuer: {same_issuer}");
        assert_eq!(owner(backend, subject).await, Some(committed[0]));
        for loser in [a.profile.id, b.profile.id]
            .into_iter()
            .filter(|id| *id != committed[0])
        {
            assert!(backend.get_profile(loser).await.unwrap().is_none());
        }
    }
}

/// A local Profile created under an id and a federated record whose issuer
/// named that same value, written at the same moment, converge on one
/// owner: one of them commits and is issued under the value, the other is
/// refused with `Conflict` and leaves no record.
/// Bug prevented: a local account and an incoming one both committed under
/// one subject, so the installation's applications saw one `sub` for two
/// accounts.
pub async fn test_racing_local_and_received_subject_converge(backend: &dyn StorageBackend) {
    for _ in 0..4 {
        let subject = Uuid::now_v7();
        let mut held = create_test_profile("issued_race_local");
        held.id = ProfileId::from_uuid(subject).unwrap();
        let visitor = reference(&issuer(), subject);
        let (local_outcome, received_outcome) = tokio::join!(
            backend.create_profile(&held, test_audit()),
            backend.register_profile(&visitor, test_audit()),
        );
        let committed: Vec<ProfileId> = [
            (local_outcome, held.id),
            (received_outcome, visitor.profile.id),
        ]
        .into_iter()
        .filter_map(|(outcome, id)| match outcome {
            Ok(()) => Some(id),
            Err(sid_core::Error::Conflict(_)) => None,
            Err(e) => panic!("a racing write failed otherwise: {e:?}"),
        })
        .collect();
        assert_eq!(committed.len(), 1, "{committed:?}");
        assert_eq!(owner(backend, subject).await, Some(committed[0]));
        for loser in [held.id, visitor.profile.id]
            .into_iter()
            .filter(|id| *id != committed[0])
        {
            assert!(backend.get_profile(loser).await.unwrap().is_none());
        }
    }
}

/// The exported form of the assignment `issuer` names `subject` under,
/// routing to `record`, as another store would hand it over.
async fn moved_assignment(
    backend: &dyn StorageBackend,
    issuer: &str,
    subject: Uuid,
    record: ProfileId,
) -> StoredPrincipal {
    // A registered assignment gives the exported shape; the moved one is a
    // new principal of another issuer's value.
    let template_issuer = self::issuer();
    let template = reference(&template_issuer, Uuid::now_v7());
    backend
        .register_profile(&template, test_audit())
        .await
        .unwrap();
    let id = backend
        .get_principal_by_value(PrincipalType::FederatedSubject, &template.principal.value)
        .await
        .unwrap()
        .expect("the template assignment")
        .id;
    let mut moved = backend
        .export_principals(None, u32::MAX)
        .await
        .unwrap()
        .into_iter()
        .find(|p| p.entity.id == id)
        .expect("the exported template");
    moved.entity.id = PrincipalId(Uuid::now_v7());
    moved.entity.value = federated_subject_value(issuer, &subject.to_string());
    moved.entity.assigned_profile_id = Some(record);
    for claim in &mut moved.claims {
        claim.id = PrincipalBindingId(Uuid::now_v7());
        claim.principal_id = moved.entity.id;
        claim.profile_id = record;
    }
    moved
}

/// A moved federated assignment brings the subject its record is issued
/// under; one whose subject another account holds stops the move with
/// `Conflict` and nothing of it is stored.
pub async fn test_imported_assignment_keeps_one_owner(backend: &dyn StorageBackend) {
    let mut record = Profile::new(None::<&str>);
    record.profile_type = ProfileType::Federated;
    backend.create_profile(&record, test_audit()).await.unwrap();
    let issuer = issuer();

    let subject = Uuid::now_v7();
    let moved = moved_assignment(backend, &issuer, subject, record.id).await;
    assert!(
        backend
            .import_principal(&moved, test_audit())
            .await
            .unwrap()
    );
    assert_eq!(owner(backend, subject).await, Some(record.id));

    let held = local(backend, "issued_import_held").await;
    let mut other = Profile::new(None::<&str>);
    other.profile_type = ProfileType::Federated;
    backend.create_profile(&other, test_audit()).await.unwrap();
    let colliding = moved_assignment(backend, &self::issuer(), *held.id.as_uuid(), other.id).await;
    let refused = backend.import_principal(&colliding, test_audit()).await;
    assert!(
        matches!(refused, Err(sid_core::Error::Conflict(_))),
        "{refused:?}"
    );
    assert!(
        backend
            .get_principal_by_value(PrincipalType::FederatedSubject, &colliding.entity.value)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(owner(backend, *held.id.as_uuid()).await, Some(held.id));
}
