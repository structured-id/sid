// SPDX-License-Identifier: AGPL-3.0-only
//! The first sign-in factor of an account assigned before (a centrally
//! managed installation's administrative account): the registration writes
//! its principal, contact and credential into that stored account and
//! nothing else, only while the account holds no principal and no
//! credential, once however attempts race.

use std::time::Duration;

use sid_core::Error;
use sid_core::models::{
    CeremonyConsumption, Credential, CredentialType, NewRegistration, PrincipalType, Profile,
    ProfileId, ProfileType, SignupIdentifier,
};
use sid_plugin::storage::StorageBackend;
use uuid::Uuid;

use super::test_audit;

const NAMESPACE: &str = "test-first-factor";

/// A user name no other scenario uses: scenarios may share one store.
fn name(tag: &str) -> String {
    format!("{tag}_{}", Uuid::now_v7().simple())
}

/// The assigned account: a stored local Corporate Profile with no login.
async fn assigned(backend: &dyn StorageBackend) -> Profile {
    let mut work = Profile::new(None::<&str>);
    work.profile_type = ProfileType::Corporate;
    backend.create_profile(&work, test_audit()).await.unwrap();
    backend.get_profile(work.id).await.unwrap().unwrap()
}

/// The first factor of `account`: the user name `login` and a password.
fn first_factor(account: ProfileId, login: &str) -> NewRegistration {
    let mut profile = Profile::new(Some(login));
    profile.id = account;
    profile.profile_type = ProfileType::Corporate;
    let credential = Credential::new(account, CredentialType::Opaque, vec![7u8; 32], None);
    NewRegistration::new(profile, SignupIdentifier::Username(login), Some(credential))
        .unwrap()
        .enrolling_assigned_account()
}

async fn credentials(backend: &dyn StorageBackend, account: ProfileId) -> usize {
    backend
        .get_credentials_by_profile(account, None)
        .await
        .unwrap()
        .len()
}

/// The first factor lands on the assigned account: its login resolves that
/// account and it holds the credential, while its stored Profile and roles
/// are left as they were.
pub async fn test_first_factor_lands_on_the_assigned_account(backend: &dyn StorageBackend) {
    let account = assigned(backend).await;
    let login = name("first_factor");

    backend
        .register_profile(&first_factor(account.id, &login), test_audit())
        .await
        .expect("the first factor of the assigned account");

    let held = backend
        .get_profile_by_principal(PrincipalType::Username, &login)
        .await
        .unwrap()
        .expect("the login resolves its account");
    assert_eq!(held.id, account.id);
    let principals = backend.get_principals_by_profile(account.id).await.unwrap();
    assert_eq!(principals.len(), 1);
    assert_eq!(principals[0].value, login);
    assert_eq!(credentials(backend, account.id).await, 1);
    let stored = backend.get_profile(account.id).await.unwrap().unwrap();
    assert_eq!(
        stored.revision, account.revision,
        "the Profile was rewritten"
    );
    assert_eq!(stored.profile_type, ProfileType::Corporate);
    assert_eq!(stored.username, account.username);
    assert!(
        backend
            .list_role_assignments_for_profile(account.id)
            .await
            .unwrap()
            .is_empty(),
        "the first factor granted a role"
    );
}

/// An account that holds a factor takes no other first factor: the second
/// attempt writes nothing.
pub async fn test_a_second_first_factor_is_refused(backend: &dyn StorageBackend) {
    let account = assigned(backend).await;
    backend
        .register_profile(&first_factor(account.id, &name("first")), test_audit())
        .await
        .unwrap();

    let second = name("second");
    let refused = backend
        .register_profile(&first_factor(account.id, &second), test_audit())
        .await
        .expect_err("a second first factor");

    assert!(matches!(refused, Error::InvalidState(_)), "{refused:?}");
    assert!(
        backend
            .get_principal_by_value(PrincipalType::Username, &second)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(credentials(backend, account.id).await, 1);
}

/// Attempts racing for one account commit one first factor; the others are
/// refused with nothing written.
pub async fn test_concurrent_first_factors_commit_one(backend: &dyn StorageBackend) {
    let account = assigned(backend).await;
    let logins: Vec<String> = (0..4).map(|i| name(&format!("race{i}"))).collect();
    let attempts: Vec<NewRegistration> = logins
        .iter()
        .map(|login| first_factor(account.id, login))
        .collect();

    let outcomes = futures::future::join_all(
        attempts
            .iter()
            .map(|attempt| backend.register_profile(attempt, test_audit())),
    )
    .await;

    let committed = outcomes.iter().filter(|o| o.is_ok()).count();
    assert_eq!(committed, 1, "{outcomes:?}");
    for refused in outcomes.iter().filter_map(|o| o.as_ref().err()) {
        assert!(matches!(refused, Error::InvalidState(_)), "{refused:?}");
    }
    assert_eq!(
        backend
            .get_principals_by_profile(account.id)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(credentials(backend, account.id).await, 1);
}

/// The first factor goes only to a stored local account: an unknown account
/// and a federated reference, which authenticates at its issuer, refuse it.
pub async fn test_first_factor_needs_a_stored_local_account(backend: &dyn StorageBackend) {
    let unknown = name("unknown");
    let refused = backend
        .register_profile(&first_factor(ProfileId::generate(), &unknown), test_audit())
        .await
        .expect_err("an unknown account");
    assert!(matches!(refused, Error::InvalidState(_)), "{refused:?}");
    assert!(
        backend
            .get_principal_by_value(PrincipalType::Username, &unknown)
            .await
            .unwrap()
            .is_none()
    );

    let mut reference = Profile::new(None::<&str>);
    reference.profile_type = ProfileType::Federated;
    let principal = sid_core::models::Principal::new_federated_subject(
        reference.id,
        &format!(
            "https://issuer{}.sid.example.com/i/r",
            Uuid::now_v7().simple()
        ),
        &Uuid::now_v7().to_string(),
    );
    backend
        .register_profile(
            &NewRegistration {
                profile: reference.clone(),
                principal,
                email: None,
                phone: None,
                credential: None,
                source: None,
                target: sid_core::models::RegistrationTarget::NewProfile,
                history: None,
                enrollment: None,
                source_recording: sid_core::models::SourceRecording::AsGiven,
                webauthn_user_handle: None,
            },
            test_audit(),
        )
        .await
        .unwrap();
    let refused = backend
        .register_profile(
            &first_factor(reference.id, &name("reference")),
            test_audit(),
        )
        .await
        .expect_err("a federated reference");
    assert!(matches!(refused, Error::InvalidState(_)), "{refused:?}");
    assert_eq!(credentials(backend, reference.id).await, 0);
}

/// The first factor spends the enrollment context it was admitted by: a
/// spent context admits nothing more.
pub async fn test_first_factor_spends_its_enrollment_context(backend: &dyn StorageBackend) {
    let key = sid_core::models::CeremonyKey::from(Uuid::now_v7());
    backend
        .put_ceremony_state(NAMESPACE, &key, b"context", Duration::from_secs(300))
        .await
        .unwrap();
    let context = CeremonyConsumption {
        namespace: NAMESPACE,
        key: key.clone(),
        stored: b"context".to_vec(),
    };
    let account = assigned(backend).await;
    backend
        .register_profile(
            &first_factor(account.id, &name("context")),
            test_audit().consuming(context.clone()),
        )
        .await
        .unwrap();
    assert!(
        backend
            .read_ceremony_state(NAMESPACE, &key)
            .await
            .unwrap()
            .is_none(),
        "the context is still pending after the first factor committed"
    );

    let other = assigned(backend).await;
    let refused = backend
        .register_profile(
            &first_factor(other.id, &name("spent")),
            test_audit().consuming(context),
        )
        .await
        .expect_err("a spent context");
    assert!(matches!(refused, Error::Expired(_)), "{refused:?}");
    assert_eq!(credentials(backend, other.id).await, 0);
}

/// A login another account holds refuses the first factor with nothing
/// written: the account takes a free one afterwards.
pub async fn test_first_factor_with_a_taken_login_writes_nothing(backend: &dyn StorageBackend) {
    let taken = name("taken");
    let holder = Profile::new(Some(taken.as_str()));
    backend
        .register_profile(
            &NewRegistration::new(holder, SignupIdentifier::Username(&taken), None).unwrap(),
            test_audit(),
        )
        .await
        .unwrap();
    let account = assigned(backend).await;

    let refused = backend
        .register_profile(&first_factor(account.id, &taken), test_audit())
        .await
        .expect_err("a taken login");
    assert!(matches!(refused, Error::Conflict(_)), "{refused:?}");
    assert!(
        backend
            .get_principals_by_profile(account.id)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(credentials(backend, account.id).await, 0);

    backend
        .register_profile(&first_factor(account.id, &name("free")), test_audit())
        .await
        .expect("a free login afterwards");
}
