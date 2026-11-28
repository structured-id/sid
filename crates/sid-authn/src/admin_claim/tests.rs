// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use crate::test_support::key_manager;
use sid_core::models::{Profile, Role, RoleAssignment, RoleAssignmentPrincipal};
use sid_plugin::InstanceSecretStore;
use sid_storage::sqlite::SqliteBackend;

async fn storage() -> SqliteBackend {
    SqliteBackend::new_in_memory()
        .await
        .expect("in-memory SQLite")
}

async fn profile(storage: &SqliteBackend, username: &str) -> ProfileId {
    let profile = Profile::new(Some(username));
    storage
        .create_profile(&profile, AuditEntry::system("test", "profile").into())
        .await
        .unwrap();
    profile.id
}

/// A stored Profile that already administers the installation, as role
/// administration makes one.
async fn administrator(storage: &SqliteBackend, username: &str) -> ProfileId {
    let id = profile(storage, username).await;
    storage
        .create_role(
            &Role::installation_administrator(),
            AuditEntry::system("test", "role").into(),
        )
        .await
        .unwrap();
    storage
        .create_role_assignment(
            &RoleAssignment::new(
                RoleAssignmentPrincipal::Profile(id),
                Role::installation_administrator().id,
            )
            .on_installation(),
            AuditEntry::system("test", "assignment").into(),
        )
        .await
        .unwrap();
    id
}

async fn is_admin(storage: &SqliteBackend, id: ProfileId) -> bool {
    crate::account_roles::administers_installation(storage, id)
        .await
        .unwrap()
}

/// A fresh instance opens one claim; every start sees the same token until
/// it is claimed.
#[tokio::test]
async fn fresh_instance_keeps_one_claim_across_starts() {
    let (storage, keys) = (storage().await, key_manager());
    let first = open_claim(&storage, keys.as_ref()).await.unwrap().unwrap();
    let again = open_claim(&storage, keys.as_ref()).await.unwrap().unwrap();
    assert!(first.expose_secret().starts_with(TOKEN_PREFIX));
    assert_eq!(first.expose_secret(), again.expose_secret());
}

/// Presenting the token makes the caller administrator and closes the claim:
/// the token grants nothing a second time and no new one is opened.
#[tokio::test]
async fn claiming_makes_the_first_admin_once() {
    let (storage, keys) = (storage().await, key_manager());
    let token = open_claim(&storage, keys.as_ref()).await.unwrap().unwrap();
    let alice = profile(&storage, "alice").await;
    let bob = profile(&storage, "bob").await;

    claim(&storage, keys.as_ref(), alice, &token).await.unwrap();
    assert!(is_admin(&storage, alice).await);

    let err = claim(&storage, keys.as_ref(), bob, &token)
        .await
        .unwrap_err();
    assert!(matches!(err, ClaimError::NotOpen));
    assert!(!is_admin(&storage, bob).await);
    assert!(open_claim(&storage, keys.as_ref()).await.unwrap().is_none());
}

/// A claimed installation stays claimed when its administrator is gone: the
/// profile removed through the administrative path takes the last
/// assignment with it, and the installation still reads as claimed, opens
/// no token and makes nobody administrator.
/// Bug prevented: the claim state derived from "an administrator exists",
/// so deleting the only administrator reopened the installation to whoever
/// read the next token.
#[tokio::test]
async fn a_claimed_installation_stays_claimed_without_its_administrator() {
    let (storage, keys) = (storage().await, key_manager());
    let token = open_claim(&storage, keys.as_ref()).await.unwrap().unwrap();
    let alice = profile(&storage, "alice").await;
    claim(&storage, keys.as_ref(), alice, &token).await.unwrap();
    assert_eq!(storage.administrative_work().await.unwrap(), Some(alice));

    storage
        .delete_profile(alice, AuditEntry::system("test", "delete").into())
        .await
        .unwrap();
    assert!(!storage.admin_exists().await.unwrap());

    assert_eq!(state(&storage).await.unwrap(), ClaimState::Claimed);
    assert!(!is_open(&storage).await.unwrap());
    assert!(open_claim(&storage, keys.as_ref()).await.unwrap().is_none());
    assert!(
        storage
            .get_instance_secret(InstanceSecret::AdminClaim)
            .await
            .unwrap()
            .is_none()
    );
    let bob = profile(&storage, "bob").await;
    let err = claim(&storage, keys.as_ref(), bob, &token)
        .await
        .unwrap_err();
    assert!(matches!(err, ClaimError::NotOpen));
    assert!(!is_admin(&storage, bob).await);
    assert_eq!(storage.administrative_work().await.unwrap(), Some(alice));
}

/// The profile the claim was made for repeating it, as after a lost answer,
/// is answered as before and nothing is granted again; anyone else is told
/// the claim is not open. Assigning another administrator and revoking the
/// first assignment leave the recorded account as it was.
#[tokio::test]
async fn a_repeated_claim_answers_its_result() {
    let (storage, keys) = (storage().await, key_manager());
    let token = open_claim(&storage, keys.as_ref()).await.unwrap().unwrap();
    let alice = profile(&storage, "alice").await;
    claim(&storage, keys.as_ref(), alice, &token).await.unwrap();
    claim(&storage, keys.as_ref(), alice, &token).await.unwrap();
    assert_eq!(storage.administrative_work().await.unwrap(), Some(alice));

    // The claim stored the administrator role; another profile is assigned it.
    let bob = profile(&storage, "bob").await;
    storage
        .create_role_assignment(
            &RoleAssignment::new(
                RoleAssignmentPrincipal::Profile(bob),
                Role::installation_administrator().id,
            )
            .on_installation(),
            AuditEntry::system("test", "assignment").into(),
        )
        .await
        .unwrap();
    let first = storage
        .list_role_assignments_for_profile(alice)
        .await
        .unwrap()
        .into_iter()
        .find(RoleAssignment::administers_installation)
        .unwrap()
        .id;
    storage
        .delete_role_assignment(first, AuditEntry::system("test", "revoke").into())
        .await
        .unwrap();
    assert!(!is_admin(&storage, alice).await);
    assert!(is_admin(&storage, bob).await);
    assert_eq!(storage.administrative_work().await.unwrap(), Some(alice));

    // The repeat grants nothing: the revoked assignment is not restored.
    claim(&storage, keys.as_ref(), alice, &token).await.unwrap();
    assert!(!is_admin(&storage, alice).await);
    let err = claim(&storage, keys.as_ref(), bob, &token)
        .await
        .unwrap_err();
    assert!(matches!(err, ClaimError::NotOpen));
}

/// A wrong token is refused and leaves the claim open.
#[tokio::test]
async fn wrong_token_is_refused() {
    let (storage, keys) = (storage().await, key_manager());
    let token = open_claim(&storage, keys.as_ref()).await.unwrap().unwrap();
    let mallory = profile(&storage, "mallory").await;

    let guess = SecretString::from(format!("{TOKEN_PREFIX}guess"));
    let err = claim(&storage, keys.as_ref(), mallory, &guess)
        .await
        .unwrap_err();
    assert!(matches!(err, ClaimError::Mismatch));
    assert!(!is_admin(&storage, mallory).await);
    claim(&storage, keys.as_ref(), mallory, &token)
        .await
        .unwrap();
}

/// An instance that already has an administrator opens no claim.
#[tokio::test]
async fn instance_with_admin_opens_no_claim() {
    let (storage, keys) = (storage().await, key_manager());
    administrator(&storage, "root").await;
    assert!(open_claim(&storage, keys.as_ref()).await.unwrap().is_none());
    assert!(
        storage
            .get_instance_secret(InstanceSecret::AdminClaim)
            .await
            .unwrap()
            .is_none()
    );
}

/// A claim left beside an administrator (opened by a replica that started
/// just before the claim was taken) grants nothing and is removed.
#[tokio::test]
async fn claim_left_beside_an_admin_grants_nothing() {
    let (storage, keys) = (storage().await, key_manager());
    let token = open_claim(&storage, keys.as_ref()).await.unwrap().unwrap();
    administrator(&storage, "root").await;
    let eve = profile(&storage, "eve").await;

    let err = claim(&storage, keys.as_ref(), eve, &token)
        .await
        .unwrap_err();
    assert!(matches!(err, ClaimError::NotOpen));
    assert!(!is_admin(&storage, eve).await);
    assert!(
        storage
            .get_instance_secret(InstanceSecret::AdminClaim)
            .await
            .unwrap()
            .is_none()
    );
}

/// Two holders racing with the token: exactly one becomes administrator.
#[tokio::test]
async fn concurrent_claims_make_one_admin() {
    let (storage, keys) = (storage().await, key_manager());
    let token = open_claim(&storage, keys.as_ref()).await.unwrap().unwrap();
    let a = profile(&storage, "a").await;
    let b = profile(&storage, "b").await;

    let (ra, rb) = tokio::join!(
        claim(&storage, keys.as_ref(), a, &token),
        claim(&storage, keys.as_ref(), b, &token),
    );
    assert_eq!(usize::from(ra.is_ok()) + usize::from(rb.is_ok()), 1);
    assert_ne!(is_admin(&storage, a).await, is_admin(&storage, b).await);
}

/// A registrant proving the token gets the stored sealed claim to consume with
/// the registration; a wrong token or a claimed instance gets nothing.
#[tokio::test]
async fn verify_returns_the_stored_claim_only_for_the_token() {
    let (storage, keys) = (storage().await, key_manager());
    assert!(matches!(
        verify(
            &storage,
            keys.as_ref(),
            &SecretString::from("sidclaim_x".to_string())
        )
        .await,
        Ok(None)
    ));
    let token = open_claim(&storage, keys.as_ref()).await.unwrap().unwrap();
    let stored = storage
        .get_instance_secret(InstanceSecret::AdminClaim)
        .await
        .unwrap()
        .unwrap();

    let proved = verify(&storage, keys.as_ref(), &token).await.unwrap();
    assert_eq!(proved, Some(stored));

    let guess = SecretString::from(format!("{TOKEN_PREFIX}guess"));
    let err = verify(&storage, keys.as_ref(), &guess).await.unwrap_err();
    assert!(matches!(err, ClaimError::Mismatch));

    administrator(&storage, "root").await;
    assert!(matches!(
        verify(&storage, keys.as_ref(), &token).await,
        Ok(None)
    ));
}

/// A start racing the adoption of central management: the creation it began
/// as self-managed is refused once the policy is recorded, and that is no
/// claim, not a failed start. A creation that fails on a self-managed
/// installation is still a failure.
#[tokio::test]
async fn creation_refused_by_adoption_is_no_claim() {
    let (central, keys) = (storage().await, key_manager());
    central
        .adopt_central_management(AuditEntry::system("test", "bootstrap_policy").into())
        .await
        .unwrap();
    let refused = create_claim(&central, keys.as_ref()).await;
    assert!(refused.is_err());
    assert!(settled(&central, refused).await.unwrap().is_none());

    let self_managed = storage().await;
    let failed: Result<SecretString, InstanceSecretError<core::convert::Infallible>> =
        Err(InstanceSecretError::Malformed);
    assert!(settled(&self_managed, failed).await.is_err());
}

/// The token is stored only sealed.
#[tokio::test]
async fn token_is_stored_sealed() {
    let (storage, keys) = (storage().await, key_manager());
    let token = open_claim(&storage, keys.as_ref()).await.unwrap().unwrap();
    let stored = storage
        .get_instance_secret(InstanceSecret::AdminClaim)
        .await
        .unwrap()
        .unwrap();
    assert!(sealed_secret::is_sealed(&stored));
    let plain = token.expose_secret().as_bytes();
    assert!(!stored.windows(plain.len()).any(|w| w == plain));
}
