// SPDX-License-Identifier: AGPL-3.0-only

use sid_storage::sqlite::SqliteBackend;

use super::*;
use crate::test_support::key_manager_with;

const MASTER: [u8; 32] = [3; 32];
/// These tests wrap the DEK under the field keys, a host's own custody.
const FIELD: InstallationDekWrapping = InstallationDekWrapping::FieldKeys;

async fn storage() -> SqliteBackend {
    SqliteBackend::new_in_memory()
        .await
        .expect("in-memory SQLite")
}

fn stored_version(stored: &[u8]) -> u32 {
    sealed_secret::inspect(&instance_secret::context(SECRET), stored)
        .unwrap()
        .key_version
}

// The database holds the key only sealed by the key manager, under the
// version that sealed it.
#[tokio::test]
async fn the_key_is_stored_only_sealed() {
    let storage = storage().await;
    let dek = open(&storage, key_manager_with(MASTER, &[1, 5]).as_ref(), FIELD)
        .await
        .unwrap();
    let stored = storage.get_instance_secret(SECRET).await.unwrap().unwrap();
    assert_eq!(stored_version(&stored), 5);
    assert!(!stored.windows(32).any(|w| w == dek.expose_secret()));
}

// A later start opens the stored key, never makes another.
#[tokio::test]
async fn a_later_start_opens_the_same_key() {
    let storage = storage().await;
    let keys = key_manager_with(MASTER, &[1]);
    let first = open(&storage, keys.as_ref(), FIELD).await.unwrap();
    let again = open(&storage, keys.as_ref(), FIELD).await.unwrap();
    assert_eq!(first.expose_secret(), again.expose_secret());
}

// A key manager that does not open the stored key (another master under the
// same versions) is an error, and the stored key is kept, not replaced.
#[tokio::test]
async fn another_key_manager_is_refused_and_nothing_is_replaced() {
    let storage = storage().await;
    open(&storage, key_manager_with(MASTER, &[1]).as_ref(), FIELD)
        .await
        .unwrap();
    let before = storage.get_instance_secret(SECRET).await.unwrap();
    assert!(matches!(
        open(&storage, key_manager_with([4; 32], &[1]).as_ref(), FIELD)
            .await
            .unwrap_err(),
        InstallationDekError::Sealed(_)
    ));
    assert_eq!(storage.get_instance_secret(SECRET).await.unwrap(), before);
}

// A rotated key manager re-encrypts the same key forward on the next start,
// and a version the key manager no longer has is an error, never a new key.
#[tokio::test]
async fn a_rotation_keeps_the_key_and_a_lost_version_makes_none() {
    let storage = storage().await;
    let first = open(&storage, key_manager_with(MASTER, &[1]).as_ref(), FIELD)
        .await
        .unwrap();
    let rotated = open(&storage, key_manager_with(MASTER, &[1, 2]).as_ref(), FIELD)
        .await
        .unwrap();
    assert_eq!(first.expose_secret(), rotated.expose_secret());
    let stored = storage.get_instance_secret(SECRET).await.unwrap().unwrap();
    assert_eq!(stored_version(&stored), 2);
    // Version 2 is all the stored key needs now.
    let only_new = open(&storage, key_manager_with(MASTER, &[2]).as_ref(), FIELD)
        .await
        .unwrap();
    assert_eq!(first.expose_secret(), only_new.expose_secret());
    // Without version 2 the key does not open, and nothing replaces it.
    assert!(
        open(&storage, key_manager_with(MASTER, &[1]).as_ref(), FIELD)
            .await
            .is_err()
    );
    assert_eq!(
        storage.get_instance_secret(SECRET).await.unwrap(),
        Some(stored)
    );
}

// A rewrap moves the key only forward: under the current version or a later
// one nothing is written.
#[tokio::test]
async fn a_rewrap_moves_only_forward() {
    let storage = storage().await;
    open(&storage, key_manager_with(MASTER, &[1]).as_ref(), FIELD)
        .await
        .unwrap();
    assert_eq!(
        rewrap(&storage, key_manager_with(MASTER, &[1, 2]).as_ref(), FIELD)
            .await
            .unwrap(),
        Rewrap::Rewrapped { from: 1, to: 2 }
    );
    assert_eq!(
        rewrap(&storage, key_manager_with(MASTER, &[1, 2]).as_ref(), FIELD)
            .await
            .unwrap(),
        Rewrap::Current(2)
    );
}

// Rewrapping an installation that never stored its key is an error: there
// is nothing to rewrap and nothing is created.
#[tokio::test]
async fn rewrapping_nothing_stored_is_an_error() {
    let storage = storage().await;
    assert!(matches!(
        rewrap(&storage, key_manager_with(MASTER, &[1]).as_ref(), FIELD)
            .await
            .unwrap_err(),
        InstallationDekError::Missing
    ));
    assert_eq!(storage.get_instance_secret(SECRET).await.unwrap(), None);
}

// A replacement that loses to another writer reports it and writes nothing.
#[tokio::test]
async fn a_lost_replacement_writes_nothing() {
    let storage = storage().await;
    open(&storage, key_manager_with(MASTER, &[1]).as_ref(), FIELD)
        .await
        .unwrap();
    let before = storage.get_instance_secret(SECRET).await.unwrap();
    let outcome = replace(&storage, b"not the stored value", b"other", (1, 2))
        .await
        .unwrap();
    assert_eq!(outcome, Rewrap::Lost);
    assert_eq!(storage.get_instance_secret(SECRET).await.unwrap(), before);
}

// The stored record names the custody that sealed it, and only that custody
// opens it: a DEK sealed under the field keys is not opened as the Cluster
// KEK's, even by the same key manager with the same version, and the reverse;
// a record of neither form is refused. The stored key is never replaced.
#[tokio::test]
async fn the_dek_opens_only_under_the_custody_that_sealed_it() {
    use InstallationDekWrapping::{ClusterKek, FieldKeys};
    for (sealed_under, other) in [(FieldKeys, ClusterKek), (ClusterKek, FieldKeys)] {
        let storage = storage().await;
        let keys = key_manager_with(MASTER, &[1]);
        open(&storage, keys.as_ref(), sealed_under).await.unwrap();
        let stored = storage.get_instance_secret(SECRET).await.unwrap().unwrap();
        assert_eq!(wrapping(&stored).unwrap(), (sealed_under, 1));
        assert!(matches!(
            open(&storage, keys.as_ref(), other).await.unwrap_err(),
            InstallationDekError::Sealed(SealedSecretError::ContextMismatch)
        ));
        assert!(rewrap(&storage, keys.as_ref(), other).await.is_err());
        assert_eq!(
            storage.get_instance_secret(SECRET).await.unwrap(),
            Some(stored)
        );
    }
    assert!(wrapping(b"plain key").is_err());
}

// A value sealed under the key opens only for the context it was sealed
// for, and only under that key.
#[tokio::test]
async fn a_sealed_value_opens_only_for_its_context_and_key() {
    let dek = SecretBox::new(Box::new([7u8; 32]));
    let sealed = seal(&dek, "instance:opaque_server_setup", b"setup").unwrap();
    assert!(is_dek_sealed(&sealed));
    assert_eq!(
        unseal(&dek, "instance:opaque_server_setup", &sealed)
            .unwrap()
            .as_slice(),
        b"setup"
    );
    assert!(unseal(&dek, "instance:captcha_key", &sealed).is_err());
    let other = SecretBox::new(Box::new([8u8; 32]));
    assert!(unseal(&other, "instance:opaque_server_setup", &sealed).is_err());
    assert!(unseal(&dek, "instance:opaque_server_setup", b"setup").is_err());
}
