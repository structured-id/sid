// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;
use std::time::Duration;

use sid_org_crypto::kek_source::EnvVarKekSource;
use sid_storage::sqlite::SqliteBackend;

use super::*;

fn keks(kek: [u8; 32], version: u32) -> KekCache {
    KekCache::new(
        Arc::new(EnvVarKekSource::new(kek, version)),
        Duration::from_secs(60),
    )
}

// The stored form carries the exact wrapping version with its wrap, and
// reads back as written.
#[test]
fn the_stored_form_keeps_version_and_wrap_together() {
    let wrapped = [7u8; WRAPPED_LEN];
    let stored = encode(0x0102_0304, &wrapped);
    assert_eq!(stored.len(), VERSION_LEN + WRAPPED_LEN);
    let (version, read) = decode(&stored).unwrap();
    assert_eq!(version, 0x0102_0304);
    assert_eq!(read, wrapped);
}

// A value of any other length is malformed, never cut or padded into a key.
#[test]
fn a_value_of_another_length_is_malformed() {
    for len in [
        0,
        VERSION_LEN,
        VERSION_LEN + WRAPPED_LEN - 1,
        VERSION_LEN + WRAPPED_LEN + 1,
    ] {
        assert!(matches!(
            decode(&vec![0; len]),
            Err(InstallationDekError::Malformed(l)) if l == len
        ));
    }
}

// The database holds the key only wrapped, under the version that wrapped it.
#[tokio::test]
async fn the_key_is_stored_only_wrapped() {
    let storage = SqliteBackend::new_in_memory().await.unwrap();
    let dek = open(&storage, &keks([3; 32], 5)).await.unwrap();
    let stored = storage.get_instance_secret(SECRET).await.unwrap().unwrap();
    let (version, _) = decode(&stored).unwrap();
    assert_eq!(version, 5);
    assert!(!stored.windows(32).any(|w| w == dek.expose_secret()));
}

// A later start opens the stored key, never makes another.
#[tokio::test]
async fn a_later_start_opens_the_same_key() {
    let storage = SqliteBackend::new_in_memory().await.unwrap();
    let first = open(&storage, &keks([3; 32], 1)).await.unwrap();
    let again = open(&storage, &keks([3; 32], 1)).await.unwrap();
    assert_eq!(first.expose_secret(), again.expose_secret());
}

// A key-encryption key that does not open the stored key (other bytes under
// the same version number) is an error, and the stored key is kept.
#[tokio::test]
async fn another_kek_under_the_same_version_is_refused() {
    let storage = SqliteBackend::new_in_memory().await.unwrap();
    open(&storage, &keks([3; 32], 1)).await.unwrap();
    let before = storage.get_instance_secret(SECRET).await.unwrap();
    assert!(matches!(
        open(&storage, &keks([4; 32], 1)).await.unwrap_err(),
        InstallationDekError::Kek(OrgCryptoError::Aes(_))
    ));
    assert_eq!(storage.get_instance_secret(SECRET).await.unwrap(), before);
}

// Rewrapping an installation that never stored its key is an error: there
// is nothing to rewrap and nothing is created.
#[tokio::test]
async fn rewrapping_nothing_stored_is_an_error() {
    let storage = SqliteBackend::new_in_memory().await.unwrap();
    assert!(matches!(
        rewrap(&storage, &keks([3; 32], 1)).await.unwrap_err(),
        InstallationDekError::Missing
    ));
    assert_eq!(storage.get_instance_secret(SECRET).await.unwrap(), None);
}

// A replacement that loses to another writer reports it and writes nothing.
#[tokio::test]
async fn a_lost_replacement_writes_nothing() {
    let storage = SqliteBackend::new_in_memory().await.unwrap();
    let dek = open(&storage, &keks([3; 32], 1)).await.unwrap();
    let kek = SecretBox::new(Box::new([9u8; 32]));
    let outcome = replace_wrap(&storage, b"not the stored value", 1, (2, &kek), &dek)
        .await
        .unwrap();
    assert_eq!(outcome, Rewrap::Lost);
    let (version, _) =
        decode(&storage.get_instance_secret(SECRET).await.unwrap().unwrap()).unwrap();
    assert_eq!(version, 1);
}
