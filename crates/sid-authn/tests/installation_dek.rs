// SPDX-License-Identifier: AGPL-3.0-only
//! The installation data key across a change of the external key-encryption
//! key, on both SQL stores: rotation keeps the same data key, so what it
//! protected still opens; a backup taken before the rotation restores with
//! the independently preserved old key version; a version the key source no
//! longer has is an error, never a new data key; concurrent replicas commit
//! one rewrap and never mislabel ciphertext with another version.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use secrecy::ExposeSecret;
use sid_authn::installation_dek::{self, InstallationDekError, Rewrap};
use sid_core::models::InstanceSecret;
use sid_org_crypto::OrgCryptoError;
use sid_org_crypto::envelope;
use sid_org_crypto::file_kek_source::{FileKekSource, VERSION_FILE};
use sid_org_crypto::kek_cache::KekCache;
use sid_plugin::InstanceSecretStore;
use sid_storage::sqlite::SqliteBackend;
use sid_storage::testing::IsolatedPostgres;

/// The mounted KEK directory of an installation: every retained version's
/// file and the selector naming the current one.
struct Mount(tempfile::TempDir);

impl Mount {
    fn new() -> Self {
        let mount = Self(tempfile::tempdir().unwrap());
        mount.add(1, 0x11);
        mount.select(1);
        mount
    }

    fn add(&self, version: u32, byte: u8) {
        std::fs::write(self.0.path().join(format!("kek.{version}")), [byte; 32]).unwrap();
    }

    fn select(&self, version: u32) {
        std::fs::write(self.0.path().join(VERSION_FILE), version.to_string()).unwrap();
    }

    fn remove(&self, version: u32) {
        std::fs::remove_file(self.0.path().join(format!("kek.{version}"))).unwrap();
    }

    fn path(&self) -> &Path {
        self.0.path()
    }

    /// A replica's view of the mount: a cache of its own, as each process
    /// holds one, so no test sees another replica's cached KEK.
    fn replica(&self) -> KekCache {
        KekCache::new(
            Arc::new(FileKekSource::new(self.path())),
            Duration::from_secs(900),
        )
    }
}

/// The KEK version the stored DEK names.
async fn stored_version(store: &dyn InstanceSecretStore) -> u32 {
    let stored = store
        .get_instance_secret(InstanceSecret::InstallationDek)
        .await
        .unwrap()
        .expect("the installation key is stored");
    u32::from_be_bytes(stored[..4].try_into().unwrap())
}

/// A KEK rotation keeps the data key: what it wrapped before opens after the
/// rewrap, the store names the new version, and the old version is no longer
/// needed by the live row.
async fn rotation_keeps_the_data_key(store: &dyn InstanceSecretStore) {
    let mount = Mount::new();
    let dek = installation_dek::open(store, &mount.replica())
        .await
        .unwrap();
    let protected = envelope::wrap(dek.expose_secret(), b"protected state").unwrap();
    assert_eq!(stored_version(store).await, 1);

    // Deployment stages version 2 on every replica, then promotes it.
    mount.add(2, 0x22);
    mount.select(2);
    let replica = mount.replica();
    assert_eq!(
        installation_dek::rewrap(store, &replica).await.unwrap(),
        Rewrap::Rewrapped { from: 1, to: 2 }
    );
    assert_eq!(stored_version(store).await, 2);
    assert_eq!(
        installation_dek::rewrap(store, &replica).await.unwrap(),
        Rewrap::Current(2)
    );

    // The rewrapped row no longer needs version 1.
    mount.remove(1);
    let after = installation_dek::open(store, &mount.replica())
        .await
        .unwrap();
    assert_eq!(after.expose_secret(), dek.expose_secret());
    assert_eq!(
        envelope::unwrap(after.expose_secret(), &protected)
            .unwrap()
            .expose_secret()
            .as_slice(),
        b"protected state"
    );
}

/// Opening a DEK wrapped under an older version rewraps it forward on the
/// way; a replica whose selector still names the older version (stale cache,
/// rolled-back selector) opens the newer wrap and leaves it as it is.
async fn opening_rewraps_forward_only(store: &dyn InstanceSecretStore) {
    let mount = Mount::new();
    let dek = installation_dek::open(store, &mount.replica())
        .await
        .unwrap();
    let old_replica = mount.replica();
    // The old replica caches version 1 as current before the promotion.
    installation_dek::open(store, &old_replica).await.unwrap();

    mount.add(2, 0x22);
    mount.select(2);
    let opened = installation_dek::open(store, &mount.replica())
        .await
        .unwrap();
    assert_eq!(opened.expose_secret(), dek.expose_secret());
    assert_eq!(
        stored_version(store).await,
        2,
        "opened and rewrapped forward"
    );

    let stale = installation_dek::open(store, &old_replica).await.unwrap();
    assert_eq!(stale.expose_secret(), dek.expose_secret());
    assert_eq!(
        installation_dek::rewrap(store, &old_replica).await.unwrap(),
        Rewrap::Current(1)
    );
    assert_eq!(stored_version(store).await, 2, "never rewrapped backward");
}

/// Replicas rewrapping at once from the value they read: one commits, the
/// other changes nothing, and the stored value is a complete pair.
async fn concurrent_rewraps_commit_once(store: &dyn InstanceSecretStore) {
    let mount = Mount::new();
    let dek = installation_dek::open(store, &mount.replica())
        .await
        .unwrap();
    mount.add(2, 0x22);
    mount.select(2);
    let (a, b) = (mount.replica(), mount.replica());
    let (a, b) = tokio::join!(
        installation_dek::rewrap(store, &a),
        installation_dek::rewrap(store, &b),
    );
    let outcomes = [a.unwrap(), b.unwrap()];
    let rewrapped = outcomes
        .iter()
        .filter(|o| **o == Rewrap::Rewrapped { from: 1, to: 2 })
        .count();
    assert_eq!(rewrapped, 1, "exactly one rewrap commits: {outcomes:?}");
    assert!(
        outcomes.iter().all(|o| matches!(
            o,
            Rewrap::Rewrapped { .. } | Rewrap::Lost | Rewrap::Current(2)
        )),
        "{outcomes:?}"
    );
    assert_eq!(stored_version(store).await, 2);
    mount.remove(1);
    let after = installation_dek::open(store, &mount.replica())
        .await
        .unwrap();
    assert_eq!(after.expose_secret(), dek.expose_secret());
}

/// Replicas starting together on a new installation create one data key.
async fn concurrent_first_starts_agree(store: &dyn InstanceSecretStore) {
    let mount = Mount::new();
    let (a, b) = (mount.replica(), mount.replica());
    let (a, b) = tokio::join!(
        installation_dek::open(store, &a),
        installation_dek::open(store, &b)
    );
    assert_eq!(a.unwrap().expose_secret(), b.unwrap().expose_secret());
}

/// A DEK wrapped under a version the key source no longer has is an error
/// naming the key source, and nothing is replaced: restoring that version
/// opens the same key again.
async fn a_missing_version_is_an_error_never_a_new_key(store: &dyn InstanceSecretStore) {
    let mount = Mount::new();
    let dek = installation_dek::open(store, &mount.replica())
        .await
        .unwrap();
    let before = store
        .get_instance_secret(InstanceSecret::InstallationDek)
        .await
        .unwrap();

    mount.add(2, 0x22);
    mount.select(2);
    mount.remove(1);
    let err = installation_dek::open(store, &mount.replica())
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            InstallationDekError::Kek(OrgCryptoError::KekUnavailable(_))
        ),
        "{err:?}"
    );
    assert_eq!(
        store
            .get_instance_secret(InstanceSecret::InstallationDek)
            .await
            .unwrap(),
        before,
        "the stored key is untouched"
    );

    // The independently preserved version restored into the source.
    mount.add(1, 0x11);
    let restored = installation_dek::open(store, &mount.replica())
        .await
        .unwrap();
    assert_eq!(restored.expose_secret(), dek.expose_secret());
}

/// A backup taken before a rotation, restored into an empty installation,
/// opens with the retained old version and keeps opening what the key
/// protected; the restored row is then rewrapped forward like any other.
async fn a_pre_rotation_backup_restores(
    source: &dyn InstanceSecretStore,
    restored: &dyn InstanceSecretStore,
) {
    let mount = Mount::new();
    let dek = installation_dek::open(source, &mount.replica())
        .await
        .unwrap();
    let protected = envelope::wrap(dek.expose_secret(), b"protected state").unwrap();
    let backup = source
        .get_instance_secret(InstanceSecret::InstallationDek)
        .await
        .unwrap()
        .unwrap();

    mount.add(2, 0x22);
    mount.select(2);
    installation_dek::rewrap(source, &mount.replica())
        .await
        .unwrap();

    // The database is lost; the backup is restored as stored.
    assert!(
        restored
            .insert_instance_secret(
                InstanceSecret::InstallationDek,
                &backup,
                sid_core::models::AuditEntry::system("test", "restore").into(),
            )
            .await
            .unwrap()
    );
    assert_eq!(stored_version(restored).await, 1);
    let opened = installation_dek::open(restored, &mount.replica())
        .await
        .unwrap();
    assert_eq!(opened.expose_secret(), dek.expose_secret());
    assert_eq!(
        envelope::unwrap(opened.expose_secret(), &protected)
            .unwrap()
            .expose_secret()
            .as_slice(),
        b"protected state"
    );
    assert_eq!(
        stored_version(restored).await,
        2,
        "rewrapped forward on open"
    );
}

/// A stored value of the wrong form is refused, not replaced.
async fn a_malformed_row_is_refused(store: &dyn InstanceSecretStore) {
    let mount = Mount::new();
    store
        .insert_instance_secret(
            InstanceSecret::InstallationDek,
            b"short",
            sid_core::models::AuditEntry::system("test", "malformed").into(),
        )
        .await
        .unwrap();
    assert!(matches!(
        installation_dek::open(store, &mount.replica())
            .await
            .unwrap_err(),
        InstallationDekError::Malformed(5)
    ));
}

/// One SQLite installation in a file of its own.
async fn sqlite(dir: &tempfile::TempDir, name: &str) -> SqliteBackend {
    let path = dir.path().join(name);
    SqliteBackend::new(path.to_str().unwrap()).await.unwrap()
}

macro_rules! on_both_stores {
    ($($scenario:ident),* $(,)?) => {
        mod sqlite {
            use super::*;
            $(
                #[tokio::test(flavor = "multi_thread")]
                async fn $scenario() {
                    let dir = tempfile::tempdir().unwrap();
                    super::$scenario(&sqlite(&dir, "sid.db").await).await;
                }
            )*

            #[tokio::test(flavor = "multi_thread")]
            async fn a_pre_rotation_backup_restores() {
                let dir = tempfile::tempdir().unwrap();
                super::a_pre_rotation_backup_restores(
                    &sqlite(&dir, "source.db").await,
                    &sqlite(&dir, "restored.db").await,
                )
                .await;
            }
        }

        mod postgres {
            use super::*;
            $(
                #[tokio::test(flavor = "multi_thread")]
                async fn $scenario() {
                    let installation = IsolatedPostgres::new().await;
                    super::$scenario(installation.backend()).await;
                }
            )*

            #[tokio::test(flavor = "multi_thread")]
            async fn a_pre_rotation_backup_restores() {
                let (source, restored) = (IsolatedPostgres::new().await, IsolatedPostgres::new().await);
                super::a_pre_rotation_backup_restores(source.backend(), restored.backend()).await;
            }
        }
    };
}

on_both_stores!(
    rotation_keeps_the_data_key,
    opening_rewraps_forward_only,
    concurrent_rewraps_commit_once,
    concurrent_first_starts_agree,
    a_missing_version_is_an_error_never_a_new_key,
    a_malformed_row_is_refused,
);
