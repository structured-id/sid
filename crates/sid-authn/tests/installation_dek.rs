// SPDX-License-Identifier: AGPL-3.0-only
//! The installation data key under the host's key manager, on both SQL
//! stores: a rotation of the key manager keeps the same data key, so the
//! OPAQUE setup it protects still opens and a password registered before the
//! rotation signs in after it; a backup restored with the retained key
//! version opens the same setup; a version the key manager no longer has is
//! an error, never a new data key; concurrent replicas commit one rewrap.

use std::sync::Arc;

use secrecy::{ExposeSecret, SecretBox};
use sid_authn::installation_dek::{self, Rewrap};
use sid_authn::opaque::server_setup;
use sid_core::models::{AuditEntry, InstanceSecret};
use sid_keys::{KeyManager, KeyVersionParams, SoftwareKeyManager};
use sid_plugin::crypto::StoredCredential;
use sid_plugin::storage::StorageBackend;
use sid_storage::sqlite::SqliteBackend;
use sid_storage::testing::IsolatedPostgres;

/// The installation's master secret, held by the host outside the database.
const MASTER: [u8; 32] = [0x11; 32];

/// The data key is kept under the host's field keys.
const FIELD: installation_dek::InstallationDekWrapping =
    installation_dek::InstallationDekWrapping::FieldKeys;

/// The host's key manager holding `versions` of its key, the highest current:
/// one replica's view before or after a rotation.
fn keys(versions: &[u32]) -> Arc<dyn KeyManager> {
    let params = versions
        .iter()
        .map(|&v| KeyVersionParams::new(v, vec![u8::try_from(v).unwrap(); 16], format!("key-v{v}")))
        .collect();
    Arc::new(
        SoftwareKeyManager::new(
            SecretBox::new(Box::new(MASTER)),
            params,
            Arc::new(sid_crypto::RustCryptoPrimitives::new()),
        )
        .unwrap(),
    )
}

/// The key version the stored data key names.
async fn stored_version(store: &dyn StorageBackend) -> u32 {
    let stored = store
        .get_instance_secret(InstanceSecret::InstallationDek)
        .await
        .unwrap()
        .expect("the installation key is stored");
    let body = stored.strip_prefix(b"\0sidkm1\0".as_slice()).unwrap();
    sid_keys::EncryptedField::from_bytes(body)
        .unwrap()
        .key_version
}

/// `password` registered for `identifier` through the installation's router.
async fn register(
    store: &dyn StorageBackend,
    keys: &dyn KeyManager,
    identifier: &[u8],
    password: &[u8],
) -> StoredCredential {
    use rand::rand_core::UnwrapErr;
    use rand::rngs::SysRng;
    use sid_opaque_ke::{
        ClientRegistration, ClientRegistrationFinishParameters, RegistrationResponse,
    };
    use sid_pake_core::pallas_opaque::PallasCipherSuite;
    let router = server_setup::router(store, store, keys, FIELD)
        .await
        .unwrap();
    let mut rng = UnwrapErr(SysRng);
    let client = ClientRegistration::<PallasCipherSuite>::start(&mut rng, password).unwrap();
    let (response, _) = router
        .registration_start(&client.message.serialize(), identifier)
        .unwrap();
    let upload = client
        .state
        .finish(
            &mut rng,
            password,
            RegistrationResponse::deserialize(&response).unwrap(),
            ClientRegistrationFinishParameters::default(),
        )
        .unwrap();
    router
        .registration_finish(&upload.message.serialize())
        .unwrap()
}

/// A sign-in with `password` against `stored` through the installation's
/// router; whether it succeeded.
async fn signs_in(
    store: &dyn StorageBackend,
    keys: &dyn KeyManager,
    stored: &StoredCredential,
    identifier: &[u8],
    password: &[u8],
) -> bool {
    use rand::rand_core::UnwrapErr;
    use rand::rngs::SysRng;
    use sid_opaque_ke::{ClientLogin, ClientLoginFinishParameters, CredentialResponse};
    use sid_pake_core::pallas_opaque::PallasCipherSuite;
    let Ok(router) = server_setup::router(store, store, keys, FIELD).await else {
        return false;
    };
    let mut rng = UnwrapErr(SysRng);
    let client = ClientLogin::<PallasCipherSuite>::start(&mut rng, password).unwrap();
    let (response, state) = router
        .login_start(stored, &client.message.serialize(), identifier, &[])
        .unwrap();
    let Ok(finish) = client.state.finish(
        &mut rng,
        password,
        CredentialResponse::deserialize(&response).unwrap(),
        ClientLoginFinishParameters::default(),
    ) else {
        return false;
    };
    router
        .login_finish(&state, &finish.message.serialize(), &[])
        .is_ok()
}

/// A rotation of the key manager keeps the data key and the setup: a password
/// registered before signs in after the rewrap, also once only the new
/// version is held, and the setup row is never rewritten.
async fn a_rotation_keeps_passwords_signing_in(store: &dyn StorageBackend) {
    let stored = register(store, keys(&[1]).as_ref(), b"alice", b"correct horse").await;
    let setup = store
        .get_instance_secret(InstanceSecret::OpaqueServerSetup)
        .await
        .unwrap();
    assert_eq!(stored_version(store).await, 1);

    assert_eq!(
        installation_dek::rewrap(store, keys(&[1, 2]).as_ref(), FIELD)
            .await
            .unwrap(),
        Rewrap::Rewrapped { from: 1, to: 2 }
    );
    assert_eq!(stored_version(store).await, 2);
    assert!(
        signs_in(
            store,
            keys(&[2]).as_ref(),
            &stored,
            b"alice",
            b"correct horse"
        )
        .await
    );
    assert!(
        !signs_in(
            store,
            keys(&[2]).as_ref(),
            &stored,
            b"alice",
            b"wrong horse"
        )
        .await
    );
    assert_eq!(
        store
            .get_instance_secret(InstanceSecret::OpaqueServerSetup)
            .await
            .unwrap(),
        setup,
        "the setup is never re-encrypted"
    );
}

/// A replica whose key manager is behind the rotation opens the newer key and
/// leaves it as it is: never rewrapped backward.
async fn a_rewrap_moves_only_forward(store: &dyn StorageBackend) {
    let dek = installation_dek::open(store, keys(&[1, 2]).as_ref(), FIELD)
        .await
        .unwrap();
    assert_eq!(stored_version(store).await, 2);
    // Version 1 is retained on that replica, version 2 is unknown to it: it
    // cannot open the key, and writes nothing.
    assert!(
        installation_dek::open(store, keys(&[1]).as_ref(), FIELD)
            .await
            .is_err()
    );
    assert_eq!(stored_version(store).await, 2);
    let again = installation_dek::open(store, keys(&[1, 2]).as_ref(), FIELD)
        .await
        .unwrap();
    assert_eq!(again.expose_secret(), dek.expose_secret());
}

/// Replicas rewrapping at once from the value they read: one commits, the
/// other changes nothing, and the stored value is complete.
async fn concurrent_rewraps_commit_once(store: &dyn StorageBackend) {
    let dek = installation_dek::open(store, keys(&[1]).as_ref(), FIELD)
        .await
        .unwrap();
    let (a, b) = (keys(&[1, 2]), keys(&[1, 2]));
    let (a, b) = tokio::join!(
        installation_dek::rewrap(store, a.as_ref(), FIELD),
        installation_dek::rewrap(store, b.as_ref(), FIELD),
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
    let after = installation_dek::open(store, keys(&[2]).as_ref(), FIELD)
        .await
        .unwrap();
    assert_eq!(after.expose_secret(), dek.expose_secret());
}

/// Replicas starting together on a new installation create one data key and
/// one setup: a password registered through one signs in through the other.
async fn concurrent_first_starts_agree(store: &dyn StorageBackend) {
    let (a, b) = (keys(&[1]), keys(&[1]));
    let (ra, rb) = tokio::join!(
        server_setup::router(store, store, a.as_ref(), FIELD),
        server_setup::router(store, store, b.as_ref(), FIELD)
    );
    ra.unwrap();
    rb.unwrap();
    let stored = register(store, a.as_ref(), b"bob", b"battery staple").await;
    assert!(signs_in(store, b.as_ref(), &stored, b"bob", b"battery staple").await);
}

/// A data key under a version the key manager no longer has is an error, and
/// nothing is replaced: restoring that version opens the same setup again.
async fn a_missing_version_is_an_error_never_a_new_key(store: &dyn StorageBackend) {
    let stored = register(store, keys(&[1]).as_ref(), b"carol", b"tr0ub4dor").await;
    let before = (
        store
            .get_instance_secret(InstanceSecret::InstallationDek)
            .await
            .unwrap(),
        store
            .get_instance_secret(InstanceSecret::OpaqueServerSetup)
            .await
            .unwrap(),
    );
    assert!(
        server_setup::router(store, store, keys(&[2]).as_ref(), FIELD)
            .await
            .is_err()
    );
    let after = (
        store
            .get_instance_secret(InstanceSecret::InstallationDek)
            .await
            .unwrap(),
        store
            .get_instance_secret(InstanceSecret::OpaqueServerSetup)
            .await
            .unwrap(),
    );
    assert_eq!(after, before, "neither key nor setup is replaced");
    // The independently preserved version is back with the host.
    assert!(
        signs_in(
            store,
            keys(&[1, 2]).as_ref(),
            &stored,
            b"carol",
            b"tr0ub4dor"
        )
        .await
    );
}

/// A backup taken before a rotation, restored into an empty installation with
/// the retained old version, opens the same setup: the password registered
/// before signs in, and the restored key is rewrapped forward on the way.
async fn a_pre_rotation_backup_restores(
    source: &dyn StorageBackend,
    restored: &dyn StorageBackend,
) {
    let stored = register(source, keys(&[1]).as_ref(), b"dave", b"hunter22").await;
    let mut backup = Vec::new();
    for kind in [
        InstanceSecret::InstallationDek,
        InstanceSecret::OpaqueServerSetup,
    ] {
        backup.push((
            kind,
            source.get_instance_secret(kind).await.unwrap().unwrap(),
        ));
    }
    installation_dek::rewrap(source, keys(&[1, 2]).as_ref(), FIELD)
        .await
        .unwrap();

    // The database is lost; the backup is restored as stored.
    for (kind, value) in &backup {
        assert!(
            restored
                .insert_instance_secret(*kind, value, AuditEntry::system("test", "restore").into())
                .await
                .unwrap()
        );
    }
    assert_eq!(stored_version(restored).await, 1);
    assert!(
        signs_in(
            restored,
            keys(&[1, 2]).as_ref(),
            &stored,
            b"dave",
            b"hunter22"
        )
        .await
    );
    assert_eq!(
        stored_version(restored).await,
        2,
        "rewrapped forward on open"
    );
}

/// A stored key of the wrong form is refused, not replaced.
async fn a_malformed_row_is_refused(store: &dyn StorageBackend) {
    store
        .insert_instance_secret(
            InstanceSecret::InstallationDek,
            b"short",
            AuditEntry::system("test", "malformed").into(),
        )
        .await
        .unwrap();
    assert!(
        installation_dek::open(store, keys(&[1]).as_ref(), FIELD)
            .await
            .is_err()
    );
    assert_eq!(
        store
            .get_instance_secret(InstanceSecret::InstallationDek)
            .await
            .unwrap()
            .as_deref(),
        Some(b"short".as_slice())
    );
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
    a_rotation_keeps_passwords_signing_in,
    a_rewrap_moves_only_forward,
    concurrent_rewraps_commit_once,
    concurrent_first_starts_agree,
    a_missing_version_is_an_error_never_a_new_key,
    a_malformed_row_is_refused,
);
