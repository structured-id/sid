// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use crate::opaque::PallasOpaque;
use crate::sealed_secret::{self, SealedSecretError};
use crate::test_support::key_manager;
use sid_core::models::AuditEntry;
use sid_storage::sqlite::SqliteBackend;

async fn storage() -> SqliteBackend {
    SqliteBackend::new_in_memory()
        .await
        .expect("in-memory SQLite")
}

/// These tests keep the installation DEK under the field keys.
const FIELD: InstallationDekWrapping = InstallationDekWrapping::FieldKeys;

/// A restart loads the setup stored by the first start, byte for byte, so
/// password records registered before it still verify.
#[tokio::test]
async fn restart_loads_the_stored_setup() {
    let (storage, keys, pallas) = (storage().await, key_manager(), PallasOpaque::new());
    let first = load_or_create(&storage, &storage, keys.as_ref(), FIELD, &pallas)
        .await
        .unwrap();
    let again = load_or_create(&storage, &storage, keys.as_ref(), FIELD, &pallas)
        .await
        .unwrap();
    assert_eq!(first.0, again.0);
}

/// Replicas starting at the same time end up with one setup.
#[tokio::test]
async fn concurrent_starts_agree_on_one_setup() {
    let (storage, keys, pallas) = (storage().await, key_manager(), PallasOpaque::new());
    let (a, b) = tokio::join!(
        load_or_create(&storage, &storage, keys.as_ref(), FIELD, &pallas),
        load_or_create(&storage, &storage, keys.as_ref(), FIELD, &pallas),
    );
    assert_eq!(a.unwrap().0, b.unwrap().0);
}

/// The database holds the setup only under the installation key, which the
/// key manager seals: a dump alone yields neither.
#[tokio::test]
async fn setup_is_stored_under_the_installation_key() {
    let (storage, keys, pallas) = (storage().await, key_manager(), PallasOpaque::new());
    let setup = load_or_create(&storage, &storage, keys.as_ref(), FIELD, &pallas)
        .await
        .unwrap();
    let stored = storage
        .get_instance_secret(InstanceSecret::OpaqueServerSetup)
        .await
        .unwrap()
        .unwrap();
    assert!(crate::installation_dek::is_dek_sealed(&stored));
    assert!(!stored.windows(setup.0.len()).any(|w| w == setup.0));
    let dek = storage
        .get_instance_secret(InstanceSecret::InstallationDek)
        .await
        .unwrap()
        .unwrap();
    assert!(sealed_secret::is_sealed(&dek));
}

/// A value sealed under the installation key for another record is refused
/// rather than used as the setup, and nothing replaces it.
#[tokio::test]
async fn value_sealed_for_another_record_is_refused() {
    let (storage, keys, pallas) = (storage().await, key_manager(), PallasOpaque::new());
    let dek = crate::installation_dek::open(&storage, keys.as_ref(), FIELD)
        .await
        .unwrap();
    let foreign = crate::installation_dek::seal(&dek, "totp:someone", &[7u8; 64]).unwrap();
    storage
        .insert_instance_secret(
            InstanceSecret::OpaqueServerSetup,
            &foreign,
            AuditEntry::system("test", "setup").into(),
        )
        .await
        .unwrap();

    let err = load_or_create(&storage, &storage, keys.as_ref(), FIELD, &pallas)
        .await
        .unwrap_err();

    assert!(matches!(
        err,
        ServerSetupError::Key(crate::installation_dek::InstallationDekError::Sealed(
            SealedSecretError::ContextMismatch
        ))
    ));
    assert_eq!(
        storage
            .get_instance_secret(InstanceSecret::OpaqueServerSetup)
            .await
            .unwrap(),
        Some(foreign)
    );
}

/// A password registered before the key manager is rotated signs in after
/// it, with the old version still held and once only the new one is: the
/// rotation re-encrypts the installation key, never the setup.
#[tokio::test]
async fn a_password_signs_in_across_a_key_rotation() {
    use crate::test_support::key_manager_with;
    let storage = storage().await;
    let before = router(
        &storage,
        &storage,
        key_manager_with([3; 32], &[1]).as_ref(),
        FIELD,
    )
    .await
    .unwrap();
    let stored = register(&before, b"credential-1", b"correct horse");
    let setup_before = storage
        .get_instance_secret(InstanceSecret::OpaqueServerSetup)
        .await
        .unwrap();

    let rotated = router(
        &storage,
        &storage,
        key_manager_with([3; 32], &[1, 2]).as_ref(),
        FIELD,
    )
    .await
    .unwrap();
    sign_in(&rotated, &stored, b"credential-1", b"correct horse");
    let only_new = router(
        &storage,
        &storage,
        key_manager_with([3; 32], &[2]).as_ref(),
        FIELD,
    )
    .await
    .unwrap();
    sign_in(&only_new, &stored, b"credential-1", b"correct horse");

    assert_eq!(
        storage
            .get_instance_secret(InstanceSecret::OpaqueServerSetup)
            .await
            .unwrap(),
        setup_before
    );
}

/// `password` registered for `identifier` through `router`.
fn register(
    router: &OpaqueRouter,
    identifier: &[u8],
    password: &[u8],
) -> sid_plugin::crypto::StoredCredential {
    use rand::rand_core::UnwrapErr;
    use rand::rngs::SysRng;
    use sid_opaque_ke::{
        ClientRegistration, ClientRegistrationFinishParameters, RegistrationResponse,
    };
    use sid_pake_core::pallas_opaque::PallasCipherSuite;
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

/// A sign-in with `password` against `stored` through `router`, which must
/// succeed.
fn sign_in(
    router: &OpaqueRouter,
    stored: &sid_plugin::crypto::StoredCredential,
    identifier: &[u8],
    password: &[u8],
) {
    use rand::rand_core::UnwrapErr;
    use rand::rngs::SysRng;
    use sid_opaque_ke::{ClientLogin, ClientLoginFinishParameters, CredentialResponse};
    use sid_pake_core::pallas_opaque::PallasCipherSuite;
    let mut rng = UnwrapErr(SysRng);
    let client = ClientLogin::<PallasCipherSuite>::start(&mut rng, password).unwrap();
    let (response, state) = router
        .login_start(stored, &client.message.serialize(), identifier, &[])
        .unwrap();
    let finish = client
        .state
        .finish(
            &mut rng,
            password,
            CredentialResponse::deserialize(&response).unwrap(),
            ClientLoginFinishParameters::default(),
        )
        .unwrap();
    router
        .login_finish(&state, &finish.message.serialize(), &[])
        .unwrap();
}

/// The deployment's router registers and verifies on Pallas under the one
/// stored setup; a password registered through one replica's router signs
/// in through another's over the same store.
#[tokio::test]
async fn replicas_share_the_router_setup() {
    use rand::rand_core::UnwrapErr;
    use rand::rngs::SysRng;
    use sid_opaque_ke::{
        ClientLogin, ClientLoginFinishParameters, ClientRegistration,
        ClientRegistrationFinishParameters, CredentialResponse, RegistrationResponse,
    };
    use sid_pake_core::pallas_opaque::PallasCipherSuite;
    use sid_plugin::crypto::CurveId;

    let (storage, keys) = (storage().await, key_manager());
    let first = router(&storage, &storage, keys.as_ref(), FIELD)
        .await
        .unwrap();
    let second = router(&storage, &storage, keys.as_ref(), FIELD)
        .await
        .unwrap();
    assert_eq!(first.primary_curve(), CurveId::Pallas);
    // Only the suite whose setup the store keeps.
    assert_eq!(second.supported_curves(), vec![CurveId::Pallas]);

    let (identifier, password) = (b"credential-1", b"correct horse");
    let mut rng = UnwrapErr(SysRng);
    let client = ClientRegistration::<PallasCipherSuite>::start(&mut rng, password).unwrap();
    let (response, _) = first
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
    let stored = first
        .registration_finish(&upload.message.serialize())
        .unwrap();
    assert_eq!(stored.curve, CurveId::Pallas);

    let client = ClientLogin::<PallasCipherSuite>::start(&mut rng, password).unwrap();
    let (response, state) = second
        .login_start(&stored, &client.message.serialize(), identifier, &[])
        .unwrap();
    let finish = client
        .state
        .finish(
            &mut rng,
            password,
            CredentialResponse::deserialize(&response).unwrap(),
            ClientLoginFinishParameters::default(),
        )
        .unwrap();
    second
        .login_finish(&state, &finish.message.serialize(), &[])
        .unwrap();
}

/// `storage` with a password stored for a new Profile, as a store whose
/// passwords outlived their setup holds one.
async fn with_a_password(storage: &SqliteBackend) {
    use sid_core::models::{Credential, CredentialType, Profile};
    use sid_plugin::storage::StorageBackend;
    let profile = Profile::new(Some("alice"));
    let ctx = || AuditEntry::system("test", "password").into();
    storage.create_profile(&profile, ctx()).await.unwrap();
    let password = Credential::new(profile.id, CredentialType::Opaque, vec![1; 32], None);
    CredentialStore::create_credential(storage, &password, ctx())
        .await
        .unwrap();
}

/// A store that holds passwords but no setup lost the setup they need: no
/// setup and no installation key is made in its place, and every start
/// refuses until it is restored. Bug prevented: a missing setup was always
/// read as a first start, so a new setup was stored and new passwords were
/// registered under it while the old ones could never sign in again.
#[tokio::test]
async fn a_lost_setup_is_never_replaced() {
    let (storage, keys, pallas) = (storage().await, key_manager(), PallasOpaque::new());
    with_a_password(&storage).await;
    for _ in 0..2 {
        let err = load_or_create(&storage, &storage, keys.as_ref(), FIELD, &pallas)
            .await
            .unwrap_err();
        assert!(matches!(err, ServerSetupError::Lost), "{err:?}");
    }
    for secret in [
        InstanceSecret::OpaqueServerSetup,
        InstanceSecret::InstallationDek,
    ] {
        assert_eq!(storage.get_instance_secret(secret).await.unwrap(), None);
    }
}

/// A store whose first read of the setup answers as it stood before another
/// replica stored it: a start that read "no setup" just before a replica's
/// first start stored one and a password was registered under it.
struct ReadBeforeAnotherStart<'a> {
    inner: &'a SqliteBackend,
    stale: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl InstanceSecretStore for ReadBeforeAnotherStart<'_> {
    async fn get_instance_secret(
        &self,
        secret: InstanceSecret,
    ) -> sid_core::Result<Option<Vec<u8>>> {
        if secret == InstanceSecret::OpaqueServerSetup
            && self.stale.swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Ok(None);
        }
        self.inner.get_instance_secret(secret).await
    }
    async fn insert_instance_secret(
        &self,
        secret: InstanceSecret,
        sealed: &[u8],
        ctx: sid_core::models::MutationContext,
    ) -> sid_core::Result<bool> {
        self.inner.insert_instance_secret(secret, sealed, ctx).await
    }
    async fn replace_instance_secret(
        &self,
        secret: InstanceSecret,
        expected: &[u8],
        sealed: &[u8],
        ctx: sid_core::models::MutationContext,
    ) -> sid_core::Result<bool> {
        self.inner
            .replace_instance_secret(secret, expected, sealed, ctx)
            .await
    }
}

/// A start racing another replica's first start loads that replica's setup:
/// passwords registered under it mean it exists, even when this start read
/// the setup just before it was stored. Bug prevented: the race was read as
/// a lost setup and the replica refused to start.
#[tokio::test]
async fn a_start_racing_a_first_start_loads_its_setup() {
    let (storage, keys, pallas) = (storage().await, key_manager(), PallasOpaque::new());
    let first = load_or_create(&storage, &storage, keys.as_ref(), FIELD, &pallas)
        .await
        .unwrap();
    with_a_password(&storage).await;
    let racing = ReadBeforeAnotherStart {
        inner: &storage,
        stale: std::sync::atomic::AtomicBool::new(true),
    };
    let loaded = load_or_create(&racing, &storage, keys.as_ref(), FIELD, &pallas)
        .await
        .unwrap();
    assert_eq!(loaded.0, first.0);
}

/// A first start interrupted after it stored the installation key, before
/// the setup, is completed by the next start under that same key.
#[tokio::test]
async fn an_interrupted_first_start_completes_under_its_key() {
    let (storage, keys, pallas) = (storage().await, key_manager(), PallasOpaque::new());
    crate::installation_dek::open(&storage, keys.as_ref(), FIELD)
        .await
        .unwrap();
    let key = storage
        .get_instance_secret(InstanceSecret::InstallationDek)
        .await
        .unwrap();
    load_or_create(&storage, &storage, keys.as_ref(), FIELD, &pallas)
        .await
        .unwrap();
    assert_eq!(
        storage
            .get_instance_secret(InstanceSecret::InstallationDek)
            .await
            .unwrap(),
        key,
        "the key stored before the interruption is kept"
    );
}

/// A setup restored without the installation key it is sealed under is
/// refused, and no key is made in its place: a new one could never open it.
/// Once that one key is restored too, the passwords sign in again. Bug
/// prevented: a stored setup whose key row was missing got a new random key
/// written before the unseal failed, so restoring the right key later
/// collided with the substitute.
#[tokio::test]
async fn a_setup_without_its_key_is_refused_until_the_key_returns() {
    let keys = key_manager();
    let original = storage().await;
    let before = router(&original, &original, keys.as_ref(), FIELD)
        .await
        .unwrap();
    let stored = register(&before, b"credential-1", b"correct horse");

    let restored = storage().await;
    with_a_password(&restored).await;
    let setup = original
        .get_instance_secret(InstanceSecret::OpaqueServerSetup)
        .await
        .unwrap()
        .unwrap();
    restored
        .insert_instance_secret(
            InstanceSecret::OpaqueServerSetup,
            &setup,
            AuditEntry::system("test", "restore").into(),
        )
        .await
        .unwrap();
    let err = router(&restored, &restored, keys.as_ref(), FIELD)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            ServerSetupError::Key(crate::installation_dek::InstallationDekError::Missing)
        ),
        "{err:?}"
    );
    assert_eq!(
        restored
            .get_instance_secret(InstanceSecret::InstallationDek)
            .await
            .unwrap(),
        None,
        "no substitute key is written"
    );

    let dek = original
        .get_instance_secret(InstanceSecret::InstallationDek)
        .await
        .unwrap()
        .unwrap();
    restored
        .insert_instance_secret(
            InstanceSecret::InstallationDek,
            &dek,
            AuditEntry::system("test", "restore").into(),
        )
        .await
        .unwrap();
    let again = router(&restored, &restored, keys.as_ref(), FIELD)
        .await
        .unwrap();
    sign_in(&again, &stored, b"credential-1", b"correct horse");
}

/// Once the lost setup (with its installation key) is restored, the
/// passwords registered under it sign in again.
#[tokio::test]
async fn a_restored_setup_signs_its_passwords_in_again() {
    let keys = key_manager();
    let original = storage().await;
    let before = router(&original, &original, keys.as_ref(), FIELD)
        .await
        .unwrap();
    let stored = register(&before, b"credential-1", b"correct horse");

    let lost = storage().await;
    with_a_password(&lost).await;
    assert!(matches!(
        router(&lost, &lost, keys.as_ref(), FIELD).await,
        Err(ServerSetupError::Lost)
    ));
    for secret in [
        InstanceSecret::InstallationDek,
        InstanceSecret::OpaqueServerSetup,
    ] {
        let sealed = original.get_instance_secret(secret).await.unwrap().unwrap();
        lost.insert_instance_secret(
            secret,
            &sealed,
            AuditEntry::system("test", "restore").into(),
        )
        .await
        .unwrap();
    }
    let restored = router(&lost, &lost, keys.as_ref(), FIELD).await.unwrap();
    assert_eq!(restored.primary_setup_id(), stored.setup);
    sign_in(&restored, &stored, b"credential-1", b"correct horse");
}

/// A replica holding a different master secret cannot open the setup and
/// fails to start instead of serving logins that could never succeed.
#[tokio::test]
async fn different_master_secret_fails_to_start() {
    let (storage, pallas) = (storage().await, PallasOpaque::new());
    load_or_create(&storage, &storage, key_manager().as_ref(), FIELD, &pallas)
        .await
        .unwrap();
    let other: std::sync::Arc<dyn KeyManager> = std::sync::Arc::new(
        sid_keys::SoftwareKeyManager::new(
            secrecy::SecretBox::new(Box::new([9u8; 32])),
            vec![sid_keys::KeyVersionParams::new(1, vec![1u8; 16], "key-v1")],
            std::sync::Arc::new(sid_crypto::RustCryptoPrimitives::new()),
        )
        .unwrap(),
    );

    let err = load_or_create(&storage, &storage, other.as_ref(), FIELD, &pallas)
        .await
        .unwrap_err();

    assert!(matches!(err, ServerSetupError::Key(_)));
}
