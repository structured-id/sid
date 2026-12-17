use std::path::PathBuf;
use std::sync::Arc;

use sid_authn::jwt::AccessTokenTtl;
use sid_plugin::storage::StorageBackend;
use sid_storage::sqlite::SqliteBackend;
use url::Url;

use super::*;
use crate::lifecycle::{Engine, EngineParts};
use crate::{Installation, InstallationSettings, Maintenance};

/// A directory of its own for a master key file, removed at the end.
struct KeyDir(PathBuf);

impl KeyDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("sid-snapshot-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn master(&self) -> PathBuf {
        self.0.join("master.key")
    }
}

impl Drop for KeyDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn settings(master: PathBuf) -> InstallationSettings {
    InstallationSettings {
        master_key: master,
        crypto: Arc::new(sid_crypto::RustCryptoPrimitives::new()),
        cache: Arc::new(sid_plugin::cache::InMemoryCacheBackend::new()),
        access_token_ttl: AccessTokenTtl::default(),
        management: None,
        sod_warnings: Vec::new(),
        issuer_selection: crate::IssuerSelection::ProvisionAtRoot {
            issuer: Url::parse("https://id.sid.example.com").unwrap(),
        },
    }
}

/// The engine of `storage` started and drained, as a host stops it.
async fn drained(storage: &Arc<SqliteBackend>) -> Drained {
    let storage: Arc<dyn StorageBackend> = storage.clone();
    Engine::new(EngineParts {
        storage,
        worker: format!("test-{}", uuid::Uuid::now_v7()),
        handlers: vec![],
        runner: Default::default(),
        maintenance: Maintenance::default(),
    })
    .unwrap()
    .start()
    .drain()
    .await
    .unwrap()
}

/// An SQLite installation's stores: the backend, its audit log and the
/// history evaluator's key store in the same database.
struct Stores {
    backend: Arc<SqliteBackend>,
    audit: sid_storage::sqlite::SqliteAuditLog,
    keys: sid_storage::sqlite::SqliteHistoryKeyStore,
}

impl Stores {
    async fn new() -> Self {
        let backend = Arc::new(SqliteBackend::new_in_memory().await.unwrap());
        Self {
            audit: sid_storage::sqlite::SqliteAuditLog::new(backend.pool().clone()),
            keys: backend.history_keys(),
            backend,
        }
    }

    fn store(&self) -> Store<'_> {
        Store {
            storage: self.backend.as_ref(),
            audit: &self.audit,
            history_keys: &self.keys,
        }
    }
}

// A drained installation exported and imported into an uninitialized store
// opens there as the same installation: its organization, its issuer with
// the same handle and URL and its signing key, which opens under the same
// master key file, and its audit chains. A master key other than the
// source's opens nothing.
#[tokio::test]
async fn a_restored_installation_opens_as_the_same_authority() {
    let crypto = sid_crypto::RustCryptoPrimitives::new();
    let keys = KeyDir::new();
    let source = Stores::new().await;
    let opened = Installation::open(source.backend.clone(), settings(keys.master()))
        .await
        .unwrap();
    let proof = drained(&source.backend).await;
    let key = ArchiveKey::from_bytes(&[3; 32]).unwrap();
    let sealed = export(&proof, source.store(), &key, &crypto).await.unwrap();
    assert_eq!(
        manifest(&sealed).unwrap().installation_org,
        Some(opened.organization.id)
    );

    let target = Stores::new().await;
    import(target.store(), &sealed, &key, &crypto)
        .await
        .unwrap();
    assert!(verify(source.store(), target.store()).await.unwrap().passed);
    let restored = Installation::open(target.backend.clone(), settings(keys.master()))
        .await
        .unwrap();
    assert_eq!(restored.organization, opened.organization);
    assert_eq!(restored.issuer, opened.issuer);

    // A store restored without its master key file does not open: the
    // issuer's key does not open under another one, and no replacement is made.
    let other = KeyDir::new();
    let copy = Stores::new().await;
    import(copy.store(), &sealed, &key, &crypto).await.unwrap();
    assert!(
        Installation::open(copy.backend.clone(), settings(other.master()))
            .await
            .is_err()
    );
}

/// An installation over the Cluster KEK mounted in `dir`.
async fn open_over_kek(
    storage: &Arc<SqliteBackend>,
    master: PathBuf,
    dir: PathBuf,
) -> Result<Installation, crate::InstallationError> {
    let keys = sid_authn::field_keys::KekKeyManager::open(
        Arc::new(sid_org_crypto::file_kek_source::FileKekSource::new(dir)),
        Arc::new(sid_crypto::RustCryptoPrimitives::new()),
    )
    .await
    .unwrap();
    Installation::open_with_dek_keys(storage.clone(), settings(master), Arc::new(keys)).await
}

// Regression: with its DEK under a separate Cluster KEK rotated to a version
// the field keys never had, the installation could not be exported or
// restored: the snapshot demanded field key derivation parameters for the
// KEK's version. It is exported, imported and opens again under the same
// independently held KEK versions.
#[tokio::test]
async fn an_installation_over_a_rotated_cluster_kek_is_backed_up_and_restored() {
    let crypto = sid_crypto::RustCryptoPrimitives::new();
    let keys = KeyDir::new();
    let kek = keys.0.join("kek");
    std::fs::create_dir_all(&kek).unwrap();
    std::fs::write(kek.join("kek.1"), [7u8; 32]).unwrap();
    std::fs::write(kek.join("kek_version"), "1").unwrap();
    let source = Stores::new().await;
    open_over_kek(&source.backend, keys.master(), kek.clone())
        .await
        .unwrap();
    std::fs::write(kek.join("kek.2"), [8u8; 32]).unwrap();
    std::fs::write(kek.join("kek_version"), "2").unwrap();
    let opened = open_over_kek(&source.backend, keys.master(), kek.clone())
        .await
        .unwrap();
    let stored = register(&opened.opaque_router, b"credential-1", b"correct horse");

    let proof = drained(&source.backend).await;
    let key = ArchiveKey::from_bytes(&[3; 32]).unwrap();
    let sealed = export(&proof, source.store(), &key, &crypto).await.unwrap();
    let target = Stores::new().await;
    import(target.store(), &sealed, &key, &crypto)
        .await
        .unwrap();
    let restored = open_over_kek(&target.backend, keys.master(), kek.clone())
        .await
        .unwrap();
    assert_eq!(restored.issuer, opened.issuer);
    assert!(signs_in(
        &restored.opaque_router,
        &stored,
        b"credential-1",
        b"correct horse"
    ));

    // The same version number with other bytes is not the lost key: the
    // restored installation does not open, and no new key replaces it.
    let other = keys.0.join("other-kek");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("kek.2"), [9u8; 32]).unwrap();
    std::fs::write(other.join("kek_version"), "2").unwrap();
    let copy = Stores::new().await;
    import(copy.store(), &sealed, &key, &crypto).await.unwrap();
    assert!(
        open_over_kek(&copy.backend, keys.master(), other)
            .await
            .is_err()
    );
}

/// `password` registered for `identifier` through `router`.
fn register(
    router: &sid_authn::opaque::OpaqueRouter,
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

/// Whether `password` signs in against `stored` through `router`.
fn signs_in(
    router: &sid_authn::opaque::OpaqueRouter,
    stored: &sid_plugin::crypto::StoredCredential,
    identifier: &[u8],
    password: &[u8],
) -> bool {
    use rand::rand_core::UnwrapErr;
    use rand::rngs::SysRng;
    use sid_opaque_ke::{ClientLogin, ClientLoginFinishParameters, CredentialResponse};
    use sid_pake_core::pallas_opaque::PallasCipherSuite;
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

// An opened installation is not an import destination, and an archive does
// not open under another key; nothing is written to the target.
#[tokio::test]
async fn an_initialized_installation_takes_no_archive() {
    let crypto = sid_crypto::RustCryptoPrimitives::new();
    let keys = KeyDir::new();
    let source = Stores::new().await;
    Installation::open(source.backend.clone(), settings(keys.master()))
        .await
        .unwrap();
    let key = ArchiveKey::from_bytes(&[3; 32]).unwrap();
    let sealed = export(
        &drained(&source.backend).await,
        source.store(),
        &key,
        &crypto,
    )
    .await
    .unwrap();

    let other_keys = KeyDir::new();
    let initialized = Stores::new().await;
    let own = Installation::open(initialized.backend.clone(), settings(other_keys.master()))
        .await
        .unwrap();
    assert!(matches!(
        import(initialized.store(), &sealed, &key, &crypto).await,
        Err(SnapshotError::Target(_))
    ));
    assert_eq!(
        initialized.backend.instance_organization().await.unwrap(),
        Some(own.organization)
    );

    let blank = Stores::new().await;
    let wrong = ArchiveKey::from_bytes(&[4; 32]).unwrap();
    assert!(matches!(
        import(blank.store(), &sealed, &wrong, &crypto).await,
        Err(SnapshotError::Archive(_))
    ));
    assert!(
        blank
            .backend
            .instance_organization()
            .await
            .unwrap()
            .is_none()
    );
}
