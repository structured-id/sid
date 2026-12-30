use std::sync::Arc;

use sid_core::models::{BootstrapPolicy, InstanceSecret, Profile, Role, RoleAssignment};
use sid_plugin::{InstanceSecretStore, StorageBackend};

use super::*;

async fn sqlite() -> Arc<sid_storage::sqlite::SqliteBackend> {
    Arc::new(
        sid_storage::sqlite::SqliteBackend::new_in_memory()
            .await
            .unwrap(),
    )
}

/// A master key path of its own, removed with the directory at the end.
struct MasterKey(PathBuf);

impl MasterKey {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("sid-installation-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> PathBuf {
        self.0.join("master.key")
    }
}

impl Drop for MasterKey {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn settings(master: &MasterKey, management: Option<Management>) -> InstallationSettings {
    InstallationSettings {
        master_key: master.path(),
        crypto: Arc::new(sid_crypto::RustCryptoPrimitives::new()),
        cache: Arc::new(sid_plugin::cache::InMemoryCacheBackend::new()),
        access_token_ttl: AccessTokenTtl::default(),
        management,
        sod_warnings: Vec::new(),
        issuer_selection: IssuerSelection::ProvisionAtRoot {
            issuer: Url::parse("https://id.sid.example.com").unwrap(),
        },
    }
}

/// An installation opened as registered finds only what its preparation
/// stored: on an empty store nothing is created and the open refuses, a
/// stored issuer with another handle refuses, and the registered one opens
/// as itself.
#[tokio::test]
async fn a_registered_open_creates_nothing() {
    let master = MasterKey::new();
    let storage = sqlite().await;
    let handle = sid_core::models::oidc_issuer::IssuerHandle::generate();
    let registered = InstallationSettings {
        issuer_selection: IssuerSelection::Registered(handle.clone()),
        ..settings(&master, None)
    };
    let refused = Installation::open(storage.clone(), registered).await;
    assert!(
        matches!(refused, Err(InstallationError::NotPrepared("organization"))),
        "{:?}",
        refused.err()
    );
    assert!(storage.instance_organization().await.unwrap().is_none());

    // Provisioned: its issuer carries a handle of its own.
    let opened = Installation::open(storage.clone(), settings(&master, None))
        .await
        .unwrap();
    let other = InstallationSettings {
        issuer_selection: IssuerSelection::Registered(handle),
        ..settings(&master, None)
    };
    assert!(matches!(
        Installation::open(storage.clone(), other).await,
        Err(InstallationError::IssuerMismatch { .. })
    ));
    let same = InstallationSettings {
        issuer_selection: IssuerSelection::Registered(opened.issuer.handle.clone()),
        ..settings(&master, None)
    };
    let reopened = Installation::open(storage.clone(), same).await.unwrap();
    assert_eq!(reopened.issuer.id, opened.issuer.id);
    assert_eq!(reopened.organization.id, opened.organization.id);
}

/// A registered open checks the binding before it changes anything: a store
/// whose issuer is not the registered one keeps its management as it was.
/// Bug prevented: an installation opened on the wrong store recorded central
/// management (and claimed unowned applications) before it was refused.
#[tokio::test]
async fn a_registered_open_on_the_wrong_store_changes_nothing() {
    let master = MasterKey::new();
    let storage = sqlite().await;
    Installation::open(storage.clone(), settings(&master, None))
        .await
        .unwrap();
    let before = storage.bootstrap_policy().await.unwrap();
    let wrong = InstallationSettings {
        issuer_selection: IssuerSelection::Registered(
            sid_core::models::oidc_issuer::IssuerHandle::generate(),
        ),
        ..settings(&master, Some(Management::Central))
    };
    assert!(matches!(
        Installation::open(storage.clone(), wrong).await,
        Err(InstallationError::IssuerMismatch { .. })
    ));
    assert_eq!(
        storage.bootstrap_policy().await.unwrap(),
        before,
        "the refused open recorded central management"
    );
}

/// Whether a claim is stored.
async fn claim(storage: &dyn StorageBackend) -> Option<()> {
    storage
        .get_instance_secret(InstanceSecret::AdminClaim)
        .await
        .unwrap()
        .map(|_| ())
}

/// Store `root`, an installation administrator as role administration makes
/// one.
async fn store_administrator(storage: &dyn StorageBackend) {
    let root = Profile::new(Some("root"));
    storage
        .create_profile(&root, AuditEntry::system("test", "profile").into())
        .await
        .unwrap();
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
                sid_core::models::RoleAssignmentPrincipal::Profile(root.id),
                Role::installation_administrator().id,
            )
            .on_installation(),
            AuditEntry::system("test", "assignment").into(),
        )
        .await
        .unwrap();
}

/// The first open creates the organization and its base issuer at the
/// configured root origin, not `/i/<handle>`; the host it is served at is no
/// proof of a domain, so the organization has none. A later open, as a
/// restart or another replica does, finds the same organization, issuer,
/// resources and keys.
#[tokio::test]
async fn an_installation_reopens_as_it_was_created() {
    let (storage, master) = (sqlite().await, MasterKey::new());
    let first = Installation::open(storage.clone(), settings(&master, None))
        .await
        .unwrap();
    assert_eq!(first.organization.canonical_domain, None);
    assert_eq!(first.issuer.recipient_org, first.organization.id);
    assert_eq!(first.issuer.canonical_url, "https://id.sid.example.com");

    let again = Installation::open(storage, settings(&master, None))
        .await
        .unwrap();
    assert_eq!(again.organization.id, first.organization.id);
    assert_eq!(again.issuer.id, first.issuer.id);
    assert_eq!(again.authorization_api.id, first.authorization_api.id);
    assert_eq!(again.enrollment_api.id, first.enrollment_api.id);
    // The issuer's signing-key API, registered once at its indicator.
    assert_eq!(again.signing_key_api.id, first.signing_key_api.id);
    assert_eq!(
        first.signing_key_api.indicator.as_str(),
        "https://id.sid.example.com/signing-keys"
    );
    assert_eq!(again.captcha_pow_key, first.captcha_pow_key);
}

/// A store opened under another master key does not open: its sealed issuer
/// key would not open, so nothing would be signed with a key its published
/// set lacks.
#[tokio::test]
async fn another_master_key_does_not_open_the_installation() {
    let storage = sqlite().await;
    let (master, other) = (MasterKey::new(), MasterKey::new());
    Installation::open(storage.clone(), settings(&master, None))
        .await
        .unwrap();
    assert!(
        Installation::open(storage, settings(&other, None))
            .await
            .is_err()
    );
}

/// The bug: an installation whose master file was lost opened with a fresh
/// master written in its place, after it had already changed the store. The
/// open now refuses with the master to restore, writes no file and changes
/// nothing; putting the original master back opens the same installation.
#[tokio::test]
async fn a_lost_master_changes_nothing_and_its_restore_reopens() {
    let storage = sqlite().await;
    let master = MasterKey::new();
    let first = Installation::open(storage.clone(), settings(&master, None))
        .await
        .unwrap();
    let backup = std::fs::read(master.path()).unwrap();
    std::fs::remove_file(master.path()).unwrap();

    let projects = storage.count_projects().await.unwrap();
    let versions = storage.list_key_versions().await.unwrap().len();
    let refused = Installation::open(storage.clone(), settings(&master, None))
        .await
        .err()
        .expect("a lost master does not open");
    assert!(
        matches!(
            refused,
            InstallationError::FieldKeys(
                sid_authn::field_keys::FieldKeyError::MasterMissing { .. }
            )
        ),
        "{refused:?}"
    );
    assert!(!master.path().exists(), "no substitute master was written");
    assert_eq!(storage.count_projects().await.unwrap(), projects);
    assert_eq!(storage.list_key_versions().await.unwrap().len(), versions);

    std::fs::write(master.path(), &backup).unwrap();
    let restored = Installation::open(storage, settings(&master, None))
        .await
        .unwrap();
    assert_eq!(restored.issuer.id, first.issuer.id);
    assert_eq!(restored.captcha_pow_key, first.captcha_pow_key);
}

/// On a store with key versions but no installation yet, a missing master
/// refuses the open before any of the installation's state is made: no
/// instance secret, no second key version, no master file.
#[tokio::test]
async fn a_lost_master_makes_no_installation_state() {
    let storage = sqlite().await;
    storage
        .insert_key_version(
            &sid_keys::KeyVersionParams::new(1, vec![7; 32], "key-v1"),
            AuditEntry::system("test", "key_version:1").into(),
        )
        .await
        .unwrap();
    let master = MasterKey::new();
    assert!(
        Installation::open(storage.clone(), settings(&master, None))
            .await
            .is_err()
    );
    for secret in [
        InstanceSecret::CaptchaKey,
        InstanceSecret::OpaqueServerSetup,
    ] {
        assert!(
            storage.get_instance_secret(secret).await.unwrap().is_none(),
            "{secret:?} was made"
        );
    }
    assert_eq!(storage.list_key_versions().await.unwrap().len(), 1);
    assert!(!master.path().exists());
}

/// The history evaluator's custody opens before its write cutoff moves: a
/// lost master refuses the evaluator and leaves the cutoff where it was.
#[tokio::test]
async fn a_lost_history_master_raises_no_cutoff() {
    use sid_plugin::history_keys::HistoryKeyStore;
    let store: Arc<dyn HistoryKeyStore> = Arc::new(sqlite().await.history_keys());
    let master = MasterKey::new();
    let crypto: Arc<dyn sid_crypto::CryptoPrimitives> =
        Arc::new(sid_crypto::RustCryptoPrimitives::new());
    sid_authn::password_operation::PasswordHistoryAuthority::in_process(
        store.clone(),
        &master.path(),
        crypto.clone(),
        None,
    )
    .await
    .unwrap();
    std::fs::remove_file(master.path()).unwrap();

    let refused = sid_authn::password_operation::PasswordHistoryAuthority::in_process(
        store.clone(),
        &master.path(),
        crypto,
        Some(jiff::Timestamp::now()),
    )
    .await
    .err()
    .expect("a lost master does not open");
    assert!(
        matches!(
            refused,
            sid_authn::password_operation::HistoryAuthorityError::Keys(
                sid_authn::field_keys::FieldKeyError::MasterMissing { .. }
            )
        ),
        "{refused:?}"
    );
    assert_eq!(store.write_cutoff().await.unwrap(), None);
    assert!(!master.path().exists());
}

/// A server installation wraps its DEK under the Cluster KEK, apart from the
/// field keys: after a rotation of that KEK (the new version delivered, then
/// named current) the reopened installation re-encrypts the same DEK, so its
/// OPAQUE setup is unchanged; the field key versions are untouched. Without
/// the version the DEK is stored under, the open fails, and no new DEK or
/// setup replaces the stored one.
#[tokio::test]
async fn the_cluster_kek_rotates_without_touching_the_opaque_setup() {
    let (storage, master) = (sqlite().await, MasterKey::new());
    let kek_dir = master.0.join("kek");
    std::fs::create_dir_all(&kek_dir).unwrap();
    std::fs::write(kek_dir.join("kek.1"), [7u8; 32]).unwrap();
    std::fs::write(kek_dir.join("kek_version"), "1").unwrap();
    async fn open(
        storage: &Arc<sid_storage::sqlite::SqliteBackend>,
        master: &MasterKey,
        dir: PathBuf,
    ) -> Result<Installation, InstallationError> {
        let keys = sid_authn::field_keys::KekKeyManager::open(
            Arc::new(sid_org_crypto::file_kek_source::FileKekSource::new(dir)),
            Arc::new(sid_crypto::RustCryptoPrimitives::new()),
        )
        .await
        .unwrap();
        Installation::open_with_dek_keys(storage.clone(), settings(master, None), Arc::new(keys))
            .await
    }
    let first = open(&storage, &master, kek_dir.clone()).await.unwrap();
    let setup = first.opaque_router.setup().0.clone();
    let stored = storage
        .get_instance_secret(InstanceSecret::OpaqueServerSetup)
        .await
        .unwrap();
    let field_versions = storage.list_key_versions().await.unwrap();

    std::fs::write(kek_dir.join("kek.2"), [8u8; 32]).unwrap();
    std::fs::write(kek_dir.join("kek_version"), "2").unwrap();
    let rotated = open(&storage, &master, kek_dir.clone()).await.unwrap();
    assert_eq!(rotated.opaque_router.setup().0, setup);
    assert_eq!(
        storage
            .get_instance_secret(InstanceSecret::OpaqueServerSetup)
            .await
            .unwrap(),
        stored
    );
    assert_eq!(storage.list_key_versions().await.unwrap(), field_versions);

    std::fs::remove_file(kek_dir.join("kek.2")).unwrap();
    std::fs::write(kek_dir.join("kek_version"), "1").unwrap();
    assert!(matches!(
        open(&storage, &master, kek_dir.clone()).await,
        Err(InstallationError::Opaque(_))
    ));
    assert_eq!(
        storage
            .get_instance_secret(InstanceSecret::OpaqueServerSetup)
            .await
            .unwrap(),
        stored
    );
}

/// An issuer without a host serves no installation and is refused.
#[tokio::test]
async fn an_issuer_without_a_host_is_refused() {
    let master = MasterKey::new();
    let mut hostless = settings(&master, None);
    hostless.issuer_selection = IssuerSelection::ProvisionAtRoot {
        issuer: Url::parse("unix:/run/sid").unwrap(),
    };
    assert!(matches!(
        Installation::open(sqlite().await, hostless).await,
        Err(InstallationError::IssuerHost(_))
    ));
}

/// An empty store opened to be set up as a site of an existing organization,
/// a new site or a recovered one, creates no organization, issuer or claim
/// and refuses with the key and address the manager needs; a store holding
/// the site's certificate without its organization is not provisioned as a
/// new one when opened to provision. Bug prevented: an installation that
/// becomes a new organization instead of the existing one's site.
#[tokio::test]
async fn a_pending_site_setup_provisions_nothing() {
    use crate::site_setup::SetupSite;
    for site in [
        SetupSite::New,
        SetupSite::Registered {
            site: sid_core::models::SiteId::generate(),
            admissions: None,
        },
    ] {
        pending_setup_provisions_nothing(site).await;
    }
}

async fn pending_setup_provisions_nothing(site: crate::site_setup::SetupSite) {
    let master = MasterKey::new();
    let storage = sqlite().await;
    let in_setup = || {
        let mut in_setup = settings(&master, None);
        in_setup.issuer_selection = IssuerSelection::ExistingOrganizationAtRoot {
            issuer: Url::parse("https://id.sid.example.com").unwrap(),
            setup: crate::site_setup::SiteSetup {
                participants: Arc::new(sid_fed::recipient::Recipient::new(
                    storage.clone(),
                    sid_fed::recipient::ClassicalVerdict,
                )),
                organization: sid_core::models::OrgId::from_uuid(uuid::Uuid::now_v7()).unwrap(),
                site: site.clone(),
                mounts: vec![
                    sid_fed::participant::Mount::parse("https://id.sid.example.com").unwrap(),
                ],
                certificate: None,
            },
        };
        in_setup
    };
    let Err(InstallationError::SiteSetup(crate::site_setup::SiteSetupError::Pending(request))) =
        Installation::open(storage.clone(), in_setup()).await
    else {
        panic!("pending");
    };
    assert_eq!(request.mounts.len(), 1);
    assert_eq!(request.mounts[0].as_str(), "https://id.sid.example.com");
    assert_eq!(storage.instance_organization().await.unwrap(), None);
    assert!(
        sid_plugin::IssuerStore::list_oidc_issuers(storage.as_ref())
            .await
            .unwrap()
            .is_empty()
    );
    // Restarted to provision before the certificate came: still in setup,
    // owning nothing, and setup resumes with the same key.
    assert!(matches!(
        Installation::open(storage.clone(), settings(&master, None)).await,
        Err(InstallationError::SiteSetupUnfinished)
    ));
    assert_eq!(storage.instance_organization().await.unwrap(), None);
    let Err(InstallationError::SiteSetup(crate::site_setup::SiteSetupError::Pending(again))) =
        Installation::open(storage.clone(), in_setup()).await
    else {
        panic!("pending");
    };
    assert_eq!(again, request);

    assert!(
        storage
            .set_site_enrollment(
                &sid_core::models::SiteEnrollment {
                    certificate: vec![1],
                    chain: vec![],
                },
                None,
                AuditEntry::system("test", "site_enrollment").into(),
            )
            .await
            .unwrap()
    );
    assert!(matches!(
        Installation::open(storage.clone(), settings(&master, None)).await,
        Err(InstallationError::SiteSetupUnfinished)
    ));
    assert_eq!(storage.instance_organization().await.unwrap(), None);
}

/// A recovery completed through the call an embedding application makes: the
/// pending request's key, once certified for the registered site, opens the
/// installation as that site's organization, with an issuer at its address
/// and the administrator claim open. Later opens, with the setup settings or
/// without them, find the same organization and issuer. Bug prevented: a
/// recovery that holds its certificate but opens as another organization, or
/// as a second one after the setup settings are removed.
#[tokio::test]
async fn a_certified_recovery_opens_as_the_registered_organization() {
    use sid_fed::test_support::{
        ORGANIZATIONS, SITE_KEY, enroll, hold_platform, site_key, site_public_key,
    };

    use crate::site_setup::{SetupSite, SiteCertificate, SiteSetup, SiteSetupError};

    // The address and site the platform fixtures certify.
    const ROOT: &str = "https://b.sid.example.com";
    let site = uuid::uuid!("0192f3a4-0000-7000-8000-000000000c0c");
    let master = MasterKey::new();
    let storage = sqlite().await;
    // The fixtures certify a fixed key: it is stored as an earlier attempt
    // of this recovery leaves its own.
    let store: &dyn StorageBackend = storage.as_ref();
    let keys = sid_authn::field_keys::field_key_manager(
        store,
        &master.path(),
        Arc::new(sid_crypto::RustCryptoPrimitives::new()),
    )
    .await
    .unwrap();
    sid_authn::instance_secret::load_or_create(
        storage.as_ref(),
        keys.as_ref(),
        InstanceSecret::FederationSiteKey,
        || Ok::<_, std::convert::Infallible>(site_key(SITE_KEY)),
    )
    .await
    .unwrap();
    let participants = Arc::new(sid_fed::recipient::Recipient::new(
        storage.clone(),
        sid_fed::recipient::ClassicalVerdict,
    ));
    hold_platform(participants.as_ref(), 1, &[]).await;
    let recovering = |certificate: Option<Vec<u8>>| {
        let mut recovering = settings(&master, Some(Management::SelfManaged));
        recovering.issuer_selection = IssuerSelection::ExistingOrganizationAtRoot {
            issuer: Url::parse(ROOT).unwrap(),
            setup: SiteSetup {
                participants: participants.clone(),
                organization: sid_core::models::OrgId::from_uuid(ORGANIZATIONS[1]).unwrap(),
                site: SetupSite::Registered {
                    site: sid_core::models::SiteId::from_uuid(site).unwrap(),
                    admissions: None,
                },
                mounts: vec![sid_fed::participant::Mount::parse(ROOT).unwrap()],
                certificate: certificate.map(|certificate| SiteCertificate {
                    certificate,
                    chain: vec![],
                }),
            },
        };
        recovering
    };
    let Err(InstallationError::SiteSetup(SiteSetupError::Pending(request))) =
        Installation::open(storage.clone(), recovering(None)).await
    else {
        panic!("pending");
    };
    assert_eq!(request.public_key, site_public_key(SITE_KEY));
    assert_eq!(storage.instance_organization().await.unwrap(), None);

    let certificate = enroll(ORGANIZATIONS[1], site, &request.public_key, &[ROOT]);
    let recovered = Installation::open(storage.clone(), recovering(Some(certificate.clone())))
        .await
        .unwrap();
    assert_eq!(recovered.organization.id.into_uuid(), ORGANIZATIONS[1]);
    assert_eq!(
        Url::parse(&recovered.issuer.canonical_url).unwrap(),
        Url::parse(ROOT).unwrap()
    );
    assert!(recovered.admin_claim().await.unwrap().is_some());
    assert_eq!(
        storage
            .site_enrollment()
            .await
            .unwrap()
            .unwrap()
            .certificate,
        certificate
    );

    let mut without_setup = settings(&master, Some(Management::SelfManaged));
    without_setup.issuer_selection = IssuerSelection::ProvisionAtRoot {
        issuer: Url::parse(ROOT).unwrap(),
    };
    for later in [recovering(None), without_setup] {
        let opened = Installation::open(storage.clone(), later).await.unwrap();
        assert_eq!(opened.organization, recovered.organization);
        assert_eq!(opened.issuer.handle, recovered.issuer.handle);
    }
}

/// A fresh installation offers its administrator claim; one with an
/// administrator offers none. Opening grants no role.
#[tokio::test]
async fn the_claim_is_open_only_without_an_administrator() {
    let master = MasterKey::new();
    let storage = sqlite().await;
    let installation = Installation::open(storage.clone(), settings(&master, None))
        .await
        .unwrap();
    assert!(installation.admin_claim().await.unwrap().is_some());
    assert!(claim(storage.as_ref()).await.is_some());
    assert!(!storage.admin_exists().await.unwrap());

    let storage = sqlite().await;
    store_administrator(storage.as_ref()).await;
    let installation = Installation::open(storage.clone(), settings(&master, None))
        .await
        .unwrap();
    assert!(installation.admin_claim().await.unwrap().is_none());
    assert!(claim(storage.as_ref()).await.is_none());
}

/// Central management removes a claim offered earlier and offers none, opens
/// again unchanged, and is kept when the host names no management.
#[tokio::test]
async fn a_centrally_managed_installation_offers_no_claim() {
    let master = MasterKey::new();
    let storage = sqlite().await;
    let installation = Installation::open(storage.clone(), settings(&master, None))
        .await
        .unwrap();
    installation.admin_claim().await.unwrap();

    for management in [Some(Management::Central), Some(Management::Central), None] {
        let installation = Installation::open(storage.clone(), settings(&master, management))
            .await
            .unwrap();
        assert!(
            installation.admin_claim().await.unwrap().is_none(),
            "{management:?}"
        );
        assert!(claim(storage.as_ref()).await.is_none(), "{management:?}");
    }
    assert_eq!(
        storage.bootstrap_policy().await.unwrap(),
        BootstrapPolicy::CentrallyManaged
    );
}

/// A centrally managed installation never opens self-managed, and a claimed
/// self-managed one never opens centrally managed; neither refusal changes it.
#[tokio::test]
async fn the_management_of_an_installation_does_not_change() {
    let master = MasterKey::new();
    let storage = sqlite().await;
    Installation::open(
        storage.clone(),
        settings(&master, Some(Management::Central)),
    )
    .await
    .unwrap();
    assert!(matches!(
        Installation::open(
            storage.clone(),
            settings(&master, Some(Management::SelfManaged))
        )
        .await,
        Err(InstallationError::CentrallyManaged)
    ));
    assert_eq!(
        storage.bootstrap_policy().await.unwrap(),
        BootstrapPolicy::CentrallyManaged
    );

    let storage = sqlite().await;
    store_administrator(storage.as_ref()).await;
    assert!(matches!(
        Installation::open(
            storage.clone(),
            settings(&master, Some(Management::Central))
        )
        .await,
        Err(InstallationError::LocalAdministrator)
    ));
    assert_eq!(
        storage.bootstrap_policy().await.unwrap(),
        BootstrapPolicy::SelfManaged
    );
}

/// The separation-of-duties warnings the host configures reach the
/// installation's authorization management: a signed-in administrator
/// checking a proposed role is warned of the configured conflict, and an
/// installation configured with none warns of nothing.
#[tokio::test]
async fn configured_sod_warnings_reach_the_conflict_check() {
    use secrecy::ExposeSecret;
    use sid_core::models::SodConflictRule;
    use sid_core::models::authz::SodSeverity;
    use sid_proto::sid::v1::authz::CheckSodConflictsRequest;

    let master = MasterKey::new();
    let storage = sqlite().await;
    let root = Profile::new(Some("root"));
    storage
        .create_profile(&root, AuditEntry::system("test", "profile").into())
        .await
        .unwrap();
    sid_authz::builtin::ensure_installation_administrator_role(storage.as_ref())
        .await
        .unwrap();
    storage
        .create_role_assignment(
            &RoleAssignment::new(
                sid_core::models::RoleAssignmentPrincipal::Profile(root.id),
                Role::installation_administrator().id,
            )
            .on_installation(),
            AuditEntry::system("test", "assignment").into(),
        )
        .await
        .unwrap();

    // The administrator's own sign-in: the verified token is the caller.
    let engine: Arc<dyn StorageBackend> = storage.clone();
    let sign_in = crate::test_support::sign_in(engine);
    let signed_in = crate::test_support::password_sign_in(
        &sign_in,
        &root,
        None,
        sid_authn::sign_in_delivery::CeremonyClient::Native,
        None,
    )
    .await;
    let sid_authn::sign_in_delivery::Delivery::Bearer { token, .. } = signed_in.delivery else {
        panic!("a native sign-in delivers a bearer token");
    };
    let claims = sign_in
        .jwt()
        .unwrap()
        .validate_access_token(token.expose_secret())
        .unwrap();
    let caller = sid_authn::caller::Caller::from_claims(&claims).unwrap();
    let proposal = || CheckSodConflictsRequest {
        existing_roles: vec!["author".into()],
        proposed_role: "reviewer".into(),
    };

    let mut configured = settings(&master, None);
    configured.sod_warnings = vec![SodConflictRule {
        name: "author_reviewer".into(),
        description: None,
        conflicting_roles: vec!["author".into(), "reviewer".into()],
        severity: SodSeverity::Warning,
    }];
    let installation = Installation::open(storage.clone(), configured)
        .await
        .unwrap();
    let authorization = installation.authorization(sid_authz::cedar::CedarService::new());
    let admin = authorization
        .installation_administrator(&caller)
        .await
        .unwrap();
    let warned = authorization
        .check_sod_conflicts(&admin, proposal())
        .await
        .unwrap();
    assert!(warned.has_conflicts);
    assert_eq!(warned.conflicts.len(), 1);
    assert_eq!(warned.conflicts[0].rule_name, "author_reviewer");

    let unconfigured = Installation::open(storage, settings(&master, None))
        .await
        .unwrap()
        .authorization(sid_authz::cedar::CedarService::new());
    let quiet = unconfigured
        .check_sod_conflicts(&admin, proposal())
        .await
        .unwrap();
    assert!(!quiet.has_conflicts);
    assert!(quiet.conflicts.is_empty());
}

/// A store whose administrators cannot be read offers no claim and reports
/// the failure, rather than reading as a fresh installation.
#[tokio::test]
async fn an_unreadable_store_is_reported() {
    let master = MasterKey::new();
    let storage = sqlite().await;
    let installation = Installation::open(storage.clone(), settings(&master, None))
        .await
        .unwrap();
    // The administrators are read from the role assignments.
    sqlx::query("DROP TABLE role_assignments")
        .execute(storage.pool())
        .await
        .unwrap();
    assert!(installation.admin_claim().await.is_err());
}
