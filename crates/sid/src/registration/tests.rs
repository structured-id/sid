use std::sync::Arc;

use super::*;

async fn storage() -> Arc<dyn StorageBackend> {
    Arc::new(
        sid_storage::sqlite::SqliteBackend::new_in_memory()
            .await
            .unwrap(),
    )
}

fn keys() -> Arc<dyn sid_keys::KeyManager> {
    Arc::new(
        sid_keys::SoftwareKeyManager::new(
            secrecy::SecretBox::new(Box::new([0x5Au8; 32])),
            vec![sid_keys::KeyVersionParams::new(1, vec![0x01; 32], "key-v1")],
            Arc::new(sid_crypto::RustCryptoPrimitives::new()),
        )
        .unwrap(),
    )
}

fn registration(storage: Arc<dyn StorageBackend>) -> (Registration, Arc<dyn sid_keys::KeyManager>) {
    let keys = keys();
    (
        Registration::new(storage, keys.clone(), "https://sid.example.com".to_string()),
        keys,
    )
}

fn password(profile_id: ProfileId) -> Credential {
    Credential::new(
        profile_id,
        CredentialType::Opaque,
        CredentialData::new(b"password file".to_vec()),
        None,
    )
}

/// While the installation has no administrator, a registration without the
/// claim token is refused before its identifier is looked up.
#[tokio::test]
async fn open_claim_requires_its_token() {
    let (registration, _) = registration(storage().await);
    assert!(matches!(
        registration
            .begin("alice@example.com", None, None, true)
            .await,
        Err(RegistrationError::Restricted("instance_claim"))
    ));
    assert!(matches!(
        registration
            .begin("alice@example.com", Some("sidclaim_wrong"), None, true)
            .await,
        Err(RegistrationError::Restricted("instance_claim"))
    ));
}

/// The claim registration commits the first account with its sealed
/// password; afterwards the same identifier starts only a held decoy, which
/// the finish refuses as already registered, and with registration switched
/// off any start is refused alike.
#[tokio::test]
async fn claim_registration_commits_then_identifier_is_held() {
    let storage = storage().await;
    let (registration, keys) = registration(storage.clone());
    let token = sid_authn::admin_claim::open_claim(storage.as_ref(), keys.as_ref())
        .await
        .unwrap()
        .expect("an open claim");
    let pending = registration
        .begin(
            "Alice@Example.com",
            Some(secrecy::ExposeSecret::expose_secret(&token)),
            None,
            false,
        )
        .await
        .unwrap();
    let PendingRegistration::NewAccount {
        profile_id,
        ref instance_claim,
        ..
    } = pending
    else {
        panic!("a new account");
    };
    assert!(instance_claim.is_some());
    let (committed, credential_id) = registration
        .commit(pending.clone(), password(profile_id), None, None, false)
        .await
        .unwrap();
    assert_eq!(committed, profile_id);
    let stored = storage
        .get_credentials_by_profile(profile_id, Some(CredentialType::Opaque))
        .await
        .unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].id, credential_id);
    assert_ne!(stored[0].data.expose(), b"password file");

    assert!(matches!(
        registration
            .begin("alice@example.com", None, None, false)
            .await,
        Err(RegistrationError::NotEnabled)
    ));
    let held = registration
        .begin("alice@example.com", None, None, true)
        .await
        .unwrap();
    assert!(matches!(
        held,
        PendingRegistration::ExistingAccount {
            principal_type: PrincipalType::Email,
            by_claim: false,
            ..
        }
    ));
    assert!(matches!(
        registration
            .commit(held, password(ProfileId::generate()), None, None, true)
            .await,
        Err(RegistrationError::AlreadyRegistered(PrincipalType::Email))
    ));
}

/// This installation's password operations over `backend`.
fn operations(backend: &Arc<sid_storage::sqlite::SqliteBackend>) -> PasswordOperations {
    let storage: Arc<dyn StorageBackend> = backend.clone();
    let ceremonies: Arc<dyn sid_plugin::CeremonyStateStore> = backend.clone();
    PasswordOperations::with_authority(
        storage,
        ceremonies,
        keys(),
        sid_core::models::OrgId::generate(),
        sid_authn::password_operation::PasswordHistoryAuthority::InProcess {
            store: Arc::new(backend.history_keys()),
            history_keys: keys(),
        },
    )
    .0
}

/// A ZKPP server installing passwords without a policy proof, on a fresh
/// server setup.
fn zkpp() -> Arc<ZkppOpaqueServer> {
    use sid_authn::opaque::{OpaqueRouter, PallasOpaque};
    use sid_plugin::crypto::{CurveId, OpaqueOperations};
    let primary = PallasOpaque::new();
    let setup = primary.create_setup(None).expect("setup");
    let mut verifiers: std::collections::HashMap<CurveId, Box<dyn OpaqueOperations>> =
        std::collections::HashMap::new();
    verifiers.insert(CurveId::Pallas, Box::new(PallasOpaque::new()));
    let router = OpaqueRouter::new(Box::new(primary), verifiers, setup);
    let config = sid_authn::opaque_zkpp::ZkppConfig {
        require_proof: false,
        policy_version: 1,
    };
    Arc::new(ZkppOpaqueServer::new(&router, vec![], config).expect("ZKPP server"))
}

/// A registration of `principal` with `password` started on `operations`
/// and finished by the client, as the finish request it sends.
async fn started(
    registration: &Registration,
    operations: &PasswordOperations,
    zkpp: &ZkppOpaqueServer,
    principal: &str,
    claim: &str,
    password: &[u8],
) -> OpaqueZkppRegistrationFinishRequest {
    use rand::rand_core::UnwrapErr;
    use rand::rngs::SysRng;
    use sid_opaque_ke::{
        ClientRegistration, ClientRegistrationFinishParameters, RegistrationResponse,
    };
    use sid_pake_core::pallas_opaque::PallasCipherSuite;
    let mut rng = UnwrapErr(SysRng);
    let client = ClientRegistration::<PallasCipherSuite>::start(&mut rng, password).unwrap();
    let start = registration
        .start(
            operations,
            zkpp,
            principal,
            Some(claim),
            None,
            client.message.serialize().to_vec(),
            false,
        )
        .await
        .unwrap();
    let upload = client
        .state
        .finish(
            &mut rng,
            password,
            RegistrationResponse::deserialize(&start.registration_response).unwrap(),
            ClientRegistrationFinishParameters::default(),
        )
        .unwrap();
    OpaqueZkppRegistrationFinishRequest {
        operation_id: start.history.expect("its operation").operation_id,
        registration_record: upload.message.serialize().to_vec(),
        proof: None,
    }
}

/// Two claims of one installation by different logins, each through a real
/// start and client finish and verified by `prepare_finish` before either is
/// written, as a host prepares outside its transaction. The first written
/// becomes the first account; the second, its claim spent, is refused as the
/// engine's own finish refuses it and leaves no credential; a repeat of the
/// first finish is answered from its recorded result with nothing to write.
#[tokio::test]
async fn a_verified_finish_is_written_or_refused_as_the_finish_is() {
    let backend = Arc::new(
        sid_storage::sqlite::SqliteBackend::new_in_memory()
            .await
            .unwrap(),
    );
    let storage: Arc<dyn StorageBackend> = backend.clone();
    let (registration, keys) = registration(storage.clone());
    let operations = operations(&backend);
    let zkpp = zkpp();
    let token = sid_authn::admin_claim::open_claim(storage.as_ref(), keys.as_ref())
        .await
        .unwrap()
        .expect("an open claim");
    let token = secrecy::ExposeSecret::expose_secret(&token).to_string();
    let password = b"Str0ngP@ssword1";
    let mut requests = Vec::new();
    for who in ["first@example.com", "second@example.com"] {
        requests.push(started(&registration, &operations, &zkpp, who, &token, password).await);
    }
    let mut ready = Vec::new();
    for request in &requests {
        match registration
            .prepare_finish(&operations, zkpp.clone(), request.clone(), 365, false)
            .await
            .unwrap()
        {
            PreparedFinish::Ready { prepared, response } => ready.push((prepared, response)),
            PreparedFinish::Answered(_) => panic!("nothing is written yet"),
        }
    }
    let ((first, first_response), (second, _)) = (&ready[0], &ready[1]);

    storage
        .register_profile(first.registration(), first.context())
        .await
        .unwrap();
    let refused = storage
        .register_profile(second.registration(), second.context())
        .await
        .unwrap_err();
    assert!(matches!(
        second.refusal(refused),
        RegistrationError::Restricted("instance_claim")
    ));
    // Both contenders enroll the one account the installation prepared: it
    // holds the winner's credential and nothing of the loser's.
    assert_eq!(first.profile_id(), second.profile_id());
    let held: Vec<_> = storage
        .get_credentials_by_profile(first.profile_id(), Some(CredentialType::Opaque))
        .await
        .unwrap()
        .into_iter()
        .map(|credential| credential.id)
        .collect();
    assert_eq!(
        held,
        [first.credential_id()],
        "no credential is left behind"
    );
    assert_ne!(first.credential_id(), second.credential_id());
    let account = storage
        .get_profile(first.profile_id())
        .await
        .unwrap()
        .unwrap();
    assert!(
        storage
            .get_principal_by_value(PrincipalType::Email, "second@example.com")
            .await
            .unwrap()
            .is_none(),
        "the loser's login is not registered"
    );
    assert_eq!(
        account.profile_type,
        sid_core::models::ProfileType::Corporate
    );

    // A repeat of the committed finish is answered from its record.
    match registration
        .prepare_finish(&operations, zkpp.clone(), requests[0].clone(), 365, false)
        .await
        .unwrap()
    {
        PreparedFinish::Answered(response) => assert_eq!(&response, first_response),
        PreparedFinish::Ready { .. } => panic!("a committed finish is not written again"),
    }
}

/// A held identifier's finish under a policy now closed is refused as the
/// policy refuses a free one, telling no more than the start did; one
/// started by the claim is answered as already registered.
#[tokio::test]
async fn held_finish_follows_policy_in_force() {
    let (registration, _) = registration(storage().await);
    let held = |by_claim| PendingRegistration::ExistingAccount {
        principal_type: PrincipalType::Username,
        value: "alice".to_string(),
        invite_code: None,
        by_claim,
    };
    assert!(matches!(
        registration.refuse_held(&held(false), false).await,
        RegistrationError::NotEnabled
    ));
    assert!(matches!(
        registration.refuse_held(&held(true), false).await,
        RegistrationError::AlreadyRegistered(PrincipalType::Username)
    ));
}

/// An identifier that is no principal is refused as invalid.
#[tokio::test]
async fn invalid_identifier_is_refused() {
    let (registration, _) = registration(storage().await);
    assert!(matches!(
        registration.begin("", None, None, true).await,
        Err(RegistrationError::InvalidIdentifier(_))
    ));
}

/// Each enrollment denial names the requirement the client must meet; an
/// invalid invite asks for a valid one, as a missing invite does.
#[test]
fn denial_names_requirement() {
    assert_eq!(
        requirement(&EnrollmentDenialReason::AdminOnly),
        "admin_only"
    );
    assert_eq!(
        requirement(&EnrollmentDenialReason::InviteRequired),
        "invite"
    );
    assert_eq!(
        requirement(&EnrollmentDenialReason::InviteInvalid),
        "invite"
    );
    assert_eq!(requirement(&EnrollmentDenialReason::EmailRequired), "email");
}
