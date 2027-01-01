use std::sync::Arc;

use sid_core::models::{CredentialData, CredentialType};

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
    // The commit stores the credential as given: an OPAQUE record is sealed
    // by the operation that registered it, with the setup it records.
    assert_eq!(stored[0].data.expose(), b"password file");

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
            by_authority: false,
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
    use sid_plugin::crypto::OpaqueOperations;
    let primary = PallasOpaque::new();
    let setup = primary.create_setup(None).expect("setup");
    let router = OpaqueRouter::new(Box::new(primary), setup);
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

/// The client's half of an OPAQUE registration with `password`: its start
/// message and, given the server's answer, the finish request it sends.
struct Client {
    state: sid_opaque_ke::ClientRegistration<sid_pake_core::pallas_opaque::PallasCipherSuite>,
    message: Vec<u8>,
}

fn client(password: &[u8]) -> Client {
    use rand::rand_core::UnwrapErr;
    use rand::rngs::SysRng;
    let start =
        sid_opaque_ke::ClientRegistration::<sid_pake_core::pallas_opaque::PallasCipherSuite>::start(
            &mut UnwrapErr(SysRng),
            password,
        )
        .unwrap();
    Client {
        message: start.message.serialize().to_vec(),
        state: start.state,
    }
}

impl Client {
    fn finish(
        self,
        password: &[u8],
        start: OpaqueZkppRegistrationStartResponse,
    ) -> OpaqueZkppRegistrationFinishRequest {
        use rand::rand_core::UnwrapErr;
        use rand::rngs::SysRng;
        let upload = self
            .state
            .finish(
                &mut UnwrapErr(SysRng),
                password,
                sid_opaque_ke::RegistrationResponse::deserialize(&start.registration_response)
                    .unwrap(),
                sid_opaque_ke::ClientRegistrationFinishParameters::default(),
            )
            .unwrap();
        OpaqueZkppRegistrationFinishRequest {
            operation_id: start.history.expect("its operation").operation_id,
            registration_record: upload.message.serialize().to_vec(),
            proof: None,
        }
    }
}

const CONTEXTS: &str = "test-first-factor";

/// A live enrollment context in `backend`, as its consumption.
async fn context(
    backend: &sid_storage::sqlite::SqliteBackend,
) -> sid_core::models::CeremonyConsumption {
    use sid_plugin::CeremonyStateStore as _;
    let key = uuid::Uuid::now_v7().into();
    backend
        .put_ceremony_state(
            CONTEXTS,
            &key,
            b"context",
            std::time::Duration::from_secs(300),
        )
        .await
        .unwrap();
    sid_core::models::CeremonyConsumption {
        namespace: CONTEXTS,
        key,
        stored: b"context".to_vec(),
    }
}

/// The assigned account: a stored Corporate Profile with no login.
async fn assigned(storage: &dyn StorageBackend) -> ProfileId {
    let mut account = Profile::new(None::<&str>);
    account.profile_type = sid_core::models::ProfileType::Corporate;
    storage
        .create_profile(
            &account,
            MutationContext::from(AuditEntry::system("test", "test")),
        )
        .await
        .unwrap();
    account.id
}

/// An assigned account takes its first password through a real start and
/// client finish: the login resolves that account, the password is its only
/// credential, no role is granted and the enrollment context is spent. A
/// repeat of the finish answers its recorded result; another first password
/// for the account is refused as an enrolled factor.
#[tokio::test]
async fn an_assigned_account_takes_its_first_password_once() {
    let backend = Arc::new(
        sid_storage::sqlite::SqliteBackend::new_in_memory()
            .await
            .unwrap(),
    );
    let storage: Arc<dyn StorageBackend> = backend.clone();
    let (registration, _) = registration(storage.clone());
    let operations = operations(&backend);
    let zkpp = zkpp();
    let account = assigned(storage.as_ref()).await;
    let password = b"Str0ngP@ssword1";

    let opaque = client(password);
    let start = registration
        .start_assigned(&operations, &zkpp, "admin", account, opaque.message.clone())
        .await
        .unwrap();
    let request = opaque.finish(password, start);
    let enrollment = context(&backend).await;
    let answered = registration
        .finish_in_context(
            &operations,
            zkpp.clone(),
            request.clone(),
            365,
            false,
            ContextFinish::Enrollment {
                consumption: enrollment.clone(),
                account,
            },
        )
        .await
        .unwrap();

    let held = storage
        .get_profile_by_principal(PrincipalType::Username, "admin")
        .await
        .unwrap()
        .expect("the login resolves its account");
    assert_eq!(held.id, account);
    let credentials = storage
        .get_credentials_by_profile(account, None)
        .await
        .unwrap();
    assert_eq!(credentials.len(), 1);
    assert!(
        storage
            .list_role_assignments_for_profile(account)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        sid_plugin::CeremonyStateStore::read_ceremony_state(
            backend.as_ref(),
            CONTEXTS,
            &enrollment.key
        )
        .await
        .unwrap()
        .is_none(),
        "the enrollment context is spent"
    );

    // A lost reply's retry, its context spent, is answered from the
    // recorded result.
    let repeated = registration
        .finish_in_context(
            &operations,
            zkpp.clone(),
            request,
            365,
            false,
            ContextFinish::Recorded,
        )
        .await
        .unwrap();
    assert_eq!(repeated, answered);

    // The account holds its factor: another first password is refused.
    let opaque = client(password);
    let start = registration
        .start_assigned(
            &operations,
            &zkpp,
            "second",
            account,
            opaque.message.clone(),
        )
        .await
        .unwrap();
    let refused = registration
        .finish_in_context(
            &operations,
            zkpp.clone(),
            opaque.finish(password, start),
            365,
            false,
            ContextFinish::Enrollment {
                consumption: context(&backend).await,
                account,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(refused, RegistrationError::FactorEnrolled),
        "{refused:?}"
    );
    assert!(
        storage
            .get_principal_by_value(PrincipalType::Username, "second")
            .await
            .unwrap()
            .is_none()
    );
}

/// An assigned account's first password is finished only with its
/// enrollment context, and a context finishes nothing else: an ordinary
/// finish of it and a context-bearing finish of an ordinary registration
/// both write nothing.
#[tokio::test]
async fn an_enrollment_context_finishes_only_its_assigned_account() {
    let backend = Arc::new(
        sid_storage::sqlite::SqliteBackend::new_in_memory()
            .await
            .unwrap(),
    );
    let storage: Arc<dyn StorageBackend> = backend.clone();
    let (registration, keys) = registration(storage.clone());
    let operations = operations(&backend);
    let zkpp = zkpp();
    let account = assigned(storage.as_ref()).await;
    let password = b"Str0ngP@ssword1";

    let opaque = client(password);
    let start = registration
        .start_assigned(&operations, &zkpp, "admin", account, opaque.message.clone())
        .await
        .unwrap();
    let refused = registration
        .finish(
            &operations,
            zkpp.clone(),
            opaque.finish(password, start),
            365,
            true,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(refused, RegistrationError::ContextEnded),
        "{refused:?}"
    );
    // Without its context a finish that never committed answers nothing.
    let opaque = client(password);
    let start = registration
        .start_assigned(&operations, &zkpp, "admin", account, opaque.message.clone())
        .await
        .unwrap();
    let refused = registration
        .finish_in_context(
            &operations,
            zkpp.clone(),
            opaque.finish(password, start),
            365,
            false,
            ContextFinish::Recorded,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(refused, RegistrationError::ContextEnded),
        "{refused:?}"
    );
    assert!(
        storage
            .get_credentials_by_profile(account, None)
            .await
            .unwrap()
            .is_empty()
    );

    // An ordinary registration (the open claim admits it here) is not
    // finished by an enrollment context.
    let token = sid_authn::admin_claim::open_claim(storage.as_ref(), keys.as_ref())
        .await
        .unwrap()
        .expect("an open claim");
    let token = secrecy::ExposeSecret::expose_secret(&token).to_string();
    let request = started(
        &registration,
        &operations,
        &zkpp,
        "owner@example.com",
        &token,
        password,
    )
    .await;
    let enrollment = context(&backend).await;
    let refused = registration
        .finish_in_context(
            &operations,
            zkpp.clone(),
            request,
            365,
            false,
            ContextFinish::Enrollment {
                consumption: enrollment.clone(),
                account,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(refused, RegistrationError::ContextEnded),
        "{refused:?}"
    );
    assert!(
        sid_plugin::CeremonyStateStore::read_ceremony_state(
            backend.as_ref(),
            CONTEXTS,
            &enrollment.key
        )
        .await
        .unwrap()
        .is_some(),
        "a refused finish spent the context"
    );
}

/// A finish refused for its admission does not take the operation: an
/// assigned account's first password sent to the ordinary finish, or to
/// its own finish without a live context, is refused and the same request
/// with its context then commits.
#[tokio::test]
async fn a_refused_admission_leaves_the_operation_pending() {
    let backend = Arc::new(
        sid_storage::sqlite::SqliteBackend::new_in_memory()
            .await
            .unwrap(),
    );
    let storage: Arc<dyn StorageBackend> = backend.clone();
    let (registration, _) = registration(storage.clone());
    let operations = operations(&backend);
    let zkpp = zkpp();
    let account = assigned(storage.as_ref()).await;
    let password = b"Str0ngP@ssword1";
    let opaque = client(password);
    let start = registration
        .start_assigned(&operations, &zkpp, "admin", account, opaque.message.clone())
        .await
        .unwrap();
    let request = opaque.finish(password, start);

    let refused = registration
        .finish(&operations, zkpp.clone(), request.clone(), 365, true)
        .await
        .unwrap_err();
    assert!(
        matches!(refused, RegistrationError::ContextEnded),
        "{refused:?}"
    );
    let refused = registration
        .finish_in_context(
            &operations,
            zkpp.clone(),
            request.clone(),
            365,
            false,
            ContextFinish::Recorded,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(refused, RegistrationError::ContextEnded),
        "{refused:?}"
    );
    registration
        .finish_in_context(
            &operations,
            zkpp.clone(),
            request,
            365,
            false,
            ContextFinish::Enrollment {
                consumption: context(&backend).await,
                account,
            },
        )
        .await
        .expect("the operation is still pending for its own context");
}

/// A held login starts only a decoy for an assigned account, refused at its
/// finish as already registered whatever the enrollment policy.
#[tokio::test]
async fn an_assigned_account_does_not_take_a_held_login() {
    let storage = storage().await;
    let (registration, _) = registration(storage.clone());
    let holder = Profile::new(Some("taken"));
    storage
        .register_profile(
            &NewRegistration::new(
                holder,
                sid_core::models::SignupIdentifier::Username("taken"),
                None,
            )
            .unwrap(),
            MutationContext::from(AuditEntry::system("test", "test")),
        )
        .await
        .unwrap();
    let account = assigned(storage.as_ref()).await;

    let pending = registration.begin_assigned("taken", account).await.unwrap();
    assert!(matches!(
        pending,
        PendingRegistration::ExistingAccount {
            by_authority: true,
            ..
        }
    ));
    assert!(matches!(
        registration.refuse_held(&pending, false).await,
        RegistrationError::AlreadyRegistered(PrincipalType::Username)
    ));
}

/// A held identifier's finish under a policy now closed is refused as the
/// policy refuses a free one, telling no more than the start did; one
/// started by an authority (the claim, an enrollment context) is answered
/// as already registered.
#[tokio::test]
async fn held_finish_follows_policy_in_force() {
    let (registration, _) = registration(storage().await);
    let held = |by_authority| PendingRegistration::ExistingAccount {
        principal_type: PrincipalType::Username,
        value: "alice".to_string(),
        invite: None,
        by_authority,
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

/// An invitation by `creator` for one use, mailed to `kim@example.com`.
async fn mailed(
    storage: &dyn StorageBackend,
    creator: ProfileId,
    expires_at: Option<jiff::Timestamp>,
) -> sid_core::models::Invite {
    let id = sid_core::models::InviteId::generate();
    let invite = sid_core::models::Invite {
        id,
        code: sid_core::models::generate_invite_code(),
        created_by: sid_core::models::InviteCreator::Profile(creator),
        created_by_name: "Admin".into(),
        metadata: Default::default(),
        max_uses: 1,
        use_count: 0,
        expires_at,
        active: true,
        page: None,
        receiver: None,
        display: None,
        addressee: Some(sid_core::models::InviteAddressee::Mailbox(
            crate::invited_mailbox::sealed(keys().as_ref(), id, "Kim@example.com")
                .await
                .unwrap(),
        )),
        created_at: jiff::Timestamp::now(),
    };
    storage
        .create_invites(
            std::slice::from_ref(&invite),
            AuditEntry::system("test", "invite").into(),
        )
        .await
        .unwrap();
    invite
}

/// Store `mode` as the installation's enrollment mode.
async fn set_mode(storage: &dyn StorageBackend, mode: EnrollmentMode) {
    storage
        .set_enrollment_policy(
            &sid_core::models::EnrollmentPolicy {
                mode,
                ..sid_core::models::SecurityPolicy::ce_default().enrollment
            },
            AuditEntry::system("test", "policy").into(),
        )
        .await
        .unwrap();
}

/// A claimed installation with ordinary self-registration open, and its
/// administrator.
async fn open_installation(
    registration: &Registration,
    storage: &dyn StorageBackend,
    keys: &dyn sid_keys::KeyManager,
) -> ProfileId {
    let token = sid_authn::admin_claim::open_claim(storage, keys)
        .await
        .unwrap()
        .expect("an open claim");
    let token = secrecy::ExposeSecret::expose_secret(&token).to_owned();
    let pending = registration
        .begin("owner@example.com", Some(&token), None, false)
        .await
        .unwrap();
    let PendingRegistration::NewAccount { profile_id, .. } = pending else {
        panic!("a new account");
    };
    registration
        .commit(pending, password(profile_id), None, None, false)
        .await
        .unwrap();
    set_mode(storage, EnrollmentMode::Open).await;
    profile_id
}

/// The first password of a registration whose address was confirmed, through
/// a real start and client finish, is committed only with that registration's
/// own context: the ordinary finish and another registration's context are
/// refused and leave the invitation unspent. The commit writes the address
/// confirmed and spends the invitation once; a repeat after a lost answer,
/// the context spent, gets the same answer. A start made again before the
/// finish is no obstacle. Bug prevented: a confirmation in one browser
/// finishing a registration in another.
#[tokio::test]
async fn a_confirmed_registration_takes_its_password_in_its_own_context() {
    let backend = Arc::new(
        sid_storage::sqlite::SqliteBackend::new_in_memory()
            .await
            .unwrap(),
    );
    let storage: Arc<dyn StorageBackend> = backend.clone();
    let (registration, keys) = registration(storage.clone());
    let admin = open_installation(&registration, storage.as_ref(), keys.as_ref()).await;
    let operations = operations(&backend);
    let zkpp = zkpp();
    set_mode(storage.as_ref(), EnrollmentMode::InviteOnly).await;
    let invite = mailed(storage.as_ref(), admin, None).await;
    let uses = async || {
        let stored = storage.get_invite(invite.id).await.unwrap().unwrap();
        stored.use_count
    };
    let secret = b"Str0ngP@ssword1";
    let own = context(&backend).await;
    let other = context(&backend).await;
    let pending = registration
        .begin_confirming("kim@example.com", None, Some(&invite.code), true)
        .await
        .unwrap();
    assert!(pending.by_mailed_invite());
    let start = async |message| {
        registration
            .start_confirmed(
                &operations,
                &zkpp,
                "kim@example.com",
                pending.clone(),
                own.key.to_string(),
                message,
            )
            .await
            .unwrap()
    };
    start(client(secret).message).await;
    let opaque = client(secret);
    let started = start(opaque.message.clone()).await;
    let request = opaque.finish(secret, started);
    let confirmed_at = jiff::Timestamp::now();
    let confirmed = |by: &sid_core::models::CeremonyConsumption| ContextFinish::Confirmed {
        consumption: by.clone(),
        context: by.key.to_string(),
        confirmed_at,
    };
    let finish = |admission| {
        registration.finish_in_context(
            &operations,
            zkpp.clone(),
            request.clone(),
            365,
            true,
            admission,
        )
    };

    let ordinary = registration
        .finish(&operations, zkpp.clone(), request.clone(), 365, true)
        .await;
    for refused in [
        ordinary,
        finish(confirmed(&other)).await,
        finish(ContextFinish::Recorded).await,
    ] {
        assert!(
            matches!(refused, Err(RegistrationError::ContextEnded)),
            "{refused:?}"
        );
    }
    assert_eq!(uses().await, 0);

    let answered = finish(confirmed(&own)).await.unwrap();
    assert_eq!(finish(ContextFinish::Recorded).await.unwrap(), answered);
    assert_eq!(uses().await, 1);
    let account = storage
        .get_profile_by_principal(PrincipalType::Email, "kim@example.com")
        .await
        .unwrap()
        .expect("registered");
    let contact = storage
        .get_primary_profile_email(account.id)
        .await
        .unwrap()
        .expect("its contact");
    let principals = storage.get_principals_by_profile(account.id).await.unwrap();
    assert!(contact.verified && principals[0].verified);
}

/// What the code of a mailed invitation gives whoever holds it, in an open
/// and in an invite-only installation. With the invited address it asks for
/// that address to be confirmed, so a forwarded link and the exact address
/// register nobody; only a confirming registration is its addressee's. With
/// any other identifier (also an address a sign-in equates), or once it
/// ended, it is nobody's invitation: an open installation registers them as
/// without one, an invite-only one refuses them.
#[tokio::test]
async fn the_code_of_a_mailed_invitation_confirms_no_address() {
    let storage = storage().await;
    let (registration, keys) = registration(storage.clone());
    let admin = open_installation(&registration, storage.as_ref(), keys.as_ref()).await;
    let past = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
    let live = mailed(storage.as_ref(), admin, None).await;
    let expired = mailed(storage.as_ref(), admin, Some(past)).await;
    let revoked = mailed(storage.as_ref(), admin, None).await;
    storage
        .revoke_invite(revoked.id, AuditEntry::system("test", "revoke").into())
        .await
        .unwrap();

    for mode in [EnrollmentMode::Open, EnrollmentMode::InviteOnly] {
        set_mode(storage.as_ref(), mode).await;
        for address in ["kim@example.com", "KIM@example.com"] {
            let by_code = registration
                .begin(address, None, Some(&live.code), true)
                .await;
            assert!(
                matches!(
                    by_code,
                    Err(RegistrationError::Restricted("verified_email"))
                ),
                "{mode:?} {address}: {by_code:?}"
            );
            let confirming = registration
                .begin_confirming(address, None, Some(&live.code), true)
                .await
                .unwrap();
            assert!(confirming.by_mailed_invite(), "{mode:?} {address}");
        }
        for (principal, invite) in [
            ("lee@example.com", &live),
            ("kim+x@example.com", &live),
            ("kim@example.com", &expired),
            ("kim@example.com", &revoked),
        ] {
            let other = registration
                .begin_confirming(principal, None, Some(&invite.code), true)
                .await;
            match mode {
                EnrollmentMode::Open => assert!(!other.unwrap().by_mailed_invite(), "{principal}"),
                _ => assert!(
                    matches!(other, Err(RegistrationError::Restricted("invite"))),
                    "{principal}: {other:?}"
                ),
            }
        }
        let username = registration
            .begin("kim", None, Some(&live.code), true)
            .await;
        assert_eq!(username.is_ok(), mode == EnrollmentMode::Open);
    }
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
