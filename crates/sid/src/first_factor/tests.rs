use std::sync::Arc;

use sid_authn::opaque::{OpaqueRouter, PallasOpaque};
use sid_core::models::{AuditEntry, MutationContext, PrincipalType, Profile, ProfileType};
use sid_plugin::CredentialStore as _;
use sid_plugin::crypto::{CurveId, OpaqueOperations};
use sid_plugin::storage::StorageBackend;
use sid_storage::sqlite::SqliteBackend;

use super::*;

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

fn zkpp() -> Arc<ZkppOpaqueServer> {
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

/// One installation: its store, registration, password operations and
/// enrollment contexts.
struct Installation {
    backend: Arc<SqliteBackend>,
    registration: Registration,
    operations: PasswordOperations,
    enrollments: FirstFactorEnrollments,
    zkpp: Arc<ZkppOpaqueServer>,
}

async fn installation() -> Installation {
    let backend = Arc::new(SqliteBackend::new_in_memory().await.unwrap());
    let storage: Arc<dyn StorageBackend> = backend.clone();
    let ceremonies: Arc<dyn sid_plugin::CeremonyStateStore> = backend.clone();
    let operations = PasswordOperations::with_authority(
        storage.clone(),
        ceremonies.clone(),
        keys(),
        sid_core::models::OrgId::generate(),
        sid_authn::password_operation::PasswordHistoryAuthority::InProcess {
            store: Arc::new(backend.history_keys()),
            history_keys: keys(),
        },
    )
    .0;
    Installation {
        registration: Registration::new(storage, keys(), "https://sid.example.com".to_string()),
        operations,
        enrollments: FirstFactorEnrollments::new(ceremonies, keys()),
        zkpp: zkpp(),
        backend,
    }
}

/// The assigned account: a stored Corporate Profile with no login.
async fn assigned(backend: &SqliteBackend) -> ProfileId {
    let mut account = Profile::new(None::<&str>);
    account.profile_type = ProfileType::Corporate;
    backend
        .create_profile(
            &account,
            MutationContext::from(AuditEntry::system("test", "test")),
        )
        .await
        .unwrap();
    account.id
}

/// The browser presenting `opened`'s cookie with `csrf`.
fn cookie<'a>(opened: &Opened, csrf: &'a str) -> Presented<'a> {
    Presented::Cookie {
        secret: BrowserSecret::decode(&opened.secret.encode()).unwrap(),
        csrf: vec![csrf],
    }
}

type Suite = sid_pake_core::pallas_opaque::PallasCipherSuite;

/// The assigning authority's start the browser arrives with.
const START: &str = "start-of-the-administration";

/// Enroll `login` with `password` through the context `opened`: the
/// start, the client's finish and the server's finish.
async fn enroll(
    at: &Installation,
    opened: &Opened,
    login: &str,
    password: &[u8],
) -> (
    OpaqueZkppRegistrationFinishRequest,
    Result<OpaqueZkppRegistrationFinishResponse, FirstFactorError>,
) {
    use rand::rand_core::UnwrapErr;
    use rand::rngs::SysRng;
    let csrf = opened.csrf.clone().unwrap();
    let client =
        sid_opaque_ke::ClientRegistration::<Suite>::start(&mut UnwrapErr(SysRng), password)
            .unwrap();
    let start = at
        .enrollments
        .password_start(
            &at.registration,
            &at.operations,
            &at.zkpp,
            &cookie(opened, &csrf),
            login,
            client.message.serialize().to_vec(),
        )
        .await
        .unwrap();
    let upload = client
        .state
        .finish(
            &mut UnwrapErr(SysRng),
            password,
            sid_opaque_ke::RegistrationResponse::deserialize(&start.registration_response).unwrap(),
            sid_opaque_ke::ClientRegistrationFinishParameters::default(),
        )
        .unwrap();
    let request = OpaqueZkppRegistrationFinishRequest {
        operation_id: start.history.expect("its operation").operation_id,
        registration_record: upload.message.serialize().to_vec(),
        proof: None,
    };
    let finished = at
        .enrollments
        .password_finish(
            &at.registration,
            &at.operations,
            at.zkpp.clone(),
            &cookie(opened, &csrf),
            request.clone(),
            365,
        )
        .await;
    (request, finished)
}

/// A context admits nothing until the assigning authority confirms its
/// operation for its own account; then it enrolls the account's first
/// password once, its retry is answered from the record, and the spent
/// context admits nothing more.
#[tokio::test]
async fn an_authorized_context_enrolls_its_accounts_first_password_once() {
    let at = installation().await;
    let account = assigned(&at.backend).await;
    let opened = at
        .enrollments
        .open(account, START, CeremonyClient::Browser)
        .await
        .unwrap();
    let csrf = opened.csrf.clone().unwrap();

    let refused = at
        .enrollments
        .password_start(
            &at.registration,
            &at.operations,
            &at.zkpp,
            &cookie(&opened, &csrf),
            "admin",
            vec![0; 32],
        )
        .await
        .unwrap_err();
    assert!(
        matches!(refused, FirstFactorError::NotAuthorized),
        "{refused:?}"
    );

    // Another account's confirmation authorizes nothing, nor a confirmation
    // of another start: a context opened for one started interaction never
    // completes another.
    assert_eq!(
        at.enrollments
            .authorize(&opened.operation, ProfileId::generate(), START)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        at.enrollments
            .authorize(&opened.operation, account, "another-start")
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        at.enrollments
            .authorize(&opened.operation, account, START)
            .await
            .unwrap(),
        Some(account)
    );
    // A repeated confirmation changes nothing.
    assert_eq!(
        at.enrollments
            .authorize(&opened.operation, account, START)
            .await
            .unwrap(),
        Some(account)
    );

    let (request, finished) = enroll(&at, &opened, "admin", b"Str0ngP@ssword1").await;
    let answered = finished.unwrap();
    let held = at
        .backend
        .get_profile_by_principal(PrincipalType::Username, "admin")
        .await
        .unwrap()
        .expect("the login resolves its account");
    assert_eq!(held.id, account);

    // The lost reply's retry, the context spent, gets the recorded answer.
    let repeated = at
        .enrollments
        .password_finish(
            &at.registration,
            &at.operations,
            at.zkpp.clone(),
            &cookie(&opened, &csrf),
            request,
            365,
        )
        .await
        .unwrap();
    assert_eq!(repeated, answered);

    // The spent context starts nothing more.
    let refused = at
        .enrollments
        .password_start(
            &at.registration,
            &at.operations,
            &at.zkpp,
            &cookie(&opened, &csrf),
            "second",
            vec![0; 32],
        )
        .await
        .unwrap_err();
    assert!(
        matches!(refused, FirstFactorError::ContextEnded),
        "{refused:?}"
    );
    assert_eq!(
        at.enrollments
            .authorize(&opened.operation, account, START)
            .await
            .unwrap(),
        None,
        "a spent context is authorized again"
    );
}

/// A browser context is presented only with its CSRF token and only as a
/// cookie; an unknown operation is authorized as nothing.
#[tokio::test]
async fn a_context_is_presented_only_as_it_was_opened() {
    let at = installation().await;
    let account = assigned(&at.backend).await;
    let opened = at
        .enrollments
        .open(account, START, CeremonyClient::Browser)
        .await
        .unwrap();
    at.enrollments
        .authorize(&opened.operation, account, START)
        .await
        .unwrap();

    let refused = at
        .enrollments
        .password_start(
            &at.registration,
            &at.operations,
            &at.zkpp,
            &cookie(&opened, "wrong"),
            "admin",
            vec![0; 32],
        )
        .await
        .unwrap_err();
    assert!(
        matches!(refused, FirstFactorError::CsrfInvalid),
        "{refused:?}"
    );

    let bearer = Presented::Bearer(BrowserSecret::decode(&opened.secret.encode()).unwrap());
    let refused = at
        .enrollments
        .password_start(
            &at.registration,
            &at.operations,
            &at.zkpp,
            &bearer,
            "admin",
            vec![0; 32],
        )
        .await
        .unwrap_err();
    assert!(
        matches!(refused, FirstFactorError::ContextEnded),
        "{refused:?}"
    );

    assert_eq!(
        at.enrollments
            .authorize(&"0".repeat(64), account, START)
            .await
            .unwrap(),
        None
    );
}

/// A context finishes only the operation of its own account: one account's
/// live context presented at another account's finish installs nothing and
/// is not spent, and the operation's own context still finishes it.
#[tokio::test]
async fn a_context_finishes_only_its_own_accounts_operation() {
    use rand::rand_core::UnwrapErr;
    use rand::rngs::SysRng;
    let at = installation().await;
    let (a, b) = (assigned(&at.backend).await, assigned(&at.backend).await);
    let mut opened = Vec::new();
    for account in [a, b] {
        let context = at
            .enrollments
            .open(account, START, CeremonyClient::Browser)
            .await
            .unwrap();
        at.enrollments
            .authorize(&context.operation, account, START)
            .await
            .unwrap();
        opened.push(context);
    }
    let (for_a, for_b) = (&opened[0], &opened[1]);
    let password = b"Str0ngP@ssword1";
    let client =
        sid_opaque_ke::ClientRegistration::<Suite>::start(&mut UnwrapErr(SysRng), password)
            .unwrap();
    let csrf_b = for_b.csrf.clone().unwrap();
    let start = at
        .enrollments
        .password_start(
            &at.registration,
            &at.operations,
            &at.zkpp,
            &cookie(for_b, &csrf_b),
            "b_admin",
            client.message.serialize().to_vec(),
        )
        .await
        .unwrap();
    let upload = client
        .state
        .finish(
            &mut UnwrapErr(SysRng),
            password,
            sid_opaque_ke::RegistrationResponse::deserialize(&start.registration_response).unwrap(),
            sid_opaque_ke::ClientRegistrationFinishParameters::default(),
        )
        .unwrap();
    let request = OpaqueZkppRegistrationFinishRequest {
        operation_id: start.history.expect("its operation").operation_id,
        registration_record: upload.message.serialize().to_vec(),
        proof: None,
    };

    let csrf_a = for_a.csrf.clone().unwrap();
    let refused = at
        .enrollments
        .password_finish(
            &at.registration,
            &at.operations,
            at.zkpp.clone(),
            &cookie(for_a, &csrf_a),
            request.clone(),
            365,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(refused, FirstFactorError::ContextEnded),
        "{refused:?}"
    );
    assert!(
        at.backend
            .get_credentials_by_profile(b, None)
            .await
            .unwrap()
            .is_empty(),
        "another account's context installed the factor"
    );
    assert_eq!(
        at.enrollments
            .authorize(&for_a.operation, a, START)
            .await
            .unwrap(),
        Some(a),
        "the presented context was spent"
    );

    // The operation was not taken: its own context finishes it.
    at.enrollments
        .password_finish(
            &at.registration,
            &at.operations,
            at.zkpp.clone(),
            &cookie(for_b, &csrf_b),
            request,
            365,
        )
        .await
        .unwrap();
    assert_eq!(
        at.backend
            .get_credentials_by_profile(b, None)
            .await
            .unwrap()
            .len(),
        1
    );
}

/// The enrollment page reads its context's CSRF token only for the operation
/// it continues, only once the context is authorized, and without spending
/// it: the token read is the one the registration steps accept. Another
/// context's cookie, an unauthorized or spent context and a native context
/// read nothing.
/// Bugs prevented: a page in another tab reading the token of a context it
/// does not continue, a token disclosed before the assigning authority
/// confirmed the holder, a read that spent the context.
#[tokio::test]
async fn the_page_reads_the_csrf_of_the_authorized_context_it_continues() {
    let at = installation().await;
    let account = assigned(&at.backend).await;
    let opened = at
        .enrollments
        .open(account, START, CeremonyClient::Browser)
        .await
        .unwrap();
    let secret = || BrowserSecret::decode(&opened.secret.encode()).unwrap();
    assert_eq!(
        at.enrollments
            .browser_csrf(&secret(), &opened.operation)
            .await
            .unwrap(),
        None,
        "an unauthorized context discloses its token"
    );
    at.enrollments
        .authorize(&opened.operation, account, START)
        .await
        .unwrap();
    let other = at
        .enrollments
        .open(account, START, CeremonyClient::Browser)
        .await
        .unwrap();
    assert_eq!(
        at.enrollments
            .browser_csrf(&secret(), &other.operation)
            .await
            .unwrap(),
        None,
        "a cookie read another operation's token"
    );
    let read = at
        .enrollments
        .browser_csrf(&secret(), &opened.operation)
        .await
        .unwrap();
    assert_eq!(read, opened.csrf);
    // Reading spent nothing: the token read enrolls the account.
    assert_eq!(
        at.enrollments
            .browser_csrf(&secret(), &opened.operation)
            .await
            .unwrap(),
        opened.csrf
    );
    enroll(&at, &opened, "admin", b"Str0ngP@ssword1")
        .await
        .1
        .unwrap();
    assert_eq!(
        at.enrollments
            .browser_csrf(&secret(), &opened.operation)
            .await
            .unwrap(),
        None,
        "a spent context discloses its token"
    );

    let native = at
        .enrollments
        .open(account, START, CeremonyClient::Native)
        .await
        .unwrap();
    at.enrollments
        .authorize(&native.operation, account, START)
        .await
        .unwrap();
    let native_secret = BrowserSecret::decode(&native.secret.encode()).unwrap();
    assert_eq!(
        at.enrollments
            .browser_csrf(&native_secret, &native.operation)
            .await
            .unwrap(),
        None
    );
}

/// Two authorized contexts racing for one account enroll one first factor:
/// the other is refused as an enrolled factor with nothing written.
#[tokio::test]
async fn racing_contexts_enroll_one_first_factor() {
    let at = installation().await;
    let account = assigned(&at.backend).await;
    let mut contexts = Vec::new();
    for _ in 0..2 {
        let opened = at
            .enrollments
            .open(account, START, CeremonyClient::Browser)
            .await
            .unwrap();
        at.enrollments
            .authorize(&opened.operation, account, START)
            .await
            .unwrap();
        contexts.push(opened);
    }
    let (first, second) = tokio::join!(
        enroll(&at, &contexts[0], "first", b"Str0ngP@ssword1"),
        enroll(&at, &contexts[1], "second", b"Str0ngP@ssword1"),
    );
    let outcomes = [first.1, second.1];
    assert_eq!(outcomes.iter().filter(|o| o.is_ok()).count(), 1);
    assert!(outcomes.iter().any(|o| matches!(
        o,
        Err(FirstFactorError::Registration(
            RegistrationError::FactorEnrolled
        ))
    )));
    assert_eq!(
        at.backend
            .get_principals_by_profile(account)
            .await
            .unwrap()
            .len(),
        1
    );
}
