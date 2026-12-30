use super::soft_authenticator::SoftAuthenticator;
use super::*;
use crate::test_support::key_manager;
use base64::Engine as _;
use sid_core::models::{CredentialType, ProfileId};
use sid_plugin::InProcessCeremonyState;

const ORIGIN: &str = "https://sid.example.com";
const RP: &str = "sid.example.com";

fn server_on(ceremonies: Arc<dyn CeremonyStateStore>) -> WebAuthnServer {
    WebAuthnServer::new(RP, &Url::parse(ORIGIN).unwrap(), ceremonies, key_manager())
        .expect("WebAuthn server creation should succeed")
}

fn server() -> WebAuthnServer {
    server_on(Arc::new(InProcessCeremonyState::new()))
}

/// A relying party on `RP` serving `origin`, over `ceremonies`.
fn server_at(origin: &str, ceremonies: Arc<dyn CeremonyStateStore>) -> WebAuthnServer {
    WebAuthnServer::new(RP, &Url::parse(origin).unwrap(), ceremonies, key_manager())
        .expect("WebAuthn server creation should succeed")
}

/// A relying party created directly holds to the same pair checks as a
/// configured or stored one: a sign-in page may sit under a path, whose
/// origin is what is checked, while plain HTTP off localhost, a host outside
/// the RP ID and a public-suffix RP ID are refused. Bug prevented: a direct
/// construction accepting what the installation's settings refuse.
#[test]
fn a_relying_party_is_created_only_for_a_valid_pair() {
    let create = |rp: &str, page: &str| {
        WebAuthnServer::new(
            rp,
            &Url::parse(page).unwrap(),
            Arc::new(InProcessCeremonyState::new()),
            key_manager(),
        )
    };
    assert!(create(RP, "https://sid.example.com/login").is_ok());
    assert!(create("example.co.uk", "https://login.example.co.uk").is_ok());
    assert!(create("localhost", "http://localhost:8080/login").is_ok());
    for (rp, page) in [
        (RP, "http://sid.example.com"),
        (RP, "https://sid.example.org"),
        ("co.uk", "https://login.example.co.uk"),
    ] {
        assert!(create(rp, page).is_err(), "{rp} {page}");
    }
}

/// An account with no passkeys yet.
const NO_PASSKEYS: &[Credential] = &[];

fn handle(byte: u8) -> WebAuthnUserHandle {
    WebAuthnUserHandle([byte; 16])
}

fn stored(profile: ProfileId, data: Vec<u8>) -> Credential {
    Credential::new(profile, CredentialType::WebAuthn, data, None)
}

/// A registered passkey: the server, the authenticator holding it and the
/// stored credential.
async fn registered(server: &WebAuthnServer) -> (SoftAuthenticator, Credential) {
    let mut key = SoftAuthenticator::new(ORIGIN, RP);
    let start = server
        .registration_start(handle(1), "alice", NO_PASSKEYS)
        .await
        .unwrap();
    let response = RegistrationResponse::parse(&key.register(&start.options)).unwrap();
    let passkey = server.registration_finish(&response).await.unwrap();
    assert_eq!(passkey.user_handle, handle(1));
    (key, stored(ProfileId::generate(), passkey.data))
}

async fn sign_in(
    server: &WebAuthnServer,
    key: &mut SoftAuthenticator,
    passkeys: &[Credential],
) -> SidResult<VerifiedAssertion> {
    let start = server
        .authentication_start(AssertionPurpose::SignIn, passkeys)
        .await?;
    let response = AssertionResponse::parse(&key.assert(&start.options))?;
    server
        .authentication_finish(AssertionPurpose::SignIn, &response, passkeys)
        .await
}

async fn discoverable(
    server: &WebAuthnServer,
    key: &mut SoftAuthenticator,
    association: WebAuthnUserHandle,
    passkeys: &[Credential],
) -> SidResult<VerifiedAssertion> {
    let start = server.discoverable_authentication_start().await?;
    let response = DiscoverableAssertionResponse::parse(&key.assert(&start.options))?;
    server
        .discoverable_authentication_finish(&response, association, passkeys)
        .await
}

fn is_auth_failure(result: &SidResult<VerifiedAssertion>) -> bool {
    matches!(result, Err(SidError::AuthenticationFailed(_)))
}

/// Registration asks for a discoverable, user-verified credential with the
/// account's handle as `user.id`, and offers only ES256 and RS256: no
/// algorithm, post-quantum or other, is enabled by the library's inventory.
#[tokio::test]
async fn test_registration_options() {
    let server = server();
    let start = server
        .registration_start(handle(7), "alice", NO_PASSKEYS)
        .await
        .unwrap();
    let options: serde_json::Value = serde_json::from_slice(&start.options).unwrap();
    let pk = &options["publicKey"];
    assert_eq!(pk["rp"]["id"], RP);
    assert_eq!(
        pk["user"]["id"],
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 16])
    );
    let selection = &pk["authenticatorSelection"];
    assert_eq!(selection["residentKey"], "required", "{selection}");
    assert_eq!(selection["userVerification"], "required", "{selection}");
    let algs: Vec<i64> = pk["pubKeyCredParams"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["alg"].as_i64().unwrap())
        .collect();
    assert_eq!(algs, [-7, -257]);
    assert_eq!(
        pk["challenge"],
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(start.state_key.as_bytes())
    );
}

/// A registered passkey signs in, is recorded with its new counter, and the
/// record keeps everything else byte for byte.
#[tokio::test]
async fn test_register_then_sign_in() {
    let server = server();
    let (mut key, passkey) = registered(&server).await;
    let verified = sign_in(&server, &mut key, std::slice::from_ref(&passkey))
        .await
        .unwrap();
    assert_eq!(verified.credential, passkey.id);
    assert!(verified.user_verified);
    assert_eq!(verified.key_amr, "swk");
    let updated = verified.updated_data.expect("the counter advanced");
    assert_ne!(updated, passkey.data.expose());
    assert_eq!(updated.len(), passkey.data.expose().len());
    assert_eq!(
        passkey_credential_id(&updated).unwrap(),
        passkey_credential_id(passkey.data.expose()).unwrap()
    );
}

/// The stored record round-trips: the next sign-in verifies against the
/// record the previous one wrote.
#[tokio::test]
async fn test_updated_record_signs_in_again() {
    let server = server();
    let (mut key, mut passkey) = registered(&server).await;
    for _ in 0..3 {
        let verified = sign_in(&server, &mut key, std::slice::from_ref(&passkey))
            .await
            .unwrap();
        passkey.data = verified.updated_data.unwrap().into();
    }
}

/// A discoverable sign-in verifies when the credential carries the handle
/// the account's association holds, and is refused for another account's
/// handle even though the signature is valid.
#[tokio::test]
async fn test_discoverable_sign_in_checks_the_association() {
    let server = server();
    let (mut key, passkey) = registered(&server).await;
    discoverable(&server, &mut key, handle(1), std::slice::from_ref(&passkey))
        .await
        .unwrap();
    assert!(is_auth_failure(
        &discoverable(&server, &mut key, handle(2), std::slice::from_ref(&passkey)).await
    ));
}

/// A returned user handle that is not the credential's is refused
/// (WebAuthn Level 3 §7.2 step 6).
#[tokio::test]
async fn test_wrong_user_handle_is_refused() {
    let server = server();
    let (mut key, passkey) = registered(&server).await;
    key.behavior.user_handle = Some(vec![9; 16]);
    assert!(is_auth_failure(
        &discoverable(&server, &mut key, handle(1), std::slice::from_ref(&passkey)).await
    ));
    assert!(is_auth_failure(
        &sign_in(&server, &mut key, std::slice::from_ref(&passkey)).await
    ));
}

/// An assertion by a credential the account does not hold is refused.
#[tokio::test]
async fn test_unknown_credential_is_refused() {
    let server = server();
    let (mut key, _) = registered(&server).await;
    let (_, other) = registered(&server).await;
    assert!(is_auth_failure(
        &discoverable(&server, &mut key, handle(1), std::slice::from_ref(&other)).await
    ));
}

/// Each relying-party check refuses the assertion on its own: origin, RP ID,
/// signature, user presence, user verification, and a signature counter
/// that does not advance past a positive stored one.
#[tokio::test]
async fn test_each_assertion_check_refuses() {
    type Break = fn(&mut SoftAuthenticator);
    let breaks: [(&str, Break); 8] = [
        // Backed up but not eligible is invalid (WebAuthn Level 3 §6.1.3).
        ("backup flags", |k| {
            k.behavior.backup_eligible = false;
            k.behavior.backed_up = true;
        }),
        // Backup eligibility is fixed at creation (§7.2 step 19).
        ("backup eligibility", |k| {
            k.behavior.backup_eligible = false;
            k.behavior.backed_up = false;
        }),
        ("origin", |k| {
            k.behavior.origin = "https://evil.example.com".into()
        }),
        ("rp id", |k| k.behavior.rp_id = "evil.example.com".into()),
        ("signature", |k| k.behavior.corrupt_signature = true),
        ("user presence", |k| k.behavior.user_present = false),
        ("user verification", |k| k.behavior.user_verified = false),
        ("counter", |k| k.behavior.counter = Some(1)),
    ];
    for (what, break_it) in breaks {
        let server = server();
        let (mut key, mut passkey) = registered(&server).await;
        // Advance the stored counter past 1 first.
        key.behavior.counter = Some(5);
        passkey.data = sign_in(&server, &mut key, std::slice::from_ref(&passkey))
            .await
            .unwrap()
            .updated_data
            .unwrap()
            .into();
        key.behavior.counter = None;
        break_it(&mut key);
        assert!(
            is_auth_failure(&sign_in(&server, &mut key, std::slice::from_ref(&passkey)).await),
            "a broken {what} signed in"
        );
    }
}

/// An authenticator without a signature counter (always 0) keeps signing in:
/// a zero counter is not a clone signal.
#[tokio::test]
async fn test_zero_counter_authenticator_signs_in() {
    let server = server();
    let (mut key, passkey) = registered(&server).await;
    key.behavior.counter = Some(0);
    for _ in 0..2 {
        sign_in(&server, &mut key, std::slice::from_ref(&passkey))
            .await
            .unwrap();
    }
}

/// A response is accepted once: replaying it finds no ceremony, and a state
/// of another purpose is not consumed as this one.
#[tokio::test]
async fn test_ceremony_is_single_use_and_bound_to_its_purpose() {
    let server = server();
    let (mut key, passkey) = registered(&server).await;
    let passkeys = std::slice::from_ref(&passkey);
    let start = server
        .authentication_start(AssertionPurpose::StepUp, passkeys)
        .await
        .unwrap();
    let response = AssertionResponse::parse(&key.assert(&start.options)).unwrap();
    assert!(is_auth_failure(
        &server
            .authentication_finish(AssertionPurpose::SignIn, &response, passkeys)
            .await
    ));

    let start = server
        .authentication_start(AssertionPurpose::SignIn, passkeys)
        .await
        .unwrap();
    let response = AssertionResponse::parse(&key.assert(&start.options)).unwrap();
    server
        .authentication_finish(AssertionPurpose::SignIn, &response, passkeys)
        .await
        .unwrap();
    assert!(is_auth_failure(
        &server
            .authentication_finish(AssertionPurpose::SignIn, &response, passkeys)
            .await
    ));
}

/// A ceremony finishes only at the origin it was started for.
#[tokio::test]
async fn test_a_ceremony_finishes_only_at_the_origin_it_started() {
    // What is tested: two relying parties of one RP ID share ceremony state
    // and keys but serve origins A and B. A ceremony started at A cannot be
    // finished at B with a response signed for B, for registration and for a
    // sign-in alike; the start's origin binds the ceremony. Bug prevented:
    // the finish checked only the
    // origin its own server serves, so a ceremony started for A completed at
    // any other origin admitted on the same store.
    const A: &str = "https://a.sid.example.com";
    const B: &str = "https://b.sid.example.com";
    let ceremonies: Arc<dyn CeremonyStateStore> = Arc::new(InProcessCeremonyState::new());
    let (a, b) = (server_at(A, ceremonies.clone()), server_at(B, ceremonies));

    let mut for_b = SoftAuthenticator::new(B, RP);
    let start = a
        .registration_start(handle(1), "alice", NO_PASSKEYS)
        .await
        .unwrap();
    let response = RegistrationResponse::parse(&for_b.register(&start.options)).unwrap();
    assert!(
        matches!(
            b.registration_finish(&response).await,
            Err(SidError::AuthenticationFailed(_))
        ),
        "a registration started at A finished at B"
    );

    let shared: Arc<dyn CeremonyStateStore> = Arc::new(InProcessCeremonyState::new());
    let (a, b) = (server_at(A, shared.clone()), server_at(B, shared));
    let mut key = SoftAuthenticator::new(A, RP);
    let start = a
        .registration_start(handle(1), "alice", NO_PASSKEYS)
        .await
        .unwrap();
    let response = RegistrationResponse::parse(&key.register(&start.options)).unwrap();
    let passkey = stored(
        ProfileId::generate(),
        a.registration_finish(&response).await.unwrap().data,
    );
    let passkeys = std::slice::from_ref(&passkey);
    let start = a
        .authentication_start(AssertionPurpose::SignIn, passkeys)
        .await
        .unwrap();
    key.behavior.origin = B.into();
    let response = AssertionResponse::parse(&key.assert(&start.options)).unwrap();
    assert!(
        is_auth_failure(
            &b.authentication_finish(AssertionPurpose::SignIn, &response, passkeys)
                .await
        ),
        "a sign-in started at A finished at B"
    );
}

/// What is tested: one origin, `https://login.example.com`, is valid for RP
/// IDs `login.example.com` and `example.com`. A ceremony started under the
/// first cannot be finished by a relying party of the second sharing the
/// store and keys, even with a response correct for the second: the start's
/// RP ID binds the ceremony, for registration and for a sign-in. Bug
/// prevented: the library keeps no RP ID in its server state, so a finish
/// under another RP ID of the same origin verified the response against its
/// own RP ID and completed the ceremony.
#[tokio::test]
async fn test_a_ceremony_finishes_only_under_the_rp_id_it_started() {
    const ORIGIN: &str = "https://login.example.com";
    let relying_party = |rp: &str, store: Arc<dyn CeremonyStateStore>| {
        WebAuthnServer::new(rp, &Url::parse(ORIGIN).unwrap(), store, key_manager())
            .expect("WebAuthn server creation should succeed")
    };
    let store: Arc<dyn CeremonyStateStore> = Arc::new(InProcessCeremonyState::new());
    let (narrow, wide) = (
        relying_party("login.example.com", store.clone()),
        relying_party("example.com", store),
    );

    // Registration: started under login.example.com, answered for example.com.
    let mut for_wide = SoftAuthenticator::new(ORIGIN, "example.com");
    let start = narrow
        .registration_start(handle(1), "alice", NO_PASSKEYS)
        .await
        .unwrap();
    let response = RegistrationResponse::parse(&for_wide.register(&start.options)).unwrap();
    assert!(
        matches!(
            wide.registration_finish(&response).await,
            Err(SidError::AuthenticationFailed(_))
        ),
        "a registration started under one RP ID finished under another"
    );

    // Sign-in: a passkey of example.com, the ceremony started under
    // login.example.com and finished under example.com.
    let mut key = SoftAuthenticator::new(ORIGIN, "example.com");
    let start = wide
        .registration_start(handle(2), "bob", NO_PASSKEYS)
        .await
        .unwrap();
    let response = RegistrationResponse::parse(&key.register(&start.options)).unwrap();
    let passkey = stored(
        ProfileId::generate(),
        wide.registration_finish(&response).await.unwrap().data,
    );
    let passkeys = std::slice::from_ref(&passkey);
    let start = narrow
        .authentication_start(AssertionPurpose::SignIn, passkeys)
        .await
        .unwrap();
    // The client answers the challenge as a request of example.com.
    let mut options: serde_json::Value = serde_json::from_slice(&start.options).unwrap();
    let request = options
        .get_mut("publicKey")
        .unwrap_or_else(|| panic!("options carry publicKey"));
    request["rpId"] = "example.com".into();
    let response =
        AssertionResponse::parse(&key.assert(&serde_json::to_vec(&options).unwrap())).unwrap();
    assert!(
        is_auth_failure(
            &wide
                .authentication_finish(AssertionPurpose::SignIn, &response, passkeys)
                .await
        ),
        "a sign-in started under one RP ID finished under another"
    );
}

/// A ceremony started on one replica finishes on another sharing the store.
#[tokio::test]
async fn test_ceremony_finishes_on_another_replica() {
    let ceremonies: Arc<dyn CeremonyStateStore> = Arc::new(InProcessCeremonyState::new());
    let (a, b) = (server_on(ceremonies.clone()), server_on(ceremonies));
    let mut key = SoftAuthenticator::new(ORIGIN, RP);
    let start = a
        .registration_start(handle(1), "alice", NO_PASSKEYS)
        .await
        .unwrap();
    let response = RegistrationResponse::parse(&key.register(&start.options)).unwrap();
    b.registration_finish(&response).await.unwrap();
}

/// A registration from another origin or for another RP is refused, and its
/// ceremony is spent.
#[tokio::test]
async fn test_registration_checks_origin_and_rp() {
    for wrong_origin in [true, false] {
        let server = server();
        let mut key = SoftAuthenticator::new(ORIGIN, RP);
        if wrong_origin {
            key.behavior.origin = "https://evil.example.com".into();
        } else {
            key.behavior.rp_id = "evil.example.com".into();
        }
        let start = server
            .registration_start(handle(1), "alice", NO_PASSKEYS)
            .await
            .unwrap();
        let response = RegistrationResponse::parse(&key.register(&start.options)).unwrap();
        assert!(matches!(
            server.registration_finish(&response).await,
            Err(SidError::AuthenticationFailed(_))
        ));
    }
}

/// What is tested: a registration whose attestation is in a format CE does
/// not verify (here `tpm`, with no statement) is refused, never stored as
/// unattested. Bug prevented: an attestation the server cannot check
/// relabelled as `none` and the passkey registered as if none had been
/// offered.
#[tokio::test]
async fn test_an_unverified_attestation_format_is_refused() {
    let server = server();
    let mut key = SoftAuthenticator::new(ORIGIN, RP);
    let start = server
        .registration_start(handle(1), "alice", NO_PASSKEYS)
        .await
        .unwrap();
    let mut json: serde_json::Value =
        serde_json::from_slice(&key.register(&start.options)).unwrap();
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let object = b64
        .decode(json["response"]["attestationObject"].as_str().unwrap())
        .unwrap();
    // CBOR text "none" (0x64 n o n e) becomes "tpm" (0x63 t p m): the map
    // stays well formed, its format is one CE does not verify.
    let none = [0x64, b'n', b'o', b'n', b'e'];
    let at = object
        .windows(none.len())
        .position(|w| w == none)
        .expect("a none attestation");
    let mut changed = object[..at].to_vec();
    changed.extend_from_slice(&[0x63, b't', b'p', b'm']);
    changed.extend_from_slice(&object[at + none.len()..]);
    json["response"]["attestationObject"] = b64.encode(changed).into();
    let response = RegistrationResponse::parse(&serde_json::to_vec(&json).unwrap())
        .expect("still a registration response");
    assert!(matches!(
        server.registration_finish(&response).await,
        Err(SidError::AuthenticationFailed(_))
    ));
}

/// Responses are Level 3 JSON: one without `clientExtensionResults` is not
/// a WebAuthn response.
#[tokio::test]
async fn test_responses_parse_strictly() {
    let server = server();
    let mut key = SoftAuthenticator::new(ORIGIN, RP);
    let start = server
        .registration_start(handle(1), "alice", NO_PASSKEYS)
        .await
        .unwrap();
    let mut json: serde_json::Value =
        serde_json::from_slice(&key.register(&start.options)).unwrap();
    json.as_object_mut()
        .unwrap()
        .remove("clientExtensionResults");
    assert!(matches!(
        RegistrationResponse::parse(&serde_json::to_vec(&json).unwrap()),
        Err(SidError::Validation(_))
    ));
    assert!(matches!(
        AssertionResponse::parse(b"{}"),
        Err(SidError::Validation(_))
    ));
}

/// Existing passkeys are excluded from a new registration.
#[tokio::test]
async fn test_existing_passkeys_are_excluded() {
    let server = server();
    let (_, passkey) = registered(&server).await;
    let start = server
        .registration_start(handle(1), "alice", std::slice::from_ref(&passkey))
        .await
        .unwrap();
    let options: serde_json::Value = serde_json::from_slice(&start.options).unwrap();
    let excluded = options["publicKey"]["excludeCredentials"]
        .as_array()
        .unwrap();
    assert_eq!(excluded.len(), 1);
    assert_eq!(
        excluded[0]["id"],
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(passkey_credential_id(passkey.data.expose()).unwrap())
    );
}

/// An account without passkeys gets no assertion ceremony.
#[tokio::test]
async fn test_sign_in_needs_a_passkey() {
    assert!(matches!(
        server()
            .authentication_start(AssertionPurpose::SignIn, &[] as &[Credential])
            .await,
        Err(SidError::AuthenticationFailed(_))
    ));
}

/// A stored record that does not decode is a loud internal error, never a
/// skipped credential.
#[tokio::test]
async fn test_corrupt_record_fails_loudly() {
    let server = server();
    let (mut key, passkey) = registered(&server).await;
    let mut bytes = passkey.data.expose().to_vec();
    bytes.push(0);
    let corrupt = stored(passkey.profile_id, bytes);
    assert!(matches!(
        server
            .authentication_start(AssertionPurpose::SignIn, std::slice::from_ref(&corrupt))
            .await,
        Err(SidError::Internal(_))
    ));
    assert!(matches!(
        discoverable(&server, &mut key, handle(1), &[corrupt, passkey]).await,
        Err(SidError::Internal(_))
    ));
}

/// What a stored passkey shows: the soft authenticator's synced platform
/// passkey, `none` attestation, user verified at registration.
#[tokio::test]
async fn test_passkey_info() {
    let (_, passkey) = registered(&server()).await;
    let info = passkey_info(passkey.data.expose()).unwrap();
    assert_eq!(
        info,
        PasskeyInfo {
            transports: vec![PasskeyTransport::Hybrid, PasskeyTransport::Internal],
            backup_eligible: true,
            backed_up: true,
            attachment: PasskeyAttachment::Platform,
            attestation_format: "none",
            user_verified: true,
            key_amr: "swk",
        }
    );
}

/// `hwk` needs both a device-bound key and only roaming transports.
#[test]
fn test_key_method() {
    use structured_webauthn::response::AuthTransports;
    let transports = |names: &[&str]| -> AuthTransports {
        serde_json::from_value(serde_json::json!(names)).unwrap()
    };
    assert_eq!(method_of(transports(&["usb"]), Backup::NotEligible), "hwk");
    assert_eq!(
        method_of(transports(&["nfc", "usb"]), Backup::NotEligible),
        "hwk"
    );
    assert_eq!(method_of(transports(&["usb"]), Backup::Eligible), "swk");
    assert_eq!(
        method_of(transports(&["internal"]), Backup::NotEligible),
        "swk"
    );
    assert_eq!(
        method_of(transports(&["usb", "hybrid"]), Backup::NotEligible),
        "swk"
    );
    assert_eq!(method_of(transports(&[]), Backup::NotEligible), "swk");
}

/// The RP origin must be on the RP ID.
#[test]
fn test_origin_must_be_on_the_rp() {
    let new = |origin: &str| {
        WebAuthnServer::new(
            RP,
            &Url::parse(origin).unwrap(),
            Arc::new(InProcessCeremonyState::new()),
            key_manager(),
        )
    };
    assert!(new("https://auth.sid.example.com").is_ok());
    assert!(new("https://example.com").is_err());
    assert!(new("https://notsid.example.com.evil").is_err());
}

/// A local installation reached at `http://localhost` is a relying party for
/// `localhost`, the value the published Compose files name.
#[test]
fn test_localhost_is_a_relying_party() {
    let server = WebAuthnServer::new(
        "localhost",
        &Url::parse("http://localhost:8090").unwrap(),
        Arc::new(InProcessCeremonyState::new()),
        key_manager(),
    )
    .expect("localhost serves passkeys locally");
    assert_eq!(server.rp_id(), "localhost");
}

/// A passkey records its key and proof of possession; `mfa` only when the
/// authenticator verified the user, and never a biometric/PIN method, which
/// WebAuthn does not reveal (RFC 8176 §2 lists methods actually used).
#[test]
fn test_passkey_amr_adds_mfa_only_with_user_verification() {
    assert_eq!(passkey_amr("swk", true), ["swk", "pop", "mfa"]);
    assert_eq!(passkey_amr("hwk", true), ["hwk", "pop", "mfa"]);
    assert_eq!(passkey_amr("swk", false), ["swk", "pop"]);
    assert_eq!(passkey_amr("hwk", false), ["hwk", "pop"]);
}

/// A store holding `passkey` under a stored profile of its own.
async fn store_with(passkey: &mut Credential) -> sid_storage::sqlite::SqliteBackend {
    use sid_plugin::StorageBackend;
    let store = sid_storage::sqlite::SqliteBackend::new_in_memory()
        .await
        .expect("in-memory SQLite");
    let profile =
        sid_core::models::Profile::new(Some(format!("u{}", uuid::Uuid::now_v7().simple())));
    store
        .create_profile(&profile, AuditEntry::system("test", "profile").into())
        .await
        .unwrap();
    passkey.profile_id = profile.id;
    store
        .create_credential(passkey, AuditEntry::system("test", "passkey").into())
        .await
        .unwrap();
    store
}

/// A recorded assertion stores the passkey's new counter and yields the
/// fence of what it stored: the next sign-in verifies against that record,
/// and the fence names it.
#[tokio::test]
async fn test_recorded_use_stores_the_new_record_and_its_fence() {
    let server = server();
    let (mut key, mut passkey) = registered(&server).await;
    let store = store_with(&mut passkey).await;
    let verified = sign_in(&server, &mut key, std::slice::from_ref(&passkey))
        .await
        .unwrap();
    let updated = verified.updated_data.clone().expect("the counter advanced");

    let fence = record_passkey_use(&store, std::slice::from_ref(&passkey), &verified)
        .await
        .unwrap()
        .expect("recorded");
    assert_eq!(fence.id, passkey.id);
    assert_eq!(fence.data.expose(), updated.as_slice());
    let stored = store.get_credential(passkey.id).await.unwrap().unwrap();
    assert_eq!(stored.data.expose(), updated.as_slice());
    assert!(stored.last_used_at.is_some());
}

/// Of two assertions racing on one key, only the first is recorded: the
/// second compares against a record that moved and writes nothing, so a
/// cloned key cannot sign in alongside the original.
#[tokio::test]
async fn test_a_lost_race_records_nothing() {
    let server = server();
    let (mut key, mut passkey) = registered(&server).await;
    let store = store_with(&mut passkey).await;
    let first = sign_in(&server, &mut key, std::slice::from_ref(&passkey))
        .await
        .unwrap();
    let second = sign_in(&server, &mut key, std::slice::from_ref(&passkey))
        .await
        .unwrap();
    assert!(
        record_passkey_use(&store, std::slice::from_ref(&passkey), &first)
            .await
            .unwrap()
            .is_some()
    );
    // Read before the first was recorded, the second compares against the
    // old record.
    assert!(
        record_passkey_use(&store, std::slice::from_ref(&passkey), &second)
            .await
            .unwrap()
            .is_none()
    );
    let stored = store.get_credential(passkey.id).await.unwrap().unwrap();
    assert_eq!(stored.data.expose(), first.updated_data.unwrap().as_slice());
}

/// A passkey revoked after its assertion verified records nothing, with or
/// without a counter change, so a sign-in in flight cannot finish on it.
#[tokio::test]
async fn test_a_revoked_passkey_records_nothing() {
    let server = server();
    let (mut key, mut passkey) = registered(&server).await;
    let store = store_with(&mut passkey).await;
    // A second credential, so the passkey is not the last primary one.
    let mut other = stored(passkey.profile_id, Vec::new());
    other.credential_type = CredentialType::Opaque;
    store
        .create_credential(&other, AuditEntry::system("test", "password").into())
        .await
        .unwrap();
    let advanced = sign_in(&server, &mut key, std::slice::from_ref(&passkey))
        .await
        .unwrap();
    key.behavior.counter = Some(0);
    let unchanged = sign_in(&server, &mut key, std::slice::from_ref(&passkey))
        .await
        .unwrap();
    assert!(unchanged.updated_data.is_none());
    store
        .revoke_credential(passkey.id, AuditEntry::system("test", "revoke").into())
        .await
        .unwrap();
    for verified in [&advanced, &unchanged] {
        assert!(
            record_passkey_use(&store, std::slice::from_ref(&passkey), verified)
                .await
                .unwrap()
                .is_none()
        );
    }
}

/// An assertion is recorded only on a passkey among those it was verified
/// against: another account's list records nothing.
#[tokio::test]
async fn test_a_passkey_not_listed_records_nothing() {
    let server = server();
    let (mut key, mut passkey) = registered(&server).await;
    let store = store_with(&mut passkey).await;
    let verified = sign_in(&server, &mut key, std::slice::from_ref(&passkey))
        .await
        .unwrap();
    let (_, unrelated) = registered(&server).await;
    assert!(
        record_passkey_use(&store, std::slice::from_ref(&unrelated), &verified)
            .await
            .unwrap()
            .is_none()
    );
}
