use super::*;
use secrecy::ExposeSecret;

fn basic(raw: &str) -> String {
    format!("Basic {}", STANDARD.encode(raw))
}

fn parse(
    authorization: Option<&str>,
    client_id: Option<&str>,
    secret: Option<&str>,
    assertion: Option<&str>,
) -> Result<ClientAuthentication, ClientRefusal> {
    ClientAuthentication::from_request(
        authorization,
        client_id,
        secret,
        assertion,
        Some(JWT_BEARER_ASSERTION_TYPE),
    )
}

/// Each method is recognized with its client and credential.
#[test]
fn test_methods() {
    let auth = parse(Some(&basic("app:s3cret")), None, None, None).unwrap();
    assert_eq!(auth.method(), TokenEndpointAuthMethod::ClientSecretBasic);
    assert_eq!(auth.client_id(), "app");
    assert_eq!(auth.secret().unwrap().expose_secret(), "s3cret");

    let auth = parse(None, Some("app"), Some("s3cret"), None).unwrap();
    assert_eq!(auth.method(), TokenEndpointAuthMethod::ClientSecretPost);
    assert_eq!(auth.secret().unwrap().expose_secret(), "s3cret");

    let auth = parse(None, Some("app"), None, Some("jwt")).unwrap();
    assert_eq!(auth.method(), TokenEndpointAuthMethod::PrivateKeyJwt);
    assert!(auth.secret().is_none());

    let auth = parse(None, Some("app"), None, None).unwrap();
    assert_eq!(auth.method(), TokenEndpointAuthMethod::None);
    assert_eq!(auth.client_id(), "app");
}

/// Basic credentials are form-urlencoded before encoding (RFC 6749 §2.3.1);
/// only the first colon separates them (RFC 7617 §2); the scheme name is
/// case-insensitive.
#[test]
fn test_basic_decoding() {
    let auth = parse(Some(&basic("my%3Aapp:a%2Bb+c:d%")), None, None, None).unwrap();
    assert_eq!(auth.client_id(), "my:app");
    assert_eq!(auth.secret().unwrap().expose_secret(), "a+b c:d%");

    let lower = format!("basic {}", STANDARD.encode("app:s"));
    assert_eq!(
        parse(Some(&lower), None, None, None).unwrap().client_id(),
        "app"
    );
}

/// A Basic value that does not decode to `id:secret` fails authentication.
#[test]
fn test_malformed_basic_is_invalid_client() {
    for value in [
        "Basic !!!".to_string(),
        basic("no-colon"),
        basic(":secret"),
        format!("Basic {}", STANDARD.encode([0xff, b':', b's'])),
        basic("app%ff:s"),
    ] {
        assert!(
            matches!(
                parse(Some(&value), None, None, None),
                Err(ClientRefusal::Refused)
            ),
            "{value}"
        );
    }
}

/// Another Authorization scheme is not a client credential.
#[test]
fn test_other_scheme_is_ignored() {
    let auth = parse(Some("Bearer abc"), Some("app"), Some("s"), None).unwrap();
    assert_eq!(auth.method(), TokenEndpointAuthMethod::ClientSecretPost);
}

/// More than one method, or a body client_id contradicting Basic, is
/// `invalid_request` (RFC 6749 §5.2); the same client_id repeated is fine.
#[test]
fn test_ambiguous_requests_are_invalid_request() {
    let b = basic("app:s");
    for (authorization, client_id, secret, assertion) in [
        (Some(b.as_str()), None, Some("s"), None),
        (Some(b.as_str()), None, None, Some("jwt")),
        (None, Some("app"), Some("s"), Some("jwt")),
        (Some(b.as_str()), Some("other"), None, None),
    ] {
        assert!(matches!(
            parse(authorization, client_id, secret, assertion),
            Err(ClientRefusal::Malformed)
        ));
    }
    assert!(parse(Some(&b), Some("app"), None, None).is_ok());
}

/// Without Basic, the client must name itself; an empty value is omitted
/// (RFC 6749 §3.2).
#[test]
fn test_missing_client_id_is_invalid_request() {
    assert!(matches!(
        parse(None, None, Some("s"), None),
        Err(ClientRefusal::Malformed)
    ));
    assert!(matches!(
        parse(None, Some(""), None, None),
        Err(ClientRefusal::Malformed)
    ));
    let auth = parse(None, Some("app"), Some(""), Some("")).unwrap();
    assert_eq!(auth.method(), TokenEndpointAuthMethod::None);
}

/// An assertion of an unsupported type cannot authenticate the client
/// (RFC 7521 §4.2.1).
#[test]
fn test_unsupported_assertion_type_is_invalid_client() {
    let result = ClientAuthentication::from_request(
        None,
        Some("app"),
        None,
        Some("jwt"),
        Some("urn:example:other"),
    );
    assert!(matches!(result, Err(ClientRefusal::Refused)));
}

mod verify {
    use std::sync::Arc;

    use super::*;
    use crate::client_assertion::AssertionJtiLog;
    use crate::oauth2::OAuth2Server;
    use jiff::Timestamp;
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use sid_core::models::*;

    const ISSUER: &str = "https://sid.example.com/i/cabinet";
    const CLIENT: &str = "cabinet";
    const PRIVATE_PEM: &[u8] = include_bytes!("../../tests/fixtures/test_ed25519_private.pem");
    const PUBLIC_PEM: &[u8] = include_bytes!("../../tests/fixtures/test_ed25519_public.pem");

    fn oauth2() -> OAuth2Server {
        OAuth2Server::new(crate::jwt::TokenIssuance::default())
    }

    /// The registered key of [`PRIVATE_PEM`] as a JWK set.
    fn keys() -> ClientKeySet {
        let pem = std::str::from_utf8(PUBLIC_PEM).unwrap();
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let der = STANDARD.decode(body).unwrap();
        let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&der[12..]);
        ClientKeySet::try_from(serde_json::json!({
            "keys": [{"kty": "OKP", "crv": "Ed25519", "x": x, "kid": "k1"}]
        }))
        .unwrap()
    }

    /// An active confidential web client authenticating with `private_key_jwt`.
    pub(super) fn client() -> OAuth2Client {
        OAuth2Client {
            client_id: CLIENT.into(),
            project_id: ProjectId::SYSTEM,
            application_id: ApplicationId::generate(),
            default_resource: None,
            application_type: ApplicationType::Web,
            client_secret_hash: None,
            jwks: Some(keys()),
            participant_admission: None,
            redirect_uris: vec!["https://cabinet.example/callback".into()],
            allowed_scopes: vec!["account".into()],
            grant_types: vec!["authorization_code".into(), "refresh_token".into()],
            client_name: "Cabinet".into(),
            logo_uri: None,
            active: true,
            token_endpoint_auth_method: TokenEndpointAuthMethod::PrivateKeyJwt,
            response_types: vec!["code".into()],
            subject_type: SubjectType::Public,
            id_token_signed_response_alg: sid_core::models::SigningAlgorithm::Rs256,
            sector_identifier_uri: None,
            contacts: vec![],
            client_id_issued_at: Timestamp::now(),
            client_secret_expires_at: None,
            registration_iat: None,
            registration_access_token_hash: None,
            required_acr: None,
            required_amr: vec![],
            enforcement_mode: EnforcementMode::Audit,
            min_device_assurance: None,
            require_verified_email: None,
            require_verified_phone: None,
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            backchannel_logout_retries: sid_core::models::LogoutRetries::DEFAULT,
            post_logout_redirect_uris: vec![],
            dpop: Default::default(),
            claim_mappings: vec![],
            claim_requests: vec![],
            login_strategy: LoginStrategy::LocalFirst,
            show_federation_button: true,
            federation_timeout_ms: 500,
            unified_input: false,
            org_id: None,
            revision: 0,
            created_at: Timestamp::now(),
        }
    }

    /// An assertion of [`CLIENT`] for `audience`, signed with its key.
    pub(super) fn assertion(audience: &str, jti: &str) -> ClientAuthentication {
        let now = Timestamp::now().as_second();
        let claims = serde_json::json!({
            "iss": CLIENT, "sub": CLIENT, "aud": audience,
            "exp": now + 120, "iat": now, "jti": jti,
        });
        let header = Header {
            kid: Some("k1".into()),
            ..Header::new(Algorithm::EdDSA)
        };
        let jwt = encode(
            &header,
            &claims,
            &EncodingKey::from_ed_pem(PRIVATE_PEM).unwrap(),
        )
        .unwrap();
        ClientAuthentication::Assertion {
            client_id: CLIENT.into(),
            assertion: jwt,
        }
    }

    fn token_endpoint() -> String {
        crate::issuer::token_endpoint(ISSUER)
    }

    fn post(secret: &str) -> ClientAuthentication {
        ClientAuthentication::Post {
            client_id: CLIENT.into(),
            secret: SecretBox::new(Box::new(secret.to_owned())),
        }
    }

    fn jti_cache() -> AssertionJtiLog {
        AssertionJtiLog::new(Arc::new(sid_plugin::InProcessCeremonyState::new()))
    }

    async fn verify(
        auth: &ClientAuthentication,
        client: &OAuth2Client,
        cache: &AssertionJtiLog,
    ) -> Result<(), ClientRefusal> {
        auth.verify(client, ISSUER, &oauth2(), cache).await
    }

    fn refused(result: Result<(), ClientRefusal>) -> bool {
        matches!(result, Err(ClientRefusal::Refused))
    }

    // An assertion for this issuer's token endpoint authenticates the client
    // once; the same assertion again is a replay (RFC 7523 §3 item 7), and one
    // for another audience never authenticates it (RFC 7523 §3 item 3).
    #[tokio::test]
    async fn test_assertion_for_this_token_endpoint_once() {
        let cache = jti_cache();
        let first = assertion(&token_endpoint(), "jti-1");
        verify(&first, &client(), &cache).await.unwrap();
        assert!(refused(verify(&first, &client(), &cache).await));
        let elsewhere = assertion("https://sid.example.com/i/other/oauth2/token", "jti-2");
        assert!(refused(verify(&elsewhere, &client(), &cache).await));
    }

    // An inactive client, another client's request, a client without
    // registered keys and a method other than the registered one are refused.
    #[tokio::test]
    async fn test_client_mismatches_are_refused() {
        let cache = jti_cache();
        let inactive = OAuth2Client {
            active: false,
            ..client()
        };
        let other = OAuth2Client {
            client_id: "other".into(),
            ..client()
        };
        let keyless = OAuth2Client {
            jwks: None,
            ..client()
        };
        for (n, registered) in [inactive, other, keyless].iter().enumerate() {
            let auth = assertion(&token_endpoint(), &format!("jti-mismatch-{n}"));
            assert!(refused(verify(&auth, registered, &cache).await), "{n}");
        }
        assert!(refused(verify(&post("s3cret"), &client(), &cache).await));
    }

    // A public client presents no credential (RFC 6749 §2.1); presenting one
    // is refused.
    #[tokio::test]
    async fn test_public_client_presents_no_credential() {
        let cache = jti_cache();
        let public = OAuth2Client {
            token_endpoint_auth_method: TokenEndpointAuthMethod::None,
            jwks: None,
            ..client()
        };
        let none = ClientAuthentication::None {
            client_id: CLIENT.into(),
        };
        verify(&none, &public, &cache).await.unwrap();
        assert!(refused(verify(&post("s3cret"), &public, &cache).await));
    }

    // A secret client is authenticated by its secret only.
    #[tokio::test]
    async fn test_secret_client() {
        let cache = jti_cache();
        let secret_client = OAuth2Client {
            token_endpoint_auth_method: TokenEndpointAuthMethod::ClientSecretPost,
            client_secret_hash: Some(
                OAuth2Server::hash_client_secret("s3cret")
                    .unwrap()
                    .into_bytes(),
            ),
            jwks: None,
            ..client()
        };
        verify(&post("s3cret"), &secret_client, &cache)
            .await
            .unwrap();
        assert!(refused(
            verify(&post("wrong"), &secret_client, &cache).await
        ));
    }

    // An unreachable replay record cannot rule out a replay: the assertion is
    // not accepted, and the failure is told apart from a bad credential.
    #[tokio::test]
    async fn test_unreachable_replay_record_is_not_success() {
        let cache = AssertionJtiLog::new(Arc::new(crate::test_support::DownCeremonies));
        let auth = assertion(&token_endpoint(), "jti-down");
        assert!(matches!(
            verify(&auth, &client(), &cache).await,
            Err(ClientRefusal::ReplayRecordUnavailable(_))
        ));
    }
}

/// The one sequence every issuer's endpoints establish their client by.
mod authenticated {
    use std::sync::Arc;

    use super::*;
    use crate::client_assertion::AssertionJtiLog;
    use crate::oauth2::OAuth2Server;
    use sid_core::models::{Application, ApplicationId, AuditEntry, MutationContext, ProjectId};

    fn ctx() -> MutationContext {
        AuditEntry::system("test", "client").into()
    }

    /// The installation's issuer handle, its store and a public client of
    /// the installation's organization, `active` or not.
    async fn installation(
        active: bool,
    ) -> (
        crate::issuer::IssuerRegistry,
        String,
        Arc<dyn sid_plugin::storage::StorageBackend>,
        OAuth2Client,
    ) {
        let (issuers, issuer, storage) = crate::test_support::installation().await;
        storage.ensure_system_project(ctx()).await.unwrap();
        let now = jiff::Timestamp::now();
        let app = Application {
            id: ApplicationId::generate(),
            project_id: ProjectId::SYSTEM,
            name: "Reader".into(),
            system: None,
            operated_by_organization: false,
            pages: None,
            revision: 0,
            created_at: now,
            updated_at: now,
        };
        let mut client = crate::test_support::client_of(&app, issuer.recipient_org);
        client.token_endpoint_auth_method = TokenEndpointAuthMethod::None;
        client.active = active;
        storage
            .create_application(&app, Some(&client), None, ctx())
            .await
            .unwrap();
        (issuers, issuer.handle.to_string(), storage, client)
    }

    async fn authenticate(
        issuers: &crate::issuer::IssuerRegistry,
        handle: &str,
        storage: &dyn sid_plugin::storage::StorageBackend,
        auth: &ClientAuthentication,
    ) -> Result<(OAuth2Client, OidcIssuer), ClientRefusal> {
        authenticated_client::<sid_core::Error>(
            storage,
            issuers,
            (handle, auth),
            (
                &OAuth2Server::new(crate::jwt::TokenIssuance::default()),
                &AssertionJtiLog::new(Arc::new(sid_plugin::InProcessCeremonyState::new())),
            ),
            &EveryServedClient,
        )
        .await
        .expect("the store answers")
    }

    fn naming(client: &str) -> ClientAuthentication {
        ClientAuthentication::None {
            client_id: client.into(),
        }
    }

    // An active client the issuer serves is established with that issuer,
    // by the credential its registered method asks (none for a public one).
    #[tokio::test]
    async fn a_served_active_client_is_established_with_its_issuer() {
        let (issuers, handle, storage, client) = installation(true).await;
        let (found, issuer) = authenticate(
            &issuers,
            &handle,
            storage.as_ref(),
            &naming(&client.client_id),
        )
        .await
        .unwrap();
        assert_eq!(found.client_id, client.client_id);
        assert_eq!(issuer.handle.to_string(), handle);
    }

    // An unknown client, an inactive one and one asking at an issuer that
    // does not serve it are each refused like a wrong credential. Bug
    // prevented: each issuer repeated this sequence and could diverge.
    #[tokio::test]
    async fn an_unknown_inactive_or_unserved_client_is_refused_alike() {
        let (issuers, handle, storage, _) = installation(true).await;
        assert!(matches!(
            authenticate(&issuers, &handle, storage.as_ref(), &naming("nobody")).await,
            Err(ClientRefusal::Refused)
        ));
        let (issuers, handle, storage, inactive) = installation(false).await;
        assert!(matches!(
            authenticate(
                &issuers,
                &handle,
                storage.as_ref(),
                &naming(&inactive.client_id)
            )
            .await,
            Err(ClientRefusal::Refused)
        ));
        // An endpoint of an issuer that does not serve the client.
        let (issuers, _, storage, served) = installation(true).await;
        assert!(matches!(
            authenticate(
                &issuers,
                "elsewhere",
                storage.as_ref(),
                &naming(&served.client_id)
            )
            .await,
            Err(ClientRefusal::Refused)
        ));
    }

    // An issuer's own admission of a client is decided before its
    // credential is verified: a `private_key_jwt` client it refuses spends
    // no assertion, and the same assertion authenticates it once admitted.
    // Bug prevented: the admission ran after verification, so a refused
    // client's assertion was recorded as used.
    #[tokio::test]
    async fn a_client_the_issuer_refuses_spends_no_assertion() {
        let (issuers, issuer, storage) = crate::test_support::installation().await;
        storage.ensure_system_project(ctx()).await.unwrap();
        let now = jiff::Timestamp::now();
        let app = Application {
            id: ApplicationId::generate(),
            project_id: ProjectId::SYSTEM,
            name: "Cabinet".into(),
            system: None,
            operated_by_organization: false,
            pages: None,
            revision: 0,
            created_at: now,
            updated_at: now,
        };
        let mut client = super::verify::client();
        client.application_id = app.id;
        client.org_id = Some(issuer.recipient_org);
        storage
            .create_application(&app, Some(&client), None, ctx())
            .await
            .unwrap();
        let auth = super::verify::assertion(
            &crate::issuer::token_endpoint(&issuer.canonical_url),
            "jti-once",
        );
        let jti_log = AssertionJtiLog::new(Arc::new(sid_plugin::InProcessCeremonyState::new()));
        let oauth2 = OAuth2Server::new(crate::jwt::TokenIssuance::default());
        let handle = issuer.handle.to_string();

        /// An issuer whose admission of the client cannot be decided.
        struct Unreadable;
        impl ClientAdmission<sid_core::Error> for Unreadable {
            fn admit<'a>(
                &'a self,
                _: &'a OAuth2Client,
            ) -> impl std::future::Future<Output = Result<(), sid_core::Error>> + Send + 'a
            {
                std::future::ready(Err(sid_core::Error::Storage("admission unreadable".into())))
            }
        }
        let refused = authenticated_client::<sid_core::Error>(
            storage.as_ref(),
            &issuers,
            (&handle, &auth),
            (&oauth2, &jti_log),
            &Unreadable,
        )
        .await;
        assert!(refused.is_err(), "the issuer's refusal is its answer");

        let admitted = authenticated_client::<sid_core::Error>(
            storage.as_ref(),
            &issuers,
            (&handle, &auth),
            (&oauth2, &jti_log),
            &EveryServedClient,
        )
        .await
        .unwrap();
        assert!(admitted.is_ok(), "the unspent assertion authenticates");
    }

    // A report proves its client: a public client that only names itself
    // is refused before any lookup, a credential is admitted to it.
    #[test]
    fn only_a_credential_may_report() {
        assert!(matches!(
            crate::grant::report::may_report(&naming("site")),
            Err(ClientRefusal::Refused)
        ));
        assert!(
            crate::grant::report::may_report(&ClientAuthentication::Post {
                client_id: "site".into(),
                secret: secrecy::SecretBox::new(Box::new("s".into())),
            })
            .is_ok()
        );
    }
}

#[test]
fn test_token_error_codes() {
    use crate::oauth2::TokenError;
    assert_eq!(TokenError::InvalidClient.code(), "invalid_client");
    assert_eq!(TokenError::InvalidDpopProof.code(), "invalid_dpop_proof");
    assert_eq!(
        TokenError::UnsupportedGrantType.code(),
        "unsupported_grant_type"
    );
    assert_eq!(
        TokenError::AuthorizationPending.code(),
        "authorization_pending"
    );
    assert_eq!(TokenError::SlowDown.code(), "slow_down");
    assert_eq!(TokenError::ExpiredToken.code(), "expired_token");
}
