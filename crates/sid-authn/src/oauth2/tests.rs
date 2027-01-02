// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;

use super::*;
use crate::jwt::JwtService;
use sid_core::models::LoginStrategy;

fn create_test_jwt() -> Arc<JwtService> {
    let private_pem = include_bytes!("../../tests/fixtures/test_ed25519_private.pem");
    let public_pem = include_bytes!("../../tests/fixtures/test_ed25519_public.pem");
    Arc::new(
        JwtService::new(
            private_pem,
            public_pem,
            "https://sid.example.com".to_string(),
        )
        .expect("JWT creation failed"),
    )
}

fn create_test_client() -> OAuth2Client {
    OAuth2Client {
        client_id: "test-client".to_string(),
        project_id: sid_core::models::ProjectId::SYSTEM,
        application_id: sid_core::models::ApplicationId::generate(),
        default_resource: None,
        application_type: sid_core::models::ApplicationType::Spa,
        client_secret_hash: None, // public client
        jwks: None,
        participant_admission: None,
        redirect_uris: vec!["https://app.sid.example.com/callback".to_string()],
        allowed_scopes: vec![
            "openid".to_string(),
            "profile".to_string(),
            "email".to_string(),
        ],
        grant_types: vec![
            "authorization_code".to_string(),
            "refresh_token".to_string(),
        ],
        client_name: "Test App".to_string(),
        logo_uri: None,
        active: true,
        token_endpoint_auth_method: sid_core::models::TokenEndpointAuthMethod::None,
        response_types: vec!["code".into()],
        subject_type: sid_core::models::SubjectType::Pairwise,
        id_token_signed_response_alg: sid_core::models::SigningAlgorithm::Rs256,
        sector_identifier_uri: None,
        contacts: vec![],
        client_id_issued_at: Timestamp::now(),
        client_secret_expires_at: None,
        registration_iat: None,
        registration_access_token_hash: None,
        required_acr: None,
        required_amr: vec![],
        enforcement_mode: sid_core::models::EnforcementMode::Audit,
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

/// A target the test client has access to, granting `openid` and `orders.read`.
fn orders_target(client: &OAuth2Client) -> crate::target::Target {
    use sid_core::models::{
        IssuerId, ProtectedResource, ResourceAccess, ResourceId, ResourceIndicator, ResourceState,
    };
    let resource = ProtectedResource {
        id: ResourceId::generate(),
        application_id: Some(sid_core::models::ApplicationId::generate()),
        issuer_id: IssuerId::generate(),
        indicator: ResourceIndicator::parse(ORDERS).unwrap(),
        scopes: vec!["openid".into(), "orders.read".into()],
        state: ResourceState::Active,
        revision: 0,
        created_at: Timestamp::now(),
        updated_at: Timestamp::now(),
    };
    let access = ResourceAccess {
        client_id: client.client_id.clone(),
        resource_id: resource.id,
        scopes: vec!["openid".into(), "orders.read".into()],
        created_at: Timestamp::now(),
    };
    crate::target::Target::from_parts(resource, access, crate::jwt::UserGrant::Delegated)
}

const ORDERS: &str = "https://resources.example/orders";

/// A password sign-in ten minutes ago.
fn test_authentication() -> sid_core::models::GrantAuthentication {
    sid_core::models::GrantAuthentication {
        session: sid_core::models::SessionId::generate(),
        authenticated_at: Timestamp::now() - SignedDuration::from_mins(10),
        amr: vec!["pwd".into()],
        assurance_level: sid_core::models::AuthLevel::Basic,
        elevation: None,
        external_sign_in: None,
    }
}

fn create_test_profile() -> sid_core::models::Profile {
    sid_core::models::Profile::new(Some("alice"))
}

fn create_test_session(profile: &sid_core::models::Profile) -> Session {
    Session::new(
        profile.id,
        None,
        Timestamp::now() + SignedDuration::from_hours(1),
    )
}

/// A complete, valid OIDC authorization request.
fn oidc_request() -> AuthorizeRequest {
    AuthorizeRequest {
        client_id: "test-client".to_string(),
        redirect_uri: "https://app.sid.example.com/callback".to_string(),
        response_type: "code".to_string(),
        scope: Some("openid profile".to_string()),
        state: Some("xyz".to_string()),
        code_challenge: Some(compute_s256_challenge("test-verifier")),
        code_challenge_method: Some("S256".to_string()),
        nonce: Some("n-0S6_WzA2Mj".to_string()),
    }
}

/// A registration's management checks a sent-back secret as the token
/// endpoint does: the issued secret matches, another does not, and a client
/// without a secret (public) matches none. Bug prevented: a management path
/// with its own looser comparison.
#[test]
fn a_sent_back_secret_matches_only_the_issued_one() {
    let mut client = create_test_client();
    client.client_secret_hash = Some(
        OAuth2Server::hash_client_secret("s3cret")
            .unwrap()
            .into_bytes(),
    );
    let secret = |s: &str| secrecy::SecretString::from(s);
    assert!(OAuth2Server::client_secret_matches(
        &client,
        &secret("s3cret")
    ));
    assert!(!OAuth2Server::client_secret_matches(
        &client,
        &secret("other")
    ));
    client.client_secret_hash = None;
    assert!(!OAuth2Server::client_secret_matches(
        &client,
        &secret("s3cret")
    ));
}

#[test]
fn test_validate_authorize_request() {
    let server = OAuth2Server::new(TokenIssuance::default());
    let client = create_test_client();

    let validated = server
        .validate_authorize_request(&client, &oidc_request())
        .expect("Validation should succeed");

    assert_eq!(validated.scopes, vec!["openid", "profile"]);
    assert_eq!(validated.state.as_deref(), Some("xyz"));
    assert_eq!(validated.nonce.as_deref(), Some("n-0S6_WzA2Mj"));
}

#[test]
fn test_all_clients_require_pkce() {
    let server = OAuth2Server::new(TokenIssuance::default());
    let client = create_test_client();

    let req = AuthorizeRequest {
        code_challenge: None, // Missing PKCE — rejected for ALL clients
        code_challenge_method: None,
        ..oidc_request()
    };

    let result = server.validate_authorize_request(&client, &req);
    assert_eq!(result.unwrap_err(), AuthorizeError::PkceRequired);
}

/// A challenge without a method is a `plain` challenge (RFC 7636 §4.3), and
/// only S256 is accepted: the request is refused at the authorization
/// endpoint rather than failing later at the token endpoint.
#[test]
fn test_challenge_without_method_is_plain_and_refused() {
    let server = OAuth2Server::new(TokenIssuance::default());
    let client = create_test_client();
    for method in [None, Some("plain".to_string())] {
        let req = AuthorizeRequest {
            code_challenge_method: method,
            ..oidc_request()
        };
        let err = server
            .validate_authorize_request(&client, &req)
            .unwrap_err();
        assert_eq!(err, AuthorizeError::PkceMethodUnsupported);
        assert_eq!(err.oauth_error(), "invalid_request");
    }
}

/// `state` is required (CSRF protection for the client's redirect).
#[test]
fn test_state_is_required() {
    let server = OAuth2Server::new(TokenIssuance::default());
    let client = create_test_client();

    for state in [None, Some(String::new())] {
        let req = AuthorizeRequest {
            state,
            ..oidc_request()
        };
        let err = server
            .validate_authorize_request(&client, &req)
            .unwrap_err();
        assert_eq!(err, AuthorizeError::StateRequired);
        assert_eq!(err.oauth_error(), "invalid_request");
    }
}

/// `nonce` is required when `openid` is requested, and only then.
#[test]
fn test_nonce_required_for_openid() {
    let server = OAuth2Server::new(TokenIssuance::default());
    let client = create_test_client();

    let req = AuthorizeRequest {
        nonce: None,
        ..oidc_request()
    };
    assert_eq!(
        server
            .validate_authorize_request(&client, &req)
            .unwrap_err(),
        AuthorizeError::NonceRequired
    );
    // No scope means the default `openid`.
    let req = AuthorizeRequest {
        scope: None,
        nonce: None,
        ..oidc_request()
    };
    assert_eq!(
        server
            .validate_authorize_request(&client, &req)
            .unwrap_err(),
        AuthorizeError::NonceRequired
    );

    let req = AuthorizeRequest {
        scope: Some("profile".to_string()),
        nonce: None,
        ..oidc_request()
    };
    server
        .validate_authorize_request(&client, &req)
        .expect("plain OAuth2 request needs no nonce");
}

#[test]
fn test_invalid_redirect_uri() {
    let server = OAuth2Server::new(TokenIssuance::default());
    let client = create_test_client();

    let req = AuthorizeRequest {
        client_id: "test-client".to_string(),
        redirect_uri: "https://evil.com/callback".to_string(),
        // Also wrong: the redirect URI must be reported first, since every
        // other error would be sent to it.
        response_type: "token".to_string(),
        scope: None,
        state: None,
        code_challenge: Some("test".to_string()),
        code_challenge_method: Some("S256".to_string()),
        nonce: None,
    };

    let result = server.validate_authorize_request(&client, &req);
    assert_eq!(result.unwrap_err(), AuthorizeError::UnregisteredRedirectUri);
}

#[test]
fn test_auth_code_generation_and_pkce() {
    let server = OAuth2Server::new(TokenIssuance::default());
    let profile = create_test_profile();
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = compute_s256_challenge(verifier);

    let validated = ValidatedAuthorizeRequest {
        client_id: "test-client".to_string(),
        redirect_uri: "https://app.sid.example.com/callback".to_string(),
        scopes: vec!["openid".to_string()],
        state: None,
        code_challenge: Some(challenge),
        nonce: Some("n-0S6_WzA2Mj".to_string()),
    };

    let resource = sid_core::models::ResourceId::generate();
    let authentication = test_authentication();
    let (raw_code, code_model) = server
        .generate_auth_code(profile.id, &validated, resource, authentication.clone())
        .expect("Code generation should succeed");

    assert!(!raw_code.is_empty());
    assert!(!code_model.used);
    assert!(code_model.code_challenge.is_some());
    // The code is bound to the target it was authorized for.
    assert_eq!(code_model.resource, resource);

    // Clone for the wrong-verifier test (exchange consumes the code)
    let code_for_wrong_verifier = code_model.clone();

    // Verify PKCE — consumes code_model
    let client = create_test_client();
    let exchanged = server
        .validate_code_exchange(
            &client,
            code_model,
            Some(verifier),
            "https://app.sid.example.com/callback",
        )
        .expect("PKCE validation should succeed");

    // ExchangedCode provides access to authorization data
    assert_eq!(exchanged.scopes(), &["openid"]);
    assert_eq!(exchanged.client_id(), "test-client");
    // The nonce reaches the token endpoint with the code.
    assert_eq!(exchanged.nonce(), Some("n-0S6_WzA2Mj"));
    // So does the authorizing session's authentication.
    assert_eq!(exchanged.authentication(), &authentication);

    // Wrong verifier should fail
    let result = server.validate_code_exchange(
        &client,
        code_for_wrong_verifier,
        Some("wrong-verifier"),
        "https://app.sid.example.com/callback",
    );
    assert!(result.is_err());
}

/// A code carrying no PKCE challenge is not exchanged, even without a verifier.
#[test]
fn test_code_without_pkce_is_not_exchanged() {
    let server = OAuth2Server::new(TokenIssuance::default());
    let profile = create_test_profile();
    let validated = ValidatedAuthorizeRequest {
        client_id: "test-client".to_string(),
        redirect_uri: "https://app.sid.example.com/callback".to_string(),
        scopes: vec!["openid".to_string()],
        state: Some("xyz".to_string()),
        code_challenge: None,
        nonce: Some("n".to_string()),
    };
    let (_, code) = server
        .generate_auth_code(
            profile.id,
            &validated,
            sid_core::models::ResourceId::generate(),
            test_authentication(),
        )
        .unwrap();

    let err = server
        .validate_code_exchange(
            &create_test_client(),
            code,
            None,
            "https://app.sid.example.com/callback",
        )
        .unwrap_err();

    assert!(err.to_string().contains("invalid_grant"), "{err}");
}

/// A code is redeemed only while its redirect URI is still registered for
/// the client: removing a callback ends the codes already issued for it.
/// Bug prevented: an outstanding code survived the removal of its callback
/// and could still be turned into tokens for that destination.
#[test]
fn test_code_for_a_removed_callback_is_not_exchanged() {
    let server = OAuth2Server::new(TokenIssuance::default());
    let profile = create_test_profile();
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let validated = ValidatedAuthorizeRequest {
        client_id: "test-client".to_string(),
        redirect_uri: "https://app.sid.example.com/callback".to_string(),
        scopes: vec!["openid".to_string()],
        state: None,
        code_challenge: Some(compute_s256_challenge(verifier)),
        nonce: None,
    };
    let (_, code) = server
        .generate_auth_code(
            profile.id,
            &validated,
            sid_core::models::ResourceId::generate(),
            test_authentication(),
        )
        .unwrap();
    let mut client = create_test_client();
    client
        .redirect_uris
        .retain(|uri| uri != "https://app.sid.example.com/callback");

    let err = server
        .validate_code_exchange(
            &client,
            code,
            Some(verifier),
            "https://app.sid.example.com/callback",
        )
        .unwrap_err();

    assert!(err.to_string().contains("invalid_grant"), "{err}");
}

/// A code is redeemed by the client it was issued to alone, even when
/// another client registers the same redirect URI and holds the verifier.
/// Bug prevented: a client of the same issuer redeeming a code it obtained
/// from another client's authorization.
#[test]
fn test_code_of_another_client_is_not_exchanged() {
    let server = OAuth2Server::new(TokenIssuance::default());
    let profile = create_test_profile();
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let validated = ValidatedAuthorizeRequest {
        client_id: "test-client".to_string(),
        redirect_uri: "https://app.sid.example.com/callback".to_string(),
        scopes: vec!["openid".to_string()],
        state: None,
        code_challenge: Some(compute_s256_challenge(verifier)),
        nonce: None,
    };
    let (_, code) = server
        .generate_auth_code(
            profile.id,
            &validated,
            sid_core::models::ResourceId::generate(),
            test_authentication(),
        )
        .unwrap();
    let mut other = create_test_client();
    other.client_id = "other-client".to_string();

    let err = server
        .validate_code_exchange(
            &other,
            code,
            Some(verifier),
            "https://app.sid.example.com/callback",
        )
        .unwrap_err();

    assert!(err.to_string().contains("client mismatch"), "{err}");
}

/// Tokens for an application are issued by its issuer: `iss` is the issuer
/// URL, the issuer's key signs them, and the installation's own session key
/// does not verify them. The access token is for the target resource: its
/// `aud` is the indicator, its `client_id` the requesting client, and its
/// scope only what the target grants; the refresh token keeps the target.
#[tokio::test]
async fn test_issue_tokens() {
    let jwt = create_test_jwt();
    let server = OAuth2Server::new(*jwt.issuance());
    let (issuers, issuer) = crate::test_support::installation_issuer().await;
    let signer = issuers.signer(&issuer).await.unwrap();
    let profile = create_test_profile();
    let session = create_test_session(&profile);
    let client = create_test_client();
    let target = orders_target(&client);
    let scopes = vec!["openid".to_string(), "profile".to_string()];

    let (response, refresh) = server
        .issue_tokens(
            &signer,
            &profile.id.to_string(),
            &profile.roles,
            &session,
            &client,
            &target,
            &scopes,
            Some("nonce123"),
            None,
            None,
            Some(IdTokenSource::default()),
        )
        .expect("Token issuance should succeed");

    assert_eq!(response.token_type, "Bearer");
    assert!(response.refresh_token.is_some());
    assert!(!refresh.revoked);

    let verifier = issuers.verifier(&issuer).await.unwrap();
    let claims = verifier
        .validate_access_token_for(&response.access_token, ORDERS)
        .expect("the issuer's verifier accepts its access token for the resource");
    assert_eq!(claims.iss, issuer.canonical_url);
    assert_eq!(claims.aud, vec![ORDERS.to_string()]);
    assert_eq!(claims.client_id.as_deref(), Some("test-client"));
    // `profile` is not a scope of the resource.
    assert_eq!(claims.scope, "openid");
    assert_eq!(response.scope.as_deref(), Some("openid"));
    assert_eq!(refresh.resource, target.resource_id());
    assert_eq!(refresh.scopes, scopes);
    assert!(jwt.validate_access_token(&response.access_token).is_err());

    // openid scope → an ID token, from the same issuer, in the algorithm
    // the client agreed (RS256), under the issuer's published RSA key.
    let id_token = response.id_token.expect("id_token");
    let header = jsonwebtoken::decode_header(&id_token).unwrap();
    assert_eq!(header.alg, jsonwebtoken::Algorithm::RS256);
    let rsa = signer
        .jwks()
        .keys
        .iter()
        .find(|key| matches!(key, crate::jwt::Jwk::Rsa { .. }))
        .expect("the issuer publishes its RSA key");
    assert_eq!(header.kid.as_deref(), Some(rsa.kid()));
    let unverified: serde_json::Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(id_token.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(unverified["iss"], issuer.canonical_url.as_str());
    // No presentation was supplied: the claim is absent, not null.
    assert!(
        unverified
            .get(crate::federated_entry::PRESENTATION_CLAIM)
            .is_none()
    );
}

/// The claims of a compact JWT, unverified.
fn payload(token: &str) -> serde_json::Value {
    serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(token.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap()
}

// A SID installation's federation return carries the holder's Binding
// presentation in the ID token, exactly as the holder's executor made it and
// under the claim name the receiving entry reads. The access token of the
// same grant carries none: the presentation answers one sign-in and is not
// handed on to the application's APIs. Bug prevented: a presentation under
// a name the receiver does not read, re-encoded on the way, or leaked into
// every downstream API call.
#[tokio::test]
async fn the_id_token_alone_carries_the_binding_presentation() {
    let jwt = create_test_jwt();
    let server = OAuth2Server::new(*jwt.issuance());
    let (issuers, issuer) = crate::test_support::installation_issuer().await;
    let signer = issuers.signer(&issuer).await.unwrap();
    let profile = create_test_profile();
    let session = create_test_session(&profile);
    let client = create_test_client();
    let target = orders_target(&client);
    let scopes = vec!["openid".to_string()];
    let presentation = serde_json::json!({
        "payload": "eyJ0eXBlIjoiU0lEQmluZGluZ1ByZXNlbnRhdGlvbiJ9",
        "signatures": [{ "protected": "eyJhbGciOiJFUzI1NiJ9", "signature": "c2ln" }],
    });
    let confirmation = serde_json::json!({ "payload": "e30", "signatures": [] });

    let (response, _) = server
        .issue_tokens(
            &signer,
            &profile.id.to_string(),
            &profile.roles,
            &session,
            &client,
            &target,
            &scopes,
            Some("nonce123"),
            None,
            None,
            Some(IdTokenSource {
                presentation: Some(&presentation),
                issuer_site: Some(&sid_core::models::SiteEnrollment {
                    certificate: vec![0x30, 0x00],
                    chain: vec![vec![0x30, 0x01, 0x05]],
                }),
                invitation_confirmation: Some(&confirmation),
            }),
        )
        .unwrap();

    let id_token = payload(&response.id_token.expect("id_token"));
    assert_eq!(
        id_token[crate::federated_entry::PRESENTATION_CLAIM],
        presentation
    );
    // The issuing site goes beside it, in the x5c form the receiver reads.
    assert_eq!(
        id_token[crate::federated_entry::ISSUER_SITE_CLAIM],
        serde_json::json!(["MAA=", "MAEF"])
    );
    // And the confirmation of the invitation the recipient named, where the
    // recipient reads it.
    let confirmed = sid_core::models::claim_mapping::INVITATION_CONFIRMATION_CLAIM;
    assert_eq!(id_token[confirmed], confirmation);
    let access_token = payload(&response.access_token);
    assert!(access_token.get(confirmed).is_none());
    assert!(
        access_token
            .get(crate::federated_entry::PRESENTATION_CLAIM)
            .is_none()
    );
    assert!(
        access_token
            .get(crate::federated_entry::ISSUER_SITE_CLAIM)
            .is_none()
    );
}

#[tokio::test]
async fn test_issue_tokens_without_openid_scope() {
    let server = OAuth2Server::new(TokenIssuance::default());
    let (issuers, issuer) = crate::test_support::installation_issuer().await;
    let signer = issuers.signer(&issuer).await.unwrap();
    let profile = create_test_profile();
    let session = create_test_session(&profile);
    let client = create_test_client();
    let target = orders_target(&client);
    let scopes = vec!["profile".to_string()];

    let (response, _) = server
        .issue_tokens(
            &signer,
            &profile.id.to_string(),
            &profile.roles,
            &session,
            &client,
            &target,
            &scopes,
            None,
            None,
            None,
            None,
        )
        .expect("Token issuance should succeed");

    assert!(response.id_token.is_none()); // No openid scope → no id_token
}

/// Another authority's representation of its stable user, not a local
/// `ProfileId`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OtherAccount(u64);

// An authority that represents its stable user by something other than a
// local `ProfileId` gets access and refresh tokens; the refresh token keeps
// the session's user.
#[tokio::test]
async fn test_issue_tokens_for_another_user_representation() {
    let server = OAuth2Server::new(TokenIssuance::default());
    let (issuers, issuer) = crate::test_support::installation_issuer().await;
    let signer = issuers.signer(&issuer).await.unwrap();
    let session = Session::new(
        OtherAccount(7),
        None,
        Timestamp::now() + SignedDuration::from_hours(1),
    );
    let client = create_test_client();
    let target = orders_target(&client);

    let (response, refresh) = server
        .issue_tokens(
            &signer,
            "account-session-reference",
            &[],
            &session,
            &client,
            &target,
            &["orders.read".to_string()],
            None,
            None,
            None,
            None,
        )
        .expect("tokens for another user representation");

    assert!(response.id_token.is_none());
    assert_eq!(refresh.profile_id, OtherAccount(7));
    let claims = issuers
        .verifier(&issuer)
        .await
        .unwrap()
        .validate_access_token_for(&response.access_token, ORDERS)
        .unwrap();
    assert_eq!(claims.sub, "account-session-reference");
    assert!(claims.pid.is_none());
}

/// The public entry bounds the signed scope by the target itself: a grant
/// wider than the resource yields an access token with only what the
/// resource grants, while the refresh token keeps the grant's scopes.
/// Bug prevented: an entry that signs whatever scope list its caller hands
/// it, so a caller's mistake widens the token past its resource.
#[tokio::test]
async fn test_issue_tokens_bounds_the_scope_by_the_target() {
    let server = OAuth2Server::new(TokenIssuance::default());
    let (issuers, issuer) = crate::test_support::installation_issuer().await;
    let signer = issuers.signer(&issuer).await.unwrap();
    let session = Session::new(
        OtherAccount(7),
        None,
        Timestamp::now() + SignedDuration::from_hours(1),
    );
    let client = create_test_client();
    let target = orders_target(&client);
    let granted = ["orders.read".to_string(), "hr".to_string()];

    let (response, refresh) = server
        .issue_tokens(
            &signer,
            "account-session-reference",
            &[],
            &session,
            &client,
            &target,
            &granted,
            None,
            None,
            None,
            None,
        )
        .expect("tokens");

    let claims = issuers
        .verifier(&issuer)
        .await
        .unwrap()
        .validate_access_token_for(&response.access_token, ORDERS)
        .unwrap();
    assert_eq!(claims.scope, "orders.read");
    assert_eq!(refresh.scopes, granted);
}

// A user representation that is not `Copy` gets tokens too, and its refresh
// token carries that user.
#[tokio::test]
async fn test_issue_tokens_for_a_user_representation_that_is_not_copy() {
    let server = OAuth2Server::new(TokenIssuance::default());
    let (issuers, issuer) = crate::test_support::installation_issuer().await;
    let signer = issuers.signer(&issuer).await.unwrap();
    let session = Session::new(
        "account-7".to_string(),
        None,
        Timestamp::now() + SignedDuration::from_hours(1),
    );
    let client = create_test_client();
    let target = orders_target(&client);

    let (_, refresh) = server
        .issue_tokens(
            &signer,
            "account-session-reference",
            &[],
            &session,
            &client,
            &target,
            &["orders.read".to_string()],
            None,
            None,
            None,
            None,
        )
        .expect("tokens for a non-Copy user representation");

    assert_eq!(refresh.profile_id, "account-7");

    // The refresh token it got is validated for rotation like any other.
    let validated = server
        .validate_refresh(refresh, &client)
        .expect("its refresh token validates");
    assert_eq!(validated.profile_id(), "account-7");
}

// `openid` asks for an ID token, which is built from the account's Profile:
// without one the grant is refused rather than issued without it.
#[tokio::test]
async fn test_openid_without_an_id_token_source_is_refused() {
    let server = OAuth2Server::new(TokenIssuance::default());
    let (issuers, issuer) = crate::test_support::installation_issuer().await;
    let signer = issuers.signer(&issuer).await.unwrap();
    let profile = create_test_profile();
    let session = create_test_session(&profile);
    let client = create_test_client();
    let target = orders_target(&client);

    let result = server.issue_tokens(
        &signer,
        &profile.id.to_string(),
        &profile.roles,
        &session,
        &client,
        &target,
        &["openid".to_string()],
        None,
        None,
        None,
        None,
    );

    assert!(result.is_err());
}

#[test]
fn test_s256_challenge() {
    // RFC 7636 Appendix B example
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    assert_eq!(compute_s256_challenge(verifier), expected);
}
