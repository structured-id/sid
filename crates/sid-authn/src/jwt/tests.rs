use super::*;

fn generate_test_keys() -> (Vec<u8>, Vec<u8>) {
    let private_pem = include_bytes!("../../tests/fixtures/test_ed25519_private.pem");
    let public_pem = include_bytes!("../../tests/fixtures/test_ed25519_public.pem");
    (private_pem.to_vec(), public_pem.to_vec())
}

use sid_core::models::Profile;

fn create_test_profile() -> Profile {
    let mut profile = Profile::new(Some("alice"));
    profile.given_name = Some("Alice".to_string());
    profile
}

fn create_test_session(profile: &Profile) -> Session {
    Session::new(
        profile.id,
        None,
        Timestamp::now() + SignedDuration::from_hours(1),
    )
}

/// An ID token of `profile`'s `session` for the test client.
fn issue_test_id_token(
    jwt: &JwtService,
    profile: &Profile,
    session: &Session,
    nonce: Option<&str>,
) -> String {
    jwt.issue_id_token(&profile.id.to_string(), session, "test-client", nonce)
        .expect("ID token issuance failed")
}

/// The installation's first-start key is made in process (no `openssl`
/// executable, which a minimal image does not carry): the pair is accepted
/// by the service, a token it signs verifies, and each call draws a new key.
#[test]
fn a_generated_signing_key_signs_verifiable_tokens() {
    let (private_pem, public_pem) = generate_signing_key_pem().expect("key generation");
    assert!(private_pem.starts_with("-----BEGIN PRIVATE KEY-----"));
    assert!(public_pem.starts_with("-----BEGIN PUBLIC KEY-----"));
    let jwt = JwtService::new(
        private_pem.as_bytes(),
        public_pem.as_bytes(),
        "https://sid.example.com".to_string(),
    )
    .expect("the generated pair is a service key");

    let profile = create_test_profile();
    let session = create_test_session(&profile);
    let token = jwt
        .issue_access_token(
            &profile.id.to_string(),
            Some(&profile.id.to_string()),
            &profile.roles,
            &session,
            &["openid".to_string()],
            None,
            None,
        )
        .expect("token issuance");
    let claims = jwt.validate_access_token(&token).expect("token verifies");
    assert_eq!(claims.sub, profile.id.to_string());

    let (other_private, other_public) = generate_signing_key_pem().expect("key generation");
    assert_ne!(*other_private, *private_pem);
    assert_ne!(other_public, public_pem);
}

#[test]
fn test_jwt_roundtrip() {
    let (private_pem, public_pem) = generate_test_keys();
    let jwt = JwtService::new(
        &private_pem,
        &public_pem,
        "https://sid.example.com".to_string(),
    )
    .expect("JwtService creation failed");

    let profile = create_test_profile();
    let session = create_test_session(&profile);
    let scopes = vec!["openid".to_string(), "profile".to_string()];

    let token = jwt
        .issue_access_token(
            &profile.id.to_string(),
            Some(&profile.id.to_string()),
            &profile.roles,
            &session,
            &scopes,
            None,
            None,
        )
        .expect("Token issuance failed");

    let claims = jwt
        .validate_access_token(&token)
        .expect("Token validation failed");

    assert_eq!(claims.sub, profile.id.to_string());
    assert_eq!(claims.iss, "https://sid.example.com");
    assert_eq!(claims.scope, "openid profile");
    assert_eq!(claims.sid, session.id.to_string());
    assert_eq!(claims.auth_time, session.authenticated_at.as_second());
}

/// An application token is typed `at+jwt`, names the protected resource it
/// is for as `aud` and the requesting client as `client_id`, which need not
/// be in `aud` (RFC 9068 §2.2, auth/oauth-resource-model.md); the
/// installation's own session token keeps `aud` = issuer, no `client_id`
/// and no type. An application token is not accepted where a session token
/// is expected.
#[test]
fn test_access_token_audience() {
    let (private_pem, public_pem) = generate_test_keys();
    let jwt = JwtService::new(
        &private_pem,
        &public_pem,
        "https://sid.example.com".to_string(),
    )
    .unwrap();
    let profile = create_test_profile();
    let session = create_test_session(&profile);
    let scopes = vec!["openid".to_string()];
    let payload = |token: &str| -> serde_json::Value {
        let part = token.split('.').nth(1).unwrap();
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
    };

    let app = jwt
        .access_token_signed_by(
            &jwt,
            TokenAudience::Resource {
                indicator: "https://resources.example/orders",
                client_id: "banking-app",
                grant: UserGrant::Delegated,
            },
            "subject",
            None,
            &profile.roles,
            &session,
            &scopes,
            None,
            None,
        )
        .unwrap();
    assert_eq!(
        jsonwebtoken::decode_header(&app).unwrap().typ.as_deref(),
        Some(ACCESS_TOKEN_TYP)
    );
    let claims = payload(&app);
    assert_eq!(
        claims["aud"],
        serde_json::json!(["https://resources.example/orders"])
    );
    assert_eq!(claims["client_id"], "banking-app");
    // Obtained by the application for a user: the issuer names it delegated.
    assert_eq!(claims["credential_kind"], "delegated");
    assert!(jwt.validate_access_token(&app).is_err());

    // A grant for the account API is named as such.
    let account = jwt
        .access_token_signed_by(
            &jwt,
            TokenAudience::Resource {
                indicator: "https://sid.example.com/account",
                client_id: "account-web",
                grant: UserGrant::AccountApi,
            },
            "subject",
            None,
            &profile.roles,
            &session,
            &scopes,
            None,
            None,
        )
        .unwrap();
    assert_eq!(payload(&account)["credential_kind"], "account_api");

    let own = jwt
        .issue_access_token(
            &profile.id.to_string(),
            Some(&profile.id.to_string()),
            &profile.roles,
            &session,
            &scopes,
            None,
            None,
        )
        .unwrap();
    assert_eq!(
        jsonwebtoken::decode_header(&own).unwrap().typ.as_deref(),
        Some("JWT")
    );
    let claims = payload(&own);
    assert_eq!(
        claims["aud"],
        serde_json::json!(["https://sid.example.com"])
    );
    assert!(claims.get("client_id").is_none(), "{claims}");
    // The installation's own token is no resource credential.
    assert!(claims.get("credential_kind").is_none(), "{claims}");
    assert!(jwt.validate_access_token(&own).is_ok());
}

/// The credential kind is the issuer's: an added attribute naming it fails
/// the issuance, so a mapping never turns a delegated token into a client's
/// and never goes unreported.
#[test]
fn test_a_claim_mapping_cannot_set_the_credential_kind() {
    let (private_pem, public_pem) = generate_test_keys();
    let jwt = JwtService::new(
        &private_pem,
        &public_pem,
        "https://sid.example.com".to_string(),
    )
    .unwrap();
    let profile = create_test_profile();
    let session = create_test_session(&profile);
    let mapped = std::collections::HashMap::from([(
        "credential_kind".to_string(),
        serde_json::json!("client"),
    )]);
    let refused = jwt.access_token_signed_by(
        &jwt,
        TokenAudience::Resource {
            indicator: "https://resources.example/orders",
            client_id: "banking-app",
            grant: UserGrant::Delegated,
        },
        "subject",
        None,
        &profile.roles,
        &session,
        &["openid".to_string()],
        None,
        Some(&mapped),
    );
    assert!(
        matches!(
            &refused,
            Err(SidError::ClaimContract(
                sid_core::models::claim_mapping::ClaimContractError::SystemField { target }
            )) if target == "credential_kind"
        ),
        "{refused:?}"
    );
}

/// A client acting for itself gets an `at+jwt` for one resource that names
/// its own principal as `sub` and the credential it authenticated with as
/// `sid` (so the resource can check both again), carries no ProfileId, no
/// roles and no human authentication, and lives no longer than the client's
/// own cap (RFC 9068 §2.2, RFC 6749 §4.4).
#[test]
fn test_client_access_token() {
    let (private_pem, public_pem) = generate_test_keys();
    let jwt = JwtService::new(
        &private_pem,
        &public_pem,
        "https://sid.example.com".to_string(),
    )
    .unwrap();
    let scopes = vec!["tenant.read".to_string()];
    let payload = |token: &str| -> serde_json::Value {
        let part = token.split('.').nth(1).unwrap();
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
    };
    let grant = |max_lifetime| ClientGrant {
        resource: "https://resources.sid.example.com/tenants",
        client_id: "mu_orchestrator",
        subject: "mu_orchestrator",
        credential: "kid_abc",
        scopes: &scopes,
        dpop: None,
        max_lifetime,
    };

    let token = jwt
        .client_access_token_signed_by(&jwt, &grant(None))
        .unwrap();
    assert_eq!(
        jsonwebtoken::decode_header(&token).unwrap().typ.as_deref(),
        Some(ACCESS_TOKEN_TYP)
    );
    let claims = payload(&token);
    assert_eq!(
        claims["aud"],
        serde_json::json!(["https://resources.sid.example.com/tenants"])
    );
    assert_eq!(claims["client_id"], "mu_orchestrator");
    assert_eq!(claims["sub"], "mu_orchestrator");
    assert_eq!(claims["sid"], "kid_abc");
    assert_eq!(claims["scope"], "tenant.read");
    // Obtained by the client for itself: the issuer names it a client's.
    assert_eq!(claims["credential_kind"], "client");
    assert!(claims.get("pid").is_none(), "{claims}");
    assert!(claims.get("roles").is_none(), "{claims}");
    assert!(claims.get("amr").is_none(), "{claims}");
    assert_eq!(
        claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
        jwt.access_token_ttl_secs()
    );

    // A shorter cap of the client wins; a longer one does not extend.
    let capped = payload(
        &jwt.client_access_token_signed_by(&jwt, &grant(Some(SignedDuration::from_secs(60))))
            .unwrap(),
    );
    assert_eq!(
        capped["exp"].as_i64().unwrap() - capped["iat"].as_i64().unwrap(),
        60
    );
    let longer = payload(
        &jwt.client_access_token_signed_by(&jwt, &grant(Some(SignedDuration::from_hours(24))))
            .unwrap(),
    );
    assert_eq!(
        longer["exp"].as_i64().unwrap() - longer["iat"].as_i64().unwrap(),
        jwt.access_token_ttl_secs()
    );
}

#[test]
fn test_id_token() {
    let (private_pem, public_pem) = generate_test_keys();
    let jwt = JwtService::new(
        &private_pem,
        &public_pem,
        "https://sid.example.com".to_string(),
    )
    .expect("JwtService creation failed");

    let profile = create_test_profile();
    let session = create_test_session(&profile);

    let token = issue_test_id_token(&jwt, &profile, &session, Some("test-nonce-123"));

    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.set_issuer(&["https://sid.example.com"]);
    validation.set_required_spec_claims(&["sub", "iss", "exp", "iat"]);
    validation.set_audience(&["test-client"]);

    let token_data: TokenData<IdTokenClaims> =
        decode(&token, &jwt.decoding_key, &validation).expect("Decode failed");

    assert_eq!(token_data.claims.sub, profile.id.to_string());
    assert_eq!(token_data.claims.aud, "test-client");
    assert_eq!(token_data.claims.nonce.as_deref(), Some("test-nonce-123"));
    assert_eq!(
        token_data.claims.auth_time,
        session.authenticated_at.as_second()
    );
}

#[test]
fn test_expired_token_rejected() {
    let (private_pem, public_pem) = generate_test_keys();
    let mut jwt = JwtService::new(
        &private_pem,
        &public_pem,
        "https://sid.example.com".to_string(),
    )
    .expect("JwtService creation failed");

    // Set TTL to negative to create an expired token (must exceed jsonwebtoken's 60s leeway)
    jwt.access_token_ttl = SignedDuration::from_secs(-120);

    let profile = create_test_profile();
    let session = create_test_session(&profile);

    let token = jwt
        .issue_access_token(
            &profile.id.to_string(),
            Some(&profile.id.to_string()),
            &profile.roles,
            &session,
            &[],
            None,
            None,
        )
        .expect("Token issuance failed");

    let result = jwt.validate_access_token(&token);
    assert!(result.is_err());
}

#[test]
fn test_roles_claim_in_access_token() {
    let (private_pem, public_pem) = generate_test_keys();
    let jwt = JwtService::new(
        &private_pem,
        &public_pem,
        "https://sid.example.com".to_string(),
    )
    .expect("JwtService creation failed");

    let mut profile = create_test_profile();
    profile.roles = vec!["admin".to_string(), "operator".to_string()];
    let session = create_test_session(&profile);

    let token = jwt
        .issue_access_token(
            &profile.id.to_string(),
            Some(&profile.id.to_string()),
            &profile.roles,
            &session,
            &["openid".to_string()],
            None,
            None,
        )
        .unwrap();
    let claims = jwt.validate_access_token(&token).unwrap();

    assert_eq!(claims.roles, "admin operator");
}

#[test]
fn test_amr_claim_in_access_token() {
    let (private_pem, public_pem) = generate_test_keys();
    let jwt = JwtService::new(
        &private_pem,
        &public_pem,
        "https://sid.example.com".to_string(),
    )
    .expect("JwtService creation failed");

    let profile = create_test_profile();
    let mut session = create_test_session(&profile);
    {
        let mut active = session.as_active().unwrap();
        active.add_amr("pwd");
        active.add_amr("otp");
    }

    let token = jwt
        .issue_access_token(
            &profile.id.to_string(),
            Some(&profile.id.to_string()),
            &profile.roles,
            &session,
            &["openid".to_string()],
            None,
            None,
        )
        .unwrap();
    let claims = jwt.validate_access_token(&token).unwrap();

    assert_eq!(claims.amr, vec!["pwd", "otp"]);
}

#[test]
fn test_amr_claim_in_id_token() {
    let (private_pem, public_pem) = generate_test_keys();
    let jwt = JwtService::new(
        &private_pem,
        &public_pem,
        "https://sid.example.com".to_string(),
    )
    .expect("JwtService creation failed");

    let profile = create_test_profile();
    let mut session = create_test_session(&profile);
    session.as_active().unwrap().add_amr("hwk");

    let token = issue_test_id_token(&jwt, &profile, &session, None);

    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.set_issuer(&["https://sid.example.com"]);
    validation.set_audience(&["test-client"]);
    validation.set_required_spec_claims(&["sub", "iss", "exp", "iat"]);

    let token_data: TokenData<IdTokenClaims> =
        decode(&token, &jwt.decoding_key, &validation).expect("Decode failed");

    assert_eq!(token_data.claims.amr, vec!["hwk"]);
}

#[test]
fn test_empty_amr_not_serialized() {
    let (private_pem, public_pem) = generate_test_keys();
    let jwt = JwtService::new(
        &private_pem,
        &public_pem,
        "https://sid.example.com".to_string(),
    )
    .expect("JwtService creation failed");

    let profile = create_test_profile();
    let session = create_test_session(&profile); // amr = []

    let token = jwt
        .issue_access_token(
            &profile.id.to_string(),
            Some(&profile.id.to_string()),
            &profile.roles,
            &session,
            &["openid".to_string()],
            None,
            None,
        )
        .unwrap();
    let claims = jwt.validate_access_token(&token).unwrap();

    assert!(claims.amr.is_empty());
}

#[test]
fn test_empty_roles_not_serialized() {
    let (private_pem, public_pem) = generate_test_keys();
    let jwt = JwtService::new(
        &private_pem,
        &public_pem,
        "https://sid.example.com".to_string(),
    )
    .expect("JwtService creation failed");

    let profile = create_test_profile(); // roles = []
    let session = create_test_session(&profile);

    let token = jwt
        .issue_access_token(
            &profile.id.to_string(),
            Some(&profile.id.to_string()),
            &profile.roles,
            &session,
            &["openid".to_string()],
            None,
            None,
        )
        .unwrap();
    let claims = jwt.validate_access_token(&token).unwrap();

    assert!(claims.roles.is_empty());
}

#[test]
fn test_jwks_generation() {
    let (private_pem, public_pem) = generate_test_keys();
    let jwt = JwtService::new(
        &private_pem,
        &public_pem,
        "https://sid.example.com".to_string(),
    )
    .expect("JwtService creation failed");

    let jwks = jwt.jwks();
    assert_eq!(jwks.keys.len(), 1);

    let key = &jwks.keys[0];
    assert_eq!(key.kty, "OKP");
    assert_eq!(key.alg, "EdDSA");
    assert_eq!(key.crv, "Ed25519");
    assert!(!key.x.is_empty());
    assert_eq!(key.kid, jwt.key_id);
}

/// `auth_time` is when the user last authenticated (OIDC Core §2), which a
/// step-up moves forward; it is not when the session was created.
#[test]
fn test_auth_time_is_last_authentication() {
    let (private_pem, public_pem) = generate_test_keys();
    let jwt = JwtService::new(
        &private_pem,
        &public_pem,
        "https://sid.example.com".to_string(),
    )
    .expect("JwtService creation failed");

    let profile = create_test_profile();
    let mut session = create_test_session(&profile);
    session.created_at -= SignedDuration::from_hours(2);
    session.authenticated_at -= SignedDuration::from_mins(10);

    let token = jwt
        .issue_access_token(
            &profile.id.to_string(),
            Some(&profile.id.to_string()),
            &profile.roles,
            &session,
            &[],
            None,
            None,
        )
        .unwrap();
    let claims = jwt.validate_access_token(&token).unwrap();

    assert_eq!(claims.auth_time, session.authenticated_at.as_second());
    assert!(claims.auth_time <= claims.iat);
}

// ── Custom claims tests (AUTH-017) ────────────────────────────

#[test]
fn test_access_token_with_custom_claims() {
    let (private_pem, public_pem) = generate_test_keys();
    let jwt = JwtService::new(
        &private_pem,
        &public_pem,
        "https://sid.example.com".to_string(),
    )
    .expect("JwtService creation failed");

    let profile = create_test_profile();
    let session = create_test_session(&profile);

    let mut custom = std::collections::HashMap::new();
    custom.insert("department".to_string(), serde_json::json!("engineering"));
    custom.insert("employee_id".to_string(), serde_json::json!("EMP-42"));

    let token = jwt
        .issue_access_token(
            &profile.id.to_string(),
            Some(&profile.id.to_string()),
            &profile.roles,
            &session,
            &["openid".to_string()],
            None,
            Some(&custom),
        )
        .unwrap();

    // Decode raw JWT payload to verify custom claims are present
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3);
    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[1])
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&payload_bytes).unwrap();

    assert_eq!(payload["department"], "engineering");
    assert_eq!(payload["employee_id"], "EMP-42");
    // Standard claims still present
    assert_eq!(payload["iss"], "https://sid.example.com");
    assert_eq!(payload["scope"], "openid");
}

#[test]
fn test_access_token_empty_custom_claims_same_as_none() {
    let (private_pem, public_pem) = generate_test_keys();
    let jwt = JwtService::new(
        &private_pem,
        &public_pem,
        "https://sid.example.com".to_string(),
    )
    .expect("JwtService creation failed");

    let profile = create_test_profile();
    let session = create_test_session(&profile);
    let empty = std::collections::HashMap::new();

    // Both should succeed and produce valid tokens
    let t1 = jwt
        .issue_access_token(
            &profile.id.to_string(),
            Some(&profile.id.to_string()),
            &profile.roles,
            &session,
            &["openid".to_string()],
            None,
            None,
        )
        .unwrap();
    let t2 = jwt
        .issue_access_token(
            &profile.id.to_string(),
            Some(&profile.id.to_string()),
            &profile.roles,
            &session,
            &["openid".to_string()],
            None,
            Some(&empty),
        )
        .unwrap();

    let c1 = jwt.validate_access_token(&t1).unwrap();
    let c2 = jwt.validate_access_token(&t2).unwrap();
    assert_eq!(c1.sub, c2.sub);
    assert_eq!(c1.scope, c2.scope);
}

// ── Logout token tests ──────────────────────────────────────

// ── Impersonation token tests (TOKEN-009) ─────────────────────

#[test]
fn test_impersonation_token_roundtrip() {
    let (private_pem, public_pem) = generate_test_keys();
    let jwt = JwtService::new(
        &private_pem,
        &public_pem,
        "https://sid.example.com".to_string(),
    )
    .expect("JwtService creation failed");

    let session = Session::new(
        sid_core::models::ProfileId::generate(),
        None,
        Timestamp::now() + SignedDuration::from_secs(300),
    );
    let token = jwt
        .issue_impersonation_token(
            "target-profile-id",
            &session,
            "mu_ci_deploy",
            &["read".into(), "write".into()],
        )
        .unwrap();

    let claims = jwt.validate_access_token(&token).unwrap();
    assert_eq!(claims.sub, "target-profile-id");
    assert_eq!(claims.scope, "read write");
    assert_eq!(claims.acr, "urn:sid:acr:impersonation");
    assert_eq!(claims.amr, vec!["token_exchange"]);
    assert_eq!(claims.sid, session.id.to_string());
    assert!(claims.act.is_some());
    assert_eq!(claims.act.unwrap().sub, "mu_ci_deploy");
}

/// An impersonation token never outlives the impersonation session it
/// belongs to.
#[test]
fn test_impersonation_token_ends_with_its_session() {
    let (private_pem, public_pem) = generate_test_keys();
    let jwt = JwtService::new(
        &private_pem,
        &public_pem,
        "https://sid.example.com".to_string(),
    )
    .expect("JwtService creation failed");
    let session = Session::new(
        sid_core::models::ProfileId::generate(),
        None,
        Timestamp::now() + SignedDuration::from_secs(60),
    );

    let token = jwt
        .issue_impersonation_token("target", &session, "actor", &["read".into()])
        .unwrap();

    let claims = jwt.validate_access_token(&token).unwrap();
    assert_eq!(claims.exp, session.expires_at.as_second());
}

#[test]
fn test_impersonation_token_ttl_capped_at_300s() {
    let (private_pem, public_pem) = generate_test_keys();
    let jwt = JwtService::new(
        &private_pem,
        &public_pem,
        "https://sid.example.com".to_string(),
    )
    .expect("JwtService creation failed");

    let session = Session::new(
        sid_core::models::ProfileId::generate(),
        None,
        Timestamp::now() + SignedDuration::from_hours(1),
    );
    let token = jwt
        .issue_impersonation_token("target", &session, "actor", &["read".into()])
        .unwrap();

    let claims = jwt.validate_access_token(&token).unwrap();
    let ttl = claims.exp - claims.iat;
    assert_eq!(ttl, 300);
}

#[test]
fn test_impersonation_token_act_not_in_regular_token() {
    let (private_pem, public_pem) = generate_test_keys();
    let jwt = JwtService::new(
        &private_pem,
        &public_pem,
        "https://sid.example.com".to_string(),
    )
    .expect("JwtService creation failed");

    let profile = create_test_profile();
    let session = create_test_session(&profile);

    let token = jwt
        .issue_access_token(
            &profile.id.to_string(),
            Some(&profile.id.to_string()),
            &profile.roles,
            &session,
            &["openid".into()],
            None,
            None,
        )
        .unwrap();

    let claims = jwt.validate_access_token(&token).unwrap();
    assert!(claims.act.is_none());
}

#[test]
fn test_reissue_elevated_token() {
    let (private_pem, public_pem) = generate_test_keys();
    let jwt = JwtService::new(
        &private_pem,
        &public_pem,
        "https://sid.example.com".to_string(),
    )
    .expect("JwtService creation failed");

    let profile = create_test_profile();
    let mut session = create_test_session(&profile);
    let scopes = vec!["openid".into(), "profile".into()];

    // Issue original token at Basic level.
    let original_token = jwt
        .issue_access_token(
            &profile.id.to_string(),
            Some(&profile.id.to_string()),
            &profile.roles,
            &session,
            &scopes,
            None,
            None,
        )
        .unwrap();
    let original_claims = jwt.validate_access_token(&original_token).unwrap();
    assert_eq!(original_claims.acr, "urn:sid:acr:basic");

    // Elevate session to Standard via type-state gateway.
    {
        let mut active = session.as_active().unwrap();
        active.elevate(sid_core::models::session::AuthLevel::Standard);
        active.add_amr("otp");
    }

    // Reissue with elevated state.
    let elevated_token = jwt
        .reissue_elevated_token(&original_claims, &session)
        .unwrap();
    let elevated_claims = jwt.validate_access_token(&elevated_token).unwrap();

    // ACR and AMR updated.
    assert_eq!(elevated_claims.acr, "urn:sid:acr:standard");
    assert!(elevated_claims.amr.contains(&"otp".to_string()));

    // Sub, pid, scope preserved.
    assert_eq!(elevated_claims.sub, original_claims.sub);
    assert_eq!(elevated_claims.pid, original_claims.pid);
    assert_eq!(elevated_claims.scope, original_claims.scope);

    // New JTI (distinct from original).
    assert_ne!(elevated_claims.jti, original_claims.jti);
}

/// A token claiming a step-up does not outlive the step-up, and once the
/// step-up has lapsed new tokens carry the session's own level again.
#[test]
fn test_elevated_token_ends_with_its_elevation() {
    use sid_core::models::session::{AuthLevel, Elevation};

    let (private_pem, public_pem) = generate_test_keys();
    let jwt = JwtService::new(
        &private_pem,
        &public_pem,
        "https://sid.example.com".to_string(),
    )
    .expect("JwtService creation failed");
    let profile = create_test_profile();
    let mut session = create_test_session(&profile);
    session.as_active().unwrap().elevate(AuthLevel::Standard);
    let until = Timestamp::now() + SignedDuration::from_secs(90);
    session.elevation = Some(Elevation {
        level: AuthLevel::Elevated,
        until,
    });

    let issue = |session: &Session| {
        let token = jwt
            .issue_access_token(
                &profile.id.to_string(),
                Some(&profile.id.to_string()),
                &profile.roles,
                session,
                &["openid".into()],
                None,
                None,
            )
            .unwrap();
        jwt.validate_access_token(&token).unwrap()
    };

    let elevated = issue(&session);
    assert_eq!(elevated.acr, "urn:sid:acr:elevated");
    assert_eq!(elevated.exp, until.as_second(), "outlives its step-up");

    session.elevation = Some(Elevation {
        level: AuthLevel::Elevated,
        until: Timestamp::now() - SignedDuration::from_secs(1),
    });
    let lapsed = issue(&session);
    assert_eq!(lapsed.acr, "urn:sid:acr:standard");
    assert!(lapsed.exp > until.as_second());
}

// ── OIDC Core 1.0 §5.4 claim location ──

/// An ID token carries the authentication and the subject only: no name,
/// username, contact or update time, however full the Profile. Every flow
/// issuing it also issues an access token, so the claims the scopes ask for
/// reach the recipient through UserInfo, from the holder's approved
/// disclosure (consent-flow.md, OIDC scope requests). Before, it carried the
/// live Profile's names and contacts whatever the holder chose.
#[test]
fn an_id_token_carries_no_profile_claims() {
    let (private_pem, public_pem) = generate_test_keys();
    let jwt = JwtService::new(
        &private_pem,
        &public_pem,
        "https://sid.example.com".to_string(),
    )
    .unwrap();
    let mut profile = create_test_profile();
    profile.given_name = Some("Alice".to_string());
    profile.family_name = Some("Smith".to_string());
    profile.middle_name = Some("Marie".to_string());
    let session = create_test_session(&profile);

    let token = issue_test_id_token(&jwt, &profile, &session, Some("n-1"));
    let payload = token.split('.').nth(1).unwrap();
    let claims: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();

    for name in [
        "name",
        "given_name",
        "family_name",
        "middle_name",
        "preferred_username",
        "email",
        "email_verified",
        "phone_number",
        "phone_number_verified",
        "updated_at",
    ] {
        assert!(claims.get(name).is_none(), "{name} in {claims}");
    }
    assert_eq!(claims["sub"], profile.id.to_string());
    assert_eq!(claims["nonce"], "n-1");
}

/// The token of a sign-in still owing its second factor authenticates
/// nothing a session token does: every service's verification refuses it,
/// and only the explicit second-factor check accepts it. An ordinary session
/// token is not taken for one. Before, any service accepted it as a
/// signed-in caller, its roles included.
#[test]
fn a_pending_second_factor_token_is_accepted_only_where_asked_for() {
    let (private_pem, public_pem) = generate_test_keys();
    let jwt = JwtService::new(&private_pem, &public_pem, "https://sid.example.com".into()).unwrap();
    let profile = create_test_profile();
    let pending = Session::new_awaiting_second_factor(
        profile.id,
        None,
        sid_core::models::session::AuthLevel::Basic,
        vec!["pwd".into()],
    );
    let token = jwt
        .issue_access_token(
            &profile.id.to_string(),
            Some(&profile.id.to_string()),
            &profile.roles,
            &pending,
            &pending.scopes,
            None,
            None,
        )
        .unwrap();

    assert!(jwt.validate_access_token(&token).is_err());
    assert!(jwt.verifier().validate_access_token(&token).is_err());
    let claims = jwt
        .verifier()
        .validate_pending_access_token(&token)
        .expect("the second-factor check accepts it");
    assert_eq!(claims.sid, pending.id.to_string());

    let session = create_test_session(&profile);
    let ordinary = jwt
        .issue_access_token(
            &profile.id.to_string(),
            Some(&profile.id.to_string()),
            &profile.roles,
            &session,
            &["openid".to_string()],
            None,
            None,
        )
        .unwrap();
    assert!(
        jwt.verifier()
            .validate_pending_access_token(&ordinary)
            .is_err()
    );
    assert!(jwt.validate_access_token(&ordinary).is_ok());
}
