// SPDX-License-Identifier: AGPL-3.0-only
//! `openid` alone asks to authenticate and identify the subject, not for
//! Profile fields (consent-flow.md, OIDC scope requests; OIDC Core 1.0 §5.4):
//! the code exchange and the refresh disclose none of them, even for a holder
//! whose Profile is filled and who already shared a name and an email with the
//! client.

use crate::common;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use common::mock_storage::MockStorage;
use common::oauth_client::{authorize_code_for, code_exchange};
use common::{TestServices, test_client, test_profile};
use sid_core::models::{ClaimType, ConsentMode, ConsentRecord, DisclosedValue};
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_proto::sid::v1::*;
use tonic::Request;

/// The claims the `profile`, `email`, `address` and `phone` scopes ask for
/// (OIDC Core 1.0 §5.4).
const SCOPE_CLAIMS: &[&str] = &[
    "name",
    "given_name",
    "family_name",
    "middle_name",
    "nickname",
    "preferred_username",
    "profile",
    "picture",
    "website",
    "gender",
    "birthdate",
    "zoneinfo",
    "locale",
    "updated_at",
    "email",
    "email_verified",
    "address",
    "phone_number",
    "phone_number_verified",
];

fn claims(token: &str) -> serde_json::Value {
    let payload = token.split('.').nth(1).expect("a JWS payload");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

/// Assert `token` carries none of the scope claims, only its subject `sub`.
fn discloses_nothing(token: &str, sub: &str, what: &str) {
    let claims = claims(token);
    for name in SCOPE_CLAIMS {
        assert!(
            claims.get(name).is_none(),
            "{what} discloses {name}: {claims}"
        );
    }
    assert_eq!(claims["sub"].as_str(), Some(sub), "{what}: {claims}");
}

/// A holder with a filled Profile who shared a name and an email with the
/// test client signs in to it asking for `openid` only: the ID and access
/// tokens of the code exchange, and of the refresh, carry the subject and no
/// Profile field. Bug prevented: a token response filling the approved, or
/// the current, Profile values into a request that asked for none of them.
#[tokio::test]
async fn openid_alone_discloses_no_profile_field_on_exchange_or_refresh() {
    let mut profile = test_profile();
    profile.given_name = Some("Alice".into());
    profile.family_name = Some("Walker".into());
    let svc = TestServices::new(
        MockStorage::new()
            .with_client(test_client())
            .with_profile(profile.clone()),
    );
    // The client as the installation registered it, with its resource.
    let client = svc
        .storage
        .get_oauth2_client("test-client")
        .await
        .unwrap()
        .expect("the client");

    // The holder's consent to the client: every scope it may be granted, with
    // a shared name and email.
    let mut consent = ConsentRecord::new(profile.id, "test-client");
    consent.grant_scopes(
        client.default_resource.expect("the client's resource"),
        &client.allowed_scopes,
    );
    consent.grant_claim("given_name", ClaimType::Data, ConsentMode::Static);
    consent.grant_claim("email", ClaimType::Data, ConsentMode::Static);
    consent.grants[0].disclosed = Some(DisclosedValue {
        value: "Alice".into(),
        verified: None,
    });
    consent.grants[1].disclosed = Some(DisclosedValue {
        value: "alice@sid.example.com".into(),
        verified: Some(true),
    });
    consent.as_requested().unwrap().grant();
    svc.storage
        .create_consent(
            &consent,
            sid_core::models::AuditEntry::system("test", "consent").into(),
        )
        .await
        .unwrap();

    let sub = profile.id.to_string();
    let code = authorize_code_for(&svc, &profile, "openid").await;
    let issued = svc
        .auth
        .o_auth2_token(code_exchange(&svc, &code))
        .await
        .expect("the code exchange")
        .into_inner();
    discloses_nothing(
        issued.id_token.as_deref().expect("an ID Token for openid"),
        &sub,
        "the exchanged ID Token",
    );
    discloses_nothing(&issued.access_token, &sub, "the exchanged access token");

    let refreshed = svc
        .auth
        .o_auth2_token(Request::new(OAuth2TokenRequest {
            grant_type: "refresh_token".to_string(),
            refresh_token: issued.refresh_token.clone(),
            client_id: Some("test-client".to_string()),
            issuer_handle: svc.issuer.handle.to_string(),
            ..Default::default()
        }))
        .await
        .expect("the refresh")
        .into_inner();
    discloses_nothing(&refreshed.access_token, &sub, "the refreshed access token");
    if let Some(id_token) = refreshed.id_token.as_deref() {
        discloses_nothing(id_token, &sub, "the refreshed ID Token");
    }
}
