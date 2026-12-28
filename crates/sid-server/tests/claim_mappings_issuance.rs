// SPDX-License-Identifier: AGPL-3.0-only
//! An application's claim mappings through real issuance: the code exchange
//! and the refresh. Valid mappings add their attributes and leave the
//! issuer's fields as they are without mappings; mappings that break field
//! ownership fail the grant, and no token is returned.

use crate::common;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use common::TestServices;
use common::mock_storage::MockStorage;
use common::oauth_client::{authorize_code, code_exchange};
use common::{test_client, test_profile};
use sid_core::models::claim_mapping::ClaimMapping;
use sid_core::models::{OAuth2Client, Profile};
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_proto::sid::v1::*;
use tonic::Request;

fn claims(token: &str) -> serde_json::Value {
    let payload = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

fn mapping(source: &str, target: &str) -> ClaimMapping {
    ClaimMapping {
        source: source.to_string(),
        target: target.to_string(),
        transform: None,
        condition: None,
    }
}

fn services(client: OAuth2Client, profile: &Profile) -> TestServices {
    TestServices::new(
        MockStorage::new()
            .with_client(client)
            .with_profile(profile.clone()),
    )
}

fn refresh(svc: &TestServices, refresh_token: Option<String>) -> Request<OAuth2TokenRequest> {
    Request::new(OAuth2TokenRequest {
        grant_type: "refresh_token".to_string(),
        refresh_token,
        client_id: Some("test-client".to_string()),
        issuer_handle: svc.issuer.handle.to_string(),
        ..Default::default()
    })
}

/// The access tokens of the code exchange and of a refresh for `client`.
async fn access_tokens(client: OAuth2Client, profile: &Profile) -> [serde_json::Value; 2] {
    let svc = services(client, profile);
    let code = authorize_code(&svc, profile).await;
    let issued = svc
        .auth
        .o_auth2_token(code_exchange(&svc, &code))
        .await
        .expect("the code exchange")
        .into_inner();
    let refreshed = svc
        .auth
        .o_auth2_token(refresh(&svc, issued.refresh_token.clone()))
        .await
        .expect("the refresh")
        .into_inner();
    [
        claims(&issued.access_token),
        claims(&refreshed.access_token),
    ]
}

/// The mappings that break field ownership, each with what it attempts.
fn broken() -> Vec<(&'static str, Vec<ClaimMapping>)> {
    vec![
        (
            "replace the subject",
            vec![mapping("literal(attacker)", "sub")],
        ),
        (
            "widen the audience",
            vec![mapping("literal(https://evil.example.com)", "aud")],
        ),
        (
            "extend the lifetime",
            vec![mapping("literal(9999999999)", "exp")],
        ),
        (
            "raise the assurance",
            vec![mapping("literal(urn:sid:acr:critical)", "acr")],
        ),
        ("inject a key binding", vec![mapping("literal(key)", "cnf")]),
        (
            "name an internal identifier",
            vec![mapping("literal(someone)", "pid")],
        ),
        (
            "give a destination two producers",
            vec![
                mapping("literal(acme)", "org_name"),
                mapping("literal(acme)", "org_name"),
            ],
        ),
        (
            "read a field the issuer produces",
            vec![mapping("profile.roles", "roles_text")],
        ),
        (
            "fabricate a verification",
            vec![mapping("literal(true)", "email_verified")],
        ),
        (
            "forge the issuer's own named claim",
            vec![mapping(
                "literal(forged)",
                "https://structured.id/claims/binding-presentation",
            )],
        ),
        (
            "change a holder's approved value under its standard name",
            vec![ClaimMapping {
                transform: Some(sid_core::models::claim_mapping::ClaimTransform::Uppercase),
                ..mapping("profile.display_name", "name")
            }],
        ),
    ]
}

/// Valid mappings enrich the access token at the code exchange and at the
/// refresh, a conditional one only with its scope, and the subject,
/// audience, issuer, assurance and key binding are exactly those of the
/// same application without mappings.
#[tokio::test]
async fn valid_mappings_enrich_and_leave_the_issuer_fields() {
    let profile = test_profile();
    let plain = access_tokens(test_client(), &profile).await;

    let mut client = test_client();
    let mut with_openid = mapping("literal(member)", "tier");
    with_openid.condition = Some("scope:openid".to_string());
    let mut with_absent_scope = mapping("literal(hidden)", "hr_only");
    with_absent_scope.condition = Some("scope:hr".to_string());
    client.claim_mappings = vec![
        mapping("literal(acme-corp)", "org_name"),
        with_openid,
        with_absent_scope,
    ];
    let enriched = access_tokens(client, &profile).await;

    for (token, unmapped) in enriched.iter().zip(&plain) {
        assert_eq!(token["org_name"], "acme-corp");
        assert_eq!(token["tier"], "member");
        assert!(token.get("hr_only").is_none(), "{token}");
        assert_eq!(token["sub"], profile.id.to_string());
        for field in ["sub", "acr", "amr", "scope", "roles"] {
            assert_eq!(token[field], unmapped[field], "{field}");
        }
        // Each case has an issuer of its own: the audience is the same
        // resource of that issuer.
        let resource = |token: &serde_json::Value| {
            let issuer = token["iss"].as_str().expect("iss").to_string();
            let audience = token["aud"][0].as_str().expect("aud").to_string();
            assert_eq!(token["aud"].as_array().map(Vec::len), Some(1));
            audience
                .strip_prefix(&issuer)
                .expect("a resource of the issuer")
                .to_string()
        };
        assert_eq!(resource(token), resource(unmapped));
        assert!(token.get("cnf").is_none(), "{token}");
        assert!(unmapped.get("org_name").is_none());
    }
}

/// A conditional attribute goes by the scopes the access token carries, not
/// by those the client was granted. The client holds `hr`, which the
/// resource the token is for does not grant: the token carries neither the
/// scope nor the attribute conditional on it, at the code exchange and at
/// the refresh, while the ID Token is still issued for `openid`.
/// Bug prevented: the condition was read against the grant's scopes, so the
/// attribute stayed in a token whose scope no longer named `hr`.
#[tokio::test]
async fn a_conditional_attribute_leaves_with_its_scope() {
    let profile = test_profile();
    let mut client = test_client();
    client.allowed_scopes.push("hr".into());
    let mut with_hr = mapping("literal(payroll)", "hr_unit");
    with_hr.condition = Some("scope:hr".to_string());
    let mut with_openid = mapping("literal(member)", "tier");
    with_openid.condition = Some("scope:openid".to_string());
    client.claim_mappings = vec![with_hr, with_openid];
    let svc = services(client, &profile);

    let code = common::oauth_client::authorize_code_for(&svc, &profile, "openid hr").await;
    let issued = svc
        .auth
        .o_auth2_token(code_exchange(&svc, &code))
        .await
        .expect("the code exchange")
        .into_inner();
    assert!(issued.id_token.is_some(), "openid still yields an ID Token");
    let refreshed = svc
        .auth
        .o_auth2_token(refresh(&svc, issued.refresh_token.clone()))
        .await
        .expect("the refresh")
        .into_inner();
    for token in [
        claims(&issued.access_token),
        claims(&refreshed.access_token),
    ] {
        let scope = token["scope"].as_str().expect("scope");
        assert!(
            !scope.split(' ').any(|s| s == "hr"),
            "the resource does not grant hr: {scope}"
        );
        assert!(token.get("hr_unit").is_none(), "{token}");
        assert_eq!(token["tier"], "member");
    }
}

/// Mappings that break field ownership fail the code exchange: the grant is
/// refused as the server's failure and no token is returned.
/// Bug prevented: the offending mapping was skipped, or silently replaced
/// another, and a token was issued that did not say what was configured.
#[tokio::test]
async fn broken_mappings_fail_the_code_exchange() {
    let profile = test_profile();
    for (attempt, mappings) in broken() {
        let mut client = test_client();
        client.claim_mappings = mappings;
        let svc = services(client, &profile);
        let code = authorize_code(&svc, &profile).await;
        let refused = svc.auth.o_auth2_token(code_exchange(&svc, &code)).await;
        let status = refused.expect_err(attempt);
        assert_eq!(
            status.code(),
            tonic::Code::Internal,
            "{attempt}: {status:?}"
        );
    }
}

/// The refresh holds the configuration to the same contract: tokens issued
/// while the mappings were valid are refreshed with their attributes, and
/// once the stored mappings break field ownership the refresh fails and
/// returns nothing.
#[tokio::test]
async fn broken_mappings_fail_the_refresh() {
    let profile = test_profile();
    for (attempt, mappings) in broken() {
        let mut client = test_client();
        client.claim_mappings = vec![mapping("literal(acme-corp)", "org_name")];
        let svc = services(client, &profile);
        let code = authorize_code(&svc, &profile).await;
        let issued = svc
            .auth
            .o_auth2_token(code_exchange(&svc, &code))
            .await
            .expect("valid mappings issue")
            .into_inner();
        assert_eq!(claims(&issued.access_token)["org_name"], "acme-corp");

        let mut changed = svc
            .storage
            .get_oauth2_client("test-client")
            .await
            .unwrap()
            .unwrap();
        changed.claim_mappings = mappings;
        assert!(
            svc.storage
                .update_oauth2_client(
                    &changed,
                    sid_core::models::AuditEntry::system("test", "client").into()
                )
                .await
                .unwrap()
        );

        let refused = svc
            .auth
            .o_auth2_token(refresh(&svc, issued.refresh_token.clone()))
            .await;
        let status = refused.expect_err(attempt);
        assert_eq!(
            status.code(),
            tonic::Code::Internal,
            "{attempt}: {status:?}"
        );
    }
}
