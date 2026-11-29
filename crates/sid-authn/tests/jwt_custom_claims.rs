// SPDX-License-Identifier: AGPL-3.0-only
//! Attributes added to an access token never write a field the issuer owns:
//! such an attribute fails the issuance.

use std::collections::HashMap;

use jiff::{SignedDuration, Timestamp};
use sid_authn::jwt::JwtService;
use sid_core::models::claim_mapping::ClaimContractError;
use sid_core::models::{Profile, Session};

fn jwt() -> JwtService {
    JwtService::new(
        include_bytes!("fixtures/test_ed25519_private.pem"),
        include_bytes!("fixtures/test_ed25519_public.pem"),
        "https://sid.example.com".to_string(),
    )
    .expect("test keys")
}

fn issue(
    jwt: &JwtService,
    profile: &Profile,
    session: &Session,
    custom: &HashMap<String, serde_json::Value>,
) -> sid_core::Result<String> {
    let sub = profile.id.to_string();
    jwt.issue_access_token(
        &sub,
        Some(&sub),
        &profile.roles,
        session,
        &[],
        None,
        Some(custom),
    )
}

/// An added attribute that names a field the issuer owns fails the issuance,
/// for a field this token carries (`sub`, `exp`, `aud`, `acr`, `pid`) and
/// for one it does not (`cnf` without a bound key, `act`, `nbf`): no token
/// is signed, with or without the other attributes.
/// Bug prevented: the attribute was dropped with a log line and the token
/// issued, so a broken configuration went unreported.
#[test]
fn an_attribute_naming_an_issuer_field_fails_the_issuance() {
    let jwt = jwt();
    let profile = Profile::new(Some("alice"));
    let session = Session::new(
        profile.id,
        None,
        Timestamp::now() + SignedDuration::from_hours(1),
    );
    let far_future = (Timestamp::now() + SignedDuration::from_hours(3650 * 24)).as_second();
    for (field, value) in [
        ("sub", serde_json::json!("attacker")),
        ("pid", serde_json::json!("attacker")),
        ("exp", serde_json::json!(far_future)),
        ("aud", serde_json::json!(["https://evil.example.com"])),
        ("acr", serde_json::json!("urn:sid:acr:critical")),
        ("cnf", serde_json::json!({"jkt": "attacker-key"})),
        ("act", serde_json::json!({"sub": "attacker"})),
        ("nbf", serde_json::json!(0)),
    ] {
        let mut custom = HashMap::new();
        custom.insert(field.to_string(), value);
        custom.insert("department".to_string(), serde_json::json!("finance"));
        match issue(&jwt, &profile, &session, &custom) {
            Err(sid_core::Error::ClaimContract(ClaimContractError::SystemField { target })) => {
                assert_eq!(target, field);
            }
            other => panic!("{field}: {other:?}"),
        }
    }
}

/// Permitted attributes are added, and the issuer's fields are as issued
/// without them.
#[test]
fn additional_attributes_leave_the_issuer_fields_as_issued() {
    let jwt = jwt();
    let profile = Profile::new(Some("alice"));
    let session = Session::new(
        profile.id,
        None,
        Timestamp::now() + SignedDuration::from_hours(1),
    );
    let mut custom = HashMap::new();
    custom.insert("department".to_string(), serde_json::json!("finance"));
    custom.insert("org_name".to_string(), serde_json::json!("acme"));

    let token = issue(&jwt, &profile, &session, &custom).unwrap();
    let claims = jwt.validate_access_token(&token).unwrap();
    let sub = profile.id.to_string();
    assert_eq!(claims.sub, sub);
    assert_eq!(claims.pid.as_deref(), Some(sub.as_str()));
    assert_eq!(claims.aud, vec!["https://sid.example.com".to_string()]);
    assert!(claims.cnf.is_none());

    let payload = token.split('.').nth(1).unwrap();
    use base64::Engine;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(json["department"], "finance");
    assert_eq!(json["org_name"], "acme");
}
