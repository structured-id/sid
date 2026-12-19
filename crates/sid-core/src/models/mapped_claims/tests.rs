use super::*;
use serde_json::json;

#[test]
fn test_mapped_claims_new() {
    let claims = MappedClaims::new("sub-123");
    assert_eq!(claims.upstream_subject, "sub-123");
    assert!(claims.upstream_issuer.is_none());
    assert!(claims.email.is_none());
    assert!(claims.email_verified.is_none());
    assert!(claims.name.is_none());
    assert!(claims.raw_claims.is_empty());
}

#[test]
fn test_from_oidc_userinfo_full() {
    let userinfo: HashMap<String, serde_json::Value> = serde_json::from_value(json!({
        "sub": "google-123",
        "iss": "https://accounts.google.com",
        "email": "alice@sid.example.com",
        "email_verified": true,
        "name": "Alice Wonderland",
        "given_name": "Alice",
        "family_name": "Wonderland",
        "picture": "https://sid.example.com/pic.jpg",
        "locale": "en-US"
    }))
    .unwrap();

    let claims = MappedClaims::from_oidc_userinfo(&userinfo);

    assert_eq!(claims.upstream_subject, "google-123");
    assert_eq!(
        claims.upstream_issuer.as_deref(),
        Some("https://accounts.google.com")
    );
    assert_eq!(claims.email.as_deref(), Some("alice@sid.example.com"));
    assert_eq!(claims.email_verified, Some(true));
    assert_eq!(claims.name.as_deref(), Some("Alice Wonderland"));
    assert_eq!(claims.given_name.as_deref(), Some("Alice"));
    assert_eq!(claims.family_name.as_deref(), Some("Wonderland"));
    assert_eq!(
        claims.picture.as_deref(),
        Some("https://sid.example.com/pic.jpg")
    );
    assert_eq!(claims.locale.as_deref(), Some("en-US"));
    assert!(claims.has_verified_email());
    assert!(!claims.raw_claims.is_empty());
}

#[test]
fn test_from_oidc_userinfo_minimal() {
    let userinfo: HashMap<String, serde_json::Value> =
        serde_json::from_value(json!({"sub": "user-456"})).unwrap();

    let claims = MappedClaims::from_oidc_userinfo(&userinfo);
    assert_eq!(claims.upstream_subject, "user-456");
    assert!(claims.email.is_none());
    assert!(claims.name.is_none());
    assert!(!claims.has_verified_email());
}

#[test]
fn test_from_oidc_userinfo_no_sub() {
    let userinfo: HashMap<String, serde_json::Value> =
        serde_json::from_value(json!({"email": "bob@sid.example.com"})).unwrap();

    let claims = MappedClaims::from_oidc_userinfo(&userinfo);
    assert_eq!(claims.upstream_subject, ""); // defaults to empty
}

#[test]
fn test_has_verified_email_true() {
    let userinfo: HashMap<String, serde_json::Value> = serde_json::from_value(json!({
        "sub": "u1",
        "email": "alice@sid.example.com",
        "email_verified": true
    }))
    .unwrap();

    assert!(MappedClaims::from_oidc_userinfo(&userinfo).has_verified_email());
}

#[test]
fn test_has_verified_email_false_when_unverified() {
    let userinfo: HashMap<String, serde_json::Value> = serde_json::from_value(json!({
        "sub": "u2",
        "email": "bob@sid.example.com",
        "email_verified": false
    }))
    .unwrap();

    assert!(!MappedClaims::from_oidc_userinfo(&userinfo).has_verified_email());
}

#[test]
fn test_has_verified_email_false_when_missing_verified() {
    let userinfo: HashMap<String, serde_json::Value> = serde_json::from_value(json!({
        "sub": "u3",
        "email": "carol@sid.example.com"
    }))
    .unwrap();

    assert!(!MappedClaims::from_oidc_userinfo(&userinfo).has_verified_email());
}

#[test]
fn test_has_verified_email_false_when_no_email() {
    let claims = MappedClaims::new("sub-789");
    assert!(!claims.has_verified_email());
}

#[test]
fn test_with_issuer() {
    let claims = MappedClaims::new("sub-1").with_issuer("https://accounts.google.com");
    assert_eq!(
        claims.upstream_issuer.as_deref(),
        Some("https://accounts.google.com")
    );
}

#[test]
fn test_mapped_claims_serde_roundtrip() {
    let mut raw = HashMap::new();
    raw.insert("custom".into(), json!("value"));

    let claims = MappedClaims {
        upstream_subject: "sub-rt".into(),
        upstream_issuer: Some("iss-rt".into()),
        email: Some("test@sid.example.com".into()),
        email_verified: Some(true),
        name: Some("Test User".into()),
        given_name: None,
        family_name: None,
        picture: None,
        locale: None,
        raw_claims: raw,
    };

    let json = serde_json::to_string(&claims).unwrap();
    let parsed: MappedClaims = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.upstream_subject, "sub-rt");
    assert_eq!(parsed.email.as_deref(), Some("test@sid.example.com"));
    assert!(parsed.has_verified_email());
    assert_eq!(
        parsed.raw_claims.get("custom").and_then(|v| v.as_str()),
        Some("value")
    );
}
