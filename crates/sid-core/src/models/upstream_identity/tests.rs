use super::*;

#[test]
fn test_upstream_identity_new() {
    let profile_id = ProfileId::generate();
    let provider_id = UpstreamProviderId::generate();
    let identity = UpstreamIdentity::new(profile_id, provider_id, "google-user-123");

    assert_eq!(identity.profile_id, profile_id);
    assert_eq!(identity.provider_id, provider_id);
    assert_eq!(identity.upstream_subject, "google-user-123");
    assert!(identity.upstream_issuer.is_none());
    assert!(identity.upstream_email.is_none());
    assert!(identity.upstream_name.is_none());
    assert!(identity.upstream_picture.is_none());
    assert!(identity.last_login_at.is_none());
    assert_eq!(identity.login_count, 0);
}

#[test]
fn test_with_issuer() {
    let identity = UpstreamIdentity::new(
        ProfileId::generate(),
        UpstreamProviderId::generate(),
        "sub-123",
    )
    .with_issuer("https://accounts.google.com");

    assert_eq!(
        identity.upstream_issuer.as_deref(),
        Some("https://accounts.google.com")
    );
}

#[test]
fn test_update_claims() {
    let mut identity = UpstreamIdentity::new(
        ProfileId::generate(),
        UpstreamProviderId::generate(),
        "sub-123",
    );

    identity.update_claims(
        Some("alice@sid.example.com".into()),
        Some("Alice".into()),
        Some("https://sid.example.com/pic.jpg".into()),
    );

    assert_eq!(
        identity.upstream_email.as_deref(),
        Some("alice@sid.example.com")
    );
    assert_eq!(identity.upstream_name.as_deref(), Some("Alice"));
    assert_eq!(
        identity.upstream_picture.as_deref(),
        Some("https://sid.example.com/pic.jpg")
    );
}

#[test]
fn test_update_claims_clears() {
    let mut identity = UpstreamIdentity::new(
        ProfileId::generate(),
        UpstreamProviderId::generate(),
        "sub-123",
    );
    identity.update_claims(Some("old@sid.example.com".into()), None, None);
    assert_eq!(
        identity.upstream_email.as_deref(),
        Some("old@sid.example.com")
    );

    identity.update_claims(None, None, None);
    assert!(identity.upstream_email.is_none());
}

#[test]
fn test_record_login() {
    let mut identity = UpstreamIdentity::new(
        ProfileId::generate(),
        UpstreamProviderId::generate(),
        "sub-456",
    );

    assert_eq!(identity.login_count, 0);
    assert!(identity.last_login_at.is_none());

    identity.record_login();
    assert_eq!(identity.login_count, 1);
    assert!(identity.last_login_at.is_some());
    let first_login = identity.last_login_at.unwrap();

    identity.record_login();
    assert_eq!(identity.login_count, 2);
    assert!(identity.last_login_at.unwrap() >= first_login);
}

#[test]
fn test_identity_id_unique() {
    let id1 = UpstreamIdentityId::new();
    let id2 = UpstreamIdentityId::new();
    assert_ne!(id1, id2);
}

#[test]
fn test_identity_serde_roundtrip() {
    let identity = UpstreamIdentity::new(
        ProfileId::generate(),
        UpstreamProviderId::generate(),
        "google-sub-abc",
    )
    .with_issuer("https://accounts.google.com");

    let json = serde_json::to_string(&identity).unwrap();
    let parsed: UpstreamIdentity = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.upstream_subject, "google-sub-abc");
    assert_eq!(
        parsed.upstream_issuer.as_deref(),
        Some("https://accounts.google.com")
    );
    assert_eq!(parsed.login_count, 0);
}
