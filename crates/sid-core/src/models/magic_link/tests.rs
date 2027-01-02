use super::*;

#[test]
fn test_magic_link_session_new() {
    let session = MagicLinkSession::new(
        "alice@sid.example.com",
        "Alice@sid.example.com",
        crate::models::BoundPage::own("https://sid.example.com/account/verify".parse().unwrap()),
        "hash123".to_string(),
    );
    assert_eq!(session.email, "alice@sid.example.com");
    assert_eq!(session.destination, "Alice@sid.example.com");
    assert_eq!(session.token_hash, "hash123");
    assert!(!session.consumed);
    assert!(!session.is_expired());
}

#[test]
fn test_magic_link_session_expiry() {
    let mut session = MagicLinkSession::new(
        "alice@sid.example.com",
        "alice@sid.example.com",
        crate::models::BoundPage::own("https://sid.example.com/account/verify".parse().unwrap()),
        "hash".to_string(),
    );
    session.expires_at = Timestamp::now() - SignedDuration::from_secs(1);
    assert!(session.is_expired());
}
