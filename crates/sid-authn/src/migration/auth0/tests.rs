use super::*;

fn sample_auth0_json() -> &'static str {
    r#"[
            {
                "user_id": "auth0|abc123",
                "email": "alice@sid.example.com",
                "email_verified": true,
                "username": "alice",
                "name": "Alice Smith",
                "given_name": "Alice",
                "family_name": "Smith",
                "phone_number": "+1234567890",
                "blocked": false,
                "password_hash": "$2b$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"
            },
            {
                "user_id": "auth0|def456",
                "email": "bob@sid.example.com",
                "email_verified": false,
                "nickname": "bob_the_builder",
                "blocked": true
            }
        ]"#
}

#[test]
fn test_auth0_parse_basic() {
    let adapter = Auth0Adapter;
    let users = adapter.parse(sample_auth0_json().as_bytes()).unwrap();
    assert_eq!(users.len(), 2);
}

#[test]
fn test_auth0_user_alice() {
    let adapter = Auth0Adapter;
    let users = adapter.parse(sample_auth0_json().as_bytes()).unwrap();
    let alice = &users[0];

    assert_eq!(alice.username, "alice");
    assert_eq!(alice.email, "alice@sid.example.com");
    assert!(alice.email_verified);
    assert_eq!(alice.display_name.as_deref(), Some("Alice Smith"));
    assert!(alice.enabled);
    assert_eq!(alice.external_id, "auth0|abc123");
}

#[test]
fn test_auth0_password_hash() {
    let adapter = Auth0Adapter;
    let users = adapter.parse(sample_auth0_json().as_bytes()).unwrap();
    let alice = &users[0];

    assert!(alice.password_hash.is_some());
    assert!(alice.password_hash.as_ref().unwrap().starts_with("$2b$"));
    assert_eq!(alice.hash_algorithm.as_deref(), Some("bcrypt"));
}

#[test]
fn test_auth0_blocked_user() {
    let adapter = Auth0Adapter;
    let users = adapter.parse(sample_auth0_json().as_bytes()).unwrap();
    let bob = &users[1];

    assert_eq!(bob.username, "bob_the_builder"); // falls back to nickname
    assert!(!bob.enabled); // blocked = true → enabled = false
}

#[test]
fn test_auth0_empty_array() {
    let adapter = Auth0Adapter;
    let users = adapter.parse(b"[]").unwrap();
    assert!(users.is_empty());
}
