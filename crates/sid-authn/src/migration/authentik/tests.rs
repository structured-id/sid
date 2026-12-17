use super::*;

fn sample_authentik_json() -> &'static str {
    r#"{
            "pagination": {"count": 2},
            "results": [
                {
                    "pk": 1,
                    "username": "alice",
                    "name": "Alice Smith",
                    "email": "alice@sid.example.com",
                    "is_active": true,
                    "password": "$argon2id$v=19$m=65536,t=3,p=4$abc123$defghijklmnopqrs",
                    "groups_obj": [
                        {"name": "engineering"},
                        {"name": "admins"}
                    ]
                },
                {
                    "pk": 2,
                    "username": "bob",
                    "email": "bob@sid.example.com",
                    "is_active": false,
                    "password": "!unusable"
                }
            ]
        }"#
}

#[test]
fn test_authentik_parse_paginated() {
    let adapter = AuthentikAdapter;
    let users = adapter.parse(sample_authentik_json().as_bytes()).unwrap();
    assert_eq!(users.len(), 2);
}

#[test]
fn test_authentik_user_alice() {
    let adapter = AuthentikAdapter;
    let users = adapter.parse(sample_authentik_json().as_bytes()).unwrap();
    let alice = &users[0];

    assert_eq!(alice.username, "alice");
    assert_eq!(alice.email, "alice@sid.example.com");
    assert!(alice.enabled);
    assert_eq!(alice.hash_algorithm.as_deref(), Some("argon2id"));
    assert_eq!(alice.groups, vec!["engineering", "admins"]);
}

#[test]
fn test_authentik_unusable_password() {
    let adapter = AuthentikAdapter;
    let users = adapter.parse(sample_authentik_json().as_bytes()).unwrap();
    let bob = &users[1];

    assert!(bob.password_hash.is_none()); // "!" prefix = unusable
    assert!(!bob.enabled);
}

#[test]
fn test_authentik_plain_array() {
    let json = r#"[{"pk": 1, "username": "test"}]"#;
    let adapter = AuthentikAdapter;
    let users = adapter.parse(json.as_bytes()).unwrap();
    assert_eq!(users.len(), 1);
}
