use super::*;

fn sample_zitadel_json() -> &'static str {
    r#"{
            "result": [
                {
                    "id": "z-user-001",
                    "state": "USER_STATE_ACTIVE",
                    "userName": "alice",
                    "human": {
                        "profile": {
                            "firstName": "Alice",
                            "lastName": "Smith",
                            "displayName": "Alice Smith"
                        },
                        "email": {
                            "email": "alice@sid.example.com",
                            "isEmailVerified": true
                        },
                        "phone": {
                            "phone": "+1234567890"
                        },
                        "hashedPassword": {
                            "value": "$2a$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"
                        }
                    }
                }
            ]
        }"#
}

#[test]
fn test_zitadel_parse_wrapper() {
    let adapter = ZitadelAdapter;
    let users = adapter.parse(sample_zitadel_json().as_bytes()).unwrap();
    assert_eq!(users.len(), 1);
}

#[test]
fn test_zitadel_user_alice() {
    let adapter = ZitadelAdapter;
    let users = adapter.parse(sample_zitadel_json().as_bytes()).unwrap();
    let alice = &users[0];

    assert_eq!(alice.username, "alice");
    assert_eq!(alice.email, "alice@sid.example.com");
    assert!(alice.email_verified);
    assert!(alice.enabled);
    assert_eq!(alice.hash_algorithm.as_deref(), Some("bcrypt"));
}

#[test]
fn test_zitadel_parse_array() {
    let json = r#"[{"id": "z-1", "state": "USER_STATE_ACTIVE", "userName": "test"}]"#;
    let adapter = ZitadelAdapter;
    let users = adapter.parse(json.as_bytes()).unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].username, "test");
}
