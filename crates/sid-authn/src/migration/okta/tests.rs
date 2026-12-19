use super::*;

fn sample_okta_json() -> &'static str {
    r#"[
            {
                "id": "00u1abcdef",
                "status": "ACTIVE",
                "profile": {
                    "login": "alice@sid.example.com",
                    "email": "alice@sid.example.com",
                    "firstName": "Alice",
                    "lastName": "Smith",
                    "mobilePhone": "+1234567890",
                    "department": "Engineering"
                },
                "credentials": {
                    "password": {
                        "hash": {
                            "algorithm": "BCRYPT",
                            "value": "$2b$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"
                        }
                    }
                }
            },
            {
                "id": "00u2ghijkl",
                "status": "SUSPENDED",
                "profile": {
                    "login": "bob@sid.example.com",
                    "email": "bob@sid.example.com",
                    "firstName": "Bob",
                    "lastName": "Jones"
                }
            }
        ]"#
}

#[test]
fn test_okta_parse_basic() {
    let adapter = OktaAdapter;
    let users = adapter.parse(sample_okta_json().as_bytes()).unwrap();
    assert_eq!(users.len(), 2);
}

#[test]
fn test_okta_user_alice() {
    let adapter = OktaAdapter;
    let users = adapter.parse(sample_okta_json().as_bytes()).unwrap();
    let alice = &users[0];

    assert_eq!(alice.username, "alice@sid.example.com");
    assert_eq!(alice.email, "alice@sid.example.com");
    assert!(alice.enabled);
    assert_eq!(alice.phone.as_deref(), Some("+1234567890"));
    assert_eq!(alice.hash_algorithm.as_deref(), Some("bcrypt"));
}

#[test]
fn test_okta_suspended_user() {
    let adapter = OktaAdapter;
    let users = adapter.parse(sample_okta_json().as_bytes()).unwrap();
    let bob = &users[1];

    assert!(!bob.enabled); // SUSPENDED ≠ ACTIVE
    assert!(bob.password_hash.is_none());
}
