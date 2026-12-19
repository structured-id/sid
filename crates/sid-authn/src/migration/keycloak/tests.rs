use super::*;

fn sample_realm_json() -> &'static str {
    r#"{
            "realm": "myrealm",
            "users": [
                {
                    "id": "user-001",
                    "username": "alice",
                    "email": "alice@sid.example.com",
                    "emailVerified": true,
                    "firstName": "Alice",
                    "lastName": "Smith",
                    "enabled": true,
                    "credentials": [
                        {
                            "type": "password",
                            "secretData": "{\"value\":\"$2a$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234\",\"salt\":\"abc\"}",
                            "credentialData": "{\"algorithm\":\"bcrypt\"}"
                        },
                        {
                            "type": "otp",
                            "secretData": "{\"value\":\"JBSWY3DPEHPK3PXP\"}"
                        }
                    ],
                    "realmRoles": ["user", "admin"],
                    "groups": ["/engineering", "/admins"],
                    "attributes": {
                        "phoneNumber": ["+1234567890"]
                    }
                },
                {
                    "id": "user-002",
                    "username": "bob",
                    "email": "bob@sid.example.com",
                    "emailVerified": false,
                    "enabled": false,
                    "credentials": []
                }
            ]
        }"#
}

#[test]
fn test_keycloak_parse_basic() {
    let adapter = KeycloakAdapter;
    let users = adapter.parse(sample_realm_json().as_bytes()).unwrap();
    assert_eq!(users.len(), 2);
}

#[test]
fn test_keycloak_user_alice() {
    let adapter = KeycloakAdapter;
    let users = adapter.parse(sample_realm_json().as_bytes()).unwrap();
    let alice = &users[0];

    assert_eq!(alice.username, "alice");
    assert_eq!(alice.email, "alice@sid.example.com");
    assert!(alice.email_verified);
    assert_eq!(alice.first_name.as_deref(), Some("Alice"));
    assert_eq!(alice.last_name.as_deref(), Some("Smith"));
    assert_eq!(alice.display_name.as_deref(), Some("Alice Smith"));
    assert!(alice.enabled);
    assert_eq!(alice.external_id, "user-001");
}

#[test]
fn test_keycloak_password_extraction() {
    let adapter = KeycloakAdapter;
    let users = adapter.parse(sample_realm_json().as_bytes()).unwrap();
    let alice = &users[0];

    assert!(alice.password_hash.is_some());
    assert!(alice.password_hash.as_ref().unwrap().starts_with("$2a$"));
    assert_eq!(alice.hash_algorithm.as_deref(), Some("bcrypt"));
}

#[test]
fn test_keycloak_totp_extraction() {
    let adapter = KeycloakAdapter;
    let users = adapter.parse(sample_realm_json().as_bytes()).unwrap();
    let alice = &users[0];

    assert_eq!(alice.totp_seed.as_deref(), Some("JBSWY3DPEHPK3PXP"));
}

#[test]
fn test_keycloak_roles_and_groups() {
    let adapter = KeycloakAdapter;
    let users = adapter.parse(sample_realm_json().as_bytes()).unwrap();
    let alice = &users[0];

    assert_eq!(alice.roles, vec!["user", "admin"]);
    assert_eq!(alice.groups, vec!["/engineering", "/admins"]);
}

#[test]
fn test_keycloak_phone_from_attributes() {
    let adapter = KeycloakAdapter;
    let users = adapter.parse(sample_realm_json().as_bytes()).unwrap();
    let alice = &users[0];

    assert_eq!(alice.phone.as_deref(), Some("+1234567890"));
}

#[test]
fn test_keycloak_disabled_user() {
    let adapter = KeycloakAdapter;
    let users = adapter.parse(sample_realm_json().as_bytes()).unwrap();
    let bob = &users[1];

    assert_eq!(bob.username, "bob");
    assert!(!bob.enabled);
    assert!(bob.password_hash.is_none());
    assert!(bob.totp_seed.is_none());
}

#[test]
fn test_keycloak_empty_realm() {
    let json = r#"{"realm": "empty"}"#;
    let adapter = KeycloakAdapter;
    let users = adapter.parse(json.as_bytes()).unwrap();
    assert!(users.is_empty());
}

#[test]
fn test_keycloak_invalid_json() {
    let adapter = KeycloakAdapter;
    let result = adapter.parse(b"not json");
    assert!(result.is_err());
}
