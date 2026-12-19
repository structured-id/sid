use super::*;

fn sample_scim_list_response() -> &'static str {
    r#"{
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
            "totalResults": 2,
            "Resources": [
                {
                    "id": "2819c223-7f76-453a-919d-413861904646",
                    "userName": "alice",
                    "displayName": "Alice Smith",
                    "name": {
                        "formatted": "Alice Smith",
                        "familyName": "Smith",
                        "givenName": "Alice"
                    },
                    "emails": [
                        {"value": "alice@sid.example.com", "primary": true, "verified": true},
                        {"value": "alice.work@sid.example.com", "primary": false}
                    ],
                    "phoneNumbers": [
                        {"value": "+12125551234", "primary": true}
                    ],
                    "groups": [
                        {"display": "Engineering"},
                        {"display": "DevOps"}
                    ],
                    "active": true,
                    "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {
                        "department": "Engineering",
                        "organization": "StructuredID",
                        "manager": {
                            "value": "manager-uuid-123",
                            "displayName": "Bob Manager"
                        }
                    }
                },
                {
                    "id": "2819c223-7f76-453a-919d-413861904647",
                    "userName": "charlie",
                    "emails": [
                        {"value": "charlie@sid.example.com"}
                    ],
                    "active": false
                }
            ]
        }"#
}

fn sample_scim_array() -> &'static str {
    r#"[
            {
                "id": "user-001",
                "externalId": "ext-001",
                "userName": "dave",
                "displayName": "Dave Jones",
                "emails": [{"value": "dave@sid.example.com", "primary": true}],
                "active": true
            }
        ]"#
}

#[test]
fn test_scim_parse_list_response() {
    let adapter = ScimAdapter;
    let users = adapter
        .parse(sample_scim_list_response().as_bytes())
        .unwrap();
    assert_eq!(users.len(), 2);
}

#[test]
fn test_scim_parse_array() {
    let adapter = ScimAdapter;
    let users = adapter.parse(sample_scim_array().as_bytes()).unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].username, "dave");
    assert_eq!(users[0].external_id, "ext-001");
}

#[test]
fn test_scim_user_alice() {
    let adapter = ScimAdapter;
    let users = adapter
        .parse(sample_scim_list_response().as_bytes())
        .unwrap();
    let alice = &users[0];

    assert_eq!(alice.username, "alice");
    assert_eq!(alice.email, "alice@sid.example.com");
    assert!(alice.email_verified);
    assert_eq!(alice.display_name.as_deref(), Some("Alice Smith"));
    assert_eq!(alice.first_name.as_deref(), Some("Alice"));
    assert_eq!(alice.last_name.as_deref(), Some("Smith"));
    assert_eq!(alice.phone.as_deref(), Some("+12125551234"));
    assert!(alice.enabled);
    assert_eq!(alice.external_id, "2819c223-7f76-453a-919d-413861904646");
    assert_eq!(alice.groups, vec!["Engineering", "DevOps"]);
}

#[test]
fn test_scim_no_password_hash() {
    let adapter = ScimAdapter;
    let users = adapter
        .parse(sample_scim_list_response().as_bytes())
        .unwrap();
    let alice = &users[0];

    assert!(alice.password_hash.is_none());
    assert!(alice.hash_algorithm.is_none());
    assert!(alice.totp_seed.is_none());
}

#[test]
fn test_scim_enterprise_extension() {
    let adapter = ScimAdapter;
    let users = adapter
        .parse(sample_scim_list_response().as_bytes())
        .unwrap();
    let alice = &users[0];

    assert_eq!(alice.attributes.get("department").unwrap(), "Engineering");
    assert_eq!(
        alice.attributes.get("organization").unwrap(),
        "StructuredID"
    );
    assert_eq!(
        alice.attributes.get("manager_id").unwrap(),
        "manager-uuid-123"
    );
    assert_eq!(alice.attributes.get("manager_name").unwrap(), "Bob Manager");
}

#[test]
fn test_scim_inactive_user() {
    let adapter = ScimAdapter;
    let users = adapter
        .parse(sample_scim_list_response().as_bytes())
        .unwrap();
    let charlie = &users[1];

    assert_eq!(charlie.username, "charlie");
    assert!(!charlie.enabled);
    assert_eq!(charlie.email, "charlie@sid.example.com");
    assert!(!charlie.email_verified); // no verified field
}

#[test]
fn test_scim_empty_array() {
    let adapter = ScimAdapter;
    let users = adapter.parse(b"[]").unwrap();
    assert!(users.is_empty());
}

#[test]
fn test_scim_external_id_fallback_to_id() {
    let adapter = ScimAdapter;
    let users = adapter
        .parse(sample_scim_list_response().as_bytes())
        .unwrap();
    // Alice has no externalId → falls back to id
    assert_eq!(users[0].external_id, "2819c223-7f76-453a-919d-413861904646");
}
