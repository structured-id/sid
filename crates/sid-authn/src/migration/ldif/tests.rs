use super::*;

fn sample_ldif() -> &'static str {
    "dn: uid=alice,ou=People,dc=sid,dc=example,dc=com\n\
         objectClass: inetOrgPerson\n\
         objectClass: posixAccount\n\
         uid: alice\n\
         cn: Alice Smith\n\
         givenName: Alice\n\
         sn: Smith\n\
         mail: alice@sid.example.com\n\
         displayName: Alice Smith\n\
         telephoneNumber: +1234567890\n\
         userPassword: {BCRYPT}$2b$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234\n\
         memberOf: cn=engineering,ou=Groups,dc=sid,dc=example,dc=com\n\
         memberOf: cn=admins,ou=Groups,dc=sid,dc=example,dc=com\n\
         \n\
         dn: uid=bob,ou=People,dc=sid,dc=example,dc=com\n\
         objectClass: inetOrgPerson\n\
         uid: bob\n\
         cn: Bob Jones\n\
         sn: Jones\n\
         mail: bob@sid.example.com\n"
}

#[test]
fn test_ldif_parse_basic() {
    let adapter = LdifAdapter;
    let users = adapter.parse(sample_ldif().as_bytes()).unwrap();
    assert_eq!(users.len(), 2);
}

#[test]
fn test_ldif_user_alice() {
    let adapter = LdifAdapter;
    let users = adapter.parse(sample_ldif().as_bytes()).unwrap();
    let alice = &users[0];

    assert_eq!(alice.username, "alice");
    assert_eq!(alice.email, "alice@sid.example.com");
    assert_eq!(alice.first_name.as_deref(), Some("Alice"));
    assert_eq!(alice.last_name.as_deref(), Some("Smith"));
    assert_eq!(alice.display_name.as_deref(), Some("Alice Smith"));
    assert_eq!(alice.phone.as_deref(), Some("+1234567890"));
}

#[test]
fn test_ldif_password_bcrypt() {
    let adapter = LdifAdapter;
    let users = adapter.parse(sample_ldif().as_bytes()).unwrap();
    let alice = &users[0];

    assert!(alice.password_hash.is_some());
    assert!(alice.password_hash.as_ref().unwrap().starts_with("$2b$"));
    assert_eq!(alice.hash_algorithm.as_deref(), Some("bcrypt"));
}

#[test]
fn test_ldif_groups() {
    let adapter = LdifAdapter;
    let users = adapter.parse(sample_ldif().as_bytes()).unwrap();
    let alice = &users[0];

    assert_eq!(alice.groups, vec!["engineering", "admins"]);
}

#[test]
fn test_ldif_no_password() {
    let adapter = LdifAdapter;
    let users = adapter.parse(sample_ldif().as_bytes()).unwrap();
    let bob = &users[1];

    assert!(bob.password_hash.is_none());
}

#[test]
fn test_ldif_empty() {
    let adapter = LdifAdapter;
    let users = adapter.parse(b"# empty file\n").unwrap();
    assert!(users.is_empty());
}

#[test]
fn test_extract_cn_from_dn() {
    assert_eq!(
        extract_cn_from_dn("cn=admins,ou=Groups,dc=example,dc=com"),
        Some("admins".to_string())
    );
    assert_eq!(
        extract_cn_from_dn("CN=Users,DC=ad,DC=example,DC=com"),
        Some("Users".to_string())
    );
    assert_eq!(extract_cn_from_dn("ou=People,dc=example"), None);
}

#[test]
fn test_detect_ldap_passwords() {
    let (hash, algo) = detect_ldap_password("{SSHA}base64data");
    assert!(hash.is_some());
    assert_eq!(algo.as_deref(), Some("ssha"));

    let (hash, algo) = detect_ldap_password("{CRYPT}$6$salt$hash");
    assert!(hash.is_some());
    assert_eq!(algo.as_deref(), Some("sha-512-crypt"));

    let (hash, _) = detect_ldap_password("randomjunk");
    assert!(hash.is_none());
}
