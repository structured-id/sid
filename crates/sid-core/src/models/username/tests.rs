use super::*;

// ── Global username validation ──────────────────────────────

#[test]
fn test_valid_usernames() {
    assert!(validate_username("alice").is_ok());
    assert!(validate_username("alice_wonder").is_ok());
    assert!(validate_username("dev42").is_ok());
    assert!(validate_username("a_b_c").is_ok());
    assert!(validate_username("user123").is_ok());
    assert!(validate_username("sid").is_ok());
    assert!(validate_username("abc").is_ok()); // Minimum length.
}

#[test]
fn test_too_short() {
    assert_eq!(validate_username("al"), Err(UsernameError::TooShort));
    assert_eq!(validate_username("a"), Err(UsernameError::TooShort));
    assert_eq!(validate_username(""), Err(UsernameError::TooShort));
}

#[test]
fn test_too_long() {
    let long = "a".repeat(33);
    assert_eq!(validate_username(&long), Err(UsernameError::TooLong));
}

#[test]
fn test_max_length_ok() {
    let max = "a".repeat(32);
    assert!(validate_username(&max).is_ok());
}

#[test]
fn test_invalid_characters() {
    assert_eq!(
        validate_username("Alice"),
        Err(UsernameError::InvalidCharacter('A'))
    );
    assert_eq!(
        validate_username("alice.wonder"),
        Err(UsernameError::InvalidCharacter('.'))
    );
    assert_eq!(
        validate_username("alice-wonder"),
        Err(UsernameError::InvalidCharacter('-'))
    );
    assert!(matches!(
        validate_username("алиса"),
        Err(UsernameError::InvalidCharacter(_))
    ));
}

#[test]
fn test_underscore_rules() {
    assert_eq!(
        validate_username("_alice"),
        Err(UsernameError::StartsWithUnderscore)
    );
    assert_eq!(
        validate_username("alice_"),
        Err(UsernameError::EndsWithUnderscore)
    );
    assert_eq!(
        validate_username("alice__wonder"),
        Err(UsernameError::ConsecutiveUnderscores)
    );
}

#[test]
fn test_reserved_names() {
    assert_eq!(validate_username("admin"), Err(UsernameError::Reserved));
    assert_eq!(validate_username("root"), Err(UsernameError::Reserved));
    assert_eq!(validate_username("support"), Err(UsernameError::Reserved));
    assert_eq!(validate_username("system"), Err(UsernameError::Reserved));

    // Not reserved.
    assert!(validate_username("alice").is_ok());
}

// ── Corporate login validation ──────────────────────────────

#[test]
fn test_valid_corporate_logins() {
    let (user, domain) = validate_corporate_login("alice#acme.corp").unwrap();
    assert_eq!(user, "alice");
    assert_eq!(domain, "acme.corp");

    let (user, domain) = validate_corporate_login("dev_ops#internal.bank.com").unwrap();
    assert_eq!(user, "dev_ops");
    assert_eq!(domain, "internal.bank.com");
}

#[test]
fn test_corporate_login_no_separator() {
    assert!(validate_corporate_login("alice").is_err());
}

#[test]
fn test_corporate_login_at_not_hash() {
    assert!(validate_corporate_login("alice@acme.corp").is_err());
}

#[test]
fn test_corporate_login_invalid_user() {
    assert!(validate_corporate_login("Al#acme.corp").is_err());
    assert!(validate_corporate_login("_a#acme.corp").is_err());
    assert!(validate_corporate_login("ab#acme.corp").is_err()); // Too short.
}

#[test]
fn test_corporate_login_invalid_domain() {
    assert!(validate_corporate_login("alice#").is_err());
    assert!(validate_corporate_login("alice#nodot").is_err());
}

// ── Username status ─────────────────────────────────────────

#[test]
fn test_username_status_usable() {
    assert!(UsernameStatus::Active.is_usable());
    assert!(UsernameStatus::DisputePending.is_usable()); // No pre-judgment suspension.
    assert!(!UsernameStatus::Suspended.is_usable());
    assert!(!UsernameStatus::Quarantined.is_usable());
    assert!(!UsernameStatus::Released.is_usable());
}

#[test]
fn test_username_status_serde() {
    let s = UsernameStatus::Quarantined;
    let json = serde_json::to_string(&s).unwrap();
    assert_eq!(json, "\"quarantined\"");
    let parsed: UsernameStatus = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, UsernameStatus::Quarantined);
}

#[test]
fn test_dispute_pending_serde() {
    let s = UsernameStatus::DisputePending;
    let json = serde_json::to_string(&s).unwrap();
    assert_eq!(json, "\"dispute_pending\"");
    let parsed: UsernameStatus = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, UsernameStatus::DisputePending);
}

// ── Suspension reason ───────────────────────────────────────

#[test]
fn test_suspension_reason_reversible() {
    assert!(SuspensionReason::TrademarkDispute.is_reversible());
    assert!(!SuspensionReason::CourtOrder.is_reversible());
    assert!(SuspensionReason::PolicyViolation.is_reversible());
    assert!(SuspensionReason::InactivityReclaim.is_reversible());
}

#[test]
fn test_suspension_reason_serde() {
    let r = SuspensionReason::TrademarkDispute;
    let json = serde_json::to_string(&r).unwrap();
    assert_eq!(json, "\"trademark_dispute\"");
    let parsed: SuspensionReason = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, SuspensionReason::TrademarkDispute);
}

#[test]
fn test_constants() {
    assert_eq!(USERNAME_MIN_LEN, 3);
    assert_eq!(USERNAME_MAX_LEN, 32);
    assert_eq!(USERNAME_QUARANTINE_DAYS, 180);
    assert_eq!(USERNAME_CHANGE_COOLDOWN_DAYS, 30);
}
