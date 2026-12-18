use super::*;

#[test]
fn test_mfa_method_properties() {
    assert!(MfaMethod::WebAuthn.is_phishing_resistant());
    assert!(MfaMethod::HardwareKey.is_phishing_resistant());
    assert!(!MfaMethod::Totp.is_phishing_resistant());
    assert!(!MfaMethod::SmsOtp.is_phishing_resistant());
    assert!(!MfaMethod::Recovery.is_phishing_resistant());

    assert!(MfaMethod::WebAuthn.is_builtin());
    assert!(MfaMethod::Totp.is_builtin());
    assert!(MfaMethod::SmsOtp.is_builtin());
    assert!(MfaMethod::Recovery.is_builtin());
    assert!(!MfaMethod::HardwareKey.is_builtin());
    assert!(!MfaMethod::Custom.is_builtin());
}

#[test]
fn test_phishing_resistance_classes() {
    assert_eq!(
        MfaMethod::WebAuthn.phishing_resistance(),
        PhishingResistance::PhishingResistant
    );
    assert_eq!(
        MfaMethod::HardwareKey.phishing_resistance(),
        PhishingResistance::PhishingResistant
    );
    assert_eq!(
        MfaMethod::Totp.phishing_resistance(),
        PhishingResistance::Phishable
    );
    assert_eq!(
        MfaMethod::SmsOtp.phishing_resistance(),
        PhishingResistance::Phishable
    );
    assert_eq!(
        MfaMethod::Custom.phishing_resistance(),
        PhishingResistance::Phishable
    );
    assert_eq!(
        MfaMethod::Recovery.phishing_resistance(),
        PhishingResistance::Fallback
    );
}

#[test]
fn test_factor_categories() {
    assert_eq!(
        MfaMethod::Recovery.factor_category(),
        FactorCategory::SomethingYouKnow
    );
    assert_eq!(
        MfaMethod::Totp.factor_category(),
        FactorCategory::SomethingYouHave
    );
    assert_eq!(
        MfaMethod::SmsOtp.factor_category(),
        FactorCategory::SomethingYouHave
    );
    assert_eq!(
        MfaMethod::WebAuthn.factor_category(),
        FactorCategory::SomethingYouHave
    );
    assert_eq!(
        MfaMethod::HardwareKey.factor_category(),
        FactorCategory::SomethingYouHave
    );
}

#[test]
fn test_sms_otp_fallback_only() {
    assert!(MfaMethod::SmsOtp.offer_only_as_fallback());
    assert!(!MfaMethod::WebAuthn.offer_only_as_fallback());
    assert!(!MfaMethod::Totp.offer_only_as_fallback());
    assert!(!MfaMethod::Recovery.offer_only_as_fallback());
    assert!(!MfaMethod::HardwareKey.offer_only_as_fallback());
    assert!(!MfaMethod::Custom.offer_only_as_fallback());
}

#[test]
fn test_sms_otp_serde() {
    let m = MfaMethod::SmsOtp;
    let json = serde_json::to_string(&m).unwrap();
    assert_eq!(json, "\"sms_otp\"");
    let parsed: MfaMethod = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, MfaMethod::SmsOtp);
}

#[test]
fn test_phishing_resistance_serde() {
    let r = PhishingResistance::PhishingResistant;
    let json = serde_json::to_string(&r).unwrap();
    assert_eq!(json, "\"phishing_resistant\"");
    let parsed: PhishingResistance = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, PhishingResistance::PhishingResistant);
}

#[test]
fn test_factor_category_serde() {
    let c = FactorCategory::SomethingYouHave;
    let json = serde_json::to_string(&c).unwrap();
    assert_eq!(json, "\"something_you_have\"");
    let parsed: FactorCategory = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, FactorCategory::SomethingYouHave);
}

#[test]
fn test_enrollment_lifecycle() {
    let mut e = MfaEnrollment::new(ProfileId::generate(), MfaMethod::Totp, CredentialId::new());
    assert_eq!(e.status(), EnrollmentStatus::Pending);
    assert!(!e.is_active());

    e.as_pending().unwrap().activate();
    assert!(e.is_active());

    e.record_use();
    assert!(e.last_used_at.is_some());

    e.as_active().unwrap().disable();
    assert_eq!(e.status(), EnrollmentStatus::Disabled);
    assert!(!e.is_active());
}

#[test]
fn test_enrollment_gateway_pending_returns_none_for_active() {
    let mut e = MfaEnrollment::new(ProfileId::generate(), MfaMethod::Totp, CredentialId::new());
    e.as_pending().unwrap().activate();
    assert!(e.as_pending().is_none());
}

#[test]
fn test_enrollment_gateway_active_returns_none_for_disabled() {
    let mut e = MfaEnrollment::new(ProfileId::generate(), MfaMethod::Totp, CredentialId::new());
    e.as_pending().unwrap().activate();
    e.as_active().unwrap().disable();
    assert!(e.as_active().is_none());
}

#[test]
fn test_enrollment_gateway_pending_returns_none_for_disabled() {
    let mut e = MfaEnrollment::new(ProfileId::generate(), MfaMethod::Totp, CredentialId::new());
    e.as_pending().unwrap().activate();
    e.as_active().unwrap().disable();
    assert!(e.as_pending().is_none());
}

#[test]
fn test_challenge_lifecycle() {
    let mut c = MfaChallenge::new(
        ProfileId::generate(),
        MfaMethod::WebAuthn,
        vec![1, 2, 3],
        AuthLevel::Elevated,
    );
    assert_eq!(c.status(), ChallengeStatus::Pending);
    assert!(c.is_actionable());
    assert!(c.attempts_remaining());

    c.as_pending().unwrap().verify();
    assert_eq!(c.status(), ChallengeStatus::Verified);
    assert!(c.verified_at.is_some());
    assert!(!c.is_actionable()); // Terminal.
}

#[test]
fn test_challenge_max_attempts() {
    let mut c = MfaChallenge::new(
        ProfileId::generate(),
        MfaMethod::Totp,
        vec![],
        AuthLevel::Standard,
    );

    for _ in 0..MFA_MAX_ATTEMPTS - 1 {
        let mut pending = c.as_pending().unwrap();
        pending.record_failure();
        assert!(c.is_actionable());
    }

    c.as_pending().unwrap().record_failure(); // 5th attempt.
    assert_eq!(c.status(), ChallengeStatus::Failed);
    assert!(!c.is_actionable());
}

#[test]
fn test_challenge_expire() {
    let mut c = MfaChallenge::new(
        ProfileId::generate(),
        MfaMethod::Totp,
        vec![],
        AuthLevel::Standard,
    );
    c.as_pending().unwrap().expire();
    assert_eq!(c.status(), ChallengeStatus::Expired);
    assert!(!c.is_actionable());
}

#[test]
fn test_challenge_expire_no_override_terminal() {
    let mut c = MfaChallenge::new(
        ProfileId::generate(),
        MfaMethod::Totp,
        vec![],
        AuthLevel::Standard,
    );
    c.as_pending().unwrap().verify();
    // as_pending() returns None for terminal state — can't expire.
    assert!(c.as_pending().is_none());
    assert_eq!(c.status(), ChallengeStatus::Verified);
}

#[test]
fn test_challenge_gateway_pending_returns_none_after_verify() {
    let mut c = MfaChallenge::new(
        ProfileId::generate(),
        MfaMethod::WebAuthn,
        vec![],
        AuthLevel::Standard,
    );
    c.as_pending().unwrap().verify();
    assert!(c.as_pending().is_none());
}

#[test]
fn test_challenge_gateway_pending_returns_none_after_fail() {
    let mut c = MfaChallenge::new(
        ProfileId::generate(),
        MfaMethod::Totp,
        vec![],
        AuthLevel::Standard,
    );
    // Exhaust attempts
    for _ in 0..MFA_MAX_ATTEMPTS {
        if let Some(mut p) = c.as_pending() {
            p.record_failure();
        }
    }
    assert!(c.as_pending().is_none());
}

#[test]
fn test_challenge_expired_by_time() {
    let mut c = MfaChallenge::new(
        ProfileId::generate(),
        MfaMethod::Totp,
        vec![],
        AuthLevel::Standard,
    );
    c.expires_at = Timestamp::now() - SignedDuration::from_secs(1);
    assert!(c.is_expired());
    assert!(!c.is_actionable());
}

#[test]
fn test_recovery_code_consume() {
    let mut code = RecoveryCode::new("hash_abc");
    assert!(!code.used);

    assert!(code.consume());
    assert!(code.used);
    assert!(code.used_at.is_some());

    // Double consume returns false.
    assert!(!code.consume());
}

#[test]
fn test_recovery_code_set() {
    let hashes: Vec<String> = (0..10).map(|i| format!("hash_{i}")).collect();
    let mut set = RecoveryCodeSet::new(ProfileId::generate(), hashes);

    assert_eq!(set.remaining(), 10);
    assert!(!set.needs_regeneration());

    // Use 7 codes.
    for i in 0..7 {
        assert!(set.consume(&format!("hash_{i}")));
    }
    assert_eq!(set.remaining(), 3);
    assert!(set.needs_regeneration()); // <= 3 remaining.

    // Use one more.
    assert!(set.consume("hash_7"));
    assert_eq!(set.remaining(), 2);
}

#[test]
fn test_recovery_code_set_invalid_hash() {
    let mut set = RecoveryCodeSet::new(
        ProfileId::generate(),
        vec!["hash_1".into(), "hash_2".into()],
    );
    assert!(!set.consume("hash_nonexistent"));
    assert_eq!(set.remaining(), 2);
}

#[test]
fn test_recovery_code_set_double_consume() {
    let mut set = RecoveryCodeSet::new(ProfileId::generate(), vec!["hash_1".into()]);
    assert!(set.consume("hash_1"));
    assert!(!set.consume("hash_1")); // Already used.
    assert_eq!(set.remaining(), 0);
}

#[test]
fn test_mfa_method_serde() {
    let m = MfaMethod::HardwareKey;
    let json = serde_json::to_string(&m).unwrap();
    assert_eq!(json, "\"hardware_key\"");
    let parsed: MfaMethod = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, MfaMethod::HardwareKey);
}

#[test]
fn test_challenge_status_serde() {
    let s = ChallengeStatus::Verified;
    let json = serde_json::to_string(&s).unwrap();
    assert_eq!(json, "\"verified\"");
    let parsed: ChallengeStatus = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, ChallengeStatus::Verified);
}

#[test]
fn test_enrollment_status_serde() {
    let s = EnrollmentStatus::Active;
    let json = serde_json::to_string(&s).unwrap();
    assert_eq!(json, "\"active\"");
    let parsed: EnrollmentStatus = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, EnrollmentStatus::Active);
}

#[test]
fn test_challenge_serde_roundtrip() {
    let c = MfaChallenge::new(
        ProfileId::generate(),
        MfaMethod::WebAuthn,
        vec![42, 43],
        AuthLevel::Critical,
    );
    let json = serde_json::to_string(&c).unwrap();
    let parsed: MfaChallenge = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.method, MfaMethod::WebAuthn);
    assert_eq!(parsed.target_level, AuthLevel::Critical);
    assert_eq!(parsed.challenge_data, vec![42, 43]);
}

#[test]
fn test_constants() {
    assert_eq!(MFA_CHALLENGE_TTL_SECONDS, 300);
    assert_eq!(MFA_MAX_ATTEMPTS, 5);
    assert_eq!(RECOVERY_CODE_COUNT, 10);
    assert_eq!(RECOVERY_CODE_WARNING_THRESHOLD, 3);
}

// ── SMS OTP constants ────────────────────────────────────────

#[test]
fn test_sms_otp_constants() {
    assert_eq!(SMS_OTP_CODE_LENGTH, 6);
    assert_eq!(SMS_OTP_CODE_TTL_SECONDS, 300);
    assert_eq!(SMS_OTP_MAX_PER_HOUR, 5);
    assert_eq!(SMS_OTP_MAX_PER_DAY, 10);
    assert_eq!(SMS_OTP_COOLDOWN_SECONDS, 60);
}

// ── FactorProperties tests ───────────────────────────────────

#[test]
fn test_webauthn_factor_properties() {
    let props = MfaMethod::WebAuthn.factor_properties();
    assert_eq!(props.resistance, PhishingResistance::PhishingResistant);
    assert_eq!(props.category, FactorCategory::SomethingYouHave);
    assert!(props.device_bound);
    assert!(props.origin_bound);
    assert!(props.replay_resistant);
}

#[test]
fn test_totp_factor_properties() {
    let props = MfaMethod::Totp.factor_properties();
    assert_eq!(props.resistance, PhishingResistance::Phishable);
    assert_eq!(props.category, FactorCategory::SomethingYouHave);
    assert!(!props.device_bound);
    assert!(!props.origin_bound);
    assert!(!props.replay_resistant);
}

#[test]
fn test_sms_otp_factor_properties() {
    let props = MfaMethod::SmsOtp.factor_properties();
    assert_eq!(props.resistance, PhishingResistance::Phishable);
    assert_eq!(props.category, FactorCategory::SomethingYouHave);
    assert!(!props.device_bound);
    assert!(!props.origin_bound);
    assert!(!props.replay_resistant);
}

#[test]
fn test_recovery_factor_properties() {
    let props = MfaMethod::Recovery.factor_properties();
    assert_eq!(props.resistance, PhishingResistance::Fallback);
    assert_eq!(props.category, FactorCategory::SomethingYouKnow);
    assert!(!props.device_bound);
    assert!(!props.origin_bound);
    assert!(props.replay_resistant); // one-time use
}

#[test]
fn test_hardware_key_factor_properties() {
    let props = MfaMethod::HardwareKey.factor_properties();
    assert_eq!(props.resistance, PhishingResistance::PhishingResistant);
    assert_eq!(props.category, FactorCategory::SomethingYouHave);
    assert!(props.device_bound);
    assert!(props.origin_bound);
    assert!(props.replay_resistant);
}

#[test]
fn test_custom_factor_properties() {
    let props = MfaMethod::Custom.factor_properties();
    assert_eq!(props.resistance, PhishingResistance::Phishable);
    assert!(!props.device_bound);
}

#[test]
fn test_factor_properties_serde_roundtrip() {
    let props = MfaMethod::WebAuthn.factor_properties();
    let json = serde_json::to_string(&props).unwrap();
    let parsed: FactorProperties = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, props);
}

#[test]
fn test_factor_properties_consistency_with_existing_methods() {
    // Verify factor_properties is consistent with existing phishing_resistance() and factor_category()
    for method in [
        MfaMethod::WebAuthn,
        MfaMethod::Totp,
        MfaMethod::SmsOtp,
        MfaMethod::Recovery,
        MfaMethod::HardwareKey,
        MfaMethod::Custom,
    ] {
        let props = method.factor_properties();
        assert_eq!(props.resistance, method.phishing_resistance());
        assert_eq!(props.category, method.factor_category());
    }
}
