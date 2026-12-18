use super::*;

// ── CE default policy tests ──────────────────────────────────

#[test]
fn test_ce_default_auth_policy() {
    let policy = SecurityPolicy::ce_default();
    assert_eq!(policy.auth.min_acr, AuthLevel::Basic);
    assert_eq!(policy.auth.mfa_enforcement, MfaEnforcement::Optional);
    assert!(!policy.auth.require_phishing_resistant);
    assert!(policy.auth.passkey_satisfies_mfa);
    assert!(policy.auth.required_amr.is_empty());
    assert_eq!(policy.auth.allowed_mfa_methods.len(), 4);
    assert!(
        policy
            .auth
            .allowed_mfa_methods
            .contains(&MfaMethod::WebAuthn)
    );
    assert!(policy.auth.allowed_mfa_methods.contains(&MfaMethod::Totp));
    assert!(policy.auth.allowed_mfa_methods.contains(&MfaMethod::SmsOtp));
    assert!(
        policy
            .auth
            .allowed_mfa_methods
            .contains(&MfaMethod::Recovery)
    );
}

#[test]
fn test_ce_default_identifier_policy() {
    let policy = SecurityPolicy::ce_default();
    assert!(policy.principal.require_verified_email);
    assert!(!policy.principal.require_verified_phone);
    assert_eq!(policy.principal.phone_verification_ttl_days, 180);
    assert_eq!(policy.principal.email_verification_ttl_days, 0);
    assert!(policy.principal.accept_federated_prolongation);
}

#[test]
fn test_ce_default_password_policy() {
    let policy = SecurityPolicy::ce_default();
    assert_eq!(policy.password.min_length, 8);
    assert_eq!(policy.password.min_uppercase, 1);
    assert_eq!(policy.password.min_lowercase, 1);
    assert_eq!(policy.password.min_digits, 1);
    assert_eq!(policy.password.min_symbols, 0);
    assert_eq!(policy.password.max_age_days, 0);
}

#[test]
fn test_ce_default_device_policy() {
    let policy = SecurityPolicy::ce_default();
    assert_eq!(policy.device.min_assurance, DeviceAssurance::Unknown);
    assert_eq!(policy.device.max_trusted_devices, 10);
    assert_eq!(policy.device.inactivity_days, 90);
}

#[test]
fn test_ce_default_session_policy() {
    let policy = SecurityPolicy::ce_default();
    assert_eq!(policy.session.max_lifetime_hours, 0);
    assert_eq!(policy.session.idle_timeout_hours, 0);
    assert_eq!(policy.session.max_concurrent_sessions, 0);
    assert_eq!(policy.session.decay.full_trust_hours, 1);
    assert_eq!(policy.session.decay.high_trust_hours, 4);
    assert_eq!(policy.session.decay.medium_trust_hours, 12);
}

#[test]
fn test_ce_default_enforcement() {
    let policy = SecurityPolicy::ce_default();
    assert_eq!(policy.enforcement.mode, EnforcementMode::Hard);
    assert_eq!(policy.enforcement.grace_period_days, 0);
    assert_eq!(policy.enforcement.on_grace_expiry, GraceExpiryAction::Block);
    assert!(policy.enforcement.reminder_schedule.is_empty());
}

#[test]
fn test_ce_default_uses_nil_uuid() {
    let policy = SecurityPolicy::ce_default();
    assert_eq!(policy.id.0, Uuid::nil());
}

// ── Enum serde roundtrip tests ───────────────────────────────

#[test]
fn test_enforcement_mode_serde() {
    let m = EnforcementMode::Hard;
    let json = serde_json::to_string(&m).unwrap();
    assert_eq!(json, "\"hard\"");
    let parsed: EnforcementMode = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, EnforcementMode::Hard);
}

#[test]
fn test_enforcement_mode_default() {
    assert_eq!(EnforcementMode::default(), EnforcementMode::Audit);
}

#[test]
fn test_enforcement_mode_as_str() {
    assert_eq!(EnforcementMode::Audit.as_str(), "audit");
    assert_eq!(EnforcementMode::Soft.as_str(), "soft");
    assert_eq!(EnforcementMode::Hard.as_str(), "hard");
}

#[test]
fn test_mfa_enforcement_serde() {
    let m = MfaEnforcement::Adaptive;
    let json = serde_json::to_string(&m).unwrap();
    assert_eq!(json, "\"adaptive\"");
    let parsed: MfaEnforcement = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, MfaEnforcement::Adaptive);
}

#[test]
fn test_mfa_enforcement_default() {
    assert_eq!(MfaEnforcement::default(), MfaEnforcement::Optional);
}

#[test]
fn test_mfa_enforcement_as_str() {
    assert_eq!(MfaEnforcement::Optional.as_str(), "optional");
    assert_eq!(MfaEnforcement::Required.as_str(), "required");
    assert_eq!(MfaEnforcement::Adaptive.as_str(), "adaptive");
}

#[test]
fn test_grace_expiry_action_serde() {
    let a = GraceExpiryAction::ReadOnly;
    let json = serde_json::to_string(&a).unwrap();
    assert_eq!(json, "\"read_only\"");
    let parsed: GraceExpiryAction = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, GraceExpiryAction::ReadOnly);
}

#[test]
fn test_grace_expiry_action_default() {
    assert_eq!(GraceExpiryAction::default(), GraceExpiryAction::Block);
}

#[test]
fn test_grace_expiry_action_as_str() {
    assert_eq!(GraceExpiryAction::Block.as_str(), "block");
    assert_eq!(GraceExpiryAction::Suspend.as_str(), "suspend");
    assert_eq!(GraceExpiryAction::ReadOnly.as_str(), "read_only");
}

// ── Policy serde roundtrip ───────────────────────────────────

#[test]
fn test_security_policy_serde_roundtrip() {
    let policy = SecurityPolicy::ce_default();
    let json = serde_json::to_string(&policy).unwrap();
    let parsed: SecurityPolicy = serde_json::from_str(&json).unwrap();

    assert_eq!(parsed.name, "CE Default");
    assert_eq!(parsed.auth.min_acr, AuthLevel::Basic);
    assert_eq!(parsed.password.min_length, 8);
    assert_eq!(parsed.enforcement.mode, EnforcementMode::Hard);
    assert_eq!(parsed.enrollment.mode, EnrollmentMode::Open);
    assert!(parsed.enrollment.track_source);
}

#[test]
fn test_security_policy_id_unique() {
    let id1 = SecurityPolicyId::new();
    let id2 = SecurityPolicyId::new();
    assert_ne!(id1, id2);
}

// ── Passkey prompt tests ────────────────────────────────────

#[test]
fn test_passkey_prompt_mode_default() {
    assert_eq!(PasskeyPromptMode::default(), PasskeyPromptMode::Encouraged);
}

#[test]
fn test_passkey_prompt_mode_serde() {
    let m = PasskeyPromptMode::Required;
    let json = serde_json::to_string(&m).unwrap();
    assert_eq!(json, "\"required\"");
    let parsed: PasskeyPromptMode = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, PasskeyPromptMode::Required);
}

#[test]
fn test_passkey_prompt_mode_as_str() {
    assert_eq!(PasskeyPromptMode::Encouraged.as_str(), "encouraged");
    assert_eq!(PasskeyPromptMode::Required.as_str(), "required");
    assert_eq!(PasskeyPromptMode::None.as_str(), "none");
}

#[test]
fn test_passkey_prompt_config_serde_roundtrip() {
    let cfg = PasskeyPromptConfig {
        mode: PasskeyPromptMode::Encouraged,
        skip_limit: 5,
        skip_cooldown_days: 14,
        show_after: PasskeyPromptShowAfter::Otp,
    };
    let json = serde_json::to_string(&cfg).unwrap();
    let parsed: PasskeyPromptConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.mode, PasskeyPromptMode::Encouraged);
    assert_eq!(parsed.skip_limit, 5);
    assert_eq!(parsed.skip_cooldown_days, 14);
    assert_eq!(parsed.show_after, PasskeyPromptShowAfter::Otp);
    // A policy naming no `show_after` shows the prompt after a password.
    let unnamed: PasskeyPromptConfig =
        serde_json::from_str(r#"{"mode":"encouraged","skip_limit":5,"skip_cooldown_days":14}"#)
            .unwrap();
    assert_eq!(unnamed.show_after, PasskeyPromptShowAfter::Password);
}

/// `show_after` selects sessions by the methods their sign-in recorded:
/// a password's, an email code's (a password session's TOTP is not one),
/// or any.
#[test]
fn test_passkey_prompt_show_after_reads_the_sign_in_methods() {
    let amr = |methods: &[&str]| methods.iter().map(|m| m.to_string()).collect::<Vec<_>>();
    // As the sessions record them: an email code or link sign-in proves
    // the mailbox over a second channel, `mca`; a password's recovery
    // code adds `mca` to `pwd`.
    let (password, password_totp, password_recovery, email_code, passkey) = (
        amr(&["pwd"]),
        amr(&["pwd", "otp"]),
        amr(&["pwd", "mca"]),
        amr(&["mca"]),
        amr(&["hwk", "user"]),
    );
    let after = PasskeyPromptShowAfter::Password;
    assert!(after.admits(&password) && after.admits(&password_totp));
    assert!(!after.admits(&email_code) && !after.admits(&passkey));
    let after = PasskeyPromptShowAfter::Otp;
    assert!(after.admits(&email_code));
    assert!(!after.admits(&password_totp) && !after.admits(&password));
    assert!(!after.admits(&password_recovery) && !after.admits(&passkey));
    let after = PasskeyPromptShowAfter::Any;
    assert!(after.admits(&passkey) && after.admits(&[]));
}

#[test]
fn test_ce_default_passkey_prompt() {
    let policy = SecurityPolicy::ce_default();
    assert_eq!(policy.passkey_prompt.mode, PasskeyPromptMode::Encouraged);
    assert_eq!(policy.passkey_prompt.skip_limit, 5);
    assert_eq!(policy.passkey_prompt.skip_cooldown_days, 14);
}

// ── Enrollment policy tests ──────────────────────────────────

#[test]
fn test_enrollment_mode_default() {
    assert_eq!(EnrollmentMode::default(), EnrollmentMode::Open);
}

#[test]
fn test_enrollment_mode_serde() {
    let m = EnrollmentMode::InviteOnly;
    let json = serde_json::to_string(&m).unwrap();
    assert_eq!(json, "\"invite_only\"");
    let parsed: EnrollmentMode = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, EnrollmentMode::InviteOnly);
}

#[test]
fn test_enrollment_mode_as_str() {
    assert_eq!(EnrollmentMode::Open.as_str(), "open");
    assert_eq!(EnrollmentMode::InviteOnly.as_str(), "invite_only");
    assert_eq!(EnrollmentMode::AdminOnly.as_str(), "admin_only");
    assert_eq!(
        EnrollmentMode::DomainRestricted.as_str(),
        "domain_restricted"
    );
}

/// The stored and configured name parses back to its mode; anything else
/// is refused, never read as the default.
#[test]
fn test_enrollment_mode_parses_its_name_only() {
    for mode in [
        EnrollmentMode::Open,
        EnrollmentMode::InviteOnly,
        EnrollmentMode::AdminOnly,
        EnrollmentMode::DomainRestricted,
    ] {
        assert_eq!(mode.as_str().parse::<EnrollmentMode>(), Ok(mode));
    }
    assert!("Open".parse::<EnrollmentMode>().is_err());
    assert!("".parse::<EnrollmentMode>().is_err());
}

#[test]
fn test_enrollment_mode_display() {
    assert_eq!(
        format!("{}", EnrollmentMode::DomainRestricted),
        "domain_restricted"
    );
}

#[test]
fn test_invite_config_serde_roundtrip() {
    let cfg = InviteConfig {
        default_max_uses: 5,
        default_expiry_hours: 168,
    };
    let json = serde_json::to_string(&cfg).unwrap();
    let parsed: InviteConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.default_max_uses, 5);
    assert_eq!(parsed.default_expiry_hours, 168);
}

#[test]
fn test_enrollment_policy_serde_roundtrip() {
    let policy = EnrollmentPolicy {
        mode: EnrollmentMode::DomainRestricted,
        invite: InviteConfig {
            default_max_uses: 1,
            default_expiry_hours: 72,
        },
        allowed_domains: vec!["acme.corp".into(), "partner.org".into()],
        track_source: true,
    };
    let json = serde_json::to_string(&policy).unwrap();
    let parsed: EnrollmentPolicy = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.mode, EnrollmentMode::DomainRestricted);
    assert_eq!(parsed.allowed_domains.len(), 2);
    assert_eq!(parsed.allowed_domains[0], "acme.corp");
    assert!(parsed.track_source);
}

#[test]
fn test_ce_default_enrollment() {
    let policy = SecurityPolicy::ce_default();
    assert_eq!(policy.enrollment.mode, EnrollmentMode::Open);
    assert_eq!(policy.enrollment.invite.default_max_uses, 1);
    assert_eq!(policy.enrollment.invite.default_expiry_hours, 72);
    assert!(policy.enrollment.allowed_domains.is_empty());
    assert!(policy.enrollment.track_source);
}

// ── CE constants tests ───────────────────────────────────────

#[test]
fn test_ce_constants() {
    assert_eq!(CE_MIN_ACR, AuthLevel::Basic);
    assert_eq!(CE_MFA_ENFORCEMENT, MfaEnforcement::Optional);
    const { assert!(!CE_REQUIRE_PHISHING_RESISTANT) };
    const { assert!(CE_REQUIRE_VERIFIED_EMAIL) };
    const { assert!(!CE_REQUIRE_VERIFIED_PHONE) };
    assert_eq!(CE_PHONE_VERIFICATION_TTL_DAYS, 180);
    assert_eq!(CE_EMAIL_VERIFICATION_TTL_DAYS, 0);
    const { assert!(CE_ACCEPT_FEDERATED_PROLONGATION) };
    assert_eq!(CE_PASSWORD_MIN_LENGTH, 8);
    assert_eq!(CE_PASSWORD_MIN_UPPERCASE, 1);
    assert_eq!(CE_PASSWORD_MIN_LOWERCASE, 1);
    assert_eq!(CE_PASSWORD_MIN_DIGITS, 1);
    assert_eq!(CE_PASSWORD_MIN_SYMBOLS, 0);
    assert_eq!(CE_PASSWORD_MAX_AGE_DAYS, 0);
    assert_eq!(
        CE_PASSWORD_CHANGE_CURRENT_PASSWORD,
        CurrentPasswordRule::Always
    );
    assert_eq!(CE_SESSION_MAX_LIFETIME_HOURS, 0);
    assert_eq!(CE_SESSION_IDLE_TIMEOUT_HOURS, 0);
    assert_eq!(CE_SESSION_MAX_CONCURRENT, 0);
    assert_eq!(CE_SESSION_DECAY_FULL_TRUST_HOURS, 1);
    assert_eq!(CE_SESSION_DECAY_HIGH_TRUST_HOURS, 4);
    assert_eq!(CE_SESSION_DECAY_MEDIUM_TRUST_HOURS, 12);
    assert_eq!(CE_ENROLLMENT_MODE, EnrollmentMode::Open);
    assert_eq!(CE_INVITE_DEFAULT_MAX_USES, 1);
    assert_eq!(CE_INVITE_DEFAULT_EXPIRY_HOURS, 72);
    const { assert!(CE_ENROLLMENT_TRACK_SOURCE) };
    const { assert!(CE_PASSKEY_SATISFIES_MFA) };
}

// ── Sub-policy struct tests ──────────────────────────────────

#[test]
fn test_auth_policy_serde_roundtrip() {
    let auth = AuthPolicy {
        min_acr: AuthLevel::Standard,
        mfa_enforcement: MfaEnforcement::Required,
        allowed_mfa_methods: vec![MfaMethod::WebAuthn],
        required_amr: vec!["hwk".into()],
        require_phishing_resistant: true,
        passkey_satisfies_mfa: false,
    };
    let json = serde_json::to_string(&auth).unwrap();
    let parsed: AuthPolicy = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.min_acr, AuthLevel::Standard);
    assert_eq!(parsed.mfa_enforcement, MfaEnforcement::Required);
    assert!(parsed.require_phishing_resistant);
    assert!(!parsed.passkey_satisfies_mfa);
    assert_eq!(parsed.required_amr, vec!["hwk"]);
}

#[test]
fn test_password_policy_serde_roundtrip() {
    let pwd = PasswordPolicy {
        min_length: 12,
        min_uppercase: 2,
        min_lowercase: 2,
        min_digits: 2,
        min_symbols: 1,
        max_age_days: 90,
        change_current_password: CurrentPasswordRule::AfterMinutes(5),
        history_max_age_days: 183,
    };
    let json = serde_json::to_string(&pwd).unwrap();
    let parsed: PasswordPolicy = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.min_length, 12);
    assert_eq!(parsed.max_age_days, 90);
    assert_eq!(parsed.history_max_age_days, 183);
    assert_eq!(
        parsed.change_current_password,
        CurrentPasswordRule::AfterMinutes(5)
    );
}

#[test]
fn test_session_decay_config_serde_roundtrip() {
    let decay = SessionDecayConfig {
        full_trust_hours: 2,
        high_trust_hours: 8,
        medium_trust_hours: 24,
    };
    let json = serde_json::to_string(&decay).unwrap();
    let parsed: SessionDecayConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.full_trust_hours, 2);
    assert_eq!(parsed.high_trust_hours, 8);
    assert_eq!(parsed.medium_trust_hours, 24);
}

#[test]
fn test_enforcement_config_serde_roundtrip() {
    let cfg = EnforcementConfig {
        mode: EnforcementMode::Soft,
        grace_period_days: 30,
        on_grace_expiry: GraceExpiryAction::Suspend,
        reminder_schedule: vec![14, 7, 3, 1],
    };
    let json = serde_json::to_string(&cfg).unwrap();
    let parsed: EnforcementConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.mode, EnforcementMode::Soft);
    assert_eq!(parsed.grace_period_days, 30);
    assert_eq!(parsed.on_grace_expiry, GraceExpiryAction::Suspend);
    assert_eq!(parsed.reminder_schedule, vec![14, 7, 3, 1]);
}
