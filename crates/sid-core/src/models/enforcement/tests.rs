use super::*;

#[test]
fn test_enforcement_action_as_str() {
    assert_eq!(EnforcementAction::Allow.as_str(), "allow");
    assert_eq!(EnforcementAction::StepUp.as_str(), "step_up");
    assert_eq!(EnforcementAction::Grace.as_str(), "grace");
    assert_eq!(EnforcementAction::Block.as_str(), "block");
}

#[test]
fn test_enforcement_action_access_granted() {
    assert!(EnforcementAction::Allow.is_access_granted());
    assert!(EnforcementAction::Grace.is_access_granted());
    assert!(!EnforcementAction::StepUp.is_access_granted());
    assert!(!EnforcementAction::Block.is_access_granted());
}

#[test]
fn test_enforcement_action_serde() {
    let a = EnforcementAction::StepUp;
    let json = serde_json::to_string(&a).unwrap();
    assert_eq!(json, "\"step_up\"");
    let parsed: EnforcementAction = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, EnforcementAction::StepUp);
}

#[test]
fn test_decision_allow() {
    let d = EnforcementDecision::allow();
    assert_eq!(d.action, EnforcementAction::Allow);
    assert!(d.violations.is_empty());
    assert!(d.required_actions.is_empty());
    assert!(d.grace_deadline.is_none());
    assert!(d.days_remaining.is_none());
    assert!(d.is_access_granted());
    assert!(!d.has_violations());
}

#[test]
fn test_decision_block() {
    let violations = vec![PolicyViolation {
        requirement: "mfa_required".into(),
        current: "mfa: not_enrolled".into(),
        required: "mfa: enrolled".into(),
        action: RequiredAction::EnrollMfa {
            allowed_methods: vec![MfaMethod::WebAuthn, MfaMethod::Totp],
        },
    }];
    let d = EnforcementDecision::block(violations);
    assert_eq!(d.action, EnforcementAction::Block);
    assert_eq!(d.violations.len(), 1);
    assert_eq!(d.required_actions.len(), 1);
    assert!(!d.is_access_granted());
    assert!(d.has_violations());
}

#[test]
fn test_decision_block_multiple_violations() {
    let violations = vec![
        PolicyViolation {
            requirement: "mfa_required".into(),
            current: "mfa: not_enrolled".into(),
            required: "mfa: enrolled".into(),
            action: RequiredAction::EnrollMfa {
                allowed_methods: vec![MfaMethod::WebAuthn],
            },
        },
        PolicyViolation {
            requirement: "min_acr".into(),
            current: "acr: aal1".into(),
            required: "acr: aal2".into(),
            action: RequiredAction::StepUpAuth {
                target_acr: AuthLevel::Standard,
            },
        },
        PolicyViolation {
            requirement: "verified_email".into(),
            current: "email: unverified".into(),
            required: "email: verified".into(),
            action: RequiredAction::VerifyPrincipal {
                principal_type: PrincipalType::Email,
            },
        },
    ];
    let d = EnforcementDecision::block(violations);
    assert_eq!(d.violations.len(), 3);
    assert_eq!(d.required_actions.len(), 3);
}

#[test]
fn test_required_action_enroll_mfa_serde() {
    let action = RequiredAction::EnrollMfa {
        allowed_methods: vec![MfaMethod::WebAuthn, MfaMethod::Totp],
    };
    let json = serde_json::to_string(&action).unwrap();
    let parsed: RequiredAction = serde_json::from_str(&json).unwrap();
    if let RequiredAction::EnrollMfa { allowed_methods } = parsed {
        assert_eq!(allowed_methods.len(), 2);
    } else {
        panic!("wrong variant");
    }
}

#[test]
fn test_required_action_step_up_serde() {
    let action = RequiredAction::StepUpAuth {
        target_acr: AuthLevel::Elevated,
    };
    let json = serde_json::to_string(&action).unwrap();
    let parsed: RequiredAction = serde_json::from_str(&json).unwrap();
    if let RequiredAction::StepUpAuth { target_acr } = parsed {
        assert_eq!(target_acr, AuthLevel::Elevated);
    } else {
        panic!("wrong variant");
    }
}

#[test]
fn test_required_action_register_device_serde() {
    let action = RequiredAction::RegisterDevice {
        min_assurance: DeviceAssurance::Trusted,
    };
    let json = serde_json::to_string(&action).unwrap();
    let parsed: RequiredAction = serde_json::from_str(&json).unwrap();
    if let RequiredAction::RegisterDevice { min_assurance } = parsed {
        assert_eq!(min_assurance, DeviceAssurance::Trusted);
    } else {
        panic!("wrong variant");
    }
}

#[test]
fn test_required_action_change_password_serde() {
    let action = RequiredAction::ChangePassword;
    let json = serde_json::to_string(&action).unwrap();
    let parsed: RequiredAction = serde_json::from_str(&json).unwrap();
    assert!(matches!(parsed, RequiredAction::ChangePassword));
}

#[test]
fn test_required_action_verify_principal_serde() {
    let action = RequiredAction::VerifyPrincipal {
        principal_type: PrincipalType::Phone,
    };
    let json = serde_json::to_string(&action).unwrap();
    let parsed: RequiredAction = serde_json::from_str(&json).unwrap();
    if let RequiredAction::VerifyPrincipal { principal_type } = parsed {
        assert_eq!(principal_type, PrincipalType::Phone);
    } else {
        panic!("wrong variant");
    }
}

#[test]
fn test_policy_violation_serde_roundtrip() {
    let v = PolicyViolation {
        requirement: "device_assurance".into(),
        current: "device: unknown".into(),
        required: "device: trusted".into(),
        action: RequiredAction::RegisterDevice {
            min_assurance: DeviceAssurance::Trusted,
        },
    };
    let json = serde_json::to_string(&v).unwrap();
    let parsed: PolicyViolation = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.requirement, "device_assurance");
}

#[test]
fn test_enforcement_decision_serde_roundtrip() {
    let d = EnforcementDecision {
        action: EnforcementAction::Grace,
        violations: vec![PolicyViolation {
            requirement: "mfa_required".into(),
            current: "mfa: not_enrolled".into(),
            required: "mfa: enrolled".into(),
            action: RequiredAction::EnrollMfa {
                allowed_methods: vec![MfaMethod::Totp],
            },
        }],
        grace_deadline: Some(Timestamp::now() + jiff::SignedDuration::from_hours(30 * 24)),
        days_remaining: Some(30),
        required_actions: vec![RequiredAction::EnrollMfa {
            allowed_methods: vec![MfaMethod::Totp],
        }],
    };
    let json = serde_json::to_string(&d).unwrap();
    let parsed: EnforcementDecision = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.action, EnforcementAction::Grace);
    assert!(parsed.is_access_granted());
    assert!(parsed.has_violations());
    assert_eq!(parsed.days_remaining, Some(30));
}
