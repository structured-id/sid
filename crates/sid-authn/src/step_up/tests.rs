use super::*;

fn default_config() -> StepUpConfig {
    StepUpConfig::default()
}

#[test]
fn test_satisfied_when_acr_sufficient() {
    let result = evaluate_step_up(
        AuthLevel::Standard,
        AuthLevel::Standard,
        SessionDecayLevel::Full,
        &[MfaMethod::Totp],
        &default_config(),
    );
    assert_eq!(result, StepUpDecision::Satisfied);
}

#[test]
fn test_satisfied_when_acr_exceeds() {
    let result = evaluate_step_up(
        AuthLevel::Elevated,
        AuthLevel::Standard,
        SessionDecayLevel::Full,
        &[MfaMethod::WebAuthn],
        &default_config(),
    );
    assert_eq!(result, StepUpDecision::Satisfied);
}

#[test]
fn test_step_up_required_basic_to_standard() {
    let result = evaluate_step_up(
        AuthLevel::Basic,
        AuthLevel::Standard,
        SessionDecayLevel::Full,
        &[MfaMethod::Totp, MfaMethod::WebAuthn],
        &default_config(),
    );
    match result {
        StepUpDecision::StepUpRequired {
            current_acr,
            target_acr,
            available_methods,
            require_phishing_resistant,
        } => {
            assert_eq!(current_acr, AuthLevel::Basic);
            assert_eq!(target_acr, AuthLevel::Standard);
            assert!(!require_phishing_resistant);
            assert!(!available_methods.is_empty());
            // WebAuthn should be first (phishing-resistant preferred).
            assert_eq!(available_methods[0], MfaMethod::WebAuthn);
        }
        other => panic!("expected StepUpRequired, got {:?}", other),
    }
}

#[test]
fn test_step_up_to_elevated_requires_phishing_resistant() {
    let result = evaluate_step_up(
        AuthLevel::Basic,
        AuthLevel::Elevated,
        SessionDecayLevel::Full,
        &[MfaMethod::Totp, MfaMethod::WebAuthn],
        &default_config(),
    );
    match result {
        StepUpDecision::StepUpRequired {
            available_methods,
            require_phishing_resistant,
            ..
        } => {
            assert!(require_phishing_resistant);
            // Only WebAuthn should be offered (phishing-resistant).
            assert_eq!(available_methods, vec![MfaMethod::WebAuthn]);
        }
        other => panic!("expected StepUpRequired, got {:?}", other),
    }
}

#[test]
fn test_reauth_required_when_too_decayed() {
    let result = evaluate_step_up(
        AuthLevel::Basic,
        AuthLevel::Standard,
        SessionDecayLevel::Low,
        &[MfaMethod::Totp],
        &default_config(),
    );
    assert_eq!(result, StepUpDecision::ReauthRequired);
}

#[test]
fn test_step_up_with_medium_decay() {
    // Medium decay is within max_decay_for_step_up (default).
    let result = evaluate_step_up(
        AuthLevel::Basic,
        AuthLevel::Standard,
        SessionDecayLevel::Medium,
        &[MfaMethod::Totp],
        &default_config(),
    );
    match result {
        StepUpDecision::StepUpRequired { .. } => {}
        other => panic!("expected StepUpRequired, got {:?}", other),
    }
}

#[test]
fn test_recovery_codes_excluded_from_step_up() {
    let result = evaluate_step_up(
        AuthLevel::Basic,
        AuthLevel::Standard,
        SessionDecayLevel::Full,
        &[MfaMethod::Recovery, MfaMethod::Totp],
        &default_config(),
    );
    match result {
        StepUpDecision::StepUpRequired {
            available_methods, ..
        } => {
            assert!(!available_methods.contains(&MfaMethod::Recovery));
            assert!(available_methods.contains(&MfaMethod::Totp));
        }
        other => panic!("expected StepUpRequired, got {:?}", other),
    }
}

#[test]
fn test_sms_otp_excluded_when_better_available() {
    let result = evaluate_step_up(
        AuthLevel::Basic,
        AuthLevel::Standard,
        SessionDecayLevel::Full,
        &[MfaMethod::SmsOtp, MfaMethod::Totp],
        &default_config(),
    );
    match result {
        StepUpDecision::StepUpRequired {
            available_methods, ..
        } => {
            assert!(!available_methods.contains(&MfaMethod::SmsOtp));
            assert!(available_methods.contains(&MfaMethod::Totp));
        }
        other => panic!("expected StepUpRequired, got {:?}", other),
    }
}

// A required phishing-resistant step-up is never satisfied by TOTP just
// because no stronger method is enrolled: the operation needs enrollment
// or recovery instead of a silently weaker proof.
#[test]
fn test_no_weaker_fallback_when_phishing_resistant_required() {
    let result = evaluate_step_up(
        AuthLevel::Basic,
        AuthLevel::Elevated,
        SessionDecayLevel::Full,
        &[MfaMethod::Totp],
        &default_config(),
    );
    assert_eq!(
        result,
        StepUpDecision::NoSufficientMethod {
            current_acr: AuthLevel::Basic,
            target_acr: AuthLevel::Elevated,
        }
    );
}

// Nothing can answer a challenge with no method: the account needs
// enrollment or recovery, also at a target where any factor would do.
#[test]
fn test_no_offerable_method_is_no_challenge() {
    for enrolled in [&[][..], &[MfaMethod::Recovery][..]] {
        let result = evaluate_step_up(
            AuthLevel::Basic,
            AuthLevel::Standard,
            SessionDecayLevel::Full,
            enrolled,
            &default_config(),
        );
        assert_eq!(
            result,
            StepUpDecision::NoSufficientMethod {
                current_acr: AuthLevel::Basic,
                target_acr: AuthLevel::Standard,
            }
        );
    }
}

// SMS is the fallback: offered when it is all the account has.
#[test]
fn test_sms_is_offered_when_it_is_the_only_method() {
    let result = evaluate_step_up(
        AuthLevel::Basic,
        AuthLevel::Standard,
        SessionDecayLevel::Full,
        &[MfaMethod::SmsOtp],
        &default_config(),
    );
    assert_eq!(
        result,
        StepUpDecision::StepUpRequired {
            current_acr: AuthLevel::Basic,
            target_acr: AuthLevel::Standard,
            available_methods: vec![MfaMethod::SmsOtp],
            require_phishing_resistant: false,
        }
    );
}

#[test]
fn test_custom_config_no_phishing_resistant_requirement() {
    let config = StepUpConfig {
        require_phishing_resistant_for_elevated: false,
        ..Default::default()
    };
    let result = evaluate_step_up(
        AuthLevel::Basic,
        AuthLevel::Elevated,
        SessionDecayLevel::Full,
        &[MfaMethod::Totp],
        &config,
    );
    match result {
        StepUpDecision::StepUpRequired {
            require_phishing_resistant,
            available_methods,
            ..
        } => {
            assert!(!require_phishing_resistant);
            assert!(available_methods.contains(&MfaMethod::Totp));
        }
        other => panic!("expected StepUpRequired, got {:?}", other),
    }
}

#[test]
fn test_webauthn_ordered_first() {
    let result = evaluate_step_up(
        AuthLevel::Basic,
        AuthLevel::Standard,
        SessionDecayLevel::Full,
        &[MfaMethod::Totp, MfaMethod::WebAuthn, MfaMethod::SmsOtp],
        &default_config(),
    );
    match result {
        StepUpDecision::StepUpRequired {
            available_methods, ..
        } => {
            // WebAuthn (phishing-resistant) should be first.
            assert_eq!(available_methods[0], MfaMethod::WebAuthn);
            // SMS OTP should be excluded.
            assert!(!available_methods.contains(&MfaMethod::SmsOtp));
        }
        other => panic!("expected StepUpRequired, got {:?}", other),
    }
}

#[test]
fn test_select_methods_empty_enrolled() {
    let methods = select_methods(&[], false);
    assert!(methods.is_empty());
}

#[test]
fn test_select_methods_only_recovery() {
    let methods = select_methods(&[MfaMethod::Recovery], false);
    assert!(methods.is_empty());
}
