use super::*;
use sid_core::models::security_policy::PasskeyPromptShowAfter;

fn default_config() -> PasskeyPromptConfig {
    PasskeyPromptConfig {
        mode: PasskeyPromptMode::Encouraged,
        skip_limit: 5,
        skip_cooldown_days: 14,
        show_after: PasskeyPromptShowAfter::Password,
    }
}

/// The `amr` of a password sign-in.
fn password() -> Vec<String> {
    vec!["pwd".into()]
}

// ── decide() tests ──────────────────────────────────────────

#[test]
fn test_decide_no_passkey_first_time_returns_banner() {
    let config = default_config();
    assert_eq!(
        decide(&config, None, false, &password()),
        PromptDecision::Banner
    );
}

#[test]
fn test_decide_has_passkey_returns_none() {
    let config = default_config();
    assert_eq!(
        decide(&config, None, true, &password()),
        PromptDecision::None
    );
}

#[test]
fn test_decide_mode_none_returns_none() {
    let config = PasskeyPromptConfig {
        mode: PasskeyPromptMode::None,
        ..default_config()
    };
    assert_eq!(
        decide(&config, None, false, &password()),
        PromptDecision::None
    );
}

#[test]
fn test_decide_mode_required_first_time_returns_banner() {
    let config = PasskeyPromptConfig {
        mode: PasskeyPromptMode::Required,
        ..default_config()
    };
    assert_eq!(
        decide(&config, None, false, &password()),
        PromptDecision::Banner
    );
}

/// What is tested: the prompt is shown only after the sign-in the policy
/// names. Under the CE `show_after: password` a session signed in with an
/// email code or a passkey of another account gets none; with `otp` an email
/// code session gets it and a password one does not; with `any` both do.
/// Bug prevented: the prompt appearing after every sign-in whatever
/// `show_after` says.
#[test]
fn test_decide_shows_only_after_the_named_sign_in() {
    // As an email code sign-in records it: the mailbox proved, `mca`.
    let email_code = vec!["mca".to_string()];
    let config = default_config();
    assert_eq!(
        decide(&config, None, false, &password()),
        PromptDecision::Banner
    );
    assert_eq!(
        decide(&config, None, false, &email_code),
        PromptDecision::None
    );
    assert_eq!(decide(&config, None, false, &[]), PromptDecision::None);

    let otp = PasskeyPromptConfig {
        show_after: PasskeyPromptShowAfter::Otp,
        ..default_config()
    };
    assert_eq!(
        decide(&otp, None, false, &email_code),
        PromptDecision::Banner
    );
    assert_eq!(decide(&otp, None, false, &password()), PromptDecision::None);

    let any = PasskeyPromptConfig {
        show_after: PasskeyPromptShowAfter::Any,
        ..default_config()
    };
    for amr in [password(), email_code, Vec::new()] {
        assert_eq!(
            decide(&any, None, false, &amr),
            PromptDecision::Banner,
            "{amr:?}"
        );
    }
}

#[test]
fn test_decide_skips_0_to_2_returns_banner() {
    let config = default_config();
    for count in 0..3 {
        let state = PasskeyPromptState {
            skip_count: count,
            first_skipped_at: Some(Timestamp::now()),
            last_skipped_at: Some(Timestamp::now()),
        };
        assert_eq!(
            decide(&config, Some(&state), false, &password()),
            PromptDecision::Banner,
            "skip_count={} should return Banner",
            count
        );
    }
}

#[test]
fn test_decide_skips_3_plus_returns_modal() {
    let config = default_config();
    for count in 3..5 {
        let state = PasskeyPromptState {
            skip_count: count,
            first_skipped_at: Some(Timestamp::now()),
            last_skipped_at: Some(Timestamp::now()),
        };
        assert_eq!(
            decide(&config, Some(&state), false, &password()),
            PromptDecision::Modal,
            "skip_count={} should return Modal",
            count
        );
    }
}

#[test]
fn test_decide_skip_limit_exhausted_returns_none() {
    let config = default_config();
    let state = PasskeyPromptState {
        skip_count: 5,
        first_skipped_at: Some(Timestamp::now()),
        last_skipped_at: Some(Timestamp::now()),
    };
    assert_eq!(
        decide(&config, Some(&state), false, &password()),
        PromptDecision::None
    );
}

#[test]
fn test_decide_cooldown_reset_returns_banner() {
    let config = default_config();
    let state = PasskeyPromptState {
        skip_count: 4,
        first_skipped_at: Some(Timestamp::now() - days(30)),
        last_skipped_at: Some(Timestamp::now() - days(15)),
    };
    // Last skip was 15 days ago, cooldown is 14 → reset → banner.
    assert_eq!(
        decide(&config, Some(&state), false, &password()),
        PromptDecision::Banner
    );
}

#[test]
fn test_decide_within_cooldown_keeps_escalation() {
    let config = default_config();
    let state = PasskeyPromptState {
        skip_count: 4,
        first_skipped_at: Some(Timestamp::now() - days(10)),
        last_skipped_at: Some(Timestamp::now() - days(5)),
    };
    // Last skip was 5 days ago, cooldown is 14 → still active → modal.
    assert_eq!(
        decide(&config, Some(&state), false, &password()),
        PromptDecision::Modal
    );
}

// ── record_dismissal() tests ────────────────────────────────

#[test]
fn test_record_dismissal_first_time() {
    let result = record_dismissal(None, 14);
    assert_eq!(result.skip_count, 1);
    assert!(result.first_skipped_at.is_some());
    assert!(result.last_skipped_at.is_some());
}

#[test]
fn test_record_dismissal_increments() {
    let state = PasskeyPromptState {
        skip_count: 2,
        first_skipped_at: Some(Timestamp::now()),
        last_skipped_at: Some(Timestamp::now()),
    };
    let result = record_dismissal(Some(state), 14);
    assert_eq!(result.skip_count, 3);
}

#[test]
fn test_record_dismissal_cooldown_reset() {
    let old = Timestamp::now() - days(20);
    let state = PasskeyPromptState {
        skip_count: 4,
        first_skipped_at: Some(old),
        last_skipped_at: Some(old),
    };
    let result = record_dismissal(Some(state), 14);
    // Cooldown reset: counter goes to 0, then +1.
    assert_eq!(result.skip_count, 1);
}

/// What is tested: a dismissal recorded once the cooldown has passed, here by
/// half a day, starts the count again, as `decide` already treats that state.
/// Bug prevented: the dismissal counted whole days, so between 14 and 15 days
/// `decide` showed the reset banner while the dismissal kept counting from the
/// exhausted limit, and the prompt went silent again at once.
#[test]
fn test_a_dismissal_after_the_cooldown_starts_counting_again() {
    let config = default_config();
    let last = Timestamp::now() - SignedDuration::from_hours(14 * 24 + 12);
    let state = PasskeyPromptState {
        skip_count: 5,
        first_skipped_at: Some(last),
        last_skipped_at: Some(last),
    };
    assert_eq!(
        decide(&config, Some(&state), false, &password()),
        PromptDecision::Banner
    );
    let after = record_dismissal(Some(state), config.skip_cooldown_days);
    assert_eq!(after.skip_count, 1);
    assert_eq!(
        decide(&config, Some(&after), false, &password()),
        PromptDecision::Banner
    );
}

// ── Serde tests ─────────────────────────────────────────────

#[test]
fn test_passkey_prompt_state_serde_roundtrip() {
    let state = PasskeyPromptState {
        skip_count: 3,
        first_skipped_at: Some(Timestamp::now()),
        last_skipped_at: Some(Timestamp::now()),
    };
    let json = serde_json::to_string(&state).unwrap();
    let parsed: PasskeyPromptState = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.skip_count, 3);
    assert!(parsed.first_skipped_at.is_some());
}

#[test]
fn test_passkey_prompt_state_default() {
    let state = PasskeyPromptState::default();
    assert_eq!(state.skip_count, 0);
    assert!(state.first_skipped_at.is_none());
    assert!(state.last_skipped_at.is_none());
}

#[test]
fn test_prompt_decision_as_str() {
    assert_eq!(PromptDecision::Banner.as_str(), "banner");
    assert_eq!(PromptDecision::Modal.as_str(), "modal");
    assert_eq!(PromptDecision::None.as_str(), "none");
}
