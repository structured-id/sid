// SPDX-License-Identifier: AGPL-3.0-only

use std::time::Duration;

use tonic::Code;

use super::*;
use crate::grpc_error::{extract_error_info, extract_retry_delay};

fn reason(status: &tonic::Status) -> String {
    extract_error_info(status).expect("ErrorInfo is set").0
}

/// One answer for every failed credential: the code and reason say nothing
/// about the cause.
#[test]
fn authentication_failed_is_one_answer() {
    let status = authentication_failed();
    assert_eq!(status.code(), Code::Unauthenticated);
    assert_eq!(reason(&status), "AUTHENTICATION_FAILED");
}

/// An expired ceremony asks the client to start it again.
#[test]
fn expired_ceremony_is_invalid_state() {
    let status = ceremony_expired("sign-in");
    assert_eq!(status.code(), Code::FailedPrecondition);
    assert_eq!(reason(&status), "INVALID_STATE");
    assert!(status.message().contains("sign-in"), "{}", status.message());
}

/// A lockout names when to retry.
#[test]
fn lockout_carries_retry_info() {
    let status = too_many_attempts(Duration::from_secs(900));
    assert_eq!(status.code(), Code::ResourceExhausted);
    assert_eq!(reason(&status), "RATE_LIMIT_EXCEEDED");
    assert_eq!(extract_retry_delay(&status), Some(Duration::from_secs(900)));
}

/// Unreadable anomaly state refuses the sign-in for a short retry, never
/// lets it through uncounted.
#[test]
fn unreadable_anomaly_state_is_unavailable() {
    let status = anomaly_unavailable("cache down");
    assert_eq!(status.code(), Code::Unavailable);
    assert_eq!(reason(&status), "DEPENDENCY_UNAVAILABLE");
    assert_eq!(extract_retry_delay(&status), Some(Duration::from_secs(5)));
    assert!(!status.message().contains("cache down"));
}

/// An anomaly step-up asks for a second factor as STEP_UP_REQUIRED with an
/// `amr` precondition; the rule that fired stays out of the response.
#[test]
fn step_up_after_anomaly_names_the_need_not_the_rule() {
    use tonic_types::StatusExt;
    let status = SignInRefusal::StepUpAfterAnomaly("new_device_ip").into_status();
    assert_eq!(status.code(), Code::FailedPrecondition);
    let details = status.get_error_details();
    assert_eq!(details.error_info().unwrap().reason, "STEP_UP_REQUIRED");
    let violations = &details.precondition_failure().unwrap().violations;
    assert_eq!(violations[0].r#type, "amr");
    assert_eq!(violations[0].subject, "mfa");
    assert!(!status.message().contains("new_device_ip"));
}

/// A provider the proto has no kind for is an internal error, not a
/// challenge the client could never solve.
#[test]
fn captcha_from_unknown_provider_is_internal() {
    let challenge = IssuedChallenge {
        challenge_id: "c".into(),
        provider: "unheard_of".into(),
        site_key: None,
        difficulty: None,
    };
    let refused = captcha_required(&challenge);
    assert_eq!(reason(&refused), reason(&ApiError::internal().into()));
}

/// A rule's refusal outright names no rule; an asked CAPTCHA carries its
/// challenge for the client to solve.
#[test]
fn rule_refusals_name_what_the_client_does() {
    let refused = SignInRefusal::Refused.into_status();
    assert_eq!(reason(&refused), "SIGN_IN_REFUSED");
    let captcha = SignInRefusal::CaptchaRequired(IssuedChallenge {
        challenge_id: "c".into(),
        provider: "sid_pow".into(),
        site_key: None,
        difficulty: Some(4),
    })
    .into_status();
    assert_eq!(reason(&captcha), "CAPTCHA_REQUIRED");
    let solved_twice = CaptchaSolveError::Expired.into_status();
    assert_eq!(reason(&solved_twice), "INVALID_STATE");
}

/// Each engine outcome is answered as its refusal.
#[test]
fn engine_errors_map_to_their_refusals() {
    let failed = PasswordSignInError::AuthenticationFailed.into_status();
    assert_eq!(reason(&failed), "AUTHENTICATION_FAILED");
    let expired = PasswordSignInError::Expired.into_status();
    assert_eq!(reason(&expired), "INVALID_STATE");
    let migrate = PasswordSignInError::MigrationRequired.into_status();
    assert_eq!(migrate.code(), Code::FailedPrecondition);
    assert_eq!(reason(&migrate), "LEGACY_MIGRATION_REQUIRED");
    let storage =
        PasswordSignInError::Storage(sid_core::Error::Storage("down".into())).into_status();
    assert_ne!(reason(&storage), "AUTHENTICATION_FAILED");
    let state = PasswordSignInError::State(ChallengeStoreError::Encoding(
        serde_json::from_str::<u8>("x").unwrap_err(),
    ))
    .into_status();
    assert_ne!(reason(&state), "AUTHENTICATION_FAILED");
}
