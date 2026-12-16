// SPDX-License-Identifier: AGPL-3.0-only
//! How every authority answers a refused password sign-in: one answer for
//! every failed credential, and the reason in `ErrorInfo` with what the
//! client must do as typed details, never in the status message.

use std::time::Duration;

use sid_authn::captcha::{CaptchaChallenge as IssuedChallenge, CaptchaSolveError};
use sid_authn::challenge_store::ChallengeStoreError;
use sid_authn::password_sign_in::PasswordSignInError;
use sid_authn::sign_in_security::SignInRefusal;
use sid_proto::sid::v1::{CaptchaChallenge, CaptchaKind};
use tonic::Status;
use tracing::{error, warn};

use crate::authn::second_factor::step_up_required;
use crate::grpc_error::refuse::{dependency_unavailable, invalid_field, storage_failure};
use crate::grpc_error::{ApiError, ErrorReason, IntoStatus};

/// How long a client waits before retrying a sign-in whose anomaly state
/// could not be read.
const ANOMALY_RETRY_AFTER: Duration = Duration::from_secs(5);

/// AUTHENTICATION_FAILED: the credential, code or proof does not verify. One
/// answer for every cause (unknown account, wrong secret, replayed code), so
/// the refusal tells nothing about which.
pub fn authentication_failed() -> Status {
    ApiError::new(ErrorReason::AuthenticationFailed, "authentication failed").into()
}

/// INVALID_STATE: the `ceremony` step names state that has expired or was
/// never issued (a sign-in, registration or enrollment between its steps);
/// the client starts the ceremony again.
pub fn ceremony_expired(ceremony: &'static str) -> Status {
    ApiError::new(
        ErrorReason::InvalidState,
        format!("the {ceremony} has expired; start it again"),
    )
    .with_precondition("CEREMONY_STATE", ceremony, "expired")
    .into()
}

/// RATE_LIMIT_EXCEEDED: too many sign-in attempts; QuotaFailure names the
/// limit and RetryInfo the longest wait (a lockout started earlier ends
/// sooner).
pub fn too_many_attempts(retry_after: Duration) -> Status {
    ApiError::new(ErrorReason::RateLimitExceeded, "too many sign-in attempts")
        .with_quota_violation("sign_in_attempts", "failed sign-in attempts per account")
        .with_retry_after(retry_after)
        .into()
}

/// DEPENDENCY_UNAVAILABLE for a sign-in whose anomaly state cannot be read.
pub fn anomaly_unavailable(e: impl std::fmt::Display) -> Status {
    warn!(error = %e, "anomaly state unavailable");
    ApiError::new(
        ErrorReason::DependencyUnavailable,
        "sign-in is temporarily unavailable",
    )
    .with_retry_after(ANOMALY_RETRY_AFTER)
    .into()
}

/// Canonical type URL of the `CaptchaChallenge` detail.
pub const CAPTCHA_CHALLENGE_TYPE_URL: &str = "type.googleapis.com/sid.v1.common.CaptchaChallenge";

/// CAPTCHA_REQUIRED carrying the issued challenge. A provider the proto has
/// no kind for is a programming error of this deployment, reported as an
/// internal error rather than a challenge the client cannot solve.
pub fn captcha_required(challenge: &IssuedChallenge) -> Status {
    let kind = match challenge.provider.as_str() {
        "sid_pow" => CaptchaKind::SidPow,
        "hcaptcha" => CaptchaKind::Hcaptcha,
        "turnstile" => CaptchaKind::Turnstile,
        other => {
            error!(provider = other, "CAPTCHA provider has no CaptchaKind");
            return ApiError::internal().into();
        }
    };
    let detail = CaptchaChallenge {
        challenge_id: challenge.challenge_id.clone(),
        kind: kind as i32,
        site_key: challenge.site_key.clone().unwrap_or_default(),
        difficulty: challenge.difficulty.unwrap_or_default(),
    };
    ApiError::new(
        ErrorReason::CaptchaRequired,
        "solve the CAPTCHA, then retry",
    )
    .with_precondition("captcha", "sign-in", "a CAPTCHA must be solved first")
    .with_detail(CAPTCHA_CHALLENGE_TYPE_URL, &detail)
    .into()
}

/// STEP_UP_REQUIRED raised by an anomaly rule: a second factor is needed. The
/// rule name stays in the log; the client learns only what to do.
pub fn step_up_after_anomaly(rule: &str) -> ApiError {
    warn!(rule, "anomaly rule requires a second factor");
    ApiError::new(ErrorReason::StepUpRequired, "verify with a second factor").with_precondition(
        "amr",
        "mfa",
        "verify with a second factor",
    )
}

/// SIGN_IN_REFUSED: a sign-in policy refuses this sign-in outright. The rule
/// stays in the log and the security event; the client learns no rule.
pub fn sign_in_refused() -> Status {
    ApiError::new(ErrorReason::SignInRefused, "sign-in refused").into()
}

/// The answer to a refusal of the sign-in rules, what the client must do
/// first carried as typed details.
impl IntoStatus for SignInRefusal {
    fn into_status(self) -> Status {
        match self {
            SignInRefusal::StepUp(unmet) => step_up_required(&unmet).into(),
            SignInRefusal::StepUpAfterAnomaly(rule) => step_up_after_anomaly(rule).into(),
            SignInRefusal::Refused => sign_in_refused(),
            SignInRefusal::TooManyAttempts(retry_after) => too_many_attempts(retry_after),
            SignInRefusal::CaptchaRequired(challenge) => captcha_required(&challenge),
            SignInRefusal::Unavailable(cause) => anomaly_unavailable(cause),
        }
    }
}

/// The answer to a CAPTCHA solution that earned no pass.
impl IntoStatus for CaptchaSolveError {
    fn into_status(self) -> Status {
        match self {
            CaptchaSolveError::Rejected => {
                invalid_field("token", "the CAPTCHA solution was not accepted")
            }
            CaptchaSolveError::Expired => ceremony_expired("CAPTCHA"),
            CaptchaSolveError::ProviderUnavailable(cause) => {
                dependency_unavailable("CAPTCHA provider", cause)
            }
            CaptchaSolveError::GateUnavailable(cause) => anomaly_unavailable(cause),
            CaptchaSolveError::Internal => ApiError::internal().into(),
        }
    }
}

/// An internal error to the client; the cause stays in the log.
impl IntoStatus for ChallengeStoreError {
    fn into_status(self) -> Status {
        error!(error = %self, "ceremony state store failed");
        ApiError::internal().into()
    }
}

impl IntoStatus for PasswordSignInError {
    fn into_status(self) -> Status {
        match self {
            PasswordSignInError::AuthenticationFailed => authentication_failed(),
            PasswordSignInError::MigrationRequired => ApiError::new(
                ErrorReason::LegacyMigrationRequired,
                "the password must be migrated before signing in",
            )
            .with_precondition(
                "legacy_migration",
                "credential",
                "complete the password migration flow",
            )
            .into(),
            PasswordSignInError::Expired => ceremony_expired("sign-in"),
            PasswordSignInError::Storage(e) => storage_failure(e),
            PasswordSignInError::State(e) => e.into_status(),
        }
    }
}

#[cfg(test)]
mod tests;
