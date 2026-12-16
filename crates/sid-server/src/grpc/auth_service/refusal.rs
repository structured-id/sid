// SPDX-License-Identifier: AGPL-3.0-only
//! Sign-in refusals that ask the client to do something first: each carries
//! its reason in `ErrorInfo` and what is needed as typed details, never in the
//! status message.

use sid_infra::grpc_error::{ApiError, ErrorReason};

// The sign-in and second-factor refusals every authority answers alike.
pub(super) use sid_infra::authn::second_factor::{
    credential_not_found, mfa_not_enrolled, recovery_codes_issued, session_ended, step_up_required,
    totp_already_enrolled,
};
pub(super) use sid_infra::authn::sign_in_refusal::{authentication_failed, ceremony_expired};

/// INVALID_STATE: a provisional session (one that only continues a sign-in)
/// cannot do this.
pub(super) fn session_provisional(id: sid_core::models::SessionId) -> tonic::Status {
    ApiError::new(
        ErrorReason::InvalidState,
        "a provisional session cannot do this",
    )
    .with_precondition("SESSION_STATE", id.to_string(), "provisional")
    .into()
}

/// REGISTRATION_RESTRICTED: self-registration needs `requirement` first
/// (`instance_claim`, `admin_only`, `invite`, `email`, `email_domain`).
pub(super) fn registration_restricted(requirement: &'static str) -> tonic::Status {
    ApiError::new(
        ErrorReason::RegistrationRestricted,
        "self-registration is restricted on this installation",
    )
    .with_metadata("requirement", requirement)
    .into()
}
