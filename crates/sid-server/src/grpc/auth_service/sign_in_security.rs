// SPDX-License-Identifier: AGPL-3.0-only
//! The answers to the engine library's sign-in refusals.

use sid::sign_in::SignInError;
use sid_infra::grpc_error::refuse::{
    dependency_unavailable, invalid_field, not_configured, not_in_this_build, storage_failure,
};
use sid_infra::grpc_error::{ApiError, ErrorReason, IntoStatus};
use tonic::Status;

use super::refusal::{authentication_failed, ceremony_expired, session_ended};

/// The answer to a refused or failed sign-in: the rules' refusal with what
/// the client must do first, a sign-in whose proof or policy changed as a
/// failed authentication (it is started again), a completed keyed sign-in as
/// a concurrent modification (its session is delivered again).
pub(crate) fn sign_in_refusal(e: SignInError) -> Status {
    match e {
        SignInError::Rules(refusal) => refusal.into_status(),
        SignInError::Fenced => authentication_failed(),
        // Nothing committed: the host decides the admission again.
        SignInError::AdmissionChanged => sid_infra::grpc_error::refuse::changed_concurrently(),
        SignInError::AlreadyCompleted => ApiError::new(
            ErrorReason::ConcurrentModification,
            "the sign-in already completed",
        )
        .into(),
        SignInError::Native(e) => super::super::native_session::refusal(e),
        SignInError::Password(e) => e.into_status(),
        SignInError::InvalidIdentifier(detail) => invalid_field("identifier", detail),
        SignInError::SessionEnded => session_ended(),
        SignInError::Expired => ceremony_expired("sign-in"),
        SignInError::AuthenticationFailed => authentication_failed(),
        SignInError::BearerNotServed => not_in_this_build("bearer_sign_in"),
        SignInError::PasskeysNotConfigured => not_configured("passkeys"),
        SignInError::Ceremony(e) => e.into_status(),
        SignInError::Unavailable { what, cause } => dependency_unavailable(what, cause),
        SignInError::Store(e) => storage_failure(e),
        SignInError::Internal => ApiError::internal().into(),
    }
}
