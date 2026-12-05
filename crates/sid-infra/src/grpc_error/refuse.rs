// SPDX-License-Identifier: AGPL-3.0-only
//! Refusals every service gives the same way. Each carries `ErrorInfo` and
//! the detail its code calls for (`BadRequest`, `ResourceInfo`, `RetryInfo`);
//! an internal cause goes to the log, never to the client.

use std::time::Duration;

use tonic::Status;
use tracing::error;

use super::{ApiError, ErrorReason, Reason};

/// How long a client waits before retrying when shared state is unreachable.
pub const DEPENDENCY_RETRY_AFTER: Duration = Duration::from_secs(5);

/// An internal failure (storage, a broken invariant) of `operation`: logged
/// with its cause, answered with a generic INTERNAL_ERROR.
pub fn internal(operation: &'static str, cause: impl std::fmt::Display) -> Status {
    error!(operation, error = %cause, "internal failure");
    ApiError::internal().into()
}

/// A storage failure, for `map_err(storage_failure)`: logged with its cause,
/// answered with a generic INTERNAL_ERROR. A keyed command's commit the
/// store refused for its period is the caller's to resolve, and answered as
/// [`operation_period_refused`] says.
pub fn storage_failure(cause: sid_core::Error) -> Status {
    match cause {
        sid_core::Error::OperationPeriodRefused(refusal) => operation_period_refused(refusal),
        sid_core::Error::Maintenance(_) => maintenance(),
        sid_core::Error::OperationKeyReused(_) => ApiError::new(
            ErrorReason::OperationKeyConflict,
            "the operation key already names another command",
        )
        .into(),
        cause => internal("storage", cause),
    }
}

/// The metadata (`SID-Operation-Period` in HTTP) naming the period a keyed
/// command was created under.
pub const OPERATION_PERIOD_FIELD: &str = "sid-operation-period";

/// A keyed command whose period the store does not admit: a retired one is
/// OPERATION_EXPIRED (resolve the command through its resource, never by a
/// new key), one the store never issued is a malformed context.
pub fn operation_period_refused(refusal: sid_core::models::OperationPeriodRefusal) -> Status {
    match refusal {
        sid_core::models::OperationPeriodRefusal::Retired => ApiError::new(
            ErrorReason::OperationExpired,
            "the operation period is retired; resolve the command through its resource",
        )
        .into(),
        sid_core::models::OperationPeriodRefusal::NotIssued => ApiError::new(
            ErrorReason::InvalidFieldValue,
            "the operation period was not issued by this server",
        )
        .with_field_violation(OPERATION_PERIOD_FIELD, "not issued")
        .into(),
    }
}

/// REQUIRED_FIELD_MISSING for `field`.
pub fn missing_field(field: &'static str) -> Status {
    ApiError::new(
        ErrorReason::RequiredFieldMissing,
        format!("{field} is required"),
    )
    .with_field_violation(field, "required")
    .into()
}

/// INVALID_FIELD_VALUE for `field`, with what is wrong with it. The
/// description never repeats the submitted value.
pub fn invalid_field(field: &'static str, description: impl Into<String>) -> Status {
    let description = description.into();
    ApiError::new(ErrorReason::InvalidFieldValue, description.clone())
        .with_field_violation(field, description)
        .into()
}

/// A `*_NOT_FOUND` refusal naming the resource, in the vocabulary of
/// `reason`. Only for resources whose existence the caller may learn; account
/// lookups use the generic authentication refusal instead.
pub fn not_found<R: Reason>(
    reason: R,
    resource_type: &'static str,
    name: impl Into<String>,
) -> Status {
    ApiError::new(reason, format!("{resource_type} not found"))
        .with_resource(resource_type, name)
        .into()
}

/// A write that did not apply because the record changed since it was read;
/// the caller reads it again and retries at once.
pub fn changed_concurrently() -> Status {
    ApiError::new(
        ErrorReason::ConcurrentModification,
        "the record changed while it was being updated",
    )
    .with_retry_after(Duration::ZERO)
    .into()
}

/// The caller's authority changed between its check and the write: nothing
/// was written, and a repeated request is authenticated and authorized anew.
pub fn authority_changed() -> Status {
    ApiError::new(
        ErrorReason::ConcurrentModification,
        "the caller's authority changed while the request was being applied",
    )
    .with_retry_after(Duration::ZERO)
    .into()
}

/// FEATURE_NOT_AVAILABLE: `feature` is not part of this server build. The
/// contract names no edition; InstanceInfo.edition names the build.
pub fn not_in_this_build(feature: &'static str) -> Status {
    ApiError::new(
        ErrorReason::FeatureNotAvailable,
        "this feature is not part of this server build",
    )
    .with_metadata("feature", feature)
    .into()
}

/// FEATURE_NOT_CONFIGURED: `feature` is part of this build but this
/// installation has it switched off; an administrator can enable it.
pub fn not_configured(feature: &'static str) -> Status {
    ApiError::new(
        ErrorReason::FeatureNotConfigured,
        format!("{feature} is not enabled on this installation"),
    )
    .with_metadata("feature", feature)
    .into()
}

/// REGISTRATION_DISABLED: self-registration was deliberately closed. A store
/// that cannot answer or a setting never initialized is not this refusal.
pub fn registration_disabled() -> Status {
    ApiError::new(
        ErrorReason::RegistrationDisabled,
        "self-registration is closed",
    )
    .into()
}

/// How long a client waits before retrying during maintenance; the end of a
/// maintenance window is not known in advance, so this is a polling interval.
pub const MAINTENANCE_RETRY_AFTER: Duration = Duration::from_secs(60);

/// SERVICE_MAINTENANCE: the installation is in maintenance mode.
pub fn maintenance() -> Status {
    ApiError::new(
        ErrorReason::ServiceMaintenance,
        "the service is in maintenance mode",
    )
    .with_retry_after(MAINTENANCE_RETRY_AFTER)
    .into()
}

/// DEPENDENCY_UNAVAILABLE: `what` cannot be reached now; logged with its
/// cause, retried after [`DEPENDENCY_RETRY_AFTER`].
pub fn dependency_unavailable(what: &'static str, cause: impl std::fmt::Display) -> Status {
    tracing::warn!(dependency = what, error = %cause, "dependency unavailable");
    ApiError::new(
        ErrorReason::DependencyUnavailable,
        format!("{what} is temporarily unavailable"),
    )
    .with_retry_after(DEPENDENCY_RETRY_AFTER)
    .into()
}

#[cfg(test)]
mod tests;
