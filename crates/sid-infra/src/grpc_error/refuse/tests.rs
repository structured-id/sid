use super::*;
use tonic::Code;
use tonic_types::StatusExt;

/// An internal failure never reaches the client with its cause.
#[test]
fn internal_hides_the_cause() {
    let status = internal("load", "relation \"x\" does not exist");
    assert_eq!(status.code(), Code::Internal);
    assert!(!status.message().contains("relation"));
    assert_eq!(
        status.get_error_details().error_info().unwrap().reason,
        "INTERNAL_ERROR"
    );
}

/// A storage failure is an internal failure that hides its cause too.
#[test]
fn storage_failure_hides_the_cause() {
    let status = storage_failure(sid_core::Error::Storage("connection reset by peer".into()));
    assert_eq!(status.code(), Code::Internal);
    assert!(!status.message().contains("reset"));
}

/// A commit the maintenance barrier refused is SERVICE_MAINTENANCE with the
/// polling interval, never an internal failure. Bug prevented: a backup
/// window reported to clients as a server error.
#[test]
fn storage_failure_answers_maintenance() {
    let status = storage_failure(sid_core::Error::Maintenance("revision 1".into()));
    assert_eq!(status.code(), Code::Unavailable);
    assert_eq!(
        status.get_error_details().error_info().unwrap().reason,
        "SERVICE_MAINTENANCE"
    );
    assert_eq!(
        status
            .get_error_details()
            .retry_info()
            .and_then(|r| r.retry_delay),
        Some(MAINTENANCE_RETRY_AFTER)
    );
}

/// A commit refused for its period is the caller's to resolve, not an
/// internal failure: retired is OPERATION_EXPIRED, never issued names the
/// period field.
#[test]
fn storage_failure_answers_a_refused_period() {
    use sid_core::models::OperationPeriodRefusal;
    let retired = storage_failure(sid_core::Error::OperationPeriodRefused(
        OperationPeriodRefusal::Retired,
    ));
    assert_eq!(
        retired.get_error_details().error_info().unwrap().reason,
        "OPERATION_EXPIRED"
    );
    let unissued = storage_failure(sid_core::Error::OperationPeriodRefused(
        OperationPeriodRefusal::NotIssued,
    ));
    assert_eq!(unissued.code(), Code::InvalidArgument);
    assert_eq!(
        unissued.get_details_bad_request().unwrap().field_violations[0].field,
        OPERATION_PERIOD_FIELD
    );
}

/// A creation whose key names another command is the caller's conflict, not
/// an internal failure.
#[test]
fn storage_failure_answers_a_reused_key() {
    let reused = storage_failure(sid_core::Error::OperationKeyReused("k".into()));
    assert_eq!(reused.code(), Code::AlreadyExists);
    assert_eq!(
        reused.get_error_details().error_info().unwrap().reason,
        "OPERATION_KEY_CONFLICT"
    );
}

/// Field refusals name the field in BadRequest, not the submitted value.
#[test]
fn field_refusals_carry_bad_request() {
    let missing = missing_field("cidr");
    assert_eq!(missing.code(), Code::InvalidArgument);
    let violation = &missing.get_details_bad_request().unwrap().field_violations[0];
    assert_eq!(violation.field, "cidr");

    let invalid = invalid_field("page_token", "not a token this service issued");
    assert_eq!(
        invalid.get_error_details().error_info().unwrap().reason,
        "INVALID_FIELD_VALUE"
    );
    assert_eq!(
        invalid.get_details_bad_request().unwrap().field_violations[0].field,
        "page_token"
    );
}

/// NOT_FOUND names the resource kind and its name in ResourceInfo.
#[test]
fn not_found_carries_resource_info() {
    let status = not_found(ErrorReason::RoleNotFound, "Role", "admin");
    assert_eq!(status.code(), Code::NotFound);
    let resource = status.get_details_resource_info().unwrap();
    assert_eq!(resource.resource_type, "Role");
    assert_eq!(resource.resource_name, "admin");
}

/// ABORTED and UNAVAILABLE say when to retry.
#[test]
fn retryable_refusals_carry_retry_info() {
    let aborted = changed_concurrently();
    assert_eq!(aborted.code(), Code::Aborted);
    assert_eq!(
        aborted.get_details_retry_info().unwrap().retry_delay,
        Some(Duration::ZERO)
    );
    let unavailable = dependency_unavailable("cache", "connection refused");
    assert_eq!(unavailable.code(), Code::Unavailable);
    assert!(!unavailable.message().contains("refused"));
    assert_eq!(
        unavailable.get_details_retry_info().unwrap().retry_delay,
        Some(DEPENDENCY_RETRY_AFTER)
    );
}

/// Maintenance is UNAVAILABLE with its own reason and a polling interval.
#[test]
fn maintenance_says_when_to_poll() {
    let status = maintenance();
    assert_eq!(status.code(), Code::Unavailable);
    assert_eq!(
        status.get_error_details().error_info().unwrap().reason,
        "SERVICE_MAINTENANCE"
    );
    assert_eq!(
        status.get_details_retry_info().unwrap().retry_delay,
        Some(MAINTENANCE_RETRY_AFTER)
    );
}

/// A closed registration has its own reason, apart from a feature never set up.
#[test]
fn registration_disabled_is_its_own_reason() {
    let status = registration_disabled();
    assert_eq!(status.code(), Code::FailedPrecondition);
    assert_eq!(
        status.get_error_details().error_info().unwrap().reason,
        "REGISTRATION_DISABLED"
    );
}

/// A feature outside the build names the feature and no edition.
#[test]
fn not_in_this_build_names_no_edition() {
    let status = not_in_this_build("password_policy");
    assert_eq!(status.code(), Code::Unimplemented);
    let info = status.get_error_details().error_info().unwrap().clone();
    assert_eq!(info.reason, "FEATURE_NOT_AVAILABLE");
    assert_eq!(info.metadata.get("feature").unwrap(), "password_policy");
    assert_eq!(
        status.message(),
        "this feature is not part of this server build"
    );
}

/// A feature this installation switched off is a precondition an
/// administrator can meet, naming the feature.
#[test]
fn not_configured_names_the_feature() {
    let status = not_configured("magic_links");
    assert_eq!(status.code(), Code::FailedPrecondition);
    let info = status.get_error_details().error_info().unwrap().clone();
    assert_eq!(info.reason, "FEATURE_NOT_CONFIGURED");
    assert_eq!(info.metadata.get("feature").unwrap(), "magic_links");
}
