use super::*;

#[test]
fn test_new_access_request() {
    let requester = ProfileId::generate();
    let project = ProjectId::generate();
    let request = AccessRequest::new(requester, project, "editor");

    assert_eq!(request.requester_id, requester);
    assert_eq!(request.project_id, project);
    assert_eq!(request.role_key, "editor");
    assert_eq!(request.status, AccessRequestStatus::Pending);
    assert!(!request.status.is_terminal());
}

#[test]
fn test_approve_request() {
    let mut request = AccessRequest::new(ProfileId::generate(), ProjectId::generate(), "admin");
    let reviewer = ProfileId::generate();
    request
        .approve(reviewer, Some("Approved per policy".into()))
        .unwrap();
    assert_eq!(request.status, AccessRequestStatus::Approved);
    assert_eq!(request.reviewed_by, Some(reviewer));
    assert!(request.reviewed_at.is_some());
    assert!(request.status.is_terminal());
}

#[test]
fn test_deny_request() {
    let mut request = AccessRequest::new(ProfileId::generate(), ProjectId::generate(), "admin");
    let reviewer = ProfileId::generate();
    request
        .deny(reviewer, Some("Not justified".into()))
        .unwrap();
    assert_eq!(request.status, AccessRequestStatus::Denied);
}

#[test]
fn test_cancel_request() {
    let mut request = AccessRequest::new(ProfileId::generate(), ProjectId::generate(), "viewer");
    request.cancel().unwrap();
    assert_eq!(request.status, AccessRequestStatus::Cancelled);
}

#[test]
fn test_cannot_approve_non_pending() {
    let mut request = AccessRequest::new(ProfileId::generate(), ProjectId::generate(), "admin");
    request.deny(ProfileId::generate(), None).unwrap();
    assert!(request.approve(ProfileId::generate(), None).is_err());
}

#[test]
fn test_cannot_deny_non_pending() {
    let mut request = AccessRequest::new(ProfileId::generate(), ProjectId::generate(), "admin");
    request.approve(ProfileId::generate(), None).unwrap();
    assert!(request.deny(ProfileId::generate(), None).is_err());
}

#[test]
fn test_cannot_cancel_non_pending() {
    let mut request = AccessRequest::new(ProfileId::generate(), ProjectId::generate(), "admin");
    request.approve(ProfileId::generate(), None).unwrap();
    assert!(request.cancel().is_err());
}

#[test]
fn test_check_expired() {
    let mut request = AccessRequest::new(ProfileId::generate(), ProjectId::generate(), "admin");
    request.expires_at = Some(Timestamp::now() - SignedDuration::from_secs(1));
    assert!(request.check_expired());
    assert_eq!(request.status, AccessRequestStatus::Expired);
}

#[test]
fn test_not_expired() {
    let mut request = AccessRequest::new(ProfileId::generate(), ProjectId::generate(), "admin");
    request.expires_at = Some(Timestamp::now() + SignedDuration::from_hours(24));
    assert!(!request.check_expired());
    assert_eq!(request.status, AccessRequestStatus::Pending);
}

#[test]
fn test_role_expires_at_permanent() {
    let request = AccessRequest::new(ProfileId::generate(), ProjectId::generate(), "admin");
    assert!(request.role_expires_at().is_none());
}

#[test]
fn test_role_expires_at_temporary() {
    let mut request = AccessRequest::new(ProfileId::generate(), ProjectId::generate(), "viewer");
    request.requested_duration_hours = Some(24);
    let expires = request.role_expires_at().unwrap();
    let expected = Timestamp::now() + SignedDuration::from_hours(24);
    assert!(expires.duration_since(expected).as_secs().abs() < 1);
}

#[test]
fn test_status_as_str() {
    assert_eq!(AccessRequestStatus::Pending.as_str(), "pending");
    assert_eq!(AccessRequestStatus::Approved.as_str(), "approved");
    assert_eq!(AccessRequestStatus::Denied.as_str(), "denied");
    assert_eq!(AccessRequestStatus::Cancelled.as_str(), "cancelled");
    assert_eq!(AccessRequestStatus::Expired.as_str(), "expired");
}

#[test]
fn test_status_terminal() {
    assert!(!AccessRequestStatus::Pending.is_terminal());
    assert!(AccessRequestStatus::Approved.is_terminal());
    assert!(AccessRequestStatus::Denied.is_terminal());
    assert!(AccessRequestStatus::Cancelled.is_terminal());
    assert!(AccessRequestStatus::Expired.is_terminal());
}

#[test]
fn test_from_str_loose() {
    assert_eq!(
        AccessRequestStatus::from_str_loose("PENDING"),
        Some(AccessRequestStatus::Pending)
    );
    assert_eq!(AccessRequestStatus::from_str_loose("invalid"), None);
}

#[test]
fn test_id_unique() {
    let id1 = AccessRequestId::generate();
    let id2 = AccessRequestId::generate();
    assert_ne!(id1, id2);
}

#[test]
fn test_serde_roundtrip() {
    let mut request = AccessRequest::new(ProfileId::generate(), ProjectId::generate(), "editor");
    request.justification = Some("Need to edit docs".into());
    request.requested_duration_hours = Some(72);
    let json = serde_json::to_string(&request).unwrap();
    let parsed: AccessRequest = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.role_key, "editor");
    assert_eq!(parsed.justification.as_deref(), Some("Need to edit docs"));
    assert_eq!(parsed.requested_duration_hours, Some(72));
}
