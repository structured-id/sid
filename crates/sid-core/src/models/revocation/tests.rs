use super::*;

fn make_revocation() -> RevocationRequest {
    RevocationRequest::new(
        RevocationTarget::Profile,
        "profile-uuid-123",
        RevocationReason::UserRequested,
        "profile-uuid-123",
    )
}

#[test]
fn test_revocation_new() {
    let r = make_revocation();
    assert_eq!(r.target, RevocationTarget::Profile);
    assert_eq!(r.entity_id, "profile-uuid-123");
    assert_eq!(r.reason, RevocationReason::UserRequested);
    assert_eq!(r.mode, RevocationMode::Graceful); // Not immediate.
    assert!(r.cascade_entries.is_empty());
    assert!(!r.is_complete());
    assert_eq!(r.total_revoked(), 1);
}

#[test]
fn test_emergency_is_hard() {
    let r = RevocationRequest::new(
        RevocationTarget::Profile,
        "id",
        RevocationReason::Emergency,
        "admin",
    );
    assert_eq!(r.mode, RevocationMode::Hard);
}

#[test]
fn test_anomaly_is_hard() {
    let r = RevocationRequest::new(
        RevocationTarget::Session,
        "id",
        RevocationReason::AnomalyDetected,
        "system",
    );
    assert_eq!(r.mode, RevocationMode::Hard);
}

#[test]
fn test_add_cascade() {
    let mut r = make_revocation();
    r.add_cascade(
        RevocationTarget::Session,
        "session-1",
        CascadeTier::Immediate,
    );
    r.add_cascade(RevocationTarget::Pat, "pat-1", CascadeTier::Fast);
    r.add_cascade(
        RevocationTarget::Consent,
        "consent-1",
        CascadeTier::Federated,
    );

    assert_eq!(r.cascade_entries.len(), 3);
    assert_eq!(r.total_revoked(), 4); // 1 primary + 3 cascade.
}

#[test]
fn test_complete() {
    let mut r = make_revocation();
    assert!(!r.is_complete());
    r.complete();
    assert!(r.is_complete());
    assert!(r.completed_at.is_some());
}

#[test]
fn test_reason_is_immediate() {
    assert!(!RevocationReason::UserRequested.is_immediate());
    assert!(!RevocationReason::Admin.is_immediate());
    assert!(!RevocationReason::Expired.is_immediate());
    assert!(!RevocationReason::GdprErasure.is_immediate());

    assert!(RevocationReason::Emergency.is_immediate());
    assert!(RevocationReason::AnomalyDetected.is_immediate());
    assert!(RevocationReason::RegulatoryOrder.is_immediate());
}

#[test]
fn test_revocation_target_serde() {
    let t = RevocationTarget::MachineUser;
    let json = serde_json::to_string(&t).unwrap();
    assert_eq!(json, "\"machine_user\"");
    let parsed: RevocationTarget = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, RevocationTarget::MachineUser);
}

#[test]
fn test_revocation_reason_serde() {
    let r = RevocationReason::GdprErasure;
    let json = serde_json::to_string(&r).unwrap();
    assert_eq!(json, "\"gdpr_erasure\"");
    let parsed: RevocationReason = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, RevocationReason::GdprErasure);
}

#[test]
fn test_revocation_mode_serde() {
    let m = RevocationMode::Graceful;
    let json = serde_json::to_string(&m).unwrap();
    assert_eq!(json, "\"graceful\"");
    let parsed: RevocationMode = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, RevocationMode::Graceful);
}

#[test]
fn test_cascade_tier_serde() {
    let t = CascadeTier::Crl;
    let json = serde_json::to_string(&t).unwrap();
    assert_eq!(json, "\"crl\"");
    let parsed: CascadeTier = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, CascadeTier::Crl);
}

#[test]
fn test_revocation_serde_roundtrip() {
    let mut r = make_revocation();
    r.add_cascade(RevocationTarget::Session, "s1", CascadeTier::Immediate);

    let json = serde_json::to_string(&r).unwrap();
    let parsed: RevocationRequest = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.entity_id, "profile-uuid-123");
    assert_eq!(parsed.cascade_entries.len(), 1);
    assert_eq!(parsed.cascade_entries[0].target, RevocationTarget::Session);
}

#[test]
fn test_revocation_id_unique() {
    let id1 = RevocationId::new();
    let id2 = RevocationId::new();
    assert_ne!(id1, id2);
}
