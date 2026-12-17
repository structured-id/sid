use super::*;

#[test]
fn test_all_layers() {
    let layers = IntegrityService::all_layers();
    assert_eq!(layers.len(), 5);
}

#[test]
fn test_resolve_layers_empty() {
    let request = IntegrityCheckRequest::default();
    let layers = IntegrityService::resolve_layers(&request);
    assert_eq!(layers.len(), 5);
}

#[test]
fn test_resolve_layers_specific() {
    let request = IntegrityCheckRequest {
        layers: vec![VerificationLayer::AuditChain],
        ..Default::default()
    };
    let layers = IntegrityService::resolve_layers(&request);
    assert_eq!(layers, vec![VerificationLayer::AuditChain]);
}

#[test]
fn test_layer_result_passed_no_issues() {
    let result = LayerResult {
        layer: VerificationLayer::GraphConsistency,
        entities_checked: 100,
        entities_passed: 100,
        issues_found: 0,
        duration_ms: 500,
        issues: Vec::new(),
    };
    assert!(result.passed());
}

#[test]
fn test_layer_result_passed_warnings_only() {
    let result = LayerResult {
        layer: VerificationLayer::GraphConsistency,
        entities_checked: 3,
        entities_passed: 3,
        issues_found: 1,
        duration_ms: 100,
        issues: vec![IntegrityIssue {
            layer: VerificationLayer::GraphConsistency,
            severity: IntegritySeverity::Warning,
            entity_type: "session".into(),
            entity_id: "2 orphans".into(),
            description: "2 sessions reference non-existent profiles".into(),
            auto_repairable: true,
        }],
    };
    assert!(result.passed());
}

#[test]
fn test_layer_result_failed_errors() {
    let result = LayerResult {
        layer: VerificationLayer::AuditChain,
        entities_checked: 5,
        entities_passed: 4,
        issues_found: 1,
        duration_ms: 200,
        issues: vec![IntegrityIssue {
            layer: VerificationLayer::AuditChain,
            severity: IntegritySeverity::Critical,
            entity_type: "audit_chain".into(),
            entity_id: "profile:prof_123".into(),
            description: "Hash chain broken at record abc".into(),
            auto_repairable: false,
        }],
    };
    assert!(!result.passed());
}

#[test]
fn test_severity_ordering() {
    assert!(IntegritySeverity::Info < IntegritySeverity::Warning);
    assert!(IntegritySeverity::Warning < IntegritySeverity::Error);
    assert!(IntegritySeverity::Error < IntegritySeverity::Critical);
}

#[test]
fn test_verification_layer_display() {
    assert_eq!(VerificationLayer::MerkleTree.to_string(), "merkle_tree");
    assert_eq!(VerificationLayer::AuditChain.to_string(), "audit_chain");
    assert_eq!(
        VerificationLayer::GraphConsistency.to_string(),
        "graph_consistency"
    );
}

#[test]
fn test_report_serde_roundtrip() {
    let report = IntegrityReport {
        started_at: Timestamp::now(),
        completed_at: Timestamp::now(),
        layers: vec![LayerResult {
            layer: VerificationLayer::AuditChain,
            entities_checked: 10,
            entities_passed: 10,
            issues_found: 0,
            duration_ms: 42,
            issues: Vec::new(),
        }],
        passed: true,
        total_entities_checked: 10,
        total_issues_found: 0,
    };
    let json = serde_json::to_string(&report).unwrap();
    let deserialized: IntegrityReport = serde_json::from_str(&json).unwrap();
    assert!(deserialized.passed);
    assert_eq!(deserialized.total_entities_checked, 10);
}
