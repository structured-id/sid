use super::*;
use opentelemetry::KeyValue;

#[test]
fn test_metrics_init() {
    let metrics = SidMetrics::init();
    // Verify counters can be incremented without panic
    metrics.auth_attempts.add(
        1,
        &[
            KeyValue::new("method", "opaque"),
            KeyValue::new("outcome", "success"),
        ],
    );
    metrics
        .token_issued
        .add(1, &[KeyValue::new("grant_type", "authorization_code")]);
    metrics
        .profile_operations
        .add(1, &[KeyValue::new("operation", "create")]);
    metrics.grpc_requests.add(
        1,
        &[
            KeyValue::new("service", "AuthService"),
            KeyValue::new("method", "Login"),
        ],
    );
}

#[test]
fn test_metrics_histograms() {
    let metrics = SidMetrics::init();
    metrics
        .auth_duration
        .record(0.042, &[KeyValue::new("method", "opaque")]);
    metrics
        .grpc_request_duration
        .record(0.005, &[KeyValue::new("service", "AuthService")]);
    metrics
        .token_introspection_duration
        .record(0.001, &[KeyValue::new("active", "true")]);
}

#[test]
fn test_metrics_gauges() {
    let metrics = SidMetrics::init();
    metrics.session_active.add(1, &[]);
    metrics.session_active.add(-1, &[]);
    metrics
        .db_pool_connections
        .add(5, &[KeyValue::new("state", "active")]);
    metrics
        .db_pool_connections
        .add(-2, &[KeyValue::new("state", "active")]);
}

#[test]
fn test_metrics_zk_proof_and_audit() {
    let metrics = SidMetrics::init();
    metrics.zk_proof_verification.record(
        0.025,
        &[
            KeyValue::new("circuit", "password_policy"),
            KeyValue::new("outcome", "valid"),
        ],
    );
    metrics.zk_proof_verification.record(
        0.001,
        &[
            KeyValue::new("circuit", "password_policy"),
            KeyValue::new("outcome", "invalid"),
        ],
    );
    metrics
        .audit_write
        .record(0.003, &[KeyValue::new("chain_scope", "profile")]);
    metrics
        .audit_write
        .record(0.001, &[KeyValue::new("chain_scope", "site")]);
}
