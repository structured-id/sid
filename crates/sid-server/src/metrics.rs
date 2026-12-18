// SPDX-License-Identifier: AGPL-3.0-only
//! Prometheus metrics catalog for StructuredID CE.
//!
//! Compiled only with the `telemetry` feature (default ON).

use opentelemetry::{global, metrics::*};

/// CE metric handles — initialized once at startup.
pub struct SidMetrics {
    pub auth_attempts: Counter<u64>,
    pub auth_duration: Histogram<f64>,
    pub token_issued: Counter<u64>,
    pub token_introspection_duration: Histogram<f64>,
    pub session_active: UpDownCounter<i64>,
    pub profile_operations: Counter<u64>,
    pub grpc_requests: Counter<u64>,
    pub grpc_request_duration: Histogram<f64>,
    pub db_pool_connections: UpDownCounter<i64>,
    pub zk_proof_verification: Histogram<f64>,
    pub audit_write: Histogram<f64>,
}

impl SidMetrics {
    /// Create and register all CE metrics with the global meter.
    pub fn init() -> Self {
        let meter = global::meter("sid");

        Self {
            auth_attempts: meter
                .u64_counter("sid_auth_attempts_total")
                .with_description("Authentication attempts")
                .build(),
            auth_duration: meter
                .f64_histogram("sid_auth_duration_seconds")
                .with_description("Auth flow latency")
                .build(),
            token_issued: meter
                .u64_counter("sid_token_issued_total")
                .with_description("Tokens issued")
                .build(),
            token_introspection_duration: meter
                .f64_histogram("sid_token_introspection_seconds")
                .with_description("Token introspection latency")
                .build(),
            session_active: meter
                .i64_up_down_counter("sid_session_active_gauge")
                .with_description("Active sessions")
                .build(),
            profile_operations: meter
                .u64_counter("sid_profile_operations_total")
                .with_description("Profile CRUD operations")
                .build(),
            grpc_requests: meter
                .u64_counter("sid_grpc_requests_total")
                .with_description("gRPC request count")
                .build(),
            grpc_request_duration: meter
                .f64_histogram("sid_grpc_request_duration_seconds")
                .with_description("gRPC request latency")
                .build(),
            db_pool_connections: meter
                .i64_up_down_counter("sid_db_pool_connections")
                .with_description("DB connection pool gauge")
                .build(),
            zk_proof_verification: meter
                .f64_histogram("sid_zk_proof_verification_seconds")
                .with_description("ZK proof verification latency")
                .build(),
            audit_write: meter
                .f64_histogram("sid_audit_write_seconds")
                .with_description("Audit log write latency")
                .build(),
        }
    }
}

#[cfg(test)]
mod tests;
