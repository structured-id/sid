// SPDX-License-Identifier: AGPL-3.0-only
//! W3C Trace Context propagation for tonic gRPC.
//!
//! Extracts `traceparent` and `tracestate` headers from incoming gRPC metadata
//! and injects them into the current `tracing` span context, enabling distributed
//! trace correlation across service boundaries.

use tonic::service::Interceptor;

/// gRPC interceptor that extracts W3C Trace Context headers from metadata.
///
/// When a client sends `traceparent` / `tracestate` metadata, this interceptor
/// parses them and records them as span fields so that the OpenTelemetry layer
/// (if active) can link the server span to the upstream trace.
#[derive(Debug, Clone, Default)]
pub struct TraceContextInterceptor;

impl TraceContextInterceptor {
    pub fn new() -> Self {
        Self
    }
}

impl Interceptor for TraceContextInterceptor {
    fn call(
        &mut self,
        mut request: tonic::Request<()>,
    ) -> Result<tonic::Request<()>, tonic::Status> {
        // Extract headers from metadata before taking mutable borrow.
        let traceparent = request
            .metadata()
            .get("traceparent")
            .and_then(|v| v.to_str().ok().map(String::from));
        let tracestate = request
            .metadata()
            .get("tracestate")
            .and_then(|v| v.to_str().ok().map(String::from));
        let request_id = request
            .metadata()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok().map(String::from));

        // Record W3C traceparent in current span for OTel layer.
        if let Some(ref value) = traceparent {
            tracing::Span::current().record("traceparent", value.as_str());
        }
        if let Some(ref value) = tracestate {
            tracing::Span::current().record("tracestate", value.as_str());
        }

        // Store request-id as extension for downstream handlers.
        if let Some(value) = request_id {
            request.extensions_mut().insert(RequestId(value));
        }

        Ok(request)
    }
}

/// Extension type for request ID propagation.
#[derive(Debug, Clone)]
pub struct RequestId(pub String);

#[cfg(test)]
mod tests;
