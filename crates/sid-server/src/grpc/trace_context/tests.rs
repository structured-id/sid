use super::*;

#[test]
fn test_interceptor_passes_without_trace_headers() {
    let mut interceptor = TraceContextInterceptor::new();
    let request = tonic::Request::new(());
    let result = interceptor.call(request);
    assert!(result.is_ok());
}

#[test]
fn test_interceptor_extracts_traceparent() {
    let mut interceptor = TraceContextInterceptor::new();
    let mut request = tonic::Request::new(());
    request.metadata_mut().insert(
        "traceparent",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
            .parse()
            .unwrap(),
    );
    let result = interceptor.call(request);
    assert!(result.is_ok());
}

#[test]
fn test_interceptor_extracts_request_id() {
    let mut interceptor = TraceContextInterceptor::new();
    let mut request = tonic::Request::new(());
    request
        .metadata_mut()
        .insert("x-request-id", "abc-123".parse().unwrap());
    let result = interceptor.call(request);
    assert!(result.is_ok());
    let req = result.unwrap();
    let rid = req.extensions().get::<RequestId>().unwrap();
    assert_eq!(rid.0, "abc-123");
}

#[test]
fn test_interceptor_handles_invalid_utf8_gracefully() {
    let mut interceptor = TraceContextInterceptor::new();
    let mut request = tonic::Request::new(());
    // Binary metadata value — to_str() will fail, interceptor should not crash.
    request.metadata_mut().insert_bin(
        "traceparent-bin",
        tonic::metadata::MetadataValue::from_bytes(&[0xFF, 0xFE]),
    );
    let result = interceptor.call(request);
    assert!(result.is_ok());
}
