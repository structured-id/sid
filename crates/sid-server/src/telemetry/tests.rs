#[test]
fn test_default_log_format() {
    let format = std::env::var("SID_LOG_FORMAT").unwrap_or_else(|_| "text".to_string());
    assert!(format == "text" || format == "json");
}
