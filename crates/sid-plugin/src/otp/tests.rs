use super::*;

#[test]
fn test_otp_channel_as_str() {
    assert_eq!(OtpChannel::Email.as_str(), "email");
    assert_eq!(OtpChannel::Sms.as_str(), "sms");
}

#[test]
fn test_locale_default() {
    let locale = Locale::default();
    assert_eq!(locale.language, "en");
}

#[test]
fn test_mask_email() {
    assert_eq!(mask_email("alice@example.com"), "a****@example.com");
    assert_eq!(mask_email("a@example.com"), "*@example.com");
    assert_eq!(mask_email("bob.smith@gmail.com"), "b****@gmail.com");
    assert_eq!(mask_email("invalid"), "****");
}

#[test]
fn test_mask_phone() {
    assert_eq!(mask_phone("+79161234567"), "+*** *** **67");
    assert_eq!(mask_phone("1234567890"), "*** *** **90");
    assert_eq!(mask_phone("12"), "****");
}

#[test]
fn test_mask_target_delegates() {
    assert_eq!(
        mask_target("alice@example.com", OtpChannel::Email),
        "a****@example.com"
    );
    assert_eq!(
        mask_target("+79161234567", OtpChannel::Sms),
        "+*** *** **67"
    );
}

#[test]
fn test_otp_transport_error_display() {
    let err = OtpTransportError::DeliveryFailed("timeout".into());
    assert_eq!(err.to_string(), "delivery failed: timeout");

    let err = OtpTransportError::RateLimited;
    assert_eq!(err.to_string(), "rate limited");
}
