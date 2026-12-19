use super::*;

fn make_webauthn() -> WebAuthnCredential {
    WebAuthnCredential::new(CredentialId::new(), vec![1, 2, 3, 4], vec![5, 6, 7, 8])
}

#[test]
fn test_webauthn_new_defaults() {
    let wc = make_webauthn();
    assert_eq!(wc.sign_count, 0);
    assert!(wc.transports.is_empty());
    assert_eq!(wc.attestation_format, AttestationFormat::None);
    assert!(!wc.platform_authenticator);
    assert!(!wc.discoverable);
    assert!(!wc.backed_up);
    assert!(wc.aaguid.is_none());
    assert!(wc.last_used_at.is_none());
}

#[test]
fn test_sign_count_increment() {
    let mut wc = make_webauthn();
    assert!(wc.update_sign_count(1));
    assert_eq!(wc.sign_count, 1);
    assert!(wc.last_used_at.is_some());

    assert!(wc.update_sign_count(5));
    assert_eq!(wc.sign_count, 5);
}

#[test]
fn test_sign_count_zero_allowed() {
    let mut wc = make_webauthn();
    // Some authenticators always report 0.
    assert!(wc.update_sign_count(0));
}

#[test]
fn test_sign_count_backwards_rejected() {
    let mut wc = make_webauthn();
    wc.sign_count = 10;
    // Counter went backwards — cloning suspected.
    assert!(!wc.update_sign_count(5));
    assert_eq!(wc.sign_count, 10); // Not updated.
}

#[test]
fn test_sign_count_same_nonzero_rejected() {
    let mut wc = make_webauthn();
    wc.sign_count = 3;
    // Same non-zero counter — suspicious.
    assert!(!wc.update_sign_count(3));
}

#[test]
fn test_phishing_resistant() {
    let mut wc = make_webauthn();
    assert!(wc.is_phishing_resistant());

    wc.backed_up = true;
    assert!(!wc.is_phishing_resistant());
}

#[test]
fn test_hardware_bound() {
    let mut wc = make_webauthn();
    assert!(wc.is_hardware_bound()); // Not backed up, not platform.

    wc.platform_authenticator = true;
    assert!(!wc.is_hardware_bound()); // Platform = not hardware key.

    wc.platform_authenticator = false;
    wc.backed_up = true;
    assert!(!wc.is_hardware_bound()); // Backed up = synced.
}

#[test]
fn test_transport_as_str() {
    assert_eq!(WebAuthnTransport::Usb.as_str(), "usb");
    assert_eq!(WebAuthnTransport::Internal.as_str(), "internal");
    assert_eq!(WebAuthnTransport::Hybrid.as_str(), "hybrid");
}

#[test]
fn test_attestation_format_as_str() {
    assert_eq!(AttestationFormat::Packed.as_str(), "packed");
    assert_eq!(AttestationFormat::Tpm.as_str(), "tpm");
    assert_eq!(AttestationFormat::Apple.as_str(), "apple");
}

#[test]
fn test_webauthn_serde_roundtrip() {
    let mut wc = make_webauthn();
    wc.transports = vec![WebAuthnTransport::Usb, WebAuthnTransport::Nfc];
    wc.attestation_format = AttestationFormat::Packed;
    wc.discoverable = true;
    wc.display_name = Some("YubiKey 5".into());

    let json = serde_json::to_string(&wc).unwrap();
    let parsed: WebAuthnCredential = serde_json::from_str(&json).unwrap();
    assert_eq!(
        parsed.transports,
        vec![WebAuthnTransport::Usb, WebAuthnTransport::Nfc]
    );
    assert_eq!(parsed.attestation_format, AttestationFormat::Packed);
    assert!(parsed.discoverable);
    assert_eq!(parsed.display_name.as_deref(), Some("YubiKey 5"));
}

#[test]
fn test_transport_serde_roundtrip() {
    let t = WebAuthnTransport::Hybrid;
    let json = serde_json::to_string(&t).unwrap();
    assert_eq!(json, "\"hybrid\"");
    let parsed: WebAuthnTransport = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, WebAuthnTransport::Hybrid);
}

#[test]
fn test_attestation_serde_roundtrip() {
    let a = AttestationFormat::AndroidKey;
    let json = serde_json::to_string(&a).unwrap();
    assert_eq!(json, "\"android_key\"");
    let parsed: AttestationFormat = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, AttestationFormat::AndroidKey);
}
