use super::*;

fn make_device() -> Device {
    Device::new(ProfileId::generate(), DeviceType::Mobile)
}

#[test]
fn test_device_new_defaults() {
    let d = make_device();
    assert_eq!(d.device_type, DeviceType::Mobile);
    assert_eq!(d.assurance, DeviceAssurance::Unknown);
    assert!(!d.trusted);
    assert!(!d.hardware_attested);
    assert!(d.display_name.is_none());
    assert!(d.os_info.is_none());
    assert!(d.fingerprint_hash.is_none());
    assert!(d.last_ip_geo.is_none());
}

#[test]
fn test_device_trust() {
    let mut d = make_device();
    assert!(!d.trusted);
    assert_eq!(d.assurance, DeviceAssurance::Unknown);

    d.trust();
    assert!(d.trusted);
    assert_eq!(d.assurance, DeviceAssurance::Trusted);
}

#[test]
fn test_device_trust_does_not_downgrade_managed() {
    let mut d = make_device();
    d.assurance = DeviceAssurance::Managed;
    d.trust();
    // Managed stays managed.
    assert_eq!(d.assurance, DeviceAssurance::Managed);
    assert!(d.trusted);
}

#[test]
fn test_device_revoke_trust() {
    let mut d = make_device();
    d.trust();
    assert!(d.trusted);
    assert_eq!(d.assurance, DeviceAssurance::Trusted);

    d.revoke_trust();
    assert!(!d.trusted);
    assert_eq!(d.assurance, DeviceAssurance::Recognized);
}

#[test]
fn test_device_revoke_trust_managed_stays() {
    let mut d = make_device();
    d.assurance = DeviceAssurance::Managed;
    d.trusted = true;
    d.revoke_trust();
    assert!(!d.trusted);
    // Managed doesn't drop to Recognized.
    assert_eq!(d.assurance, DeviceAssurance::Managed);
}

#[test]
fn test_assurance_step_up() {
    assert!(!DeviceAssurance::Unknown.satisfies_step_up());
    assert!(!DeviceAssurance::Recognized.satisfies_step_up());
    assert!(DeviceAssurance::Trusted.satisfies_step_up());
    assert!(DeviceAssurance::Managed.satisfies_step_up());
}

#[test]
fn test_device_touch() {
    let mut d = make_device();
    let before = d.last_seen_at;
    std::thread::sleep(std::time::Duration::from_millis(10));
    d.touch();
    assert!(d.last_seen_at >= before);
}

#[test]
fn test_device_type_serde() {
    let t = DeviceType::Embedded;
    let json = serde_json::to_string(&t).unwrap();
    assert_eq!(json, "\"embedded\"");
    let parsed: DeviceType = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, DeviceType::Embedded);
}

#[test]
fn test_device_assurance_serde() {
    let a = DeviceAssurance::Managed;
    let json = serde_json::to_string(&a).unwrap();
    assert_eq!(json, "\"managed\"");
    let parsed: DeviceAssurance = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, DeviceAssurance::Managed);
}

#[test]
fn test_device_id_unique() {
    let id1 = DeviceId::generate();
    let id2 = DeviceId::generate();
    assert_ne!(id1, id2);
}

#[test]
fn test_device_serde_roundtrip() {
    let mut d = make_device();
    d.display_name = Some("iPhone 15".into());
    d.os_info = Some("iOS 18".into());
    d.last_ip_geo = Some("UA/Kyiv".into());
    d.trusted = true;

    let json = serde_json::to_string(&d).unwrap();
    let parsed: Device = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.display_name.as_deref(), Some("iPhone 15"));
    assert_eq!(parsed.os_info.as_deref(), Some("iOS 18"));
    assert_eq!(parsed.last_ip_geo.as_deref(), Some("UA/Kyiv"));
    assert!(parsed.trusted);
}

#[test]
fn test_device_constants() {
    assert_eq!(MAX_TRUSTED_DEVICES, 10);
    assert_eq!(DEVICE_INACTIVITY_DAYS, 90);
}
