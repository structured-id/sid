use super::*;

fn make_cert(cert_type: CertificateType) -> Certificate {
    let now = Timestamp::now();
    Certificate {
        id: CertificateId::new(),
        cert_type,
        serial_hex: "01".to_string(),
        subject_dn: "CN=Test".to_string(),
        issuer_dn: "CN=Test".to_string(),
        parent_id: None,
        der: vec![],
        not_before: now - jiff::SignedDuration::from_hours(1),
        not_after: now + jiff::SignedDuration::from_hours(365 * 24),
        instance_id: None,
        org_id: None,
        site_domain: None,
        binding_id: None,
        revoked_at: None,
        revocation_reason: None,
        created_at: now,
    }
}

#[test]
fn test_certificate_is_valid() {
    let cert = make_cert(CertificateType::RootCa);
    assert!(cert.is_valid());
    assert!(!cert.is_expired());
    assert!(!cert.is_revoked());
}

#[test]
fn test_certificate_expired() {
    let mut cert = make_cert(CertificateType::InstanceCa);
    cert.not_after = Timestamp::now() - jiff::SignedDuration::from_hours(1);
    assert!(!cert.is_valid());
    assert!(cert.is_expired());
}

#[test]
fn test_certificate_revoked() {
    let mut cert = make_cert(CertificateType::BindingCertificate);
    cert.revoked_at = Some(Timestamp::now());
    cert.revocation_reason = Some(RevocationReason::Emergency);
    assert!(!cert.is_valid());
    assert!(cert.is_revoked());
}

#[test]
fn test_certificate_not_yet_valid() {
    let mut cert = make_cert(CertificateType::SiteCertificate);
    cert.not_before = Timestamp::now() + jiff::SignedDuration::from_hours(1);
    assert!(!cert.is_valid());
}

#[test]
fn test_certificate_type_is_ca() {
    assert!(CertificateType::RootCa.is_ca());
    assert!(CertificateType::InstanceCa.is_ca());
    assert!(CertificateType::ScopedCa.is_ca());
    assert!(!CertificateType::BindingCertificate.is_ca());
    assert!(!CertificateType::SiteCertificate.is_ca());
}

#[test]
fn test_certificate_type_serde() {
    let ct = CertificateType::InstanceCa;
    let json = serde_json::to_string(&ct).unwrap();
    assert_eq!(json, "\"instance_ca\"");
    let parsed: CertificateType = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, CertificateType::InstanceCa);
}

#[test]
fn test_certificate_id_unique() {
    let id1 = CertificateId::new();
    let id2 = CertificateId::new();
    assert_ne!(id1, id2);
}

#[test]
fn test_days_until_expiry() {
    let cert = make_cert(CertificateType::RootCa);
    assert!(cert.days_until_expiry() > 360);
}
