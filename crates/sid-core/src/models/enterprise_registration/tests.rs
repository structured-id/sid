use super::*;
use secrecy::ExposeSecret;

fn make_reg() -> EnterpriseRegistration {
    EnterpriseRegistration::new(
        "Acme Corp".to_string(),
        "acme.corp".to_string(),
        vec!["app.acme.com".to_string(), "portal.acme.com".to_string()],
        vec![1, 2, 3],
        SecretString::from("enroll_token_123"),
    )
}

#[test]
fn test_new_registration() {
    let reg = make_reg();
    assert_eq!(reg.org_name, "Acme Corp");
    assert_eq!(reg.enrollment_status, EnrollmentStatus::Pending);
    assert!(!reg.can_issue_bindings());
    assert!(reg.scoped_ca_cert_id.is_none());
}

/// Regression: the enrollment token, a bearer secret of the CSR handshake,
/// was a plain `String` printed by the derived `Debug`. It is held as a
/// secret: shown nowhere, and readable only on purpose.
#[test]
fn the_enrollment_token_is_held_as_a_secret() {
    let reg = make_reg();
    let shown = format!("{reg:?}");
    assert!(!shown.contains("enroll_token_123"), "{shown}");
    assert!(shown.contains("Acme Corp"), "{shown}");
    assert_eq!(reg.enrollment_token.expose_secret(), "enroll_token_123");
}

#[test]
fn test_mark_verified() {
    let mut reg = make_reg();
    let cert_id = CertificateId::new();
    reg.mark_verified(cert_id);
    assert_eq!(reg.enrollment_status, EnrollmentStatus::Verified);
    assert_eq!(reg.scoped_ca_cert_id, Some(cert_id));
    assert!(reg.verified_at.is_some());
    assert!(reg.can_issue_bindings());
}

#[test]
fn test_mark_active() {
    let mut reg = make_reg();
    reg.mark_verified(CertificateId::new());
    reg.mark_active();
    assert_eq!(reg.enrollment_status, EnrollmentStatus::Active);
    assert!(reg.can_issue_bindings());
}

#[test]
fn test_mark_suspended() {
    let mut reg = make_reg();
    reg.mark_verified(CertificateId::new());
    reg.mark_suspended();
    assert_eq!(reg.enrollment_status, EnrollmentStatus::Suspended);
    assert!(!reg.can_issue_bindings());
}

#[test]
fn test_mark_revoked() {
    let mut reg = make_reg();
    reg.mark_verified(CertificateId::new());
    reg.mark_revoked();
    assert_eq!(reg.enrollment_status, EnrollmentStatus::Revoked);
    assert!(!reg.can_issue_bindings());
    assert!(reg.revoked_at.is_some());
}

#[test]
fn test_domain_allowed() {
    let reg = make_reg();
    assert!(reg.is_domain_allowed("app.acme.com"));
    assert!(reg.is_domain_allowed("portal.acme.com"));
    assert!(!reg.is_domain_allowed("other.acme.com"));
}

#[test]
fn test_enrollment_status_serde() {
    let status = EnrollmentStatus::Verified;
    let json = serde_json::to_string(&status).unwrap();
    assert_eq!(json, "\"verified\"");
    let parsed: EnrollmentStatus = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, EnrollmentStatus::Verified);
}

#[test]
fn test_enterprise_id_unique() {
    let id1 = EnterpriseId::new();
    let id2 = EnterpriseId::new();
    assert_ne!(id1, id2);
}
