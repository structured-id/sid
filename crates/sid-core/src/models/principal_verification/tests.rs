use super::*;

fn make_verification() -> PrincipalVerification {
    PrincipalVerification::new(PrincipalId::new(), VerificationSource::OtpConfirmation)
}

#[test]
fn test_verification_new_defaults() {
    let v = make_verification();
    assert_eq!(v.source, VerificationSource::OtpConfirmation);
    assert_eq!(v.assurance, AssuranceLevel::Loa1);
    assert!(v.provider.is_none());
    assert!(v.expires_at.is_none());
    assert!(!v.is_expired());
}

#[test]
fn test_verification_with_assurance() {
    let v = PrincipalVerification::new(PrincipalId::new(), VerificationSource::NfcDocument)
        .with_assurance(AssuranceLevel::Loa4);
    assert_eq!(v.assurance, AssuranceLevel::Loa4);
}

#[test]
fn test_verification_with_provider() {
    let v = make_verification().with_provider("Netverify");
    assert_eq!(v.provider.as_deref(), Some("Netverify"));
}

#[test]
fn test_verification_expired() {
    let v =
        make_verification().with_expires_at(Timestamp::now() - jiff::SignedDuration::from_hours(1));
    assert!(v.is_expired());
    assert_eq!(v.effective_assurance(), AssuranceLevel::Loa0);
}

#[test]
fn test_verification_not_expired() {
    let v = make_verification()
        .with_expires_at(Timestamp::now() + jiff::SignedDuration::from_hours(30 * 24));
    assert!(!v.is_expired());
    assert_eq!(v.effective_assurance(), AssuranceLevel::Loa1);
}

#[test]
fn test_verification_no_expiry_never_expires() {
    let v = make_verification();
    assert!(!v.is_expired());
    assert!(v.days_until_expiry().is_none());
}

#[test]
fn test_verification_serde_roundtrip() {
    let v = PrincipalVerification::new(PrincipalId::new(), VerificationSource::GovernmentApi)
        .with_provider("eIDAS Gateway")
        .with_assurance(AssuranceLevel::Loa4);

    let json = serde_json::to_string(&v).unwrap();
    let parsed: PrincipalVerification = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.source, VerificationSource::GovernmentApi);
    assert_eq!(parsed.assurance, AssuranceLevel::Loa4);
    assert_eq!(parsed.provider.as_deref(), Some("eIDAS Gateway"));
}

#[test]
fn test_verification_id_unique() {
    let id1 = VerificationId::new();
    let id2 = VerificationId::new();
    assert_ne!(id1, id2);
}
