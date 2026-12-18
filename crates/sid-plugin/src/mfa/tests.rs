use super::*;

#[test]
fn test_mfa_error_display() {
    let err = MfaError::VerificationFailed("invalid code".to_string());
    assert_eq!(err.to_string(), "verification failed: invalid code");
}

#[test]
fn test_mfa_error_variants() {
    assert_eq!(
        MfaError::EnrollmentFailed("test".into()).to_string(),
        "enrollment failed: test"
    );
    assert_eq!(
        MfaError::CredentialNotFound.to_string(),
        "credential not found"
    );
    assert_eq!(MfaError::RateLimited.to_string(), "rate limited");
    assert_eq!(
        MfaError::MethodNotAvailable.to_string(),
        "method not available"
    );
}
