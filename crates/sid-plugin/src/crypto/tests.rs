use super::*;

#[test]
fn test_curve_id_display() {
    assert_eq!(CurveId::Pallas.to_string(), "pallas");
    assert_eq!(CurveId::Ristretto255.to_string(), "ristretto255");
    assert_eq!(CurveId::P256.to_string(), "p256");
    assert_eq!(CurveId::P384.to_string(), "p384");
    assert_eq!(CurveId::P521.to_string(), "p521");
}

#[test]
fn test_curve_id_try_from_u8() {
    assert_eq!(CurveId::try_from(0u8).unwrap(), CurveId::Pallas);
    assert_eq!(CurveId::try_from(1u8).unwrap(), CurveId::Ristretto255);
    assert_eq!(CurveId::try_from(2u8).unwrap(), CurveId::P256);
    assert_eq!(CurveId::try_from(3u8).unwrap(), CurveId::P384);
    assert_eq!(CurveId::try_from(4u8).unwrap(), CurveId::P521);
    assert!(CurveId::try_from(5u8).is_err());
    assert!(CurveId::try_from(255u8).is_err());
}

#[test]
fn test_curve_id_from_str() {
    assert_eq!("pallas".parse::<CurveId>().unwrap(), CurveId::Pallas);
    assert_eq!(
        "ristretto255".parse::<CurveId>().unwrap(),
        CurveId::Ristretto255
    );
    assert_eq!("p256".parse::<CurveId>().unwrap(), CurveId::P256);
    assert_eq!("P-256".parse::<CurveId>().unwrap(), CurveId::P256);
    assert_eq!("secp256r1".parse::<CurveId>().unwrap(), CurveId::P256);
    assert_eq!("p384".parse::<CurveId>().unwrap(), CurveId::P384);
    assert_eq!("p521".parse::<CurveId>().unwrap(), CurveId::P521);
    assert!("unknown".parse::<CurveId>().is_err());
}

#[test]
fn test_curve_id_security_bits() {
    assert_eq!(CurveId::Pallas.security_bits(), 128);
    assert_eq!(CurveId::Ristretto255.security_bits(), 128);
    assert_eq!(CurveId::P256.security_bits(), 128);
    assert_eq!(CurveId::P384.security_bits(), 192);
    assert_eq!(CurveId::P521.security_bits(), 256);
}

#[test]
fn test_curve_id_is_fips() {
    assert!(!CurveId::Pallas.is_fips_curve());
    assert!(!CurveId::Ristretto255.is_fips_curve());
    assert!(CurveId::P256.is_fips_curve());
    assert!(CurveId::P384.is_fips_curve());
    assert!(CurveId::P521.is_fips_curve());
}

#[test]
fn test_curve_id_serde_roundtrip() {
    let curve = CurveId::P384;
    let json = serde_json::to_string(&curve).unwrap();
    let back: CurveId = serde_json::from_str(&json).unwrap();
    assert_eq!(curve, back);
}

#[test]
fn test_curve_id_repr_matches_discriminant() {
    assert_eq!(CurveId::Pallas as u8, 0);
    assert_eq!(CurveId::Ristretto255 as u8, 1);
    assert_eq!(CurveId::P256 as u8, 2);
    assert_eq!(CurveId::P384 as u8, 3);
    assert_eq!(CurveId::P521 as u8, 4);
}

#[test]
fn test_session_key_expose_secret() {
    let key = SessionKey::new(vec![1, 2, 3, 4]);
    assert_eq!(key.expose_secret(), &[1, 2, 3, 4]);
}

#[test]
fn test_session_key_debug_redacted() {
    let key = SessionKey::new(vec![0xAB; 32]);
    let debug = format!("{:?}", key);
    assert!(debug.contains("REDACTED"));
    assert!(!debug.contains("171")); // 0xAB = 171, must not appear
}

#[test]
fn test_opaque_setup_handle_debug_redacted() {
    let handle = OpaqueSetupHandle(vec![0xCD; 128]);
    let debug = format!("{:?}", handle);
    assert!(debug.contains("REDACTED"));
    assert!(debug.contains("128 bytes"));
}

/// A setup id names one exact setup of one curve: other material or the
/// same material under another curve is another setup. Bug prevented: a
/// credential selected by curve alone signed in under a setup it was not
/// registered with.
#[test]
fn a_setup_id_names_the_exact_setup_and_curve() {
    let s1 = OpaqueSetupHandle(vec![1; 64]);
    let s2 = OpaqueSetupHandle(vec![2; 64]);
    let id = OpaqueSetupId::of(CurveId::Pallas, &s1);
    assert_eq!(id, OpaqueSetupId::of(CurveId::Pallas, &s1));
    assert_ne!(id, OpaqueSetupId::of(CurveId::Pallas, &s2));
    assert_ne!(id, OpaqueSetupId::of(CurveId::P256, &s1));
}

#[test]
fn test_login_state_debug_redacted() {
    let state = LoginState(vec![0xEF; 64]);
    let debug = format!("{:?}", state);
    assert!(debug.contains("REDACTED"));
    assert!(debug.contains("64 bytes"));
}

#[test]
fn test_stored_credential_debug_redacted() {
    let cred = StoredCredential {
        curve: CurveId::P256,
        setup: OpaqueSetupId([7; 32]),
        data: vec![0xAB; 64],
    };
    let debug = format!("{:?}", cred);
    assert!(debug.contains("P256"));
    assert!(debug.contains("0707070707070707"));
    assert!(debug.contains("REDACTED"));
    assert!(!debug.contains("171")); // 0xAB = 171
}
