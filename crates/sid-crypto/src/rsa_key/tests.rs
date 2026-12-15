use super::*;

/// A generated key is 2048 bits with the usual exponent, and reading its
/// private key back yields the same public components; two generations
/// differ.
#[test]
fn generated_keys_read_back_and_differ() {
    let key = generate_rsa_2048().unwrap();
    assert_eq!(key.modulus.len(), 256);
    assert_eq!(key.exponent, [1, 0, 1]);
    let (modulus, exponent) = rsa_public_components(&key.pkcs8_der).unwrap();
    assert_eq!(
        (modulus, exponent),
        (key.modulus.clone(), key.exponent.clone())
    );
    assert_ne!(generate_rsa_2048().unwrap().modulus, key.modulus);
}

/// Bytes that are no RSA private key are refused, not read as one.
#[test]
fn other_bytes_are_refused() {
    assert!(rsa_public_components(&[0x30, 0x03, 0x02, 0x01, 0x00]).is_err());
}

/// The SubjectPublicKeyInfo built from a key's components is the one aws-lc
/// encodes for that key, byte for byte; a component with a leading zero is
/// refused.
#[test]
fn public_key_info_matches_the_provider() {
    let key = generate_rsa_2048().unwrap();
    let pair = KeyPair::from_pkcs8(&key.pkcs8_der).unwrap();
    let expected = pair.public_key().as_der().unwrap();
    assert_eq!(
        rsa_public_key_spki(&key.modulus, &key.exponent).unwrap(),
        expected.as_ref()
    );
    assert!(rsa_public_key_spki(&[0, 1], &key.exponent).is_err());
    assert!(rsa_public_key_spki(&key.modulus, &[]).is_err());
}

#[test]
fn debug_hides_the_private_key() {
    let shown = format!("{:?}", generate_rsa_2048().unwrap());
    assert!(
        shown.contains("REDACTED") && shown.contains("2048"),
        "{shown}"
    );
}
