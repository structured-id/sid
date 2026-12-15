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

#[test]
fn debug_hides_the_private_key() {
    let shown = format!("{:?}", generate_rsa_2048().unwrap());
    assert!(
        shown.contains("REDACTED") && shown.contains("2048"),
        "{shown}"
    );
}
