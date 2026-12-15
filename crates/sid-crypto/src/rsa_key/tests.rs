use super::*;

/// A generated key is 2048 bits with the usual exponent, and reading its
/// private key back as DER yields the components aws-lc gives (the
/// modulus's leading zero octet dropped); two generations differ.
#[cfg(feature = "aws-lc")]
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

/// Only a positive INTEGER in its shortest form is a component: a negative
/// value, a needless leading zero and zero itself are refused.
#[test]
fn a_component_is_a_positive_integer() {
    assert_eq!(
        positive_integer(&[0x02, 0x02, 0x00, 0x80, 0xff]),
        Some((&[0x80][..], &[0xff][..]))
    );
    assert_eq!(
        positive_integer(&[0x02, 0x03, 0x01, 0x00, 0x01]),
        Some((&[0x01, 0x00, 0x01][..], &[][..]))
    );
    assert_eq!(positive_integer(&[0x02, 0x01, 0x80]), None, "negative");
    assert_eq!(
        positive_integer(&[0x02, 0x02, 0x00, 0x01]),
        None,
        "needless zero"
    );
    assert_eq!(positive_integer(&[0x02, 0x01, 0x00]), None, "zero");
    assert_eq!(
        positive_integer(&[0x04, 0x01, 0x01]),
        None,
        "not an INTEGER"
    );
}

/// The SubjectPublicKeyInfo built from a key's components is the one aws-lc
/// encodes for that key, byte for byte; a component with a leading zero is
/// refused.
#[cfg(feature = "aws-lc")]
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

/// The PKCS#1 key taken out of a generated PKCS#8 key is the same RSA key:
/// aws-lc reads it as PKCS#1 with the same public components. Bytes that are
/// no PKCS#8 RSA key are refused.
#[cfg(feature = "aws-lc")]
#[test]
fn the_pkcs1_key_is_the_same_key() {
    let key = generate_rsa_2048().unwrap();
    let pkcs1 = rsa_pkcs1_der(&key.pkcs8_der).unwrap();
    let pair = KeyPair::from_der(&pkcs1).unwrap();
    assert_eq!(components(&pair), (key.modulus, key.exponent));
    assert!(rsa_pkcs1_der(&pkcs1).is_err());
    assert!(rsa_pkcs1_der(&[0x30, 0x03, 0x02, 0x01, 0x00]).is_err());
    let mut truncated = key.pkcs8_der.to_vec();
    truncated.pop();
    assert!(rsa_pkcs1_der(&truncated).is_err());
}

#[cfg(feature = "aws-lc")]
#[test]
fn debug_hides_the_private_key() {
    let shown = format!("{:?}", generate_rsa_2048().unwrap());
    assert!(
        shown.contains("REDACTED") && shown.contains("2048"),
        "{shown}"
    );
}
