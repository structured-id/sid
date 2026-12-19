use super::*;

#[test]
fn test_hash_error_display() {
    let e = HashError::InvalidFormat("bad hash".into());
    assert_eq!(e.to_string(), "invalid hash format: bad hash");

    let e = HashError::CryptoError("hmac failed".into());
    assert_eq!(e.to_string(), "crypto error: hmac failed");

    let e = HashError::UnsupportedAlgorithm("scrypt".into());
    assert_eq!(e.to_string(), "unsupported algorithm: scrypt");
}
