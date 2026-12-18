use super::*;

#[test]
fn wrap_unwrap_roundtrip() {
    let kek = random_key();
    let plaintext = b"super secret key bytes".to_vec();
    let wrapped = wrap(&kek, &plaintext).unwrap();
    assert_ne!(wrapped, plaintext);
    let unwrapped = unwrap(&kek, &wrapped).unwrap();
    assert_eq!(unwrapped.expose_secret(), &plaintext);
}

#[test]
fn wrap_unwrap_key_roundtrip() {
    let kek = random_key();
    let dek = random_key();
    let wrapped = wrap_key(&kek, &dek).unwrap();
    let unwrapped = unwrap_key(&kek, &wrapped).unwrap();
    assert_eq!(unwrapped.expose_secret(), &dek);
}

#[test]
fn wrap_with_wrong_kek_fails() {
    let kek1 = random_key();
    let kek2 = random_key();
    let wrapped = wrap(&kek1, b"data").unwrap();
    assert!(unwrap(&kek2, &wrapped).is_err());
}

#[test]
fn invalid_wrap_blob_fails() {
    let kek = random_key();
    assert!(unwrap(&kek, b"too short").is_err());
    assert!(unwrap(&kek, &[0u8; 27]).is_err()); // <12+16
}

#[test]
fn unwrap_key_rejects_wrong_length() {
    let kek = random_key();
    let wrapped = wrap(&kek, b"not 32 bytes").unwrap();
    assert!(matches!(
        unwrap_key(&kek, &wrapped).unwrap_err(),
        OrgCryptoError::InvalidKekLength(_)
    ));
}
