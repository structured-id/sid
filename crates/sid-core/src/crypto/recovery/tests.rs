use super::*;

#[test]
fn derive_key_deterministic() {
    let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
    let key1 = derive_recovery_key(mnemonic).unwrap();
    let key2 = derive_recovery_key(mnemonic).unwrap();
    assert_eq!(key1, key2);
    assert_ne!(key1, [0u8; 32]); // not all zeros
}

#[test]
fn different_mnemonics_different_keys() {
    let k1 = derive_recovery_key("word1 word2 word3").unwrap();
    let k2 = derive_recovery_key("word4 word5 word6").unwrap();
    assert_ne!(k1, k2);
}

#[test]
fn encrypt_decrypt_roundtrip() {
    let key = derive_recovery_key("test mnemonic phrase").unwrap();
    let data_key = b"this-is-a-32-byte-data-key-1234";

    let encrypted = encrypt_data_key(&key, data_key).unwrap();
    assert_ne!(encrypted.as_slice(), data_key.as_slice());
    assert!(encrypted.len() > data_key.len()); // nonce + tag overhead

    let decrypted = decrypt_data_key(&key, &encrypted).unwrap();
    assert_eq!(decrypted, data_key);
}

#[test]
fn wrong_key_fails_decrypt() {
    let key1 = derive_recovery_key("correct phrase").unwrap();
    let key2 = derive_recovery_key("wrong phrase").unwrap();
    let data_key = b"secret-data-key";

    let encrypted = encrypt_data_key(&key1, data_key).unwrap();
    let result = decrypt_data_key(&key2, &encrypted);
    assert!(matches!(result, Err(RecoveryKeyError::DecryptFailed)));
}

#[test]
fn corrupted_ciphertext_fails_decrypt() {
    let key = derive_recovery_key("test phrase").unwrap();
    let data_key = b"my-data-key";

    let mut encrypted = encrypt_data_key(&key, data_key).unwrap();
    // Flip a bit in the ciphertext (after nonce)
    encrypted[NONCE_SIZE + 2] ^= 0x01;
    let result = decrypt_data_key(&key, &encrypted);
    assert!(matches!(result, Err(RecoveryKeyError::DecryptFailed)));
}

#[test]
fn too_short_backup_fails() {
    let key = [0u8; 32];
    let result = decrypt_data_key(&key, &[0u8; 10]);
    assert!(matches!(result, Err(RecoveryKeyError::BackupTooShort)));
}

#[test]
fn seed_hash_deterministic() {
    let mnemonic = "test recovery mnemonic";
    let h1 = compute_seed_hash(mnemonic).unwrap();
    let h2 = compute_seed_hash(mnemonic).unwrap();
    assert_eq!(h1, h2);
    assert_ne!(h1, [0u8; 32]);
}

#[test]
fn seed_hash_differs_from_key() {
    let mnemonic = "test recovery mnemonic";
    let key = derive_recovery_key(mnemonic).unwrap();
    let hash = compute_seed_hash(mnemonic).unwrap();
    assert_ne!(key, hash);
}

#[test]
fn encrypt_32_byte_aes_key() {
    // Real-world: encrypt a 32-byte AES-256 data_key
    let recovery_key = derive_recovery_key("real world mnemonic test").unwrap();
    let data_key: Vec<u8> = (0..32).collect();

    let encrypted = encrypt_data_key(&recovery_key, &data_key).unwrap();
    // nonce (12) + ciphertext (32) + tag (16) = 60 bytes
    assert_eq!(encrypted.len(), 12 + 32 + 16);

    let decrypted = decrypt_data_key(&recovery_key, &encrypted).unwrap();
    assert_eq!(decrypted, data_key);
}
