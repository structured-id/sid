// SPDX-License-Identifier: AGPL-3.0-only
//! Recovery key derivation and data_key encryption/decryption.
//!
//! Flow: BIP-39 mnemonic → PBKDF2(600K) → HKDF → AES-256-GCM key
//! Used to encrypt/decrypt data_key backup for password reset recovery.

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use hkdf::Hkdf;
use hmac::Hmac;
use pbkdf2::pbkdf2;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

const PBKDF2_ITERATIONS: u32 = 600_000;
const PBKDF2_SALT: &[u8] = b"sid-recovery-v1";
const HKDF_INFO: &[u8] = b"data-key-wrap";
const NONCE_SIZE: usize = 12;

/// Errors from recovery key operations.
#[derive(Debug, thiserror::Error)]
pub enum RecoveryKeyError {
    #[error("PBKDF2 derivation failed")]
    Pbkdf2Failed,
    #[error("HKDF expansion failed")]
    HkdfFailed,
    #[error("AES-GCM encryption failed")]
    EncryptFailed,
    #[error("AES-GCM decryption failed (wrong key or corrupted data)")]
    DecryptFailed,
    #[error("encrypted backup too short (missing nonce)")]
    BackupTooShort,
}

/// Derive a 256-bit recovery key from a BIP-39 mnemonic string.
///
/// Steps: mnemonic → PBKDF2(600K, SHA-256) → HKDF-SHA256 → 32-byte key
pub fn derive_recovery_key(mnemonic: &str) -> Result<[u8; 32], RecoveryKeyError> {
    // Step 1: PBKDF2 — slow KDF (600K iterations, ~1s)
    let mut seed = [0u8; 32];
    pbkdf2::<Hmac<Sha256>>(
        mnemonic.as_bytes(),
        PBKDF2_SALT,
        PBKDF2_ITERATIONS,
        &mut seed,
    )
    .map_err(|_| RecoveryKeyError::Pbkdf2Failed)?;

    // Step 2: HKDF — domain-separate the key
    let hkdf = Hkdf::<Sha256>::new(None, &seed);
    let mut recovery_key = [0u8; 32];
    hkdf.expand(HKDF_INFO, &mut recovery_key)
        .map_err(|_| RecoveryKeyError::HkdfFailed)?;

    seed.zeroize();
    Ok(recovery_key)
}

/// Compute SHA-256(seed) for server-side verification.
///
/// The server stores this hash to verify the user's mnemonic during recovery
/// WITHOUT storing the seed itself.
pub fn compute_seed_hash(mnemonic: &str) -> Result<[u8; 32], RecoveryKeyError> {
    let mut seed = [0u8; 32];
    pbkdf2::<Hmac<Sha256>>(
        mnemonic.as_bytes(),
        PBKDF2_SALT,
        PBKDF2_ITERATIONS,
        &mut seed,
    )
    .map_err(|_| RecoveryKeyError::Pbkdf2Failed)?;

    let hash = Sha256::digest(seed);
    seed.zeroize();
    Ok(hash.into())
}

/// Encrypt data_key with recovery key (AES-256-GCM).
///
/// Returns: nonce (12 bytes) || ciphertext+tag
pub fn encrypt_data_key(
    recovery_key: &[u8; 32],
    data_key: &[u8],
) -> Result<Vec<u8>, RecoveryKeyError> {
    let cipher =
        Aes256Gcm::new_from_slice(recovery_key).map_err(|_| RecoveryKeyError::EncryptFailed)?;

    // Random nonce (12 bytes)
    let mut nonce_bytes = [0u8; NONCE_SIZE];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut nonce_bytes);
    let nonce = Nonce::from(nonce_bytes);

    let ciphertext = cipher
        .encrypt(&nonce, data_key)
        .map_err(|_| RecoveryKeyError::EncryptFailed)?;

    // Prepend nonce to ciphertext
    let mut result = Vec::with_capacity(NONCE_SIZE + ciphertext.len());
    result.extend_from_slice(&nonce_bytes);
    result.extend_from_slice(&ciphertext);
    Ok(result)
}

/// Decrypt data_key with recovery key (AES-256-GCM).
///
/// Input: nonce (12 bytes) || ciphertext+tag (from encrypt_data_key)
pub fn decrypt_data_key(
    recovery_key: &[u8; 32],
    encrypted: &[u8],
) -> Result<Vec<u8>, RecoveryKeyError> {
    if encrypted.len() < NONCE_SIZE + 16 {
        // 16 = AES-GCM tag size
        return Err(RecoveryKeyError::BackupTooShort);
    }

    let cipher =
        Aes256Gcm::new_from_slice(recovery_key).map_err(|_| RecoveryKeyError::DecryptFailed)?;

    // Length is checked above, so the conversion cannot fail.
    let nonce =
        Nonce::try_from(&encrypted[..NONCE_SIZE]).map_err(|_| RecoveryKeyError::DecryptFailed)?;
    let ciphertext = &encrypted[NONCE_SIZE..];

    cipher
        .decrypt(&nonce, ciphertext)
        .map_err(|_| RecoveryKeyError::DecryptFailed)
}

#[cfg(test)]
mod tests;
