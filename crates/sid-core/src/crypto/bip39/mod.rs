// SPDX-License-Identifier: AGPL-3.0-only
//! BIP-39 mnemonic encoding/decoding for recovery seed phrases.
//!
//! Encodes 256-bit entropy as 24 English words with checksum.
//! Used for key recovery: mnemonic → PBKDF2 → HKDF → AES-256 recovery key.
//!
//! We use BIP-39 encoding ONLY (not BIP-32/44 HD derivation).

use sha2::{Digest, Sha256};
use zeroize::Zeroize;

mod wordlist;

/// Errors from BIP-39 operations.
#[derive(Debug, thiserror::Error)]
pub enum Bip39Error {
    #[error("entropy must be exactly 32 bytes (256 bits)")]
    InvalidEntropyLength,
    #[error("mnemonic must be exactly 24 words")]
    InvalidWordCount,
    #[error("word not in BIP-39 wordlist: {0}")]
    UnknownWord(String),
    #[error("checksum mismatch (typo in recovery phrase?)")]
    ChecksumMismatch,
    #[error("the operating system random source is unavailable")]
    Entropy,
}

/// Encode 256-bit entropy as 24-word BIP-39 mnemonic.
///
/// Appends 8-bit SHA-256 checksum (first 8 bits of SHA-256(entropy)),
/// giving 264 bits total = 24 words × 11 bits each.
pub fn encode(entropy: &[u8; 32]) -> Result<Vec<String>, Bip39Error> {
    let checksum_byte = Sha256::digest(entropy)[0];

    // Build bool bitstream: 256 bits entropy + 8 bits checksum = 264 bits
    let mut bits = Vec::with_capacity(264);
    for &byte in entropy.iter() {
        for j in (0..8).rev() {
            bits.push((byte >> j) & 1 == 1);
        }
    }
    for j in (0..8).rev() {
        bits.push((checksum_byte >> j) & 1 == 1);
    }

    // Extract 24 words, each 11 bits
    let mut words = Vec::with_capacity(24);
    for i in 0..24 {
        let mut index: u16 = 0;
        for b in 0..11 {
            if bits[i * 11 + b] {
                index |= 1 << (10 - b);
            }
        }
        words.push(wordlist::WORDLIST[index as usize].to_string());
    }

    Ok(words)
}

/// Decode 24-word mnemonic back to 256-bit entropy.
/// Validates checksum.
pub fn decode(words: &[String]) -> Result<[u8; 32], Bip39Error> {
    if words.len() != 24 {
        return Err(Bip39Error::InvalidWordCount);
    }

    // Convert words to 11-bit indices
    let mut indices = Vec::with_capacity(24);
    for word in words {
        let lower = word.to_lowercase();
        let idx = wordlist::WORDLIST
            .iter()
            .position(|&w| w == lower)
            .ok_or_else(|| Bip39Error::UnknownWord(word.clone()))?;
        indices.push(idx as u16);
    }

    // Reconstruct 264 bits from indices
    let mut bits = Vec::with_capacity(264);
    for &idx in &indices {
        for b in (0..11).rev() {
            bits.push((idx >> b) & 1 == 1);
        }
    }

    // First 256 bits = entropy, last 8 bits = checksum
    let mut entropy = [0u8; 32];
    for (byte_idx, byte) in entropy.iter_mut().enumerate() {
        for bit in 0..8 {
            if bits[byte_idx * 8 + bit] {
                *byte |= 1 << (7 - bit);
            }
        }
    }

    let mut stored_checksum = 0u8;
    for bit in 0..8 {
        if bits[256 + bit] {
            stored_checksum |= 1 << (7 - bit);
        }
    }

    // Verify checksum
    let expected_checksum = Sha256::digest(entropy)[0];
    if stored_checksum != expected_checksum {
        entropy.zeroize();
        return Err(Bip39Error::ChecksumMismatch);
    }

    Ok(entropy)
}

/// Validate checksum of a mnemonic without returning entropy.
pub fn validate_checksum(words: &[String]) -> bool {
    decode(words).is_ok()
}

/// Generate a fresh 24-word mnemonic from random entropy.
pub fn generate() -> Result<(Vec<String>, [u8; 32]), Bip39Error> {
    use rand::TryRng;
    let mut entropy = [0u8; 32];
    rand::rngs::SysRng
        .try_fill_bytes(&mut entropy)
        .map_err(|_| Bip39Error::Entropy)?;
    let words = encode(&entropy)?;
    Ok((words, entropy))
}

#[cfg(test)]
mod tests;
