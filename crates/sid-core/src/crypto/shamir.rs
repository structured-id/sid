// SPDX-License-Identifier: AGPL-3.0-only
//! Shamir's Secret Sharing over GF(256).
//!
//! Splits a secret byte slice into N shares with threshold M,
//! where any M shares can reconstruct the original secret,
//! but M-1 shares reveal zero information.
//!
//! Used for key recovery: data_key → 3 shards (threshold=2).

use rand::Rng;
use zeroize::Zeroize;

/// A single Shamir shard with its x-coordinate index and data.
#[derive(Clone)]
pub struct Shard {
    /// X-coordinate (1..=255, never 0). Identifies this shard.
    index: u8,
    /// Shard data — same length as the original secret.
    data: Vec<u8>,
}

impl Zeroize for Shard {
    fn zeroize(&mut self) {
        self.data.zeroize();
    }
}

impl Drop for Shard {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Shard {
    /// The x-coordinate index of this shard (1-based).
    pub fn index(&self) -> u8 {
        self.index
    }

    /// The shard data bytes.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Consume the shard and return (index, data).
    pub fn into_parts(mut self) -> (u8, Vec<u8>) {
        let data = std::mem::take(&mut self.data);
        let index = self.index;
        // data is moved out; Drop will zeroize the now-empty Vec (no-op)
        (index, data)
    }

    /// Reconstruct a shard from stored components.
    pub fn from_parts(index: u8, data: Vec<u8>) -> Result<Self, ShamirError> {
        if index == 0 {
            return Err(ShamirError::InvalidIndex);
        }
        Ok(Self { index, data })
    }
}

impl std::fmt::Debug for Shard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shard")
            .field("index", &self.index)
            .field("data_len", &self.data.len())
            .finish()
    }
}

/// Errors from Shamir operations.
#[derive(Debug, thiserror::Error)]
pub enum ShamirError {
    #[error("threshold must be >= 2")]
    ThresholdTooLow,
    #[error("total shares must be >= threshold")]
    NotEnoughShares,
    #[error("secret must not be empty")]
    EmptySecret,
    #[error("not enough shards to reconstruct (need at least 2, got {got})")]
    InsufficientShards { got: usize },
    #[error("shard index must be non-zero")]
    InvalidIndex,
    #[error("all shards must have the same data length")]
    InconsistentShardLength,
    #[error("duplicate shard indices")]
    DuplicateIndices,
}

/// Split a secret into `total` shards with `threshold` required to reconstruct.
///
/// Each byte of the secret is split independently using a random polynomial
/// of degree `threshold - 1` over GF(256).
///
/// # Arguments
/// * `secret` — the secret bytes to split (e.g., 32-byte AES key)
/// * `threshold` — minimum shards needed to reconstruct (must be >= 2)
/// * `total` — total shards to generate (must be >= threshold, <= 255)
///
/// # Returns
/// A vector of `total` shards, each with a unique index (1..=total).
pub fn split(secret: &[u8], threshold: u8, total: u8) -> Result<Vec<Shard>, ShamirError> {
    if threshold < 2 {
        return Err(ShamirError::ThresholdTooLow);
    }
    if total < threshold {
        return Err(ShamirError::NotEnoughShares);
    }
    if secret.is_empty() {
        return Err(ShamirError::EmptySecret);
    }

    let mut rng = rand::rng();
    let mut shards: Vec<Shard> = (1..=total)
        .map(|i| Shard {
            index: i,
            data: vec![0u8; secret.len()],
        })
        .collect();

    // For each byte of the secret, create a random polynomial and evaluate
    // it at x=1, x=2, ..., x=total. The constant term is the secret byte.
    let mut coefficients = vec![0u8; threshold as usize];
    for (byte_idx, &secret_byte) in secret.iter().enumerate() {
        coefficients[0] = secret_byte;
        rng.fill_bytes(&mut coefficients[1..]);

        for shard in shards.iter_mut() {
            shard.data[byte_idx] = gf256_eval_poly(&coefficients, shard.index);
        }
    }

    coefficients.zeroize();
    Ok(shards)
}

/// Reconstruct the secret from `threshold` or more shards.
///
/// Uses Lagrange interpolation over GF(256) to recover the constant term
/// of each byte's polynomial (which is the original secret byte).
pub fn reconstruct(shards: &[Shard]) -> Result<Vec<u8>, ShamirError> {
    if shards.len() < 2 {
        return Err(ShamirError::InsufficientShards { got: shards.len() });
    }

    let secret_len = shards[0].data.len();
    if secret_len == 0 {
        return Err(ShamirError::EmptySecret);
    }

    if shards.iter().any(|s| s.data.len() != secret_len) {
        return Err(ShamirError::InconsistentShardLength);
    }

    // Check for duplicate indices
    let mut seen = [false; 256];
    for shard in shards {
        if seen[shard.index as usize] {
            return Err(ShamirError::DuplicateIndices);
        }
        seen[shard.index as usize] = true;
    }

    // Lagrange interpolation at x=0 to recover each secret byte
    let mut secret = vec![0u8; secret_len];
    let xs: Vec<u8> = shards.iter().map(|s| s.index).collect();

    for (byte_idx, secret_byte) in secret.iter_mut().enumerate() {
        let ys: Vec<u8> = shards.iter().map(|s| s.data[byte_idx]).collect();
        *secret_byte = gf256_lagrange_at_zero(&xs, &ys);
    }

    Ok(secret)
}

// ── GF(256) arithmetic ──
//
// GF(256) with irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11B).
// This is the AES (Rijndael) field. Generator element: 3.

/// GF(256) addition = XOR.
#[inline(always)]
fn gf256_add(a: u8, b: u8) -> u8 {
    a ^ b
}

/// GF(256) multiplication via log/exp tables.
#[inline]
fn gf256_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let log_a = LOG_TABLE[a as usize] as u16;
    let log_b = LOG_TABLE[b as usize] as u16;
    EXP_TABLE[((log_a + log_b) % 255) as usize]
}

/// GF(256) multiplicative inverse: a^(-1) = a^(254) = exp(255 - log(a)).
#[inline]
fn gf256_inv(a: u8) -> u8 {
    debug_assert_ne!(a, 0, "cannot invert zero in GF(256)");
    EXP_TABLE[(255 - LOG_TABLE[a as usize] as u16) as usize]
}

/// Evaluate polynomial at point x using Horner's method.
/// coefficients[0] = constant term, coefficients[d] = highest degree.
fn gf256_eval_poly(coefficients: &[u8], x: u8) -> u8 {
    let mut result = 0u8;
    for &coeff in coefficients.iter().rev() {
        result = gf256_add(gf256_mul(result, x), coeff);
    }
    result
}

/// Lagrange interpolation at x=0.
/// Returns f(0) for the unique polynomial through points (xs[i], ys[i]).
fn gf256_lagrange_at_zero(xs: &[u8], ys: &[u8]) -> u8 {
    let n = xs.len();
    let mut result = 0u8;

    for i in 0..n {
        // Lagrange basis l_i(0) = product_{j!=i} x_j / (x_i ^ x_j)
        let mut basis = 1u8;
        for j in 0..n {
            if i == j {
                continue;
            }
            let num = xs[j];
            let den = gf256_add(xs[i], xs[j]);
            basis = gf256_mul(basis, gf256_mul(num, gf256_inv(den)));
        }
        result = gf256_add(result, gf256_mul(ys[i], basis));
    }

    result
}

// ── GF(256) log/exp lookup tables ──
//
// Generator: 3. Polynomial: 0x11B (x^8 + x^4 + x^3 + x + 1).
// EXP_TABLE[i] = 3^i mod P. LOG_TABLE[3^i] = i.

const fn generate_tables() -> ([u8; 256], [u8; 256]) {
    let mut exp = [0u8; 256];
    let mut log = [0u8; 256];

    let mut val: u16 = 1;
    let mut i: usize = 0;
    while i < 255 {
        exp[i] = val as u8;
        log[val as usize] = i as u8;

        // Multiply by generator 3: val = val * 3 = val * 2 + val
        val = (val << 1) ^ val;
        if val >= 256 {
            val ^= 0x11B;
        }
        i += 1;
    }
    // Wrap-around entry for modular reduction convenience
    exp[255] = exp[0];

    (exp, log)
}

const TABLES: ([u8; 256], [u8; 256]) = generate_tables();
const EXP_TABLE: [u8; 256] = TABLES.0;
const LOG_TABLE: [u8; 256] = TABLES.1;

#[cfg(test)]
mod tests;
