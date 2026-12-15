// SPDX-License-Identifier: Apache-2.0
//! RSA signing keys for JWS `RS256`, generated and read by aws-lc.

use alloc::vec::Vec;

use aws_lc_rs::encoding::AsDer as _;
use aws_lc_rs::rsa::{KeyPair, KeySize, PublicKeyComponents};
use aws_lc_rs::signature::KeyPair as _;
use zeroize::Zeroizing;

use crate::CryptoError;

/// A generated RSA key: its private key as PKCS#8 DER and its public
/// modulus and exponent, big-endian without leading zeros (RFC 7518 §6.3.1).
pub struct GeneratedRsaKey {
    pub pkcs8_der: Zeroizing<Vec<u8>>,
    pub modulus: Vec<u8>,
    pub exponent: Vec<u8>,
}

impl core::fmt::Debug for GeneratedRsaKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GeneratedRsaKey")
            .field("bits", &(self.modulus.len() * 8))
            .field("pkcs8_der", &"[REDACTED]")
            .finish()
    }
}

/// A fresh 2048-bit RSA key (RFC 7518 §3.3 requires at least 2048 bits).
pub fn generate_rsa_2048() -> Result<GeneratedRsaKey, CryptoError> {
    let pair = KeyPair::generate(KeySize::Rsa2048)
        .map_err(|_| CryptoError::Provider("RSA key generation failed".into()))?;
    let der = pair
        .as_der()
        .map_err(|_| CryptoError::Provider("RSA key encoding failed".into()))?;
    let (modulus, exponent) = components(&pair);
    Ok(GeneratedRsaKey {
        pkcs8_der: Zeroizing::new(der.as_ref().to_vec()),
        modulus,
        exponent,
    })
}

/// The public modulus and exponent of the RSA private key in `pkcs8_der`.
pub fn rsa_public_components(pkcs8_der: &[u8]) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let pair = KeyPair::from_pkcs8(pkcs8_der)
        .map_err(|e| CryptoError::Provider(alloc::format!("not an RSA private key: {e}")))?;
    Ok(components(&pair))
}

fn components(pair: &KeyPair) -> (Vec<u8>, Vec<u8>) {
    let public: PublicKeyComponents<Vec<u8>> = pair.public_key().into();
    (public.n, public.e)
}

#[cfg(test)]
mod tests;
