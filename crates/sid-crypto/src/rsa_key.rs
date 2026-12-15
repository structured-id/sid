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

/// The PKCS#1 RSAPrivateKey (RFC 8017 A.1.2) inside the PKCS#8
/// PrivateKeyInfo `pkcs8_der` (RFC 5208 §5): the form JWS signers take an
/// RSA private key in. The key must be RSA.
pub fn rsa_pkcs1_der(pkcs8_der: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    // RFC 3279 §2.3.1: rsaEncryption with NULL parameters.
    const RSA_ALGORITHM: [u8; 15] = [
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let malformed = || CryptoError::Provider("not a PKCS#8 RSA private key".into());
    let (tag, info, rest) = der_read(pkcs8_der).ok_or_else(malformed)?;
    if tag != 0x30 || !rest.is_empty() {
        return Err(malformed());
    }
    // version INTEGER 0.
    let (tag, version, info) = der_read(info).ok_or_else(malformed)?;
    if tag != 0x02 || version != [0] {
        return Err(malformed());
    }
    let algorithm = info.get(..RSA_ALGORITHM.len()).ok_or_else(malformed)?;
    if algorithm != RSA_ALGORITHM {
        return Err(malformed());
    }
    let (tag, key, _attributes) = der_read(&info[RSA_ALGORITHM.len()..]).ok_or_else(malformed)?;
    if tag != 0x04 {
        return Err(malformed());
    }
    Ok(Zeroizing::new(key.to_vec()))
}

/// One DER element of `input`: its tag, content and what follows it. Only
/// definite lengths (X.690 §10.1), in their shortest form.
fn der_read(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, input) = input.split_first()?;
    let (&first, input) = input.split_first()?;
    let (len, input) = if first < 0x80 {
        (usize::from(first), input)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > core::mem::size_of::<usize>() {
            return None;
        }
        let (bytes, input) = input.split_at_checked(count)?;
        if bytes[0] == 0 {
            return None;
        }
        let len = bytes
            .iter()
            .fold(0usize, |len, byte| (len << 8) | usize::from(*byte));
        if len < 0x80 {
            return None;
        }
        (len, input)
    };
    let (content, rest) = input.split_at_checked(len)?;
    Some((tag, content, rest))
}

fn components(pair: &KeyPair) -> (Vec<u8>, Vec<u8>) {
    let public: PublicKeyComponents<Vec<u8>> = pair.public_key().into();
    (public.n, public.e)
}

/// The DER SubjectPublicKeyInfo of the RSA public key `modulus`, `exponent`
/// (big-endian, no leading zeros): `rsaEncryption` with NULL parameters
/// (RFC 3279 §2.3.1) over the RSAPublicKey (RFC 8017 A.1.1).
pub fn rsa_public_key_spki(modulus: &[u8], exponent: &[u8]) -> Result<Vec<u8>, CryptoError> {
    // OID 1.2.840.113549.1.1.1 and NULL, in their AlgorithmIdentifier.
    const ALGORITHM: [u8; 15] = [
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    if modulus.first().is_none_or(|b| *b == 0) || exponent.first().is_none_or(|b| *b == 0) {
        return Err(CryptoError::Provider(
            "an RSA modulus and exponent are positive without leading zeros".into(),
        ));
    }
    let mut key = Vec::new();
    der_integer(&mut key, modulus);
    der_integer(&mut key, exponent);
    let rsa_public_key = der(0x30, &key);
    // The bit string starts with its count of unused bits: none.
    let mut bits = Vec::with_capacity(rsa_public_key.len() + 1);
    bits.push(0);
    bits.extend_from_slice(&rsa_public_key);
    let mut body = Vec::with_capacity(ALGORITHM.len() + bits.len() + 5);
    body.extend_from_slice(&ALGORITHM);
    body.extend_from_slice(&der(0x03, &bits));
    Ok(der(0x30, &body))
}

/// A positive INTEGER (X.690 §8.3): a zero octet first when the top bit is
/// set, so it does not read as negative.
fn der_integer(out: &mut Vec<u8>, magnitude: &[u8]) {
    let mut value = Vec::with_capacity(magnitude.len() + 1);
    if magnitude[0] & 0x80 != 0 {
        value.push(0);
    }
    value.extend_from_slice(magnitude);
    out.extend_from_slice(&der(0x02, &value));
}

/// `tag`, its definite length (X.690 §8.1.3) and `content`.
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = Vec::with_capacity(len + 6);
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

#[cfg(test)]
mod tests;
