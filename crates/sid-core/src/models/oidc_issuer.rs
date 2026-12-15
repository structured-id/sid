// SPDX-License-Identifier: AGPL-3.0-only
//! Logical OIDC issuers.
//!
//! One issuer exists for each issuing authority and recipient organization.
//! Its canonical URL names it by an opaque handle and never changes; tokens
//! for the organization's applications carry that URL as `iss` and are signed
//! with the issuer's own keys.

use std::fmt;

use jiff::Timestamp;
use rand::TryRng;
use serde::{Deserialize, Serialize};

pub use sid_ids::IssuerId;

use super::OrgId;

/// The public routing name of an issuer: 16 random bytes, lowercase hex.
///
/// Not derived from an organization, profile, binding, name or slug, so the
/// URL reveals nothing about who it serves.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct IssuerHandle(String);

impl IssuerHandle {
    /// Length of a handle in characters.
    pub const LEN: usize = 32;

    /// A new random handle.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 16];
        rand::rngs::SysRng
            .try_fill_bytes(&mut bytes)
            .expect("the operating system random source is available");
        Self(hex::encode(bytes))
    }

    /// A handle in exactly the generated shape; anything else is refused.
    pub fn parse(text: &str) -> Result<Self, String> {
        let valid = text.len() == Self::LEN
            && text
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
        if valid {
            Ok(Self(text.to_owned()))
        } else {
            Err("not an issuer handle".to_owned())
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for IssuerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IssuerHandle({})", self.0)
    }
}

impl fmt::Display for IssuerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for IssuerHandle {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<IssuerHandle> for String {
    fn from(handle: IssuerHandle) -> Self {
        handle.0
    }
}

/// Who issues under an issuer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssuerAuthority {
    /// This installation, for its own organization's applications.
    Local,
}

impl IssuerAuthority {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
        }
    }
}

parse_stored!(IssuerAuthority, "issuer authority", [Local]);

/// The JWS algorithm an issuer signing key signs with, fixed when the key is
/// created. Each algorithm has its own Active key in an issuer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SigningAlgorithm {
    /// Ed25519 (RFC 8037).
    EdDSA,
    /// RSASSA-PKCS1-v1_5 with SHA-256 (RFC 7518 §3.3), the ID token
    /// algorithm every ordinary OIDC client may expect (OIDC Core §15.1) and
    /// the one a client registration that names none agrees (OIDC
    /// Registration 1.0 §2).
    #[default]
    Rs256,
}

impl SigningAlgorithm {
    /// The JWS `alg` name, also the stored value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EdDSA => "EdDSA",
            Self::Rs256 => "RS256",
        }
    }
}

parse_stored!(SigningAlgorithm, "signing algorithm", [EdDSA, Rs256]);

/// The public half of an issuer signing key; its kind decides the algorithm.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IssuerPublicKey {
    /// A 32-byte Ed25519 public key.
    Ed25519([u8; 32]),
    /// An RSA public key: big-endian modulus and exponent, no leading zeros
    /// (RFC 7518 §6.3.1).
    Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
}

impl IssuerPublicKey {
    /// The algorithm this key signs with.
    pub const fn algorithm(&self) -> SigningAlgorithm {
        match self {
            Self::Ed25519(_) => SigningAlgorithm::EdDSA,
            Self::Rsa { .. } => SigningAlgorithm::Rs256,
        }
    }

    /// The key as stores keep it: the Ed25519 key or the RSA modulus, and
    /// the RSA exponent apart.
    pub fn stored(&self) -> (&[u8], Option<&[u8]>) {
        match self {
            Self::Ed25519(key) => (key, None),
            Self::Rsa { modulus, exponent } => (modulus, Some(exponent)),
        }
    }

    /// The key a store kept as `algorithm`, `key` and `exponent`.
    pub fn from_stored(
        algorithm: SigningAlgorithm,
        key: Vec<u8>,
        exponent: Option<Vec<u8>>,
    ) -> crate::Result<Self> {
        let invalid = |why: &str| crate::Error::Storage(format!("issuer signing key: {why}"));
        match (algorithm, exponent) {
            (SigningAlgorithm::EdDSA, None) => key
                .try_into()
                .map(Self::Ed25519)
                .map_err(|_| invalid("an Ed25519 key is not 32 bytes")),
            (SigningAlgorithm::Rs256, Some(exponent))
                if !key.is_empty() && !exponent.is_empty() =>
            {
                Ok(Self::Rsa {
                    modulus: key,
                    exponent,
                })
            }
            _ => Err(invalid("the stored key does not fit its algorithm")),
        }
    }
}

impl fmt::Debug for IssuerPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ed25519(_) => f.write_str("Ed25519"),
            Self::Rsa { modulus, .. } => write!(f, "RSA-{}", modulus.len() * 8),
        }
    }
}

/// A logical OIDC issuer. `handle` and `canonical_url` never change and are
/// never given to another issuer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcIssuer {
    pub id: IssuerId,
    pub handle: IssuerHandle,
    /// The exact `iss` value; stored, never rebuilt from a request.
    pub canonical_url: String,
    pub authority: IssuerAuthority,
    /// The organization whose applications this issuer serves.
    pub recipient_org: OrgId,
    pub created_at: Timestamp,
}

impl OidcIssuer {
    /// Whether this issuer serves a client registered to `client_org`: the
    /// organization's base issuer serves its clients and no one else's.
    pub fn serves(&self, client_org: Option<OrgId>) -> bool {
        client_org == Some(self.recipient_org)
    }

    /// Whether `key` may be this issuer's first key: its own, generation 1.
    pub fn check_first_key(&self, key: &IssuerSigningKey) -> crate::Result<()> {
        if key.issuer_id != self.id {
            return Err(crate::Error::Validation(format!(
                "signing key of issuer {} offered to issuer {}",
                key.issuer_id, self.id
            )));
        }
        if key.generation != 1 {
            return Err(crate::Error::Validation(format!(
                "first signing key of issuer {} has generation {}",
                self.id, key.generation
            )));
        }
        if key.activated_at.is_none() {
            return Err(crate::Error::Validation(format!(
                "first signing key of issuer {} is not active",
                self.id
            )));
        }
        Ok(())
    }

    /// Whether `keys` may be the keys this issuer is provisioned with: a key
    /// history whose first key of every algorithm is active, as each signs
    /// from creation.
    pub fn check_provisioned_keys(&self, keys: &[IssuerSigningKey]) -> crate::Result<()> {
        self.check_keys(keys)?;
        for algorithm in [SigningAlgorithm::EdDSA, SigningAlgorithm::Rs256] {
            let first = keys.iter().find(|key| key.algorithm() == algorithm);
            if first.is_some_and(|key| key.activated_at.is_none()) {
                return Err(crate::Error::Validation(format!(
                    "first {} signing key of issuer {} is not active",
                    algorithm.as_str(),
                    self.id
                )));
            }
        }
        Ok(())
    }

    /// Whether `keys` may be this issuer's complete key history: all its
    /// own, generations 1, 2, … in order without a gap, the first active.
    /// An algorithm added later may wait with a Standby key: an issuer
    /// provisioned with EdDSA alone, whose host later generates RSA, adds its
    /// first RSA key as Standby until its publication window has passed.
    pub fn check_keys(&self, keys: &[IssuerSigningKey]) -> crate::Result<()> {
        let Some(first) = keys.first() else {
            return Err(crate::Error::Validation(format!(
                "issuer {} has no signing key",
                self.id
            )));
        };
        self.check_first_key(first)?;
        for (expected, key) in (1u32..).zip(keys) {
            if key.issuer_id != self.id || key.generation != expected {
                return Err(crate::Error::Validation(format!(
                    "signing keys of issuer {} are not its generations in order",
                    self.id
                )));
            }
        }
        Ok(())
    }
}

/// One generation of an issuer's token-signing key, Ed25519 or RSA.
///
/// The private key is stored only sealed under the key manager, bound to
/// [`IssuerSigningKey::sealing_context`]; a snapshot carries it sealed, as
/// stored. Every stored generation is published in the issuer's JWKS once
/// the transaction storing it commits; which one signs for its algorithm
/// follows from `activated_at`: see [`KeyState`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerSigningKey {
    pub issuer_id: IssuerId,
    /// 1 for the first key, then one more for each key created, whatever its
    /// algorithm: the generation alone names the key it seals.
    pub generation: u32,
    /// The JWS `kid`: SHA-256 thumbprint of the public key, base64url.
    pub key_id: String,
    pub public_key: IssuerPublicKey,
    pub sealed_private_key: Vec<u8>,
    /// When the key was created, before the transaction storing it.
    pub created_at: Timestamp,
    /// A time at which the key was already in the issuer's JWKS: recorded
    /// after the transaction storing it committed, so the publication window
    /// counts from no earlier than that. `None` until recorded.
    pub published_at: Option<Timestamp>,
    /// When the key began to sign; `None` while it waits as Standby.
    pub activated_at: Option<Timestamp>,
}

/// Where one generation stands in its issuer's key lifecycle for its
/// algorithm, derived from that algorithm's generations together: the latest
/// activated one signs, the other activated ones still verify, the
/// unactivated ones wait whatever their generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyState {
    /// Published, not signing yet.
    Standby,
    /// Signs every new token of the issuer that uses its algorithm.
    Active,
    /// Signed earlier tokens; published and accepted, signs nothing new.
    Retiring,
}

impl IssuerSigningKey {
    /// The context the private key of `generation` is sealed under.
    pub fn sealing_context(issuer_id: IssuerId, generation: u32) -> String {
        format!("oidc-issuer-key:{issuer_id}:{generation}")
    }

    /// The algorithm this key signs with.
    pub const fn algorithm(&self) -> SigningAlgorithm {
        self.public_key.algorithm()
    }

    /// The generation of `keys` (one issuer's) that signs with `algorithm`:
    /// the latest activated of that algorithm. Activations of one issuer are
    /// serialized and each is stamped after the one before
    /// ([`Self::activation_time`]), so the order is the order they committed
    /// in, whatever the replicas' clocks.
    pub fn active(keys: &[Self], algorithm: SigningAlgorithm) -> Option<&Self> {
        keys.iter()
            .filter(|key| key.algorithm() == algorithm)
            .filter_map(|key| key.activated_at.map(|at| (at, key)))
            .max_by_key(|(at, key)| (*at, key.generation))
            .map(|(_, key)| key)
    }

    /// The activation stamp of a key activated at `now` among `keys`, under
    /// the issuer's serialization: `now`, or just after the latest activation
    /// when a clock behind it would otherwise order this one earlier.
    pub fn activation_time(keys: &[Self], now: Timestamp) -> Timestamp {
        keys.iter()
            .filter_map(|key| key.activated_at)
            .max()
            .and_then(|latest| {
                latest
                    .checked_add(jiff::SignedDuration::from_micros(1))
                    .ok()
            })
            .map_or(now, |after| now.max(after))
    }

    /// Why this generation, one of the issuer's `keys`, may not be activated
    /// when only keys published no later than `published_by` have been
    /// published long enough; `None` when it may. A key whose publication is
    /// not recorded yet is [`KeyActivationRefusal::Unpublished`].
    pub fn activation_refusal(
        &self,
        keys: &[Self],
        published_by: Timestamp,
    ) -> Option<KeyActivationRefusal> {
        if self.state(keys) != KeyState::Standby {
            return Some(KeyActivationRefusal::NotStandby);
        }
        match self.published_at {
            None => Some(KeyActivationRefusal::Unpublished),
            Some(published_at) if published_at > published_by => {
                Some(KeyActivationRefusal::TooEarly { published_at })
            }
            Some(_) => None,
        }
    }

    /// This generation's state among `keys`, the issuer's generations: only
    /// a key of its own algorithm replaces it.
    pub fn state(&self, keys: &[Self]) -> KeyState {
        match (self.activated_at, Self::active(keys, self.algorithm())) {
            (None, _) => KeyState::Standby,
            (Some(_), Some(active)) if active.generation == self.generation => KeyState::Active,
            (Some(_), _) => KeyState::Retiring,
        }
    }
}

/// Why an issuer refused to activate a key generation; the current Active
/// generation keeps signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyActivationRefusal {
    /// The issuer has no generation with that key ID.
    Unknown,
    /// The generation is the Active one or a former one.
    NotStandby,
    /// The generation's publication is not recorded yet: a store records it
    /// now and answers [`Self::TooEarly`].
    Unpublished,
    /// The generation, published at `published_at`, has been published for
    /// less than the publication window.
    TooEarly { published_at: Timestamp },
}

impl fmt::Debug for IssuerSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuerSigningKey")
            .field("issuer_id", &self.issuer_id)
            .field("generation", &self.generation)
            .field("key_id", &self.key_id)
            .field("public_key", &self.public_key)
            .field("sealed_private_key", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
