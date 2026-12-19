// SPDX-License-Identifier: AGPL-3.0-only
//! Pluggable Cluster KEK source.
//!
//! Server reads Cluster KEK from this source on demand. Implementations:
//!   - `EnvVarKekSource` — for self-hosted installations (env var, always-in-memory).
//!   - `FileKekSource` — a mounted file, read on every cache miss.
//!   - `HsmKekSource` (future) — KMS/HSM Decrypt operations, KEK never in memory.
//!
//! The trait yields `SecretBox<[u8; 32]>` which zeroizes on drop. Callers must
//! not persist the unboxed value across the cache TTL window.

use std::env;

use async_trait::async_trait;
use secrecy::SecretBox;
use zeroize::Zeroizing;

use crate::error::OrgCryptoError;

/// Source of Cluster KEK material.
///
/// Versioning supports KEK rotation: callers may need to fetch a specific past
/// version to unwrap a DEK whose `kek_version` is older than `current_version`.
#[async_trait]
pub trait KekSource: Send + Sync {
    /// Fetch the KEK for a given version (returns 32 bytes wrapped in SecretBox).
    async fn fetch_kek(&self, version: u32) -> Result<SecretBox<[u8; 32]>, OrgCryptoError>;

    /// Active version. Used for new wraps; old wraps need their stored version.
    async fn current_version(&self) -> Result<u32, OrgCryptoError>;

    /// Human-readable identifier for audit logs.
    fn kind(&self) -> &'static str;
}

/// KEK from environment variables — for self-hosted installations.
///
/// Reads:
///   - `SID_CLUSTER_KEK` (hex, 64 chars = 32 bytes)
///   - `SID_CLUSTER_KEK_VERSION` (decimal u32, required: a KEK without its
///     version is refused, never taken as version 1)
///
/// Only the current version is held: a key wrapped under another version is
/// refused, never opened with these bytes. Rotating the KEK while older
/// wraps remain needs every retained version, which the mounted
/// [`FileKekSource`](crate::file_kek_source::FileKekSource) provides.
pub struct EnvVarKekSource {
    kek: Zeroizing<[u8; 32]>,
    version: u32,
}

impl EnvVarKekSource {
    /// Read KEK from `SID_CLUSTER_KEK` and `SID_CLUSTER_KEK_VERSION` env vars.
    pub fn from_env() -> Result<Self, OrgCryptoError> {
        let hex_value = Zeroizing::new(
            env::var("SID_CLUSTER_KEK")
                .map_err(|_| OrgCryptoError::KekUnavailable("SID_CLUSTER_KEK not set".into()))?,
        );
        let mut kek = Zeroizing::new([0u8; 32]);
        let hex_value = hex_value.trim();
        if hex_value.len() != 64 {
            return Err(OrgCryptoError::InvalidKekLength(hex_value.len() / 2));
        }
        hex::decode_to_slice(hex_value, kek.as_mut())?;

        let version = env::var("SID_CLUSTER_KEK_VERSION")
            .map_err(|_| OrgCryptoError::KekUnavailable("SID_CLUSTER_KEK_VERSION not set".into()))?
            .trim()
            .parse()
            .map_err(|_| {
                OrgCryptoError::KekUnavailable(
                    "SID_CLUSTER_KEK_VERSION: not a decimal version".into(),
                )
            })?;

        Ok(Self { kek, version })
    }

    /// Construct directly (useful for tests / wired bootstrap).
    pub fn new(kek: [u8; 32], version: u32) -> Self {
        Self {
            kek: Zeroizing::new(kek),
            version,
        }
    }
}

#[async_trait]
impl KekSource for EnvVarKekSource {
    async fn fetch_kek(&self, version: u32) -> Result<SecretBox<[u8; 32]>, OrgCryptoError> {
        if version != self.version {
            return Err(OrgCryptoError::KekVersionMismatch {
                have: self.version,
                need: version,
            });
        }
        Ok(SecretBox::new(Box::new(*self.kek)))
    }

    async fn current_version(&self) -> Result<u32, OrgCryptoError> {
        Ok(self.version)
    }

    fn kind(&self) -> &'static str {
        "env"
    }
}

#[cfg(test)]
mod tests;
