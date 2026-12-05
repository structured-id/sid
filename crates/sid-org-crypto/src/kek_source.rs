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
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    #[tokio::test]
    async fn env_source_returns_kek() {
        let kek = [0xAB; 32];
        let src = EnvVarKekSource::new(kek, 7);
        assert_eq!(src.current_version().await.unwrap(), 7);
        let fetched = src.fetch_kek(7).await.unwrap();
        assert_eq!(fetched.expose_secret(), &kek);
        assert_eq!(src.kind(), "env");
    }

    #[tokio::test]
    async fn env_source_rejects_wrong_version() {
        let src = EnvVarKekSource::new([0u8; 32], 1);
        assert!(matches!(
            src.fetch_kek(2).await.unwrap_err(),
            OrgCryptoError::KekVersionMismatch { have: 1, need: 2 }
        ));
    }

    #[test]
    fn env_source_from_env_parses_hex() {
        // SAFETY: nextest runs each test in its own process and this test starts
        // no threads, so nothing reads the environment concurrently.
        unsafe {
            std::env::set_var(
                "SID_CLUSTER_KEK",
                "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
            );
            std::env::set_var("SID_CLUSTER_KEK_VERSION", "3");
        }
        let src = EnvVarKekSource::from_env().unwrap();
        assert_eq!(src.version, 3);
        assert_eq!(src.kek[0], 0x01);
        assert_eq!(src.kek[31], 0x20);
        // SAFETY: as above.
        unsafe {
            std::env::remove_var("SID_CLUSTER_KEK");
            std::env::remove_var("SID_CLUSTER_KEK_VERSION");
        }
    }

    // Without its version selector the KEK has no proven version: refused,
    // never taken as version 1, and a selector that is not a number is
    // refused rather than ignored.
    #[test]
    fn env_source_requires_its_version() {
        // SAFETY: nextest runs each test in its own process and this test starts
        // no threads, so nothing reads the environment concurrently.
        unsafe {
            std::env::set_var(
                "SID_CLUSTER_KEK",
                "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
            );
            std::env::remove_var("SID_CLUSTER_KEK_VERSION");
        }
        assert!(matches!(
            EnvVarKekSource::from_env().map(|_| ()),
            Err(OrgCryptoError::KekUnavailable(_))
        ));
        // SAFETY: as above.
        unsafe { std::env::set_var("SID_CLUSTER_KEK_VERSION", "one") };
        assert!(matches!(
            EnvVarKekSource::from_env().map(|_| ()),
            Err(OrgCryptoError::KekUnavailable(_))
        ));
        // SAFETY: as above.
        unsafe {
            std::env::remove_var("SID_CLUSTER_KEK");
            std::env::remove_var("SID_CLUSTER_KEK_VERSION");
        }
    }

    #[test]
    fn env_source_rejects_missing() {
        // SAFETY: nextest runs each test in its own process and this test starts
        // no threads, so nothing reads the environment concurrently.
        unsafe { std::env::remove_var("SID_CLUSTER_KEK") };
        match EnvVarKekSource::from_env() {
            Err(OrgCryptoError::KekUnavailable(_)) => {}
            other => panic!("expected KekUnavailable, got {:?}", other.map(|_| ())),
        }
    }
}
