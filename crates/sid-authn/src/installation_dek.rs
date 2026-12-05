// SPDX-License-Identifier: AGPL-3.0-only
//! The installation's data-encryption key (DEK) under the external
//! key-encryption key (KEK).
//!
//! The DEK is random, created once by the first replica to start, and stored
//! wrapped under the KEK together with the exact KEK version that wrapped it.
//! The KEK lives outside the database (a mounted file or the environment), so
//! a database dump opens nothing, and a database backup restores with the
//! independently preserved KEK versions. Rotating the KEK rewraps the same DEK
//! under the new version: what the DEK protects is never re-encrypted.

use secrecy::{ExposeSecret, SecretBox};
use sid_core::models::{AuditEntry, InstanceSecret};
use sid_org_crypto::OrgCryptoError;
use sid_org_crypto::envelope;
use sid_org_crypto::kek_cache::KekCache;
use sid_plugin::InstanceSecretStore;

const SECRET: InstanceSecret = InstanceSecret::InstallationDek;

/// Length of the KEK version prefix of the stored value.
const VERSION_LEN: usize = 4;

/// Length of a wrapped 32-byte key: nonce, ciphertext and tag.
const WRAPPED_LEN: usize = 12 + 32 + 16;

/// Why the installation DEK could not be opened or rewrapped.
#[derive(Debug, thiserror::Error)]
pub enum InstallationDekError {
    /// The KEK the stored DEK names is unavailable or does not open it. A
    /// replacement DEK is never made: it would open none of the protected
    /// data. The named version is restored into the key source instead.
    #[error("key-encryption key: {0}")]
    Kek(#[from] OrgCryptoError),
    #[error("installation key storage: {0}")]
    Storage(#[from] sid_core::Error),
    #[error("stored installation key has the wrong form ({0} bytes)")]
    Malformed(usize),
    #[error("installation key missing right after it was stored")]
    Missing,
}

/// The stored form: the wrapping KEK version, big-endian, then the wrap.
fn encode(version: u32, wrapped: &[u8]) -> Vec<u8> {
    let mut stored = Vec::with_capacity(VERSION_LEN + wrapped.len());
    stored.extend_from_slice(&version.to_be_bytes());
    stored.extend_from_slice(wrapped);
    stored
}

/// The KEK version and wrap of a stored value.
fn decode(stored: &[u8]) -> Result<(u32, &[u8]), InstallationDekError> {
    if stored.len() != VERSION_LEN + WRAPPED_LEN {
        return Err(InstallationDekError::Malformed(stored.len()));
    }
    let (version, wrapped) = stored.split_at(VERSION_LEN);
    let version = u32::from_be_bytes(
        version
            .try_into()
            .expect("the length is checked above: four version bytes"),
    );
    Ok((version, wrapped))
}

/// The DEK in `stored`, unwrapped under the KEK version it names.
async fn unwrap_stored(
    stored: &[u8],
    keks: &KekCache,
) -> Result<(u32, SecretBox<[u8; 32]>), InstallationDekError> {
    let (version, wrapped) = decode(stored)?;
    let kek = keks.fetch(version).await?;
    Ok((version, envelope::unwrap_key(kek.expose_secret(), wrapped)?))
}

/// Outcome of a rewrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rewrap {
    /// The stored DEK was already wrapped under this current version or a
    /// later one: nothing written.
    Current(u32),
    /// This call rewrapped the DEK from the first version to the second.
    Rewrapped { from: u32, to: u32 },
    /// Another writer changed the stored value after it was read: nothing
    /// written. The caller reads again before deciding anything.
    Lost,
}

/// Rewrap the stored DEK under the KEK's current version, keeping the DEK.
///
/// Only forward: a DEK wrapped under a later version than the current one (a
/// replica with an older cached selector, a rolled-back selector) is left
/// as it is, so replicas never take turns rewrapping it. The replacement is
/// conditional on the value read: ciphertext and version change together or
/// not at all, and a stale writer changes nothing.
pub async fn rewrap(
    storage: &dyn InstanceSecretStore,
    keks: &KekCache,
) -> Result<Rewrap, InstallationDekError> {
    let stored = storage
        .get_instance_secret(SECRET)
        .await?
        .ok_or(InstallationDekError::Missing)?;
    let (from, _) = decode(&stored)?;
    let (to, kek) = keks.current().await?;
    if from >= to {
        return Ok(Rewrap::Current(to));
    }
    let (_, dek) = unwrap_stored(&stored, keks).await?;
    replace_wrap(storage, &stored, from, (to, &kek), &dek).await
}

/// Replace `stored`, the DEK wrapped under `from`, with `dek` wrapped under
/// the current KEK version `to`, conditional on `stored` still being there.
async fn replace_wrap(
    storage: &dyn InstanceSecretStore,
    stored: &[u8],
    from: u32,
    (to, kek): (u32, &SecretBox<[u8; 32]>),
    dek: &SecretBox<[u8; 32]>,
) -> Result<Rewrap, InstallationDekError> {
    let wrapped = envelope::wrap_key(kek.expose_secret(), dek.expose_secret())?;
    let replaced = storage
        .replace_instance_secret(
            SECRET,
            stored,
            &encode(to, &wrapped),
            AuditEntry::system(
                "crypto.installation_dek_rewrapped",
                format!("installation_dek:{from}->{to}"),
            )
            .into(),
        )
        .await?;
    Ok(if replaced {
        Rewrap::Rewrapped { from, to }
    } else {
        Rewrap::Lost
    })
}

/// The installation DEK, created and stored on the installation's first start.
///
/// A stored DEK wrapped under an older KEK version than the current one is
/// rewrapped forward on the way (lazy rotation); losing that rewrap to another
/// replica changes nothing, since every stored form holds the same DEK. A
/// KEK version the source no longer has is an error, never a new DEK.
pub async fn open(
    storage: &dyn InstanceSecretStore,
    keks: &KekCache,
) -> Result<SecretBox<[u8; 32]>, InstallationDekError> {
    if storage.get_instance_secret(SECRET).await?.is_none() {
        let dek = zeroize::Zeroizing::new(envelope::random_key());
        let (version, kek) = keks.current().await?;
        let wrapped = envelope::wrap_key(kek.expose_secret(), &dek)?;
        // Replicas starting together race here: the first insert is kept and
        // every one of them opens that one below.
        storage
            .insert_instance_secret(
                SECRET,
                &encode(version, &wrapped),
                AuditEntry::system("crypto.installation_dek_created", SECRET.as_str()).into(),
            )
            .await?;
    }
    let stored = storage
        .get_instance_secret(SECRET)
        .await?
        .ok_or(InstallationDekError::Missing)?;
    let (from, dek) = unwrap_stored(&stored, keks).await?;
    let (to, kek) = keks.current().await?;
    if from < to {
        replace_wrap(storage, &stored, from, (to, &kek), &dek).await?;
    }
    Ok(dek)
}

#[cfg(test)]
mod tests;
