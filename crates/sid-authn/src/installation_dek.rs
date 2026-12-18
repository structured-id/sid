// SPDX-License-Identifier: AGPL-3.0-only
//! The installation's data-encryption key (DEK) under the host's key manager.
//!
//! The DEK is random, created once by the first replica to start, and stored
//! encrypted by the key manager the host supplies, together with the key
//! version that encrypted it. What the DEK protects (the OPAQUE server setup)
//! is encrypted under the DEK, never directly by the key manager. Rotating the
//! key manager's version re-encrypts the same DEK under the new version: the
//! protected data is never re-encrypted, so every stored password keeps
//! signing in. The key manager's own keys live outside the database, so a
//! database dump opens nothing; a database restored with the retained key
//! versions opens the same DEK.

use secrecy::{ExposeSecret, SecretBox};
use sid_core::models::{AuditEntry, InstanceSecret};
use sid_keys::KeyManager;
use sid_org_crypto::envelope;
pub use sid_plugin::InstallationDekWrapping;
use sid_plugin::InstanceSecretStore;

use crate::instance_secret;
use crate::sealed_secret::{self, SealedSecretError};

const SECRET: InstanceSecret = InstanceSecret::InstallationDek;

/// The sealing context of the DEK under `wrapping`. It is the AEAD's
/// associated data, so a DEK sealed under one custody never opens as the
/// other's, and the stored record names which custody sealed it.
pub fn sealing_context(wrapping: InstallationDekWrapping) -> String {
    let field_keys = instance_secret::context(SECRET);
    match wrapping {
        InstallationDekWrapping::FieldKeys => field_keys,
        InstallationDekWrapping::ClusterKek => format!("{field_keys}:cluster_kek"),
    }
}

/// What the stored DEK `stored` is sealed under and the key version recorded
/// with it, from its public metadata, without opening it.
pub fn wrapping(stored: &[u8]) -> Result<(InstallationDekWrapping, u32), SealedSecretError> {
    for wrapping in [
        InstallationDekWrapping::FieldKeys,
        InstallationDekWrapping::ClusterKek,
    ] {
        match sealed_secret::inspect(&sealing_context(wrapping), stored) {
            Ok(field) => return Ok((wrapping, field.key_version)),
            Err(SealedSecretError::ContextMismatch) => {}
            Err(e) => return Err(e),
        }
    }
    Err(SealedSecretError::ContextMismatch)
}

/// Why the installation DEK could not be opened or rewrapped.
#[derive(Debug, thiserror::Error)]
pub enum InstallationDekError {
    /// The key version the stored DEK names is unavailable or does not open
    /// it. A replacement DEK is never made: it would open none of the
    /// protected data. The named version is restored into the key source.
    #[error("installation key: {0}")]
    Sealed(#[from] SealedSecretError),
    #[error("installation key storage: {0}")]
    Storage(#[from] sid_core::Error),
    #[error("stored installation key has the wrong form ({0} bytes)")]
    Malformed(usize),
    /// No installation key is stored where one must be: data sealed under
    /// it is stored, or it was just written. Restore it; none is made.
    #[error("the installation key is missing; restore it")]
    Missing,
}

/// Outcome of a rewrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rewrap {
    /// The stored DEK was already under this current version or a later one:
    /// nothing written.
    Current(u32),
    /// This call re-encrypted the DEK from the first version to the second.
    Rewrapped { from: u32, to: u32 },
    /// Another writer changed the stored value after it was read: nothing
    /// written. The caller reads again before deciding anything.
    Lost,
}

/// The DEK of `stored`, opened under `wrapping` at the key version it names,
/// with that version. A DEK sealed under the other custody is refused.
async fn open_stored(
    keys: &dyn KeyManager,
    wrapping: InstallationDekWrapping,
    stored: &[u8],
) -> Result<(u32, SecretBox<[u8; 32]>, Option<Vec<u8>>), InstallationDekError> {
    let context = sealing_context(wrapping);
    let version = sealed_secret::inspect(&context, stored)?.key_version;
    let opened = sealed_secret::open(keys, &context, stored).await?;
    let bytes: [u8; 32] = opened
        .secret
        .as_slice()
        .try_into()
        .map_err(|_| InstallationDekError::Malformed(opened.secret.len()))?;
    Ok((version, SecretBox::new(Box::new(bytes)), opened.resealed))
}

/// Replace `stored` with `resealed`, the same DEK under the current version,
/// conditional on `stored` still being there.
async fn replace(
    storage: &dyn InstanceSecretStore,
    stored: &[u8],
    resealed: &[u8],
    (from, to): (u32, u32),
) -> Result<Rewrap, InstallationDekError> {
    let replaced = storage
        .replace_instance_secret(
            SECRET,
            stored,
            resealed,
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

/// Re-encrypt the stored DEK under the key manager's current version,
/// keeping the DEK.
///
/// Only forward: a DEK under the current version or a later one is left as it
/// is. The replacement is conditional on the value read: ciphertext and
/// version change together or not at all, and a stale writer changes nothing.
pub async fn rewrap(
    storage: &dyn InstanceSecretStore,
    keys: &dyn KeyManager,
    wrapping: InstallationDekWrapping,
) -> Result<Rewrap, InstallationDekError> {
    let stored = storage
        .get_instance_secret(SECRET)
        .await?
        .ok_or(InstallationDekError::Missing)?;
    let (from, _, resealed) = open_stored(keys, wrapping, &stored).await?;
    let to = keys.current_key_version();
    match resealed {
        Some(resealed) if from < to => replace(storage, &stored, &resealed, (from, to)).await,
        _ => Ok(Rewrap::Current(to)),
    }
}

/// The installation DEK, created and stored on the installation's first start.
///
/// A DEK stored under an older key version is re-encrypted forward on the way
/// (lazy rotation); losing that write to another replica changes nothing,
/// since every stored form holds the same DEK. A key version the key manager
/// no longer has is an error, never a new DEK.
pub async fn open(
    storage: &dyn InstanceSecretStore,
    keys: &dyn KeyManager,
    wrapping: InstallationDekWrapping,
) -> Result<SecretBox<[u8; 32]>, InstallationDekError> {
    if storage.get_instance_secret(SECRET).await?.is_none() {
        let dek = zeroize::Zeroizing::new(envelope::random_key());
        let sealed = sealed_secret::seal(keys, &sealing_context(wrapping), dek.as_slice()).await?;
        // Replicas starting together race here: the first insert is kept and
        // every one of them opens that one below.
        storage
            .insert_instance_secret(
                SECRET,
                &sealed,
                AuditEntry::system("crypto.installation_dek_created", SECRET.as_str()).into(),
            )
            .await?;
    }
    open_existing(storage, keys, wrapping).await
}

/// The installation DEK already stored, never a new one: data sealed under
/// it (a stored OPAQUE setup) needs that very key, so a missing one is
/// [`InstallationDekError::Missing`] and nothing is written. Moved forward
/// to the current key version on the way, as [`open`] does.
pub async fn open_existing(
    storage: &dyn InstanceSecretStore,
    keys: &dyn KeyManager,
    wrapping: InstallationDekWrapping,
) -> Result<SecretBox<[u8; 32]>, InstallationDekError> {
    let stored = storage
        .get_instance_secret(SECRET)
        .await?
        .ok_or(InstallationDekError::Missing)?;
    let (from, dek, resealed) = open_stored(keys, wrapping, &stored).await?;
    let to = keys.current_key_version();
    if let Some(resealed) = resealed
        && from < to
    {
        replace(storage, &stored, &resealed, (from, to)).await?;
    }
    Ok(dek)
}

/// Leads a value sealed under the installation DEK.
const DEK_SEALED: &[u8; 8] = b"\0siddek1";

/// `secret` encrypted under the DEK for `context`: AES-256-GCM over the
/// context and the secret, so a value sealed for one record is not accepted
/// as another's.
pub fn seal(
    dek: &SecretBox<[u8; 32]>,
    context: &str,
    secret: &[u8],
) -> Result<Vec<u8>, InstallationDekError> {
    let mut plaintext = zeroize::Zeroizing::new(bound(context));
    plaintext.extend_from_slice(secret);
    let wrapped = envelope::wrap(dek.expose_secret(), &plaintext)
        .map_err(|e| SealedSecretError::Malformed(e.to_string()))?;
    let mut out = DEK_SEALED.to_vec();
    out.extend_from_slice(&wrapped);
    Ok(out)
}

/// The secret `sealed` holds for `context`, opened under the DEK.
pub fn unseal(
    dek: &SecretBox<[u8; 32]>,
    context: &str,
    sealed: &[u8],
) -> Result<zeroize::Zeroizing<Vec<u8>>, InstallationDekError> {
    let wrapped = sealed
        .strip_prefix(DEK_SEALED.as_slice())
        .ok_or(SealedSecretError::NotSealed)?;
    let plain = envelope::unwrap(dek.expose_secret(), wrapped)
        .map_err(|e| SealedSecretError::Malformed(e.to_string()))?;
    let secret = plain
        .expose_secret()
        .strip_prefix(bound(context).as_slice())
        .ok_or(SealedSecretError::ContextMismatch)?;
    Ok(zeroize::Zeroizing::new(secret.to_vec()))
}

/// Whether `stored` is a value sealed under the installation DEK.
pub fn is_dek_sealed(stored: &[u8]) -> bool {
    stored.starts_with(DEK_SEALED)
}

/// The context a sealed value is bound to, as the plaintext's prefix.
fn bound(context: &str) -> Vec<u8> {
    let mut out = context.as_bytes().to_vec();
    out.push(0);
    out
}

#[cfg(test)]
mod tests;
