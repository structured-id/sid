// SPDX-License-Identifier: AGPL-3.0-only
//! Credential secrets stored through the key manager, and the OPAQUE
//! password records sign-in opens from their sealed form.
//!
//! A secret the server must read back (a TOTP seed) is kept only as an
//! AES-256-GCM field under a key held outside the database, bound to the
//! record it belongs to, so a database dump alone yields nothing usable.

use sid_core::models::{AuditEntry, Credential, CredentialData};
use sid_keys::{EncryptedField, KeyManager, KeyManagerError};
use sid_plugin::CredentialStore;
use sid_plugin::crypto::{CurveId, OpaqueSetupId, StoredCredential};
use zeroize::Zeroizing;

/// Leads every sealed value, so a stored value is recognised as sealed
/// without guessing (the legacy form was the bare secret).
const SEALED_PREFIX: &[u8; 8] = b"\0sidkm1\0";

/// Why a sealed secret could not be produced or read.
#[derive(Debug, thiserror::Error)]
pub enum SealedSecretError {
    #[error("stored secret is not sealed")]
    NotSealed,
    #[error("sealed secret is malformed: {0}")]
    Malformed(String),
    #[error("sealed secret is bound to another record")]
    ContextMismatch,
    #[error(transparent)]
    KeyManager(#[from] KeyManagerError),
    #[error(transparent)]
    Storage(#[from] sid_core::Error),
}

/// A secret read back, and its re-encryption under the current key version
/// when it was stored under an older one (to be written back by the caller).
pub struct Opened {
    pub secret: Zeroizing<Vec<u8>>,
    pub resealed: Option<Vec<u8>>,
}

impl std::fmt::Debug for Opened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Opened")
            .field("secret", &"[REDACTED]")
            .field("resealed", &self.resealed.is_some())
            .finish()
    }
}

/// Binding context of an account's TOTP seed, named by the account's stable
/// id: a presentation form could be shared or change, unbinding the seed.
pub fn totp_context(owner: impl Into<uuid::Uuid>) -> String {
    format!("totp:{}", owner.into().hyphenated())
}

/// Binding context of an account's OPAQUE envelope, named by the account's
/// stable id.
pub fn opaque_context(owner: impl Into<uuid::Uuid>) -> String {
    format!("opaque:{}", owner.into().hyphenated())
}

/// `record` sealed for `owner` as the credential stores it: the setup it
/// was registered under, then its password file, so the setup is
/// authenticated with the record and a sign-in selects exactly that setup.
pub async fn seal_password(
    key_manager: &dyn KeyManager,
    owner: impl Into<uuid::Uuid>,
    record: &StoredCredential,
) -> Result<Vec<u8>, SealedSecretError> {
    let mut plain = Zeroizing::new(Vec::with_capacity(SETUP_ID_LEN + record.data.len()));
    plain.extend_from_slice(&record.setup.0);
    plain.extend_from_slice(&record.data);
    seal(key_manager, &opaque_context(owner), &plain).await
}

/// Length of the setup id leading a sealed password record.
const SETUP_ID_LEN: usize = 32;

/// Whether a stored value is in sealed form.
pub fn is_sealed(stored: &[u8]) -> bool {
    stored.starts_with(SEALED_PREFIX)
}

/// Encrypt `secret` for storage, bound to `context`.
pub async fn seal(
    key_manager: &dyn KeyManager,
    context: &str,
    secret: &[u8],
) -> Result<Vec<u8>, SealedSecretError> {
    let field = key_manager.encrypt(secret, context).await?;
    let mut stored = SEALED_PREFIX.to_vec();
    stored.extend_from_slice(&field.to_bytes());
    Ok(stored)
}

/// Decrypt a stored secret that must belong to `context`.
pub async fn open(
    key_manager: &dyn KeyManager,
    context: &str,
    stored: &[u8],
) -> Result<Opened, SealedSecretError> {
    let field = inspect(context, stored)?;
    let secret = Zeroizing::new(key_manager.decrypt(&field, context).await?);
    let resealed = if key_manager.needs_rotation(&field) {
        Some(seal(key_manager, context, &secret).await?)
    } else {
        None
    };
    Ok(Opened { secret, resealed })
}

/// Read only the public sealing metadata and ciphertext. This verifies the
/// storage format and record context, not the authentication tag or key custody;
/// callers must still open the value before using its secret.
pub fn inspect(context: &str, stored: &[u8]) -> Result<EncryptedField, SealedSecretError> {
    let body = stored
        .strip_prefix(SEALED_PREFIX.as_slice())
        .ok_or(SealedSecretError::NotSealed)?;
    let field = EncryptedField::from_bytes(body)
        .map_err(|e| SealedSecretError::Malformed(e.to_string()))?;
    if field.context != context {
        return Err(SealedSecretError::ContextMismatch);
    }
    Ok(field)
}

/// Why a stored password record could not be opened for a sign-in.
#[derive(Debug, thiserror::Error)]
pub enum StoredPasswordError {
    /// The record names no OPAQUE configuration. Every build that writes
    /// records names one; a record without it is recreated, never signed in
    /// under a guessed curve.
    #[error("credential {0} has no recorded OPAQUE configuration")]
    NoCurve(uuid::Uuid),
    /// The record names a curve this build does not implement.
    #[error("credential {id} has OPAQUE curve {raw}")]
    UnknownCurve { id: uuid::Uuid, raw: u8 },
    /// The opened record is too short to name its setup.
    #[error("credential {0} has no recorded OPAQUE setup")]
    NoSetup(uuid::Uuid),
    #[error(transparent)]
    Sealed(#[from] SealedSecretError),
    #[error(transparent)]
    Storage(sid_core::Error),
}

/// The OPAQUE record of `credential`, opened under its owner's context, with
/// the curve and setup it records: never the deployment's current primary,
/// so a setting change cannot alter how an existing password signs in. A record
/// sealed under an older key version is written back under the current one;
/// that write is not applied when another reader resealed it first or the
/// password changed meanwhile.
///
/// Also returns the credential's data as the store holds it afterwards: the
/// write-back's form, or another reader's resealing of the same record. When
/// the password changed meanwhile it is the form this record was read in,
/// which no longer matches the store.
pub async fn stored_password<O>(
    key_manager: &dyn KeyManager,
    credentials: &dyn CredentialStore<Owner = O>,
    credential: &Credential<O>,
) -> Result<(StoredCredential, CredentialData), StoredPasswordError>
where
    O: Copy + Into<uuid::Uuid> + Send + Sync,
{
    let raw = credential
        .opaque_curve
        .ok_or(StoredPasswordError::NoCurve(credential.id.0))?;
    let curve = CurveId::try_from(raw).map_err(|_| StoredPasswordError::UnknownCurve {
        id: credential.id.0,
        raw,
    })?;
    let context = opaque_context(credential.profile_id);
    let opened = open(key_manager, &context, credential.data.expose()).await?;
    let Some((setup, password_file)) = opened.secret.split_first_chunk::<SETUP_ID_LEN>() else {
        return Err(StoredPasswordError::NoSetup(credential.id.0));
    };
    let record = StoredCredential {
        curve,
        setup: OpaqueSetupId(*setup),
        data: password_file.to_vec(),
    };
    let stored = match opened.resealed {
        None => credential.data.clone(),
        Some(resealed) => {
            let written = credentials
                .reseal_credential_data(
                    credential.id,
                    credential.data.expose(),
                    &resealed,
                    AuditEntry::system("credential.secret_resealed", credential.id.0.to_string())
                        .into(),
                )
                .await
                .map_err(StoredPasswordError::Storage)?;
            if written {
                CredentialData::new(resealed)
            } else {
                current_form(
                    key_manager,
                    credentials,
                    credential,
                    &context,
                    &opened.secret,
                )
                .await
                .map_err(StoredPasswordError::Storage)?
            }
        }
    };
    Ok((record, stored))
}

/// The store's data for `credential` when it seals the same `secret` (another
/// reader resealed it), else the form it was read in. Read after a reseal of
/// `credential` that was not applied, so what the caller proved with is
/// fenced on the data the store holds.
pub(crate) async fn current_form<O>(
    key_manager: &dyn KeyManager,
    credentials: &dyn CredentialStore<Owner = O>,
    credential: &Credential<O>,
    context: &str,
    secret: &[u8],
) -> Result<CredentialData, sid_core::Error>
where
    O: Copy + Send + Sync,
{
    use subtle::ConstantTimeEq;
    let Some(now) = credentials.get_credential(credential.id).await? else {
        return Ok(credential.data.clone());
    };
    match open(key_manager, context, now.data.expose()).await {
        Ok(reopened) if bool::from(reopened.secret.as_slice().ct_eq(secret)) => Ok(now.data),
        _ => Ok(credential.data.clone()),
    }
}

#[cfg(test)]
mod tests;
