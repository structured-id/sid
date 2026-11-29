// SPDX-License-Identifier: AGPL-3.0-only
//! Claiming the first administrator of an instance.
//!
//! While the instance has no administrator it holds one claim token, shared
//! by every replica and written to the log at start, and one prepared
//! administrative account. A registration that presents the token enrolls
//! that account's sign-in; its commit makes the account the first
//! administrator and removes the token in the same transaction. Knowing a
//! username or restarting the server grants nothing.

use base64::Engine;
use secrecy::{ExposeSecret, SecretString};
use sid_core::models::{AuditEntry, BootstrapPolicy, InstanceSecret, ProfileId};
use sid_keys::KeyManager;
use sid_plugin::StorageBackend;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::instance_secret::{self, InstanceSecretError};
use crate::sealed_secret::{self, SealedSecretError};

/// Leads every claim token, so an operator recognises it in the log.
const TOKEN_PREFIX: &str = "sidclaim_";

/// Why a claim was refused or could not be checked.
#[derive(Debug, thiserror::Error)]
pub enum ClaimError {
    /// The instance already has an administrator (or its claim was just taken).
    #[error("the instance has no open administrator claim")]
    NotOpen,
    #[error("administrator claim token does not match")]
    Mismatch,
    #[error(transparent)]
    Sealed(#[from] SealedSecretError),
    #[error(transparent)]
    Storage(#[from] sid_core::Error),
}

/// Whether the installation offers a local administrator claim
/// (enrollment-policy.md, First Administrator).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimState {
    /// Self-managed, without an administrator: the claim token makes one.
    Open,
    /// Self-managed, with its first administrator.
    Claimed,
    /// Centrally managed: no local claim exists, administrator or not.
    Unavailable,
}

/// The installation's claim state, from its bootstrap policy first: a
/// centrally managed installation offers no claim whatever its
/// administrators. A self-managed one is claimed once its claim left its
/// result, and stays so when its administrators are gone since: losing the
/// last one does not make it a fresh installation. One that holds an
/// administrator it was given otherwise is claimed too.
pub async fn state(storage: &dyn StorageBackend) -> Result<ClaimState, sid_core::Error> {
    if storage.bootstrap_policy().await? == BootstrapPolicy::CentrallyManaged {
        return Ok(ClaimState::Unavailable);
    }
    Ok(if claimed(storage).await? {
        ClaimState::Claimed
    } else {
        ClaimState::Open
    })
}

/// Whether the installation's claim was completed, or an administrator
/// exists without one.
async fn claimed(storage: &dyn StorageBackend) -> Result<bool, sid_core::Error> {
    Ok(storage
        .administrative_work()
        .await?
        .is_some_and(|work| work.claimed)
        || storage.admin_exists().await?)
}

/// The open claim token, created while the claim is open, with the
/// installation's administrative account prepared before it; `None` once an
/// administrator exists or when the installation offers no claim.
pub async fn open_claim(
    storage: &dyn StorageBackend,
    keys: &dyn KeyManager,
) -> Result<Option<SecretString>, InstanceSecretError<core::convert::Infallible>> {
    if state(storage).await? != ClaimState::Open {
        return Ok(None);
    }
    let created = match prepare_work(storage).await {
        Ok(_) => create_claim(storage, keys).await,
        Err(e) => Err(e.into()),
    };
    settled(storage, created).await
}

/// The account the claim enrolls, prepared when it is not: the
/// installation's own Corporate Profile, stored empty (no login, credential
/// or right) until the claim completes it. Every replica agrees on the first
/// one stored, and its identifier never changes afterwards.
async fn prepare_work(storage: &dyn StorageBackend) -> Result<ProfileId, sid_core::Error> {
    if let Some(work) = storage.administrative_work().await? {
        return Ok(work.profile);
    }
    storage
        .prepare_administrative_work(
            &empty_work(),
            AuditEntry::system("installation.administrative_work_prepared", "installation").into(),
        )
        .await
}

/// A candidate for the installation's empty administrative account.
pub fn empty_work() -> sid_core::models::Profile {
    let mut work = sid_core::models::Profile::new(None::<&str>);
    work.profile_type = sid_core::models::ProfileType::Corporate;
    work
}

/// The account a registration presenting the open claim enrolls: the one the
/// installation prepared. `None` when no claim is open.
pub async fn claim_target(storage: &dyn StorageBackend) -> Result<Option<ProfileId>, ClaimError> {
    if state(storage).await? != ClaimState::Open {
        return Ok(None);
    }
    Ok(storage
        .administrative_work()
        .await?
        .filter(|work| !work.claimed)
        .map(|work| work.profile))
}

/// The stored claim token, created when there is none.
async fn create_claim(
    storage: &dyn StorageBackend,
    keys: &dyn KeyManager,
) -> Result<SecretString, InstanceSecretError<core::convert::Infallible>> {
    let token = instance_secret::load_or_create(storage, keys, InstanceSecret::AdminClaim, || {
        let random = Zeroizing::new(rand::random::<[u8; 32]>());
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random.as_slice());
        Ok(Zeroizing::new(
            format!("{TOKEN_PREFIX}{encoded}").into_bytes(),
        ))
    })
    .await?;
    let token = String::from_utf8(token.to_vec()).map_err(|_| InstanceSecretError::Malformed)?;
    Ok(SecretString::from(token))
}

/// `created`, read against the claim state again: a creation refused or lost
/// because another replica made the installation centrally managed between
/// the check and the write is no claim, not a failure.
async fn settled(
    storage: &dyn StorageBackend,
    created: Result<SecretString, InstanceSecretError<core::convert::Infallible>>,
) -> Result<Option<SecretString>, InstanceSecretError<core::convert::Infallible>> {
    match created {
        Ok(token) => Ok(Some(token)),
        Err(e) => {
            if state(storage).await? == ClaimState::Open {
                Err(e)
            } else {
                Ok(None)
            }
        }
    }
}

/// Whether the installation's claim is open: self-managed and still waiting
/// for its first administrator.
pub async fn is_open(storage: &dyn StorageBackend) -> Result<bool, ClaimError> {
    Ok(state(storage).await? == ClaimState::Open)
}

/// Check `presented` against the open claim. `Some(sealed)` is the stored claim
/// the caller then consumes in its own write (a registration or the role
/// grant); `None` means the installation has an administrator or no claim.
pub async fn verify(
    storage: &dyn StorageBackend,
    keys: &dyn KeyManager,
    presented: &SecretString,
) -> Result<Option<Vec<u8>>, ClaimError> {
    if claimed(storage).await? {
        return Ok(None);
    }
    let Some(stored) = storage
        .get_instance_secret(InstanceSecret::AdminClaim)
        .await?
    else {
        return Ok(None);
    };
    require_match(keys, &stored, presented).await?;
    Ok(Some(stored))
}

/// `Mismatch` unless `presented` is the token sealed in `stored`; compared in
/// constant time.
async fn require_match(
    keys: &dyn KeyManager,
    stored: &[u8],
    presented: &SecretString,
) -> Result<(), ClaimError> {
    let context = instance_secret::context(InstanceSecret::AdminClaim);
    let opened = sealed_secret::open(keys, &context, stored).await?;
    let matches: bool = opened
        .secret
        .as_slice()
        .ct_eq(presented.expose_secret().as_bytes())
        .into();
    if matches {
        Ok(())
    } else {
        Err(ClaimError::Mismatch)
    }
}

#[cfg(test)]
mod tests;
