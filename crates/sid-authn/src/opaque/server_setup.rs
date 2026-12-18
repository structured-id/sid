// SPDX-License-Identifier: AGPL-3.0-only
//! The OPAQUE server setup every replica shares.
//!
//! The setup (OPRF seed and server keypair, RFC 9807 §6.3.2.2) is created by
//! the first replica to start, sealed under the installation DEK (itself
//! under the host's key manager, [`crate::installation_dek`]) and stored once.
//! Every replica and every restart loads that same setup, so stored password
//! records keep verifying wherever a login lands; rotating the key manager
//! re-encrypts only the DEK.

use sid_core::models::{AuditEntry, InstanceSecret};
use sid_keys::KeyManager;
use sid_plugin::crypto::{OpaqueError, OpaqueOperations, OpaqueSetupHandle};
use sid_plugin::{CredentialStore, InstanceSecretStore};

use super::{OpaqueRouter, PallasOpaque};
use crate::installation_dek::{self, InstallationDekError, InstallationDekWrapping};
use crate::instance_secret;

const SECRET: InstanceSecret = InstanceSecret::OpaqueServerSetup;

/// Why the server setup could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum ServerSetupError {
    #[error("OPAQUE setup: {0}")]
    Opaque(#[from] OpaqueError),
    #[error("OPAQUE setup: {0}")]
    Key(#[from] InstallationDekError),
    #[error("OPAQUE setup storage: {0}")]
    Storage(#[from] sid_core::Error),
    #[error("OPAQUE setup missing right after it was stored")]
    Missing,
    /// The store holds passwords but no server setup: the setup they were
    /// registered under was lost. Restoring it lets them sign in again; a
    /// new one would only refuse them, so none is made.
    #[error("the OPAQUE server setup is missing while passwords depend on it; restore it")]
    Lost,
}

/// The stored server setup for `primary`, created and stored first when this
/// is the instance's first start. A first start is one whose store holds no
/// password yet; it may be repeated after an interruption and run by
/// replicas together. A store that holds passwords but no setup lost the one
/// they need, and no setup is made in its place. A stored setup whose key is
/// unavailable is an error, never replaced: every stored password depends on
/// it. The store holds one current format only: a setup sealed any other way
/// (an earlier build's) is refused, not converted, and that installation is
/// initialized again.
pub async fn load_or_create<C: CredentialStore + ?Sized>(
    storage: &dyn InstanceSecretStore,
    credentials: &C,
    keys: &dyn KeyManager,
    wrapping: InstallationDekWrapping,
    primary: &dyn OpaqueOperations,
) -> Result<OpaqueSetupHandle, ServerSetupError> {
    let mut stored = storage.get_instance_secret(SECRET).await?.is_some();
    // Before the installation key is touched: a lost setup leaves the store
    // as it found it. A setup is stored before any password is registered
    // under it, so a password found means one was stored: read it again, as
    // the first read may have come just before another replica's first start
    // stored it. Still none is a lost setup.
    if !stored && credentials.holds_opaque_credentials().await? {
        stored = storage.get_instance_secret(SECRET).await?.is_some();
        if !stored {
            return Err(ServerSetupError::Lost);
        }
    }
    // A stored setup is sealed under the key that exists: open only that
    // one. A first start (no setup yet, including one interrupted after it
    // stored the key) may make the key.
    let dek = if stored {
        installation_dek::open_existing(storage, keys, wrapping).await?
    } else {
        installation_dek::open(storage, keys, wrapping).await?
    };
    let context = instance_secret::context(SECRET);
    if !stored {
        let fresh = zeroize::Zeroizing::new(primary.create_setup(None)?.0);
        let sealed = installation_dek::seal(&dek, &context, &fresh)?;
        // Replicas starting together race here: the first insert is kept and
        // every one of them opens that one below.
        storage
            .insert_instance_secret(
                SECRET,
                &sealed,
                AuditEntry::system("crypto.instance_secret_created", SECRET.as_str()).into(),
            )
            .await?;
    }
    let stored = storage
        .get_instance_secret(SECRET)
        .await?
        .ok_or(ServerSetupError::Missing)?;
    let setup = installation_dek::unseal(&dek, &context, &stored)?;
    Ok(primary.setup_from_bytes(&setup)?)
}

/// The router a deployment signs in with over `storage`: Pallas under the
/// one stored setup, for new passwords and every stored record. A record
/// registered under any other setup (another suite's, or one lost and
/// replaced here) is refused rather than run against this one.
pub async fn router<C: CredentialStore + ?Sized>(
    storage: &dyn InstanceSecretStore,
    credentials: &C,
    keys: &dyn KeyManager,
    wrapping: InstallationDekWrapping,
) -> Result<OpaqueRouter, ServerSetupError> {
    let primary = Box::new(PallasOpaque::new());
    let setup = load_or_create(storage, credentials, keys, wrapping, primary.as_ref()).await?;
    Ok(OpaqueRouter::new(primary, setup))
}

#[cfg(test)]
mod tests;
