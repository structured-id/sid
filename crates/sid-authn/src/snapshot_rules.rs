// SPDX-License-Identifier: AGPL-3.0-only
//! The authentication core's answers to a portable snapshot: the history
//! owner domains it keys evaluator keys by and the sealing metadata of the
//! OPAQUE server setup.

use sid_core::models::{InstanceSecret, OrgId, ProfileId};
use sid_plugin::SnapshotRules;

/// The rules of this core.
#[derive(Debug, Clone, Copy, Default)]
pub struct AuthnSnapshotRules;

impl SnapshotRules for AuthnSnapshotRules {
    fn history_owner_domain(&self, installation: OrgId, owner: ProfileId) -> [u8; 32] {
        crate::password_history::owner_domain(installation.as_bytes(), owner)
    }

    fn installation_dek_key_version(&self, sealed: &[u8]) -> Result<u32, String> {
        let context = crate::instance_secret::context(InstanceSecret::InstallationDek);
        let field = crate::sealed_secret::inspect(&context, sealed).map_err(|e| e.to_string())?;
        // A 32-byte key and its 16-byte tag.
        if field.ciphertext.len() != 32 + 16 {
            return Err("the sealed installation key is not one 32-byte key".into());
        }
        Ok(field.key_version)
    }

    fn check_opaque_setup(&self, sealed: &[u8]) -> Result<(), String> {
        // Its prefix, a nonce, the bound context and a tag at least.
        if !crate::installation_dek::is_dek_sealed(sealed) || sealed.len() <= 8 + 12 + 16 {
            return Err("not an OPAQUE setup sealed under the installation key".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
