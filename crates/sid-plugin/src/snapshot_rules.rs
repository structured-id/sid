// SPDX-License-Identifier: AGPL-3.0-only
//! What a portable snapshot needs from the authentication core to check its
//! contents: values the storage layer carries but does not define. The core
//! implements it; the snapshot's export, import and verification use it.

use sid_core::models::{OrgId, ProfileId};

/// What the installation DEK is sealed under, as its sealed record names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallationDekWrapping {
    /// The installation's field keys, whose version parameters the store
    /// and its snapshot carry.
    FieldKeys,
    /// A separate key-encryption key whose versions are held outside the
    /// store and its snapshot.
    ClusterKek,
}

pub trait SnapshotRules: Send + Sync {
    /// The password-history owner domain of `owner` in `installation`, under
    /// which the history evaluator keeps that owner's keys.
    fn history_owner_domain(&self, installation: OrgId, owner: ProfileId) -> [u8; 32];

    /// What the sealed installation DEK `sealed` is sealed under and the key
    /// version recorded with it, read from its public metadata without
    /// opening it; or why it is not a sealed installation DEK.
    fn installation_dek_wrapping(
        &self,
        sealed: &[u8],
    ) -> Result<(InstallationDekWrapping, u32), String>;

    /// Whether `sealed` has the form of an OPAQUE server setup sealed under
    /// the installation DEK, without opening it; or why it has not.
    fn check_opaque_setup(&self, sealed: &[u8]) -> Result<(), String>;

    /// The RFC 7638 thumbprint of a device's bound public key `public_jwk`,
    /// in the form its binding stores it; or why it is no such key.
    fn device_key_thumbprint(&self, public_jwk: &str) -> Result<String, String>;
}
