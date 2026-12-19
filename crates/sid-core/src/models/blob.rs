// SPDX-License-Identifier: AGPL-3.0-only
//! Encrypted profile blob types for blind vault storage.
//!
//! Blobs are opaque ciphertext (typically <1MB) encrypted by their owner (the
//! user or the organization).
//! The storage layer never decrypts them — only stores and retrieves.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

/// An encrypted profile blob with optimistic concurrency control.
///
/// The owner re-encrypts the blob on every field change.
/// Version is used for optimistic locking on `put_blob`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedBlob {
    /// AES-256-GCM encrypted profile data.
    pub ciphertext: Vec<u8>,

    /// GCM nonce (96-bit / 12 bytes).
    pub nonce: [u8; 12],

    /// Optimistic concurrency version — monotonically increasing.
    /// `put_blob` fails if `expected_version` doesn't match current.
    pub version: u64,

    /// Last update timestamp.
    pub updated_at: Timestamp,
}

/// Metadata about a stored blob (without downloading full ciphertext).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobMeta {
    /// Optimistic concurrency version.
    pub version: u64,

    /// Size of the encrypted blob in bytes.
    pub size_bytes: u64,

    /// Last update timestamp.
    pub updated_at: Timestamp,

    /// Where this blob is currently stored.
    pub storage_status: BlobStorageStatus,
}

/// Where an encrypted profile blob lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlobStorageStatus {
    /// Stored in this instance's DB.
    Local,

    /// Stored in SaaS blind vault.
    SaasVault,

    /// Detached — stored elsewhere by its owner (future).
    External,

    /// Crypto-shredded (account closure).
    Deleted,
}

/// Errors from blob operations.
#[derive(Debug, thiserror::Error)]
pub enum BlobError {
    /// Optimistic locking conflict: expected version doesn't match current.
    #[error("version conflict: expected {expected}, found {actual}")]
    VersionConflict { expected: u64, actual: u64 },

    /// Blob not found for the given profile.
    #[error("blob not found")]
    NotFound,

    /// Storage backend error.
    #[error("blob storage error: {0}")]
    Storage(String),
}

#[cfg(test)]
mod tests;
