// SPDX-License-Identifier: AGPL-3.0-only
//! Blob store abstraction for encrypted profile blobs (blind vault).
//!
//! Blobs are opaque ciphertext — the storage layer never decrypts them.
//! The blob's owner (the user or the organization) holds the encryption key;
//! storage just stores and retrieves.
//!
//! Implementations:
//! - PostgreSQL: `profile_blobs` table with BYTEA column (TOAST auto-externalizes >2KB)
//! - MongoDB: `profile_blobs` collection with Binary field (sharded by profile_id)
//!
//! Optimistic concurrency: `put_blob` requires `expected_version` to match
//! current version, preventing lost updates from concurrent writes.
//!
//! Reference: Prudnikov, D. (2026). "Content-Addressed Blind Attestation System
//! for Encrypted Structured Data with Storage-Independent Signature Validity."
//! doi:[10.5281/zenodo.19387694](https://doi.org/10.5281/zenodo.19387694)

use async_trait::async_trait;
use sid_core::models::{BlobError, BlobMeta, EncryptedBlob, ProfileId};

/// Storage backend for encrypted profile blobs.
///
/// All operations are keyed by `ProfileId`. Each profile has at most one blob.
/// Blob updates use optimistic locking via version numbers.
#[async_trait]
pub trait BlobStore: Send + Sync {
    /// Download encrypted blob for sync to device.
    ///
    /// Returns `None` if no blob exists for this profile.
    async fn get_blob(&self, profile_id: &ProfileId) -> Result<Option<EncryptedBlob>, BlobError>;

    /// Upload encrypted blob (the owner re-encrypts on field change).
    ///
    /// Returns new version number. Fails with `BlobError::VersionConflict`
    /// if `expected_version` doesn't match current (optimistic lock).
    ///
    /// For initial upload, use `expected_version = 0`.
    async fn put_blob(
        &self,
        profile_id: &ProfileId,
        blob: EncryptedBlob,
        expected_version: u64,
    ) -> Result<u64, BlobError>;

    /// Remove blob (detach operation or account closure).
    ///
    /// After deletion, `get_blob` returns `None` and `blob_metadata`
    /// returns status `Deleted` until fully purged.
    async fn delete_blob(&self, profile_id: &ProfileId) -> Result<(), BlobError>;

    /// Blob metadata without downloading full ciphertext.
    ///
    /// Returns `None` if no blob exists for this profile.
    async fn blob_metadata(&self, profile_id: &ProfileId) -> Result<Option<BlobMeta>, BlobError>;
}

#[cfg(test)]
mod tests;
