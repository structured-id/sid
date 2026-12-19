// SPDX-License-Identifier: AGPL-3.0-only
//! Profile metadata domain model.
//!
//! CE: free-form key-value pairs. No schema validation.
//! Keys are arbitrary strings, values are JSON.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use super::ProfileId;

/// A single metadata entry on a profile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProfileMetadata {
    pub profile_id: ProfileId,
    pub key: String,
    pub value: serde_json::Value,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl ProfileMetadata {
    /// Create a new metadata entry.
    pub fn new(profile_id: ProfileId, key: impl Into<String>, value: serde_json::Value) -> Self {
        let now = Timestamp::now();
        Self {
            profile_id,
            key: key.into(),
            value,
            created_at: now,
            updated_at: now,
        }
    }
}

#[cfg(test)]
mod tests;
