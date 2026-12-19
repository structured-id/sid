// SPDX-License-Identifier: AGPL-3.0-only
//! Project domain model.
//!
//! Project = container for related applications (OAuth2 clients)
//! that share authorization scope (roles, policies, grants).

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use super::ProfileId;

/// Validated identifier of a project: a UUIDv7, or the nil UUID of the system
/// project ([`ProjectId::SYSTEM`]); construction and decoding go through `sid_ids`.
pub use sid_ids::ProjectId;

/// Edit of a user project: each field given replaces the stored one, the
/// others stay as stored.
#[derive(Debug, Clone)]
pub struct ProjectChange {
    pub name: Option<String>,
    pub description: Option<String>,
    pub updated_at: Timestamp,
}

/// Project represents a container for OAuth2/OIDC applications.
///
/// Every OAuth2Client belongs to exactly one Project.
/// The system project "SID" is created automatically and cannot be deleted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Project {
    pub id: ProjectId,
    pub name: String,
    pub description: String,
    /// Profile that created the project. None for the system project.
    pub owner_id: Option<ProfileId>,
    /// System projects cannot be deleted.
    pub is_system: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl Project {
    /// Create the default system project ("SID").
    pub fn system() -> Self {
        let now = Timestamp::now();
        Self {
            id: ProjectId::SYSTEM,
            name: "SID".to_string(),
            description: "Default system project".to_string(),
            owner_id: None,
            is_system: true,
            created_at: now,
            updated_at: now,
        }
    }

    /// Create a new user project.
    pub fn new(name: impl Into<String>, owner_id: Option<ProfileId>) -> Self {
        let now = Timestamp::now();
        Self {
            id: ProjectId::generate(),
            name: name.into(),
            description: String::new(),
            owner_id,
            is_system: false,
            created_at: now,
            updated_at: now,
        }
    }
}

#[cfg(test)]
mod tests;
