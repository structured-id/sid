// SPDX-License-Identifier: AGPL-3.0-only
//! SCIM 2.0 (RFC 7643/7644) user resource parser.
//!
//! Parses SCIM User Resource JSON exports (ListResponse or direct JSON array).
//! SCIM does not export password hashes — all users require password-first login
//! (lazy migration via OPAQUE enrollment).

use super::{ImportedUser, MigrationAdapter, MigrationImportError};
use serde::Deserialize;
use std::collections::HashMap;

/// SCIM 2.0 JSON export adapter.
pub struct ScimAdapter;

impl MigrationAdapter for ScimAdapter {
    fn provider_name(&self) -> &'static str {
        "scim"
    }

    fn parse(&self, data: &[u8]) -> Result<Vec<ImportedUser>, MigrationImportError> {
        // Try SCIM ListResponse first (standard paginated response).
        if let Ok(list_response) = serde_json::from_slice::<ScimListResponse>(data)
            && list_response
                .schemas
                .iter()
                .any(|s| s.contains("ListResponse"))
        {
            let users = list_response
                .resources
                .iter()
                .map(convert_scim_user)
                .collect();
            return Ok(users);
        }

        // Fallback: plain JSON array of SCIM User resources.
        let scim_users: Vec<ScimUser> = serde_json::from_slice(data)?;
        let users = scim_users.iter().map(convert_scim_user).collect();
        Ok(users)
    }
}

fn convert_scim_user(scim: &ScimUser) -> ImportedUser {
    let (email, email_verified) = extract_primary_email(scim);
    let phone = extract_primary_phone(scim);
    let display_name = scim
        .display_name
        .clone()
        .or_else(|| scim.name.as_ref().and_then(|n| n.formatted.clone()));
    let (first_name, last_name) = scim
        .name
        .as_ref()
        .map(|n| (n.given_name.clone(), n.family_name.clone()))
        .unwrap_or((None, None));

    let groups = scim
        .groups
        .as_ref()
        .map(|gs| gs.iter().filter_map(|g| g.display.clone()).collect())
        .unwrap_or_default();

    let mut attributes = HashMap::new();
    if let Some(ref ext) = scim.enterprise_extension {
        if let Some(ref dept) = ext.department {
            attributes.insert("department".to_string(), dept.clone());
        }
        if let Some(ref org) = ext.organization {
            attributes.insert("organization".to_string(), org.clone());
        }
        if let Some(ref mgr) = ext.manager {
            if let Some(ref v) = mgr.value {
                attributes.insert("manager_id".to_string(), v.clone());
            }
            if let Some(ref dn) = mgr.display_name {
                attributes.insert("manager_name".to_string(), dn.clone());
            }
        }
    }

    ImportedUser {
        username: scim.user_name.clone(),
        email,
        email_verified,
        display_name,
        first_name,
        last_name,
        phone,
        enabled: scim.active.unwrap_or(true),
        password_hash: None,  // SCIM does not export password hashes
        hash_algorithm: None, // All users require password-first login
        totp_seed: None,      // SCIM does not export TOTP seeds
        roles: Vec::new(),    // SCIM roles are provider-specific extensions
        groups,
        external_id: scim
            .external_id
            .clone()
            .unwrap_or_else(|| scim.id.clone().unwrap_or_default()),
        attributes,
    }
}

fn extract_primary_email(scim: &ScimUser) -> (String, bool) {
    if let Some(ref emails) = scim.emails {
        // Prefer primary email.
        if let Some(primary) = emails.iter().find(|e| e.primary.unwrap_or(false)) {
            return (
                primary.value.clone().unwrap_or_default(),
                primary.verified.unwrap_or(false),
            );
        }
        // Fallback to first email.
        if let Some(first) = emails.first() {
            return (
                first.value.clone().unwrap_or_default(),
                first.verified.unwrap_or(false),
            );
        }
    }
    (String::new(), false)
}

fn extract_primary_phone(scim: &ScimUser) -> Option<String> {
    scim.phone_numbers.as_ref().and_then(|phones| {
        phones
            .iter()
            .find(|p| p.primary.unwrap_or(false))
            .or(phones.first())
            .and_then(|p| p.value.clone())
    })
}

// ── SCIM 2.0 JSON schema (RFC 7643) ─────────────────────────────

/// SCIM ListResponse (paginated result set).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScimListResponse {
    schemas: Vec<String>,
    #[serde(alias = "Resources")]
    resources: Vec<ScimUser>,
}

/// SCIM User Resource (core schema).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScimUser {
    id: Option<String>,
    external_id: Option<String>,
    user_name: String,
    display_name: Option<String>,
    name: Option<ScimName>,
    emails: Option<Vec<ScimMultiValue>>,
    phone_numbers: Option<Vec<ScimMultiValue>>,
    groups: Option<Vec<ScimGroupRef>>,
    active: Option<bool>,
    /// Enterprise User extension (RFC 7643 §4.3).
    #[serde(
        alias = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User",
        default
    )]
    enterprise_extension: Option<ScimEnterpriseExtension>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScimName {
    formatted: Option<String>,
    family_name: Option<String>,
    given_name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScimMultiValue {
    value: Option<String>,
    primary: Option<bool>,
    /// Non-standard but used by some providers for email verification.
    #[serde(default)]
    verified: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScimGroupRef {
    display: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScimEnterpriseExtension {
    department: Option<String>,
    organization: Option<String>,
    manager: Option<ScimManager>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScimManager {
    value: Option<String>,
    #[serde(alias = "displayName")]
    display_name: Option<String>,
}

#[cfg(test)]
mod tests;
