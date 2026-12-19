// SPDX-License-Identifier: AGPL-3.0-only
//! SCIM PATCH operations (RFC 7644 §3.5.2).
//!
//! Applies add/remove/replace operations to SID profiles and groups.

use sid_core::models::{PrincipalType, Profile};
use sid_proto::sid::v1 as proto;

/// Error applying a SCIM PATCH operation.
#[derive(Debug, thiserror::Error)]
pub enum PatchError {
    #[error("unsupported operation: {0}")]
    UnsupportedOp(String),
    #[error("invalid path: {0}")]
    InvalidPath(String),
    #[error("invalid value for {path}: {reason}")]
    InvalidValue { path: String, reason: String },
    #[error("immutable attribute: {0}")]
    ImmutableAttribute(String),
}

/// Result of applying PATCH operations to a user profile.
///
/// Contains the changes that need to be persisted.
#[derive(Default)]
pub struct UserPatchResult {
    /// Whether the Profile struct was modified.
    pub profile_changed: bool,
    /// The `active` the request asks the user to show, when it names it;
    /// the last operation stands. What that changes depends on what the
    /// resource stands for, which the caller of this module decides.
    pub active: Option<bool>,
    /// The `userName` the request gives the user, when it names it; the
    /// last operation stands.
    pub user_name: Option<String>,
    /// Identifiers to add.
    pub add_identifiers: Vec<PatchIdentifier>,
    /// Identifiers to remove (by value).
    pub remove_identifier_values: Vec<(PrincipalType, String)>,
    /// Metadata to set/update.
    pub set_metadata: Vec<(String, serde_json::Value)>,
    /// Metadata keys to remove.
    pub remove_metadata: Vec<String>,
    /// The identifier the asking provisioning source gives the user, when
    /// the request sets it: `Some(None)` drops it (RFC 7643 3.1, the
    /// client's own `externalId`, never an attribute of the account).
    pub external_id: Option<Option<String>>,
}

impl UserPatchResult {
    /// The request leaves metadata `key` with `value`: operations apply in
    /// order (RFC 7644 §3.5.2), so this one stands over any before it.
    fn set(&mut self, key: &str, value: &str) {
        self.unset_pending(key);
        self.set_metadata
            .push((key.into(), serde_json::Value::String(value.into())));
    }

    /// The request leaves metadata `key` absent, likewise.
    fn remove(&mut self, key: &str) {
        self.unset_pending(key);
        self.remove_metadata.push(key.into());
    }

    fn unset_pending(&mut self, key: &str) {
        self.set_metadata.retain(|(held, _)| held != key);
        self.remove_metadata.retain(|held| held != key);
    }
}

/// An identifier to add via PATCH.
pub struct PatchIdentifier {
    pub id_type: PrincipalType,
    pub value: String,
    pub is_primary: bool,
}

/// Apply SCIM PATCH operations to a user profile.
///
/// Returns a description of changes to persist. Does NOT mutate storage directly.
pub fn apply_user_patch(
    profile: &mut Profile,
    ops: &[proto::ScimPatchOp],
) -> Result<UserPatchResult, PatchError> {
    let mut result = UserPatchResult::default();

    for op in ops {
        let op_type = op.op.to_lowercase();
        match op_type.as_str() {
            "replace" => apply_replace(profile, &op.path, &op.value, &mut result)?,
            "add" => apply_add(&op.path, &op.value, &mut result)?,
            "remove" => apply_remove(&op.path, &mut result)?,
            _ => return Err(PatchError::UnsupportedOp(op.op.clone())),
        }
    }

    Ok(result)
}

fn apply_replace(
    profile: &mut Profile,
    path: &str,
    value: &str,
    result: &mut UserPatchResult,
) -> Result<(), PatchError> {
    match path {
        "displayName" => {
            // SCIM displayName → given_name (unstructured fallback).
            // Clears family_name/middle_name since displayName is unstructured.
            // Full SCIM name.* mapping is via name.givenName/name.familyName paths.
            profile.given_name = if value.is_empty() {
                None
            } else {
                Some(value.to_string())
            };
            profile.family_name = None;
            profile.middle_name = None;
            result.profile_changed = true;
        }
        "active" => {
            let active = value
                .parse::<bool>()
                .map_err(|_| PatchError::InvalidValue {
                    path: path.into(),
                    reason: "expected boolean".into(),
                })?;
            result.active = Some(active);
        }
        "title" => result.set("title", value),
        "department" => result.set("department", value),
        "name.givenName" => {
            profile.given_name = if value.is_empty() {
                None
            } else {
                Some(value.to_string())
            };
            result.profile_changed = true;
        }
        "name.familyName" => {
            profile.family_name = if value.is_empty() {
                None
            } else {
                Some(value.to_string())
            };
            result.profile_changed = true;
        }
        "name.middleName" => {
            profile.middle_name = if value.is_empty() {
                None
            } else {
                Some(value.to_string())
            };
            result.profile_changed = true;
        }
        "externalId" => {
            result.external_id = Some((!value.is_empty()).then(|| value.to_string()));
        }
        // SCIM Enterprise Extension (RFC 7643 §4.3). The employee number is
        // the account's, one value whichever source writes it.
        "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber"
        | "employeeNumber" => result.set("employee_id", value),
        "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:costCenter" | "costCenter" => {
            result.set("cost_center", value)
        }
        "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:organization"
        | "organization" => result.set("organization", value),
        "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:division" | "division" => {
            result.set("division", value)
        }
        // The organization's login: whether the caller may rename it is the
        // caller of this module's to decide.
        "userName" => result.user_name = Some(value.to_string()),
        "id" => {
            return Err(PatchError::ImmutableAttribute(path.into()));
        }
        _ => {
            return Err(PatchError::InvalidPath(path.into()));
        }
    }
    Ok(())
}

fn apply_add(path: &str, value: &str, result: &mut UserPatchResult) -> Result<(), PatchError> {
    match path {
        "emails" => {
            // Parse value as JSON email object
            let email: serde_json::Value =
                serde_json::from_str(value).map_err(|_| PatchError::InvalidValue {
                    path: path.into(),
                    reason: "expected JSON email object".into(),
                })?;
            if let Some(val) = email.get("value").and_then(|v| v.as_str()) {
                let primary = email
                    .get("primary")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                result.add_identifiers.push(PatchIdentifier {
                    id_type: PrincipalType::Email,
                    value: val.to_string(),
                    is_primary: primary,
                });
            }
        }
        "phoneNumbers" => {
            let phone: serde_json::Value =
                serde_json::from_str(value).map_err(|_| PatchError::InvalidValue {
                    path: path.into(),
                    reason: "expected JSON phone object".into(),
                })?;
            if let Some(val) = phone.get("value").and_then(|v| v.as_str()) {
                let primary = phone
                    .get("primary")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                result.add_identifiers.push(PatchIdentifier {
                    id_type: PrincipalType::Phone,
                    value: val.to_string(),
                    is_primary: primary,
                });
            }
        }
        _ => {
            return Err(PatchError::InvalidPath(path.into()));
        }
    }
    Ok(())
}

fn apply_remove(path: &str, result: &mut UserPatchResult) -> Result<(), PatchError> {
    match path {
        "title" => result.remove("title"),
        "department" => result.remove("department"),
        "id" | "userName" => {
            return Err(PatchError::ImmutableAttribute(path.into()));
        }
        _ if path.starts_with("emails[") => {
            // Parse emails[value eq "x@y.com"] pattern
            if let Some(value) = extract_filter_value(path) {
                result
                    .remove_identifier_values
                    .push((PrincipalType::Email, value));
            } else {
                return Err(PatchError::InvalidPath(path.into()));
            }
        }
        _ if path.starts_with("phoneNumbers[") => {
            if let Some(value) = extract_filter_value(path) {
                result
                    .remove_identifier_values
                    .push((PrincipalType::Phone, value));
            } else {
                return Err(PatchError::InvalidPath(path.into()));
            }
        }
        _ => {
            return Err(PatchError::InvalidPath(path.into()));
        }
    }
    Ok(())
}

/// Extract value from filter path like `emails[value eq "alice@acme.com"]`.
fn extract_filter_value(path: &str) -> Option<String> {
    let start = path.find('"')? + 1;
    let end = path.rfind('"')?;
    if start < end {
        Some(path[start..end].to_string())
    } else {
        None
    }
}

/// Result of applying PATCH operations to a group.
pub struct GroupPatchResult {
    /// Display name changed.
    pub display_name: Option<String>,
    /// Whether the request set the caller's whole member list (a
    /// replacement of `members`, or their removal with no value): the
    /// caller's assignments not in [`Self::add_members`] are withdrawn.
    pub replaces_members: bool,
    /// The members the request leaves assigned, by the identifiers it
    /// named them with, in request order.
    pub add_members: Vec<String>,
    /// The members the request leaves withdrawn, likewise.
    pub remove_members: Vec<String>,
}

/// Apply SCIM PATCH operations to a group.
pub fn apply_group_patch(ops: &[proto::ScimPatchOp]) -> Result<GroupPatchResult, PatchError> {
    let mut result = GroupPatchResult {
        display_name: None,
        replaces_members: false,
        add_members: vec![],
        remove_members: vec![],
    };

    // Operations apply in request order, each on the result of the one
    // before (RFC 7644 §3.5.2): what is kept is where each member ends.
    for op in ops {
        let op_type = op.op.to_lowercase();
        match (op_type.as_str(), op.path.as_str()) {
            ("replace", "displayName") => {
                result.display_name = Some(op.value.clone());
            }
            ("add", "members") => {
                for id in member_values(&op.value)? {
                    result.assign(id);
                }
            }
            ("replace", "members") => {
                let members = member_values(&op.value)?;
                result.clear_members();
                for id in members {
                    result.assign(id);
                }
            }
            // No value: the caller's whole list. A value that is present
            // and malformed is refused by `member_values`, never read as
            // this.
            ("remove", "members") if op.value.is_empty() => result.clear_members(),
            // A value array names the members to remove, an empty one
            // nobody.
            ("remove", "members") => {
                for id in member_values(&op.value)? {
                    result.withdraw(id);
                }
            }
            ("remove", path) if path.starts_with("members[") => {
                let id = extract_filter_value(path)
                    .ok_or_else(|| PatchError::InvalidPath(op.path.clone()))?;
                result.withdraw(id);
            }
            _ => {
                return Err(PatchError::InvalidPath(op.path.clone()));
            }
        }
    }

    Ok(result)
}

impl GroupPatchResult {
    fn assign(&mut self, id: String) {
        self.remove_members.retain(|held| *held != id);
        if !self.add_members.contains(&id) {
            self.add_members.push(id);
        }
    }

    fn withdraw(&mut self, id: String) {
        self.add_members.retain(|held| *held != id);
        if !self.remove_members.contains(&id) {
            self.remove_members.push(id);
        }
    }

    fn clear_members(&mut self) {
        self.replaces_members = true;
        self.add_members.clear();
        self.remove_members.clear();
    }
}

/// The member identifiers a `members` value names: an array of member
/// objects, or one object, each with a string `value` (other keys, a `$ref`
/// of null among them, are not read). Anything else is a refused value.
fn member_values(value: &str) -> Result<Vec<String>, PatchError> {
    let invalid = |reason: &str| PatchError::InvalidValue {
        path: "members".into(),
        reason: reason.into(),
    };
    let parsed: serde_json::Value =
        serde_json::from_str(value).map_err(|_| invalid("expected JSON member objects"))?;
    let members = match parsed {
        serde_json::Value::Array(members) => members,
        member @ serde_json::Value::Object(_) => vec![member],
        _ => return Err(invalid("expected JSON member objects")),
    };
    members
        .iter()
        .map(|member| {
            member
                .get("value")
                .and_then(serde_json::Value::as_str)
                .filter(|id| !id.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| invalid("a member has no value"))
        })
        .collect()
}

#[cfg(test)]
mod tests;
