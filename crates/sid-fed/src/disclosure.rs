// SPDX-License-Identifier: AGPL-3.0-only
//! The Profile fields a Binding presentation discloses, and their proof:
//! each one is opened (its schema, name, salt and value) and its leaf is
//! shown, with its sibling hashes, to belong to the Profile root the
//! presentation's passport certifies.
//!
//! The commitment and the tree are the Profile tree's
//! ([`sid_crypto::profile_tree`]), the same code its producer builds with.
//!
//! Inclusion proves the field is part of the certified snapshot, as the
//! holder's Profile states it. It is not an external verification of the
//! field; that needs source evidence, which a bare inclusion does not carry.

use serde_json::{Map, Value};
use sid_crypto::profile_tree::{MAX_DEPTH, MAX_NAME, field_leaf, included, is_field};

use crate::presentation::{MAX_EXACT_INTEGER, exactly};

/// Why a disclosed field was not accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DisclosureError {
    /// The disclosure is not in its exact form.
    #[error("the disclosure of {0} is malformed")]
    Malformed(String),
    /// The field is of a schema this verifier does not read.
    #[error("the field {0} is of a schema this verifier does not read")]
    Schema(String),
    /// The opening does not give the leaf the disclosure states.
    #[error("the opening of {0} does not give its stated leaf")]
    Commitment(String),
    /// The leaf is not at its index under the certified root.
    #[error("the field {0} is not in the certified Profile")]
    Inclusion(String),
}

/// A field accepted from a presentation: its value as the holder's
/// certified Profile commits to it. It is self-declared by that Profile, not
/// verified by an outside source.
#[derive(Clone, PartialEq, Eq)]
pub struct DisclosedField {
    /// The schema the field belongs to.
    pub schema_version: String,
    /// The schema's name of the field.
    pub name: String,
    /// The value, in the schema's representation.
    pub value: String,
}

// The value is the holder's: a debug print names the field only.
impl std::fmt::Debug for DisclosedField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DisclosedField")
            .field("schema_version", &self.schema_version)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// Whether `text` has the form of a field name or schema version.
fn is_name(text: &str) -> bool {
    (1..=MAX_NAME).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_graphic())
}

/// The 32 bytes `text` spells as `0x` and 64 lowercase hex digits.
pub(crate) fn hash(text: &Value) -> Option<[u8; 32]> {
    let digits = text.as_str()?.strip_prefix("0x")?;
    if digits.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    <[u8; 32]>::try_from(hex::decode(digits).ok()?).ok()
}

/// Read and check every field of `disclosed` (a statement's
/// `disclosed_fields`) against the Profile root `root` its passport
/// certifies: each one in its exact form, of a schema this verifier reads,
/// opening to the leaf it states, and that leaf at its index under `root`.
/// Any field that fails refuses them all, so a presentation is accepted
/// with exactly the fields it was signed with, or not at all.
pub fn verify_disclosed(
    disclosed: &Map<String, Value>,
    root: &[u8; 32],
) -> Result<Vec<DisclosedField>, DisclosureError> {
    disclosed
        .iter()
        .map(|(name, disclosure)| verify_field(name, disclosure, root))
        .collect()
}

fn verify_field(
    name: &str,
    disclosure: &Value,
    root: &[u8; 32],
) -> Result<DisclosedField, DisclosureError> {
    let malformed = || DisclosureError::Malformed(name.to_owned());
    if !is_name(name) {
        return Err(malformed());
    }
    let disclosure = exactly(
        disclosure,
        &[
            "schema_version",
            "value",
            "salt",
            "leaf_index",
            "hash",
            "merkle_proof",
        ],
    )
    .ok_or_else(malformed)?;
    let schema_version = disclosure["schema_version"]
        .as_str()
        .filter(|version| is_name(version))
        .ok_or_else(malformed)?;
    // Only a field the schema defines: never a computed claim such as the
    // formatted `name`, nor a name the schema does not know.
    if !is_field(schema_version, name) {
        return Err(DisclosureError::Schema(name.to_owned()));
    }
    // Base schema fields are text; their canonical bytes are the UTF-8.
    let value = disclosure["value"].as_str().ok_or_else(malformed)?;
    let salt = hash(&disclosure["salt"]).ok_or_else(malformed)?;
    let stated = hash(&disclosure["hash"]).ok_or_else(malformed)?;
    let index = disclosure["leaf_index"]
        .as_u64()
        .filter(|index| i64::try_from(*index).is_ok_and(|i| i <= MAX_EXACT_INTEGER))
        .ok_or_else(malformed)?;
    let siblings = disclosure["merkle_proof"]
        .as_array()
        .filter(|siblings| siblings.len() <= MAX_DEPTH)
        .ok_or_else(malformed)?
        .iter()
        .map(hash)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(malformed)?;

    let leaf = field_leaf(schema_version, name, &salt, value.as_bytes());
    if leaf != stated {
        return Err(DisclosureError::Commitment(name.to_owned()));
    }
    if !included(root, &leaf, index, &siblings) {
        return Err(DisclosureError::Inclusion(name.to_owned()));
    }
    Ok(DisclosedField {
        schema_version: schema_version.to_owned(),
        name: name.to_owned(),
        value: value.to_owned(),
    })
}

#[cfg(test)]
mod tests;
