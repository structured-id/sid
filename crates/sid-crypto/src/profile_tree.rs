// SPDX-License-Identifier: Apache-2.0
//! The commitments of a Profile's hash tree: the leaf that commits to one
//! field, the tree's nodes and the proof that a leaf belongs to a root. The
//! producer that builds a Profile's tree and every verifier of a disclosed
//! field use these, so both sides hash the same bytes.
//!
//! A leaf commits to one field: `SHA-256(ASCII("StructuredID-ProfileField-v1")
//! || 0x00 || LP(schema_version) || LP(name) || LP(salt) || LP(value))`,
//! `LP(x)` being the four-byte big-endian length of `x`, then `x`. Nodes are
//! RFC 6962 §2.1: a leaf node hashes as `SHA-256(0x00 || leaf)`, an inner node
//! as `SHA-256(0x01 || left || right)`, so a leaf is never taken for an inner
//! node. The tree is perfect with at least [`MIN_LEAVES`] leaves; along a
//! proof the low bit of the remaining index says which side the current node
//! is on (zero: left).

use sha2::{Digest, Sha256};

/// The label of a field's commitment.
const FIELD_LABEL: &[u8] = b"StructuredID-ProfileField-v1";

/// The fewest leaves a Profile tree has.
pub const MIN_LEAVES: usize = 16;

/// The depth of the shallowest tree: [`MIN_LEAVES`] leaves.
pub const MIN_DEPTH: usize = MIN_LEAVES.ilog2() as usize;

/// The deepest tree a proof is accepted for. A structure counts its leaves
/// in a U32, so a tree of 2^32 leaves cannot be encoded: every depth is
/// below 32.
pub const MAX_DEPTH: usize = 31;

/// The length of a field's salt.
pub const SALT_LEN: usize = 32;

/// The longest field name and schema version, in bytes.
pub const MAX_NAME: usize = 64;

/// The schema versions whose fields are defined here.
pub const SCHEMA_V1: &str = "v1";

/// The fields schema [`SCHEMA_V1`] defines, each a UTF-8 text value: the
/// name components (never a formatted name, which is computed from them)
/// and the contact fields.
pub const V1_FIELDS: [&str; 5] = [
    "given_name",
    "middle_name",
    "family_name",
    "phone_number",
    "email",
];

/// Whether `name` is a field `schema_version` defines.
pub fn is_field(schema_version: &str, name: &str) -> bool {
    schema_version == SCHEMA_V1 && V1_FIELDS.contains(&name)
}

fn put_lp(input: &mut Sha256, x: &[u8]) {
    // A component longer than 4 GiB cannot be committed to; callers bound
    // every component far below that before hashing it.
    let len = u32::try_from(x.len()).expect("a field component fits in u32 bytes");
    input.update(len.to_be_bytes());
    input.update(x);
}

/// The leaf committing to the field `name` of `schema_version` holding
/// `value` under `salt`.
pub fn field_leaf(
    schema_version: &str,
    name: &str,
    salt: &[u8; SALT_LEN],
    value: &[u8],
) -> [u8; 32] {
    let mut input = Sha256::new();
    input.update(FIELD_LABEL);
    input.update([0x00]);
    put_lp(&mut input, schema_version.as_bytes());
    put_lp(&mut input, name.as_bytes());
    put_lp(&mut input, salt);
    put_lp(&mut input, value);
    input.finalize().into()
}

/// The node of the leaf `leaf`.
pub fn leaf_node(leaf: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update([0x00])
        .chain_update(leaf)
        .finalize()
        .into()
}

/// The inner node over `left` and `right`.
pub fn inner_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update([0x01])
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

/// Whether `leaf` is the leaf at `index` of the tree with root `root`, by
/// the sibling hashes `siblings` from the leaf up. The proof's length is the
/// tree's depth: between [`MIN_DEPTH`] and [`MAX_DEPTH`], with `index` inside
/// the tree it states.
pub fn included(root: &[u8; 32], leaf: &[u8; 32], index: u64, siblings: &[[u8; 32]]) -> bool {
    let depth = siblings.len();
    if !(MIN_DEPTH..=MAX_DEPTH).contains(&depth) || index >> depth != 0 {
        return false;
    }
    let mut node = leaf_node(leaf);
    let mut index = index;
    for sibling in siblings {
        node = if index & 1 == 0 {
            inner_node(&node, sibling)
        } else {
            inner_node(sibling, &node)
        };
        index >>= 1;
    }
    node == *root
}

#[cfg(test)]
mod tests;
