use alloc::vec;
use alloc::vec::Vec;

use super::*;

fn hex32(text: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (at, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * at..2 * at + 2], 16).unwrap();
    }
    out
}

/// The root over `leaves`, a power of two of them, folded level by level.
fn root_of(leaves: &[[u8; 32]]) -> [u8; 32] {
    let mut level: Vec<[u8; 32]> = leaves.iter().map(leaf_node).collect();
    while level.len() > 1 {
        level = level.chunks(2).map(|p| inner_node(&p[0], &p[1])).collect();
    }
    level[0]
}

/// The independent populated vector's leaves: its two fields, then leaf i
/// is the byte 0x11 * i repeated.
fn vector_leaves() -> Vec<[u8; 32]> {
    let mut leaves: Vec<[u8; 32]> = (0..16u8).map(|i| [i.wrapping_mul(0x11); 32]).collect();
    leaves[0] = field_leaf("v1", "given_name", &[0xa0; 32], b"Dmitry");
    leaves[1] = field_leaf("v1", "phone_number", &[0xb1; 32], b"+380501234567");
    leaves
}

// Each field's leaf and the tree's root match the vector an independent
// script computed from the written layout. Bug prevented: the producer and
// a verifier hashing a field or a node differently, so no disclosed field
// is ever accepted.
#[test]
fn the_independent_vector_holds() {
    let leaves = vector_leaves();
    assert_eq!(
        leaves[0],
        hex32("4d5801528f5765b349574befa9b637783d6418e37df3e124e6260fbc2470b7c9")
    );
    assert_eq!(
        leaves[1],
        hex32("2f5dc03335f0dc17aa15fff4803b0f5551299f14b3954b5371ef68abb9011db0")
    );
    assert_eq!(
        root_of(&leaves),
        hex32("bdf9199c5034afe269cb5f88891ebce24f409a623f572c8fa47fa2c5bad9de7e")
    );
}

/// The path from leaf `index` of the tree over `leaves` to its root.
fn path(leaves: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
    let mut level: Vec<[u8; 32]> = leaves.iter().map(leaf_node).collect();
    let mut index = index;
    let mut siblings = Vec::new();
    while level.len() > 1 {
        siblings.push(level[index ^ 1]);
        level = level.chunks(2).map(|p| inner_node(&p[0], &p[1])).collect();
        index >>= 1;
    }
    siblings
}

// A leaf is included at its own index only, under its own root, by its own
// path. Bug prevented: a field accepted at another index (another field's
// place), under another root or by a path of another leaf.
#[test]
fn a_leaf_is_included_only_where_it_stands() {
    let leaves = vector_leaves();
    let root = root_of(&leaves);
    let proof = path(&leaves, 1);
    assert!(included(&root, &leaves[1], 1, &proof));
    assert!(!included(&root, &leaves[1], 0, &proof));
    assert!(!included(&root, &leaves[0], 1, &proof));
    assert!(!included(&[0; 32], &leaves[1], 1, &proof));
    assert!(!included(&root, &leaves[1], 1, &path(&leaves, 2)));
    // An index beyond the tree its proof states.
    assert!(!included(&root, &leaves[1], 1 + 16, &proof));
}

// Depths outside the representable trees are refused before any hashing:
// shallower than the smallest tree, or 32 and more, which no structure can
// count. The deepest representable one is accepted. Bug prevented: the
// producer and the verifier disagreeing on the largest tree, or a proof
// asking for unbounded work.
#[test]
fn only_representable_depths_are_accepted() {
    let leaf = [7u8; 32];
    let fold = |depth: usize| {
        let siblings = vec![[9u8; 32]; depth];
        let root = siblings
            .iter()
            .fold(leaf_node(&leaf), |node, sibling| inner_node(&node, sibling));
        (root, siblings)
    };
    let (root, siblings) = fold(MAX_DEPTH);
    assert!(included(&root, &leaf, 0, &siblings));
    let (root, siblings) = fold(MAX_DEPTH + 1);
    assert!(!included(&root, &leaf, 0, &siblings));
    let (root, siblings) = fold(MIN_DEPTH - 1);
    assert!(!included(&root, &leaf, 0, &siblings));
}

// Only a field the schema defines is a field: the formatted `name`, which
// is computed from its components, and fields of an unknown schema are not.
// Bug prevented: a verifier accepting any printable name as a Profile field.
#[test]
fn only_schema_fields_are_fields() {
    for field in V1_FIELDS {
        assert!(is_field("v1", field));
    }
    assert!(!is_field("v1", "name"));
    assert!(!is_field("v2", "given_name"));
    assert!(!is_field("v1", "Given_name"));
}
