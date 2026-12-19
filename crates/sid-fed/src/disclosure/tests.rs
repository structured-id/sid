// SPDX-License-Identifier: AGPL-3.0-only
use serde_json::json;

use super::*;
use crate::test_support::{Tree, disclosed};

fn hex32(text: &str) -> [u8; 32] {
    <[u8; 32]>::try_from(hex::decode(text).unwrap()).unwrap()
}

const SALT: [u8; 32] = [0xa0; 32];

/// The independently built populated tree: `given_name` "Dmitry" (v1) at
/// leaf 0, `phone_number` "+380501234567" at leaf 1, the rest padding.
fn leaves() -> Vec<[u8; 32]> {
    let mut leaves = vec![
        hex32("4d5801528f5765b349574befa9b637783d6418e37df3e124e6260fbc2470b7c9"),
        hex32("2f5dc03335f0dc17aa15fff4803b0f5551299f14b3954b5371ef68abb9011db0"),
    ];
    leaves.extend((2u8..16).map(|index| [index * 0x11; 32]));
    leaves
}

fn given_name(tree: &Tree) -> Value {
    disclosed(tree, "v1", "Dmitry", &SALT, 0, &leaves()[0])
}

fn verify(
    name: &str,
    disclosure: Value,
    root: &[u8; 32],
) -> Result<Vec<DisclosedField>, DisclosureError> {
    let map = json!({ name: disclosure });
    verify_disclosed(map.as_object().unwrap(), root)
}

// The leaf of a field is the written commitment: the independent vector's
// leaves are reproduced from their openings. Bug prevented: a verifier whose
// commitment differs from the producer's, so no real field ever verifies.
#[test]
fn the_field_leaf_is_the_written_commitment() {
    assert_eq!(
        field_leaf("v1", "given_name", &SALT, b"Dmitry"),
        leaves()[0]
    );
    assert_eq!(
        field_leaf("v1", "phone_number", &[0xb1; 32], b"+380501234567"),
        leaves()[1]
    );
}

// A field opened to its leaf and proven at its index under the root is
// accepted with its exact value and schema; an empty disclosure accepts no
// field. Bug prevented: an identity-only presentation refused, or a field
// returned with another value than the one committed.
#[test]
fn a_proven_field_is_accepted_with_its_value() {
    let tree = Tree::new(&leaves());
    let fields = verify("given_name", given_name(&tree), &tree.root()).unwrap();
    assert_eq!(fields.len(), 1);
    assert_eq!(fields[0].name, "given_name");
    assert_eq!(fields[0].schema_version, "v1");
    assert_eq!(fields[0].value, "Dmitry");
    assert!(
        verify_disclosed(&Map::new(), &tree.root())
            .unwrap()
            .is_empty()
    );
}

// Every part of the opening and of the proof is bound: another name, schema,
// value, salt, position or sibling, a proof against another revision's root,
// or a path outside the tree is refused, never accepted as some other field.
// Bug prevented: a value swapped after commitment, a field read under another
// name, or revisions mixed, each passing because only part of it is checked.
#[test]
fn any_change_to_the_opening_or_the_proof_is_refused() {
    let tree = Tree::new(&leaves());
    let root = tree.root();
    let changed = |edit: &dyn Fn(&mut Value)| {
        let mut disclosure = given_name(&tree);
        edit(&mut disclosure);
        disclosure
    };

    // Another field's name over the same opening.
    assert_eq!(
        verify("family_name", given_name(&tree), &root),
        Err(DisclosureError::Commitment("family_name".into()))
    );
    // The value, the salt: the opening no longer gives the stated leaf.
    for edit in [
        (&|v: &mut Value| v["value"] = json!("Vasily")) as &dyn Fn(&mut Value),
        &|v| v["salt"] = json!(format!("0x{}", hex::encode([0xa1; 32]))),
    ] {
        assert_eq!(
            verify("given_name", changed(edit), &root),
            Err(DisclosureError::Commitment("given_name".into()))
        );
    }
    // A stated leaf matching another opening: the leaf of the changed value.
    let swapped = changed(&|v| {
        v["value"] = json!("Vasily");
        v["hash"] = json!(format!(
            "0x{}",
            hex::encode(field_leaf("v1", "given_name", &SALT, b"Vasily"))
        ));
    });
    assert_eq!(
        verify("given_name", swapped, &root),
        Err(DisclosureError::Inclusion("given_name".into()))
    );
    // Another position, a changed sibling, a path longer than the tree.
    for edit in [
        (&|v: &mut Value| v["leaf_index"] = json!(1)) as &dyn Fn(&mut Value),
        &|v| v["merkle_proof"][2] = json!(format!("0x{}", hex::encode([0u8; 32]))),
        &|v| v["leaf_index"] = json!(16),
    ] {
        assert_eq!(
            verify("given_name", changed(edit), &root),
            Err(DisclosureError::Inclusion("given_name".into()))
        );
    }
    // The proof of another revision of the Profile.
    let mut revised = leaves();
    revised[5] = [0x5a; 32];
    assert_eq!(
        verify("given_name", given_name(&Tree::new(&revised)), &root),
        Err(DisclosureError::Inclusion("given_name".into()))
    );
    // A schema this verifier does not read.
    assert_eq!(
        verify(
            "given_name",
            changed(&|v| v["schema_version"] = json!("v2")),
            &root
        ),
        Err(DisclosureError::Schema("given_name".into()))
    );
    // A name the schema does not define, the computed `name` included: it is
    // never a leaf of its own, whatever leaf its disclosure states.
    for name in ["name", "nickname"] {
        assert_eq!(
            verify(name, given_name(&tree), &root),
            Err(DisclosureError::Schema(name.into()))
        );
    }
}

// The disclosure has exactly its form: a member missing or added, a value
// that is not text, uppercase or unprefixed hex, a short salt, a negative or
// fractional index, a proof too short to be a Profile tree. Bug prevented:
// ambiguous encodings giving one commitment two meanings.
#[test]
fn a_disclosure_not_in_its_exact_form_is_refused() {
    let tree = Tree::new(&leaves());
    let root = tree.root();
    for edit in [
        (&|v: &mut Value| {
            v.as_object_mut().unwrap().remove("hash");
        }) as &dyn Fn(&mut Value),
        &|v| v["extra"] = json!(true),
        &|v| v["value"] = json!(42),
        &|v| v["salt"] = json!(hex::encode(SALT)),
        &|v| v["salt"] = json!(format!("0x{}", hex::encode(SALT).to_uppercase())),
        &|v| v["salt"] = json!("0xa0a0"),
        &|v| v["leaf_index"] = json!(-1),
        &|v| v["leaf_index"] = json!(0.5),
        &|v| v["merkle_proof"] = json!("0x00"),
    ] {
        let mut disclosure = given_name(&tree);
        edit(&mut disclosure);
        assert_eq!(
            verify("given_name", disclosure, &root),
            Err(DisclosureError::Malformed("given_name".into()))
        );
    }
    let mut short = given_name(&tree);
    short["merkle_proof"] = json!(short["merkle_proof"].as_array().unwrap()[..3]);
    assert_eq!(
        verify("given_name", short, &root),
        Err(DisclosureError::Inclusion("given_name".into()))
    );
    assert_eq!(
        verify("given name", given_name(&tree), &root),
        Err(DisclosureError::Malformed("given name".into()))
    );
}

// A field's debug form names it but not its value. Bug prevented: a disclosed
// value written to logs by a debug print of the accepted fields.
#[test]
fn a_disclosed_fields_debug_form_hides_its_value() {
    let tree = Tree::new(&leaves());
    let fields = verify("given_name", given_name(&tree), &tree.root()).unwrap();
    let printed = format!("{fields:?}");
    assert!(printed.contains("given_name"), "{printed}");
    assert!(!printed.contains("Dmitry"), "{printed}");
}
