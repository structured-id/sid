// SPDX-License-Identifier: AGPL-3.0-only
//! The condition's encoding: the same facts give the same digest whatever
//! the order of members they were stored in, and the digest is bound to the
//! entry it was derived for.

use base64::Engine as _;
use serde_json::json;

use super::*;
use crate::disclosure_request::RequestedClaim;

fn field(value: &str, leaf_index: u64) -> Value {
    json!({
        "schema_version": "v1",
        "value": value,
        "salt": "0x5a5a",
        "leaf_index": leaf_index,
        // A commitment made from the value, as every real one is.
        "hash": format!("0x{}", hex::encode(Sha256::digest(value.as_bytes()))),
        "merkle_proof": [format!("0x{}", hex::encode([0x22u8; 32]))],
    })
}

fn held(fields: Map<String, Value>) -> HeldAnswer {
    HeldAnswer {
        source: None,
        binding: Uuid::from_u128(1),
        revision: 3,
        complete: true,
        root: [7; 32],
        answered: Vec::new(),
        declined: Vec::new(),
        disclosed_fields: fields,
        attestations: Map::new(),
        confirmations: Map::new(),
    }
}

fn request(nonce: &str) -> DisclosureRequest {
    let claim = |name: &str| RequestedClaim {
        name: name.into(),
        kind: ClaimKind::Data,
        level: ClaimLevel::Optional,
        subscription: ClaimSubscription::None,
        justification: None,
        requires_verification: false,
    };
    DisclosureRequest {
        organization: Uuid::from_u128(2),
        site: Uuid::from_u128(3),
        issuer: "https://sid.example.com/i/a".into(),
        client_id: "b-site".into(),
        redirect_uri: "https://b.sid.example.com/federation/callback".into(),
        nonce: nonce.into(),
        state: "state".into(),
        code_challenge: "challenge".into(),
        not_after: 0,
        claims: vec![claim("email"), claim("given_name")],
        held_disclosure: None,
        invitation: None,
    }
}

fn digest(held: &HeldAnswer, request: &DisclosureRequest) -> [u8; 32] {
    held.condition(&ConditionContext {
        request,
        recipient: Uuid::from_u128(4),
    })
    .unwrap()
}

// The same held facts stored with their members in another order give the
// same condition. Bug prevented: a held answer read back from storage that
// no longer matches the source's answer because a JSON serializer reordered
// its members.
#[test]
fn the_order_of_stored_members_does_not_change_the_condition() {
    let mut first = Map::new();
    first.insert("email".into(), field("alice@sid.example.com", 1));
    first.insert("given_name".into(), field("Alice", 2));
    let mut second = Map::new();
    second.insert("given_name".into(), field("Alice", 2));
    second.insert("email".into(), field("alice@sid.example.com", 1));
    // Reverse the members of one field, too.
    let reversed: Map<String, Value> = second["email"]
        .as_object()
        .unwrap()
        .iter()
        .rev()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    second.insert("email".into(), Value::Object(reversed));
    let request = request("nonce-1");
    assert_eq!(
        digest(&held(first), &request),
        digest(&held(second), &request)
    );
}

/// The place of `field` as the owner's snapshot stores it.
fn committed(field: &Value) -> CommittedField {
    CommittedField::read(field).unwrap()
}

/// The source's statement confirming email at `leaf`, as the recipient
/// receives it and as its owner stores it.
fn confirmation(leaf: [u8; 32], alone: bool) -> (Value, PresentedAttestation) {
    use crate::field_attestation::{FieldAttestation, FieldSource};
    use crate::test_support::{Tree, attested};
    let statement = FieldAttestation {
        source: FieldSource::Platform,
        name: "email".into(),
        schema_version: "v1".into(),
        commitment: leaf,
        method: "email_code".into(),
        assurance_level: "basic".into(),
        verified_at: 1_700_000_000,
        valid_until: None,
    };
    let tree = Tree::new(&[leaf, [0x33; 32]]);
    let entry = attested(&statement, alone.then_some((&tree, 0)));
    let x5c: Vec<Vec<u8>> = entry["x5c"]
        .as_array()
        .unwrap()
        .iter()
        .map(|der| {
            base64::engine::general_purpose::STANDARD
                .decode(der.as_str().unwrap())
                .unwrap()
        })
        .collect();
    let inclusion = alone.then(|| (0, tree.proof(0)));
    let stored =
        PresentedAttestation::stored("email", &entry["statement"], &x5c, inclusion).unwrap();
    (entry, stored)
}

// The source derives the condition from the stored commitments and signed
// evidence of the answer the holder approved, before preparing any field,
// and gets exactly the recipient's condition for its copy of that answer:
// for a value alone, a confirmation alone and a value with its
// verification, each its own condition, and a refusal or another value
// gives another one. Bug prevented: a source that answers by reference to
// an answer other than the one the recipient holds, that has to open values
// to compare, or that takes one form of email for another.
#[test]
fn the_source_derives_the_condition_the_recipient_holds() {
    let recipient = Uuid::from_u128(4);
    let email = field("alice@sid.example.com", 1);
    let place = committed(&email);
    let leaf = place.commitment;
    let approved = |answers: &[ClaimAnswer<'_>], request: &DisclosureRequest| {
        ApprovedAnswer {
            source: None,
            binding: Uuid::from_u128(1),
            revision: 3,
            complete: true,
            root: [7; 32],
            answers,
        }
        .condition(&ConditionRequest::from(request), recipient)
    };
    let with = |kind: ClaimKind, requires_verification: bool| {
        let mut request = request("nonce-1");
        request.claims[0].kind = kind;
        request.claims[0].requires_verification = requires_verification;
        request
    };
    let copy_of = |request: &DisclosureRequest,
                   fields: Map<String, Value>,
                   attested: Map<String, Value>,
                   confirmed: Map<String, Value>| {
        let mut copy = held(fields);
        copy.answered = request.claims.iter().map(ClaimTerms::asked).collect();
        copy.declined = vec![ClaimTerms::asked(&request.claims[1])];
        copy.attestations = attested;
        copy.confirmations = confirmed;
        digest(&copy, request)
    };

    // A value alone.
    let plain = with(ClaimKind::Data, false);
    let mut fields = Map::new();
    fields.insert("email".into(), email.clone());
    let value_copy = copy_of(&plain, fields.clone(), Map::new(), Map::new());
    assert_eq!(
        approved(&[ClaimAnswer::Value(&place), ClaimAnswer::Refused], &plain),
        Some(value_copy)
    );
    assert_ne!(
        approved(&[ClaimAnswer::Value(&place), ClaimAnswer::Absent], &plain),
        Some(value_copy)
    );
    let other = committed(&field("bob@sid.example.com", 1));
    let other = CommittedField {
        commitment: [0x44; 32],
        ..other
    };
    assert_ne!(
        approved(&[ClaimAnswer::Value(&other), ClaimAnswer::Refused], &plain),
        Some(value_copy)
    );

    // A value with its verification.
    let verified = with(ClaimKind::Data, true);
    let (entry, stored) = confirmation(leaf, false);
    let mut attested = Map::new();
    attested.insert("email".into(), entry);
    let verified_copy = copy_of(&verified, fields.clone(), attested, Map::new());
    assert_eq!(
        approved(
            &[
                ClaimAnswer::VerifiedValue(&place, &stored),
                ClaimAnswer::Refused
            ],
            &verified
        ),
        Some(verified_copy)
    );

    // A confirmation alone.
    let alone = with(ClaimKind::Attestation, false);
    let (entry, stored) = confirmation(leaf, true);
    let mut confirmed = Map::new();
    confirmed.insert("email".into(), entry);
    let alone_copy = copy_of(&alone, Map::new(), Map::new(), confirmed);
    assert_eq!(
        approved(
            &[ClaimAnswer::Confirmation(&stored), ClaimAnswer::Refused],
            &alone
        ),
        Some(alone_copy)
    );
    assert_ne!(value_copy, verified_copy);
    assert_ne!(verified_copy, alone_copy);
}

// The condition is bound to its entry: another nonce or another value gives
// another digest, and the offered condition itself is no input. Bug
// prevented: a stable fingerprint of the recipient's copy across entries,
// or two different answers sharing one condition.
#[test]
fn the_condition_is_bound_to_its_entry_and_evidence() {
    let mut fields = Map::new();
    fields.insert("email".into(), field("alice@sid.example.com", 1));
    let answer = held(fields.clone());
    let first = request("nonce-1");
    assert_ne!(
        digest(&answer, &first),
        digest(&answer, &request("nonce-2"))
    );
    let offered = DisclosureRequest {
        held_disclosure: Some([9; 32]),
        ..first.clone()
    };
    assert_eq!(digest(&answer, &first), digest(&answer, &offered));
    let mut other = fields;
    other.insert("email".into(), field("bob@sid.example.com", 1));
    assert_ne!(digest(&answer, &first), digest(&held(other), &first));
}
