// SPDX-License-Identifier: AGPL-3.0-only
//! The condition's encoding: the same facts give the same digest whatever
//! the order of members they were stored in, and the digest is bound to the
//! entry it was derived for.

use serde_json::json;

use super::*;
use crate::disclosure_request::RequestedClaim;

fn field(value: &str, leaf_index: u64) -> Value {
    json!({
        "schema_version": "v1",
        "value": value,
        "salt": "0x5a5a",
        "leaf_index": leaf_index,
        "hash": format!("0x{}", hex::encode([0x11u8; 32])),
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

// The source derives the condition of the answer it is about to sign from
// the maps it signs, and gets exactly the recipient's condition for the copy
// of that answer it holds; a refusal or another value gives another one.
// Bug prevented: a source that answers by reference to an answer other than
// the one the recipient holds, or never matches an unchanged one.
#[test]
fn the_source_derives_the_condition_the_recipient_holds() {
    let mut fields = Map::new();
    fields.insert("email".into(), field("alice@sid.example.com", 1));
    let request = request("nonce-1");
    let mut copy = held(fields.clone());
    copy.answered = request.claims.iter().map(ClaimTerms::asked).collect();
    copy.declined = vec![ClaimTerms::asked(&request.claims[1])];
    let recipient = Uuid::from_u128(4);
    let declined = vec!["given_name".to_owned()];
    let empty = Map::new();
    let signed = SignedAnswer {
        source: None,
        binding: Uuid::from_u128(1),
        revision: 3,
        complete: true,
        root: [7; 32],
        declined: &declined,
        disclosed_fields: &fields,
        attestation_entries: &empty,
    };
    assert_eq!(
        signed.condition(&request, recipient),
        Some(digest(&copy, &request))
    );
    let undeclined = SignedAnswer {
        declined: &[],
        ..signed
    };
    assert_ne!(
        undeclined.condition(&request, recipient),
        Some(digest(&copy, &request))
    );
    let mut other = fields.clone();
    other.insert("email".into(), field("bob@sid.example.com", 1));
    let changed = SignedAnswer {
        disclosed_fields: &other,
        ..signed
    };
    assert_ne!(
        changed.condition(&request, recipient),
        Some(digest(&copy, &request))
    );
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
