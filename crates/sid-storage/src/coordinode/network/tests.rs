use std::collections::BTreeMap;

use coordinode_core::graph::types::Value;

use super::{Outstanding, RETIRE_EVERY, from_wire, to_wire};

/// Settle `count` numbers that were never open, as earlier commits.
fn settle_round(outstanding: &mut Outstanding, count: u64, next: u64) -> Option<u64> {
    let mut bound = None;
    for n in 0..count {
        bound = outstanding.settle(1_000_000 + n, || next);
    }
    bound
}

/// A number handed out and not settled holds the release bound at itself,
/// even when it is the only one open and the issuer is already past it.
/// Bug prevented: a release bound taken from the issuer's next number while
/// an allocated commit was not yet open, releasing that commit's outcome
/// before it was committed (its lost answer could then not be resolved).
#[test]
fn an_open_number_holds_the_release_bound() {
    let mut outstanding = Outstanding::default();
    outstanding.open.insert(41);
    assert_eq!(settle_round(&mut outstanding, RETIRE_EVERY, 42), Some(41));
}

/// With nothing open the bound is the issuer's next number, and a round
/// releases only once every `RETIRE_EVERY` settlements.
#[test]
fn with_nothing_open_a_round_releases_below_the_next_number() {
    let mut outstanding = Outstanding::default();
    assert_eq!(settle_round(&mut outstanding, RETIRE_EVERY - 1, 7), None);
    assert_eq!(outstanding.settle(9, || 7), Some(7));
    assert_eq!(outstanding.settle(10, || 7), None);
}

/// Every value SID sends reaches the server and comes back as the same
/// value: a statement parameter and a row field use one mapping.
#[test]
fn every_parameter_value_round_trips_through_the_client() {
    let values = vec![
        Value::Null,
        Value::Bool(true),
        Value::Int(i64::MIN),
        Value::Float(1.5),
        Value::String("sid".into()),
        Value::Timestamp(1_796_945_190_935_000),
        Value::Binary(vec![0, 1, 255]),
        Value::Vector(vec![0.25, -1.0]),
        Value::MultiVector(vec![vec![1.0, 2.0], vec![3.0, 4.0]]),
        Value::Array(vec![Value::String("a".into()), Value::String("b".into())]),
        Value::Map(BTreeMap::from([
            ("k".to_owned(), Value::Int(7)),
            ("n".to_owned(), Value::Null),
        ])),
    ];
    for value in values {
        let back = from_wire(to_wire(value.clone()).expect("sendable")).expect("readable");
        assert_eq!(back, value);
    }
}

/// A document has no typed form in this client: sending it as bytes would
/// store a BINARY property and lose its fields, so it is refused instead.
#[test]
fn a_document_parameter_is_refused_not_approximated() {
    let document = Value::Document(rmpv::Value::Map(vec![(
        rmpv::Value::from("field"),
        rmpv::Value::from(1),
    )]));
    let refused = to_wire(document).expect_err("no typed document on the wire");
    assert!(
        matches!(refused, sid_core::Error::Unavailable(_)),
        "{refused:?}"
    );
}

/// A document nested in a list or a map is refused as well: the whole
/// parameter would otherwise reach the server with a changed member.
#[test]
fn a_nested_document_parameter_is_refused() {
    let nested = Value::Array(vec![Value::Document(rmpv::Value::from(1))]);
    assert!(to_wire(nested).is_err());
}
