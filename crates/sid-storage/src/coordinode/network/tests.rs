use std::collections::BTreeMap;
use std::time::Duration;

use coordinode_core::graph::types::Value;

use coordinode_client::{ClientError, OperationOutcome, OperationRef};

use super::{
    Committed, Outstanding, RETIRE_EVERY, Resolution, decide, from_wire, retry_catalog, to_wire,
};

fn operation() -> OperationRef {
    operation_numbered(3)
}

fn operation_numbered(sequence: u64) -> OperationRef {
    let mut bytes = [3u8; 48];
    bytes[24..32].copy_from_slice(&sequence.to_be_bytes());
    OperationRef::from_bytes(&bytes).expect("a 48-byte reference")
}

/// A commit answer the client lost.
fn lost() -> ClientError {
    ClientError::OutcomeUnknown {
        operation: operation(),
        cause: Box::new(ClientError::InvalidArgument("connection reset".into())),
    }
}

/// The server's refusal naming `reason` in its ErrorInfo.
fn refused(reason: &str) -> ClientError {
    use tonic_types::{ErrorDetails, StatusExt};
    ClientError::from(tonic::Status::with_error_details(
        tonic::Code::Unavailable,
        "refused",
        ErrorDetails::with_error_info(reason, "coordinode", std::collections::HashMap::new()),
    ))
}

const WAIT: Duration = Duration::from_secs(5);

fn settled(resolution: Resolution) -> sid_core::Result<Committed> {
    match resolution {
        Resolution::Settled(committed) => committed,
        Resolution::Pending(e) => panic!("still pending: {e:?}"),
    }
}

/// A commit whose answer the client lost and the operation resolved as
/// committed is reported committed, from the resolution alone.
/// Bug prevented: running a change again after a lost commit answer and
/// applying it twice.
#[test]
fn a_lost_answer_resolved_committed_is_committed_once() {
    let mut resolved = 0;
    let decided = decide(
        &operation(),
        Err(lost()),
        || {
            resolved += 1;
            Ok(OperationOutcome::Committed { commit_ts: 9 })
        },
        WAIT,
    );
    assert!(matches!(settled(decided), Ok(Committed::Yes)));
    assert_eq!(resolved, 1);
}

/// A lost answer whose operation the resolution excluded runs again: it is
/// proven never to apply.
#[test]
fn a_lost_answer_resolved_aborted_runs_again() {
    let decided = decide(
        &operation(),
        Err(lost()),
        || Ok(OperationOutcome::Aborted),
        WAIT,
    );
    assert!(matches!(settled(decided), Ok(Committed::Contended)));
}

/// A lost answer whose first resolution fails is resolved again by the
/// same reference, and its committed outcome settles it once: the change
/// is not run a second time.
/// Bug prevented: a failed resolution ending the commit as a failure and
/// settling the operation, after which its outcome could be released and
/// never established by that reference again.
#[test]
fn a_failed_resolution_is_retried_by_the_same_reference() {
    let mut resolved = 0;
    let decided = decide(
        &operation(),
        Err(lost()),
        || {
            resolved += 1;
            if resolved == 1 {
                Err(sid_core::Error::Unavailable("resolve timed out".into()))
            } else {
                Ok(OperationOutcome::Committed { commit_ts: 5 })
            }
        },
        WAIT,
    );
    assert!(matches!(settled(decided), Ok(Committed::Yes)));
    assert_eq!(resolved, 2);
}

/// A resolution that keeps failing past the wait leaves the operation
/// pending: the change is reported failed, not run again and not settled.
#[test]
fn a_resolution_failing_past_the_wait_stays_pending() {
    let decided = decide(
        &operation(),
        Err(lost()),
        || Err(sid_core::Error::Unavailable("server away".into())),
        Duration::ZERO,
    );
    assert!(matches!(
        decided,
        Resolution::Pending(sid_core::Error::Unavailable(_))
    ));
}

/// A server refusal carrying an unknown outcome is resolved through the
/// operation as a lost answer is. The client already reports this case as
/// OutcomeUnknown for a commit with a reference; the decision also holds
/// for the refusal form.
#[test]
fn a_server_reported_unknown_outcome_is_resolved() {
    let mut resolved = 0;
    let decided = decide(
        &operation(),
        Err(refused("TRANSACTION_OUTCOME_UNKNOWN")),
        || {
            resolved += 1;
            Ok(OperationOutcome::Committed { commit_ts: 4 })
        },
        WAIT,
    );
    assert!(matches!(settled(decided), Ok(Committed::Yes)));
    assert_eq!(resolved, 1);
}

/// A conflict refusal runs the change again without resolving anything.
#[test]
fn a_conflict_runs_again_unresolved() {
    let decided = decide(
        &operation(),
        Err(refused("TRANSACTION_CONFLICT")),
        || panic!("a conflict is not resolved"),
        WAIT,
    );
    assert!(matches!(settled(decided), Ok(Committed::Contended)));
}

/// A catalog statement refused for a concurrent catalog change runs again
/// until it applies: the refusal applied nothing, and SID's schema
/// declaration is the same however often it runs.
/// Bug prevented: replicas (or stores in other namespaces of one server)
/// opening together, each refused to start by the others' schema statements.
#[test]
fn a_catalog_conflict_runs_the_statement_again() {
    let mut runs = 0;
    let applied = retry_catalog(
        || {
            runs += 1;
            if runs < 3 {
                Err(refused("TRANSACTION_CONFLICT"))
            } else {
                Ok(runs)
            }
        },
        std::time::Instant::now() + WAIT,
    );
    assert_eq!(applied.expect("applied on the third run"), 3);
    assert_eq!(runs, 3);
}

/// Any other refusal of a catalog statement is returned at once, unrepeated.
#[test]
fn another_catalog_refusal_is_not_repeated() {
    let mut runs = 0;
    let refusal = retry_catalog(
        || -> Result<(), ClientError> {
            runs += 1;
            Err(refused("QUERY_SYNTAX"))
        },
        std::time::Instant::now() + WAIT,
    )
    .expect_err("a syntax refusal stands");
    assert!(
        matches!(
            refusal.reason(),
            Some(coordinode_client::Reason::QuerySyntax)
        ),
        "{refusal}"
    );
    assert_eq!(runs, 1);
}

/// A conflict that persists past the deadline is returned: the opening
/// fails within its wait rather than retrying for ever.
#[test]
fn a_catalog_conflict_past_the_deadline_is_returned() {
    let refusal = retry_catalog(
        || -> Result<(), ClientError> { Err(refused("TRANSACTION_CONFLICT")) },
        std::time::Instant::now(),
    )
    .expect_err("past the deadline the conflict stands");
    assert!(
        matches!(
            refusal.reason(),
            Some(coordinode_client::Reason::TransactionConflict)
        ),
        "{refusal}"
    );
}

/// Settle `count` numbers that were never open, as earlier commits; true
/// when the last one closed a round.
fn settle_round(outstanding: &mut Outstanding, count: u64) -> bool {
    let mut due = false;
    for n in 0..count {
        due = outstanding.settle(1_000_000 + n);
    }
    due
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
    assert!(settle_round(&mut outstanding, RETIRE_EVERY));
    assert_eq!(outstanding.bound(42), 41);
}

/// With nothing open the bound is the issuer's next number, and a round
/// closes only once every `RETIRE_EVERY` settlements.
#[test]
fn with_nothing_open_a_round_releases_below_the_next_number() {
    let mut outstanding = Outstanding::default();
    assert!(!settle_round(&mut outstanding, RETIRE_EVERY - 1));
    assert!(outstanding.settle(9));
    assert!(!outstanding.settle(10));
    assert_eq!(outstanding.bound(7), 7);
}

/// A deferred operation stays open and holds the bound until its later
/// resolution settles it; then the bound moves past it.
/// Bug prevented: an unresolved commit's outcome released before it was
/// established, or a deferred number left open for ever.
#[test]
fn a_deferred_operation_holds_the_bound_until_resolved() {
    let mut outstanding = Outstanding::default();
    let deferred = operation_numbered(5);
    outstanding.open.insert(5);
    outstanding.defer(deferred);
    assert!(settle_round(&mut outstanding, RETIRE_EVERY));
    assert_eq!(outstanding.bound(9), 5);
    assert_eq!(
        outstanding.unresolved.values().copied().collect::<Vec<_>>(),
        vec![deferred]
    );
    outstanding.resolved(5);
    assert!(outstanding.unresolved.is_empty());
    assert_eq!(outstanding.bound(9), 9);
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
