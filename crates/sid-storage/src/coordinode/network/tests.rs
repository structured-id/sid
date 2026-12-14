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
    assert!(matches!(
        settled(decided),
        Ok(Committed::Again(crate::coordinode::Refused {
            class: "Aborted",
            at: "resolution"
        }))
    ));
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
    // Its reason and where it came are kept for the report once the runs end.
    assert!(matches!(
        settled(decided),
        Ok(Committed::Again(crate::coordinode::Refused {
            class: "TransactionConflict",
            at: "commit"
        }))
    ));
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

/// A publication whose background work failed to put a constraint in force
/// is refused naming that constraint and why: the operator learns which
/// uniqueness the store cannot hold. A publication with nothing failed
/// stands.
/// Bug prevented: the client's SchemaFailed error turned into a bare
/// storage error, losing the constraint's name and the failure.
#[test]
fn a_failed_constraint_is_named_with_its_failure() {
    use coordinode_client::schema::{Publication, PublishedObject};
    let object = |name: &str, readiness, failure: &str| PublishedObject {
        kind: Default::default(),
        name: name.to_owned(),
        disposition: Default::default(),
        revision: 1,
        constraint_state: Default::default(),
        operation: None,
        readiness,
        failure: failure.to_owned(),
    };
    let publication = Publication {
        committed: true,
        objects: vec![
            object(
                "sid_profile_id",
                coordinode_client::schema::SchemaReadinessState::Ready,
                "",
            ),
            object(
                "sid_email_address",
                coordinode_client::schema::SchemaReadinessState::Failed,
                "duplicate values in the stored records",
            ),
        ],
        receipt: 0u64.into(),
    };
    let refused = super::published(Err(ClientError::SchemaFailed {
        publication: Box::new(publication.clone()),
    }))
    .expect_err("a failed constraint refuses the opening");
    let text = refused.to_string();
    assert!(
        matches!(refused, sid_core::Error::Storage(_))
            && text.contains("sid_email_address")
            && text.contains("duplicate values in the stored records"),
        "{text}"
    );
    let mut fine = publication;
    fine.objects.pop();
    assert!(super::published(Ok(fine)).is_ok());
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

/// A TCP relay to the test CoordiNode server whose open connections can be
/// cut on the server's side: from then on nothing the server sends reaches
/// the client, what the client sends still reaches the server, and the
/// connection closes shortly after. Connections opened later relay again.
struct Relay {
    address: std::net::SocketAddr,
    cut: tokio::sync::watch::Sender<u64>,
    /// Bytes of server answers dropped since the cut.
    dropped: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// Connections relaying now, and those that have taken the cut.
    open: std::sync::Arc<std::sync::atomic::AtomicU64>,
    armed: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl Relay {
    async fn start(upstream: String) -> std::sync::Arc<Self> {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU64, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (cut, _) = tokio::sync::watch::channel(0u64);
        let relay = Arc::new(Self {
            address,
            cut,
            dropped: Arc::new(AtomicU64::new(0)),
            open: Arc::new(AtomicU64::new(0)),
            armed: Arc::new(AtomicU64::new(0)),
        });
        let shared = relay.clone();
        tokio::spawn(async move {
            loop {
                let (client, _) = listener.accept().await.unwrap();
                let server = tokio::net::TcpStream::connect(&upstream).await.unwrap();
                // A connection is cut by the first cut after it opened.
                let generation = *shared.cut.borrow();
                let mut watch = shared.cut.subscribe();
                let drops = shared.dropped.clone();
                let (open, armed) = (shared.open.clone(), shared.armed.clone());
                open.fetch_add(1, Ordering::SeqCst);
                let (mut client_read, mut client_write) = client.into_split();
                let (mut server_read, mut server_write) = server.into_split();
                let upward = tokio::spawn(async move {
                    tokio::io::copy(&mut client_read, &mut server_write)
                        .await
                        .ok();
                });
                tokio::spawn(async move {
                    let mut buffer = vec![0u8; 16 * 1024];
                    let mut cut_at: Option<tokio::time::Instant> = None;
                    loop {
                        if cut_at.is_none() && *watch.borrow() > generation {
                            cut_at = Some(tokio::time::Instant::now());
                            armed.fetch_add(1, Ordering::SeqCst);
                        }
                        if cut_at.is_some_and(|at| at.elapsed() > Duration::from_millis(500)) {
                            break;
                        }
                        tokio::select! {
                            read = server_read.read(&mut buffer) => match read {
                                Ok(0) | Err(_) => break,
                                Ok(n) if cut_at.is_some() => {
                                    drops.fetch_add(n as u64, Ordering::SeqCst);
                                }
                                Ok(n) => {
                                    if client_write.write_all(&buffer[..n]).await.is_err() {
                                        break;
                                    }
                                }
                            },
                            _ = watch.changed() => {}
                            () = tokio::time::sleep(Duration::from_millis(50)) => {}
                        }
                    }
                    upward.abort();
                    client_write.shutdown().await.ok();
                    open.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        relay
    }

    /// Cut every connection open now, and return only once each of them
    /// drops the server's answers: whatever the client sends after this
    /// call gets no answer on those connections.
    fn cut_and_wait(&self) {
        use std::sync::atomic::Ordering;
        let open = self.open.load(Ordering::SeqCst);
        assert!(open > 0, "no connection to cut");
        let before = self.armed.load(Ordering::SeqCst);
        self.cut.send_modify(|generation| *generation += 1);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while self.armed.load(Ordering::SeqCst) < before + open {
            assert!(
                std::time::Instant::now() < deadline,
                "the relay did not take the cut"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn dropped(&self) -> u64 {
        self.dropped.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// The test server (docker-compose.test.yml), without its scheme.
fn test_server() -> String {
    std::env::var("SID_TEST_COORDINODE_URL")
        .unwrap_or_else(|_| "http://localhost:7099".into())
        .trim_start_matches("http://")
        .to_owned()
}

/// Run a catalog statement from the operator's session, one at a time across
/// the run's test processes: namespaces are handed over ready, as an
/// operator prepares them; SID's work in them stays concurrent.
async fn catalog(statement: String) {
    let _turn = tokio::task::spawn_blocking(|| {
        let path = std::env::temp_dir().join("sid-coordinode-operator.lock");
        let file = std::fs::File::create(path).expect("the operator's lock file");
        file.lock().expect("the operator's turn");
        file
    })
    .await
    .unwrap();
    let mut client =
        coordinode_client::CoordinodeClient::builder(format!("http://{}", test_server()))
            .namespace("default")
            .build()
            .await
            .expect("the test CoordiNode server");
    client
        .execute_cypher(statement.as_str())
        .await
        .unwrap_or_else(|e| panic!("{statement}: {e}"));
}

/// A commit whose answer is lost on the network is resolved through its
/// operation reference: the change is reported committed and applied once,
/// not run a second time. The relay drops the server's answer to the commit
/// and closes the connection; resolution reaches the server on a new one.
/// Bug prevented: a lost commit answer read as a failure, or the change run
/// again and applied twice.
#[tokio::test(flavor = "multi_thread")]
async fn a_commit_whose_answer_is_lost_applies_once() {
    use std::collections::HashMap;
    let namespace = format!("sid_{}", uuid::Uuid::now_v7().simple());
    catalog(format!("CREATE NAMESPACE {namespace}")).await;
    let relay = Relay::start(test_server()).await;
    let server = super::Server::connect(&format!("http://{}", relay.address), &namespace)
        .await
        .expect("SID's connection through the relay");
    let server = std::sync::Arc::new(server);
    let (committed, count) = tokio::task::spawn_blocking({
        let server = server.clone();
        let relay = relay.clone();
        move || {
            let tx = server.begin().expect("a transaction");
            assert!(
                tx.run("CREATE (:SidLostAnswer {n: 1})", HashMap::new())
                    .is_ok(),
                "the change's statement"
            );
            // Every connection drops the server's answers before the commit
            // is sent, so its answer is lost and only resolution can tell.
            relay.cut_and_wait();
            let committed = tx.commit(None);
            let read = server.begin().expect("a reading transaction");
            let rows = read
                .run(
                    "MATCH (n:SidLostAnswer) RETURN count(n) AS count",
                    HashMap::new(),
                )
                .unwrap_or_else(|_| panic!("the count"));
            read.rollback().unwrap();
            (committed, rows[0].get("count").cloned())
        }
    })
    .await
    .unwrap();
    assert!(relay.dropped() > 0, "the commit's answer was not dropped");
    assert!(
        matches!(committed, Ok(Committed::Yes)),
        "the lost answer is resolved as committed: {:?}",
        committed.err()
    );
    assert_eq!(count, Some(Value::Int(1)), "the change applied once");
    drop(server);
}

/// A provisioned namespace and SID's store on it through the network client.
async fn network_store() -> (String, super::super::Store) {
    let namespace = format!("sid_{}", uuid::Uuid::now_v7().simple());
    catalog(format!("CREATE NAMESPACE {namespace}")).await;
    let server = super::Server::connect(&format!("http://{}", test_server()), &namespace)
        .await
        .expect("SID's connection to the test server");
    (
        namespace,
        super::super::Store::Network(std::sync::Arc::new(server)),
    )
}

/// Run `query` in a transaction of its own on `store` and commit it.
fn write(store: &super::super::Store, query: &str) {
    super::super::in_transaction(store, None, |tx| {
        tx.run(query, super::super::Params::default())?;
        Ok(super::super::Decision::Commit(()))
    })
    .unwrap();
}

/// What a decision built on probe A (`k`) leaves in its dependent record B
/// when, between reading A and holding it, another session `meanwhile`
/// commits through its own connection. Each run records the A value it
/// decided from on B and leaves a trace of its own: a stale run that
/// committed would show its value and its trace, which a later successful
/// run cannot erase. Returns B's value, the committed traces as the A value
/// and the run that committed each, in order, and how many runs it took.
fn decide_on_probe(
    store: &super::super::Store,
    other: &super::super::Store,
    k: i64,
    meanwhile: &str,
) -> (String, Vec<(String, i64)>, u32) {
    use super::super::{Decision, Params, get_text, hold_first, in_transaction};
    let attempts = std::cell::Cell::new(0);
    in_transaction(store, None, |tx| {
        attempts.set(attempts.get() + 1);
        let rows = tx.run(
            &format!("MATCH (p:SidProbe) WHERE p.k = {k} RETURN p.v AS v, id(p) AS node"),
            Params::default(),
        )?;
        if rows.is_empty() {
            return Ok(Decision::Abandon(()));
        }
        let v = get_text(&rows[0], "v")?;
        if attempts.get() == 1 {
            write(other, meanwhile);
        }
        if !hold_first(tx, &rows)? {
            return Ok(Decision::Abandon(()));
        }
        let mut params = Params::default();
        params.0.insert("v".into(), Value::String(v));
        params
            .0
            .insert("run".into(), Value::Int(i64::from(attempts.get())));
        tx.run(
            &format!(
                "MATCH (b:SidDecision) WHERE b.k = {k} SET b.v = $v
                 CREATE (:SidDecisionTrace {{k: {k}, v: $v, run: $run}})"
            ),
            params,
        )?;
        Ok(Decision::Commit(()))
    })
    .unwrap();
    let (b, traces) = in_transaction(store, None, |tx| {
        let b = tx.run(
            &format!("MATCH (b:SidDecision) WHERE b.k = {k} RETURN b.v AS v"),
            Params::default(),
        )?;
        let traces = tx.run(
            &format!(
                "MATCH (t:SidDecisionTrace) WHERE t.k = {k}
                 RETURN t.v AS v, t.run AS run ORDER BY t.run"
            ),
            Params::default(),
        )?;
        Ok(Decision::Abandon((
            get_text(&b[0], "v")?,
            traces
                .iter()
                .map(|row| {
                    let Some(Value::Int(run)) = row.get("run") else {
                        panic!("a trace's run: {row:?}");
                    };
                    get_text(row, "v").map(|v| (v, *run))
                })
                .collect::<sid_core::Result<Vec<_>>>()?,
        )))
    })
    .unwrap();
    (b, traces, attempts.get())
}

/// Over the network, a decision on node A written into a dependent record B
/// keeps only what the current A decides: when another session changes A
/// after the snapshot, B holds the decision on the new version and no trace
/// of the old one; when another session deletes A meanwhile, B stays as it
/// was; a change to another node lets the decision through. Bug prevented: a
/// stale decision committed over a newer version of the node it read, or
/// over a node that no longer exists.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_node_changed_or_deleted_by_another_session_is_not_decided_stale() {
    let (namespace, store) = network_store().await;
    let (_, other) = {
        let server = super::Server::connect(&format!("http://{}", test_server()), &namespace)
            .await
            .expect("another session's connection");
        (
            (),
            super::super::Store::Network(std::sync::Arc::new(server)),
        )
    };
    let outcomes = tokio::task::spawn_blocking(move || {
        // A per case (k 1, 3, 5), each with its dependent B, and an
        // unrelated node (k 9).
        for k in [1, 3, 5, 9] {
            write(&store, &format!("CREATE (p:SidProbe {{k: {k}, v: 'old'}})"));
            write(
                &store,
                &format!("CREATE (b:SidDecision {{k: {k}, v: 'none'}})"),
            );
        }
        let changed = decide_on_probe(
            &store,
            &other,
            1,
            "MATCH (p:SidProbe) WHERE p.k = 1 SET p.v = 'new'",
        );
        let deleted = decide_on_probe(
            &store,
            &other,
            3,
            "MATCH (p:SidProbe) WHERE p.k = 3 DETACH DELETE p",
        );
        let unrelated = decide_on_probe(
            &store,
            &other,
            5,
            "MATCH (p:SidProbe) WHERE p.k = 9 SET p.v = 'elsewhere'",
        );
        (changed, deleted, unrelated)
    })
    .await
    .unwrap();
    let (changed, deleted, unrelated) = outcomes;
    assert_eq!(
        changed,
        ("new".to_owned(), vec![("new".to_owned(), 2)], 2),
        "A changed meanwhile: only the second run's decision on the new version stays"
    );
    assert_eq!(
        (deleted.0.as_str(), deleted.1.as_slice()),
        ("none", &[][..]),
        "A deleted meanwhile: B unchanged, nothing decided"
    );
    // The original transaction itself goes through: a refusal on an
    // unrelated change, run again without one, would leave the same B.
    assert_eq!(
        unrelated,
        ("old".to_owned(), vec![("old".to_owned(), 1)], 1),
        "another node changed: the decision goes through on the first run"
    );
}

/// A document written through the network client, committed and read back
/// by a new connection, is a document, while the same bytes written as a
/// binary value come back binary: the two kinds never collapse into one.
/// A document that JSON cannot express is kept whole as well: nested binary,
/// an unsigned integer above `i64::MAX` and the order of an array.
/// Bug prevented: a free-form record stored as bytes (or bytes as a
/// document), so a later reader decodes the wrong kind, or a document
/// changed on the way through a read and a write.
#[tokio::test(flavor = "multi_thread")]
async fn a_document_and_the_same_bytes_as_binary_keep_their_kinds() {
    use super::super::{Decision, Params, document, in_transaction};
    let (namespace, store) = network_store().await;
    let value = serde_json::json!({"n": 5, "s": "t", "a": [true, null]});
    let as_document = document(&value, "doc").unwrap();
    let Value::Document(ref inner) = as_document else {
        panic!("a document value: {as_document:?}");
    };
    let mut bytes = Vec::new();
    rmpv::encode::write_value(&mut bytes, inner).unwrap();
    let rich = Value::Document(rmpv::Value::Map(vec![
        (
            rmpv::Value::from("bin"),
            rmpv::Value::Binary(vec![0, 1, 255]),
        ),
        (rmpv::Value::from("big"), rmpv::Value::from(u64::MAX)),
        (
            rmpv::Value::from("order"),
            rmpv::Value::Array(vec![3.into(), 1.into(), 2.into()]),
        ),
    ]));
    let written = {
        let (doc, bin, rich) = (
            as_document.clone(),
            Value::Binary(bytes.clone()),
            rich.clone(),
        );
        tokio::task::spawn_blocking(move || {
            in_transaction(&store, None, |tx| {
                let mut params = Params::default();
                params.0.insert("doc".into(), doc.clone());
                params.0.insert("bin".into(), bin.clone());
                params.0.insert("rich".into(), rich.clone());
                tx.run(
                    "CREATE (p:SidKinds {doc: $doc, bin: $bin, rich: $rich})",
                    params,
                )?;
                Ok(Decision::Commit(()))
            })
        })
        .await
        .unwrap()
    };
    assert!(written.is_ok(), "the write: {written:?}");
    // A new connection reads what the server committed.
    let (_, reread) = {
        let server = super::Server::connect(&format!("http://{}", test_server()), &namespace)
            .await
            .expect("a new connection");
        (
            (),
            super::super::Store::Network(std::sync::Arc::new(server)),
        )
    };
    // The values as read are written back through the adapter into a second
    // node and committed, then that node is read: a kind lost on the way in
    // either direction shows here.
    let (row, again) = tokio::task::spawn_blocking(move || {
        let read = |label: &str| {
            in_transaction(&reread, None, |tx| {
                let rows = tx.run(
                    &format!("MATCH (p:{label}) RETURN p.doc AS doc, p.bin AS bin, p.rich AS rich"),
                    Params::default(),
                )?;
                Ok(Decision::Abandon(rows.into_iter().next()))
            })
            .unwrap()
            .unwrap_or_else(|| panic!("the {label} node"))
        };
        let row = read("SidKinds");
        in_transaction(&reread, None, |tx| {
            let mut params = Params::default();
            for field in ["doc", "bin", "rich"] {
                params
                    .0
                    .insert(field.into(), row.get(field).cloned().unwrap());
            }
            tx.run(
                "CREATE (p:SidKindsAgain {doc: $doc, bin: $bin, rich: $rich})",
                params,
            )?;
            Ok(Decision::Commit(()))
        })
        .unwrap();
        (row.clone(), read("SidKindsAgain"))
    })
    .await
    .unwrap();
    for (case, read) in [("read", &row), ("written back", &again)] {
        assert_eq!(read.get("doc"), Some(&as_document), "{case}");
        assert_eq!(
            read.get("bin"),
            Some(&Value::Binary(bytes.clone())),
            "{case}"
        );
        assert_eq!(read.get("rich"), Some(&rich), "{case}");
    }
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

/// A document travels as the client's typed document, alone or nested in a
/// list or a map, and comes back the same document, never as bytes.
/// Bug prevented: a document sent as a BINARY property (losing its fields)
/// or refused although the client carries it.
#[test]
fn a_document_parameter_travels_as_a_document() {
    let document = Value::Document(rmpv::Value::Map(vec![
        (rmpv::Value::from("field"), rmpv::Value::from(1)),
        (rmpv::Value::from("bin"), rmpv::Value::Binary(vec![9])),
        (rmpv::Value::from("big"), rmpv::Value::from(u64::MAX)),
    ]));
    let nested = Value::Array(vec![document.clone()]);
    let in_map = Value::Map(BTreeMap::from([("d".to_owned(), document.clone())]));
    for value in [document, nested, in_map] {
        let wire = to_wire(value.clone()).expect("sendable");
        assert_eq!(from_wire(wire).expect("readable"), value);
    }
}
