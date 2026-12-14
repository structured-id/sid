// SPDX-License-Identifier: AGPL-3.0-only
//! The placement on a separately running CoordiNode server, through
//! CoordiNode's network client. A change runs as an interactive transaction
//! on the client's session; its commit carries an operation reference of
//! this process's issuer, so a commit whose answer was lost is resolved by
//! that reference instead of being run again.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

use coordinode_client::{
    BeginOptions, ClientError, CommitOptions, CoordinodeClient, Issuer, OperationOutcome,
    OperationRef, Reason, Transaction, Value as Wire,
};
use coordinode_core::graph::types::Value;
use parking_lot::Mutex;
use sid_core::{Error as SidError, Result as SidResult};
use tokio::runtime::Handle;

use super::Row;

/// How many settled commits pass before the outcomes the server keeps for
/// them are released: each answered commit no longer needs its outcome, and
/// releasing them in rounds costs one call per round instead of per commit.
const RETIRE_EVERY: u64 = 256;

/// A connected CoordiNode server and this process's issuer on it.
pub(crate) struct Server {
    /// Taken only to open a transaction or resolve an operation: the
    /// transactions themselves run on the client's shared session.
    client: Mutex<CoordinodeClient>,
    issuer: Issuer,
    /// The commits whose outcome is not settled yet, by sequence, and how
    /// many settled since the last release.
    outstanding: Mutex<Outstanding>,
    /// The runtime the client's session runs on: a statement blocks a
    /// blocking-pool thread on it, as the embedded engine's calls do.
    runtime: Handle,
}

#[derive(Default)]
struct Outstanding {
    open: BTreeSet<u64>,
    /// Commits whose outcome is unknown and could not be resolved yet: they
    /// stay open, so their outcome is kept, and are resolved again at the
    /// next round.
    unresolved: BTreeMap<u64, OperationRef>,
    settled: u64,
}

impl Outstanding {
    /// Settle `sequence`; true once a round of settlements passed.
    fn settle(&mut self, sequence: u64) -> bool {
        self.open.remove(&sequence);
        self.settled += 1;
        if self.settled < RETIRE_EVERY {
            return false;
        }
        self.settled = 0;
        true
    }

    /// Keep `operation` open until a later resolution settles it.
    fn defer(&mut self, operation: OperationRef) {
        self.unresolved.insert(operation.sequence(), operation);
    }

    /// A deferred operation's outcome is now known.
    fn resolved(&mut self, sequence: u64) {
        self.unresolved.remove(&sequence);
        self.open.remove(&sequence);
    }

    /// The bound below which every outcome may be released: the lowest
    /// number still open, else `next`, the issuer's next number. Every number
    /// handed out is open until settled, so the bound never passes one in
    /// flight or one whose outcome is still to be resolved.
    fn bound(&self, next: u64) -> u64 {
        self.open.first().copied().unwrap_or(next)
    }
}

/// How the commit of an operation ended for the change.
enum Resolution {
    /// Its outcome is known: the operation is settled.
    Settled(SidResult<Committed>),
    /// Its outcome is unknown and resolving it failed within the wait: the
    /// change is not run again, and the operation stays open to be resolved
    /// later by the same reference.
    Pending(SidError),
}

impl Server {
    /// Connect to `endpoint` in `namespace` and enroll this process as a new
    /// issuer incarnation. A process holds no operation of an earlier one:
    /// each change resolves its own commit before it returns.
    pub(crate) async fn connect(endpoint: &str, namespace: &str) -> SidResult<Self> {
        let mut client = CoordinodeClient::builder(endpoint)
            .namespace(namespace)
            .build()
            .await
            .map_err(|e| SidError::Unavailable(format!("CoordiNode server {endpoint}: {e}")))?;
        let issuer = client
            .enroll_issuer(*uuid::Uuid::new_v4().as_bytes(), None)
            .await
            .map_err(client_error)?;
        Ok(Self {
            client: Mutex::new(client),
            issuer,
            outstanding: Mutex::default(),
            runtime: Handle::current(),
        })
    }

    /// Run `future` to its end on the client's runtime. Called only on a
    /// blocking-pool thread, never on the runtime's own workers.
    pub(crate) fn block_on<F: Future>(&self, future: F) -> F::Output {
        self.runtime.block_on(future)
    }

    /// Open a transaction.
    pub(crate) fn begin(&self) -> SidResult<OpenTransaction<'_>> {
        let tx = {
            let mut client = self.client.lock();
            self.block_on(client.begin_with(BeginOptions::default()))
        }
        .map_err(client_error)?;
        Ok(OpenTransaction {
            server: self,
            tx: RefCell::new(Some(tx)),
        })
    }

    /// The next operation reference, open from the moment its number exists:
    /// the number is taken and recorded open under the lock a release bound
    /// is read under, so a concurrent settlement never sees the issuer past
    /// a number that is not open yet and releases it before its commit.
    fn allocate(&self) -> SidResult<OperationRef> {
        let mut outstanding = self.outstanding.lock();
        let operation = self.issuer.allocate().map_err(client_error)?;
        outstanding.open.insert(operation.sequence());
        Ok(operation)
    }

    /// Mark `operation` settled, and release the settled outcomes once a
    /// round of them passed. A release that fails is tried again next round:
    /// it frees server memory and decides nothing.
    fn settle(&self, operation: &OperationRef) {
        if !self.outstanding.lock().settle(operation.sequence()) {
            return;
        }
        self.resolve_deferred();
        let state = self.issuer.state();
        let below = self.outstanding.lock().bound(state.next_sequence);
        let retired = {
            let mut client = self.client.lock();
            self.block_on(client.retire_operations(&state, below))
        };
        if let Err(e) = retired {
            tracing::warn!(error = %e, "releasing settled CoordiNode operation outcomes");
        }
    }

    /// Keep `operation`, whose outcome could not be resolved, open until a
    /// later round resolves it.
    fn defer(&self, operation: OperationRef) {
        self.outstanding.lock().defer(operation);
    }

    /// Resolve again each deferred operation; one now resolved is settled.
    /// The change it carried already returned its failure and is not run
    /// again, whatever the outcome.
    fn resolve_deferred(&self) {
        let deferred: Vec<OperationRef> = self
            .outstanding
            .lock()
            .unresolved
            .values()
            .copied()
            .collect();
        for operation in deferred {
            match self.resolve(&operation) {
                Ok(outcome) => {
                    tracing::info!(%operation, ?outcome, "resolved a CoordiNode commit later");
                    self.outstanding.lock().resolved(operation.sequence());
                }
                Err(e) => {
                    tracing::warn!(%operation, error = %e, "resolving a CoordiNode commit");
                }
            }
        }
    }

    /// Publish SID's uniqueness constraints (name, label, property) and
    /// create its lookups, then refuse unless every constraint is in force
    /// over the stored data within `wait`, as the embedded placement does.
    pub(crate) fn declare_schema(
        &self,
        unique: &[(&str, &str, &str)],
        indexes: &[&str],
        wait: Duration,
    ) -> SidResult<()> {
        use coordinode_client::schema::{self, SchemaPackage};
        let deadline = std::time::Instant::now() + wait;
        let mut client = self.client.lock();
        // A failed constraint stops the opening here, before the lookups: the
        // publication stands and is not repeated, and SID never serves
        // without the uniqueness its writers rely on.
        let publication = published(retry_catalog(
            || {
                self.block_on(
                    client.publish_schema(SchemaPackage {
                        constraints: unique
                            .iter()
                            .map(|(name, label, property)| {
                                schema::unique(*name, *label, [*property])
                            })
                            .collect(),
                        ready_wait: Some(wait),
                        ..SchemaPackage::default()
                    }),
                )
            },
            deadline,
        ))?;
        for statement in indexes {
            match retry_catalog(
                || self.block_on(client.execute_cypher(*statement)),
                deadline,
            ) {
                Ok(_) => {}
                Err(e) if matches!(e.reason(), Some(Reason::CatalogObjectExists)) => {}
                Err(e) => return Err(client_error(e)),
            }
        }
        if let Some(pending) = publication.pending().next() {
            return Err(SidError::Unavailable(format!(
                "the constraint {} is not yet in force over the stored records",
                pending.name
            )));
        }
        Ok(())
    }

    /// How `operation` stands, final: an operation nothing is recorded of is
    /// excluded first, so it can never commit later.
    fn resolve(&self, operation: &OperationRef) -> SidResult<OperationOutcome> {
        let mut client = self.client.lock();
        self.block_on(client.resolve_operation(operation, true))
            .map_err(client_error)
    }
}

/// One open transaction on the server.
pub(crate) struct OpenTransaction<'a> {
    server: &'a Server,
    /// Taken by the commit or the rollback.
    tx: RefCell<Option<Transaction>>,
}

/// How a statement or a commit was refused.
pub(crate) enum Refusal {
    /// For a concurrent transaction: nothing applied, and the whole
    /// transaction runs again. Names the server's reason.
    Contended(&'static str),
    /// A unique value already held; `index` names its constraint.
    Unique { index: String },
    /// Anything else.
    Failed(SidError),
}

/// What a commit established.
pub(crate) enum Committed {
    Yes,
    /// Refused for a concurrent transaction, a unique value taken by a commit
    /// after the transaction began, or proven never applied: the change runs
    /// again. Names why, for a report once retries are exhausted.
    Again(super::Refused),
}

impl OpenTransaction<'_> {
    pub(crate) fn run(
        &self,
        query: &str,
        params: HashMap<String, Value>,
    ) -> Result<Vec<Row>, Refusal> {
        self.statement(query, params, false)
    }

    /// Run a statement that reads for update: every node it reads stays as
    /// this transaction saw it, or the commit is refused as contended.
    pub(crate) fn read_for_update(
        &self,
        query: &str,
        params: HashMap<String, Value>,
    ) -> Result<Vec<Row>, Refusal> {
        self.statement(query, params, true)
    }

    fn statement(
        &self,
        query: &str,
        params: HashMap<String, Value>,
        for_update: bool,
    ) -> Result<Vec<Row>, Refusal> {
        let params = params
            .into_iter()
            .map(|(name, value)| to_wire(value).map(|value| (name, value)))
            .collect::<SidResult<HashMap<_, _>>>()
            .map_err(Refusal::Failed)?;
        let mut slot = self.tx.borrow_mut();
        let tx = slot.as_mut().ok_or_else(|| {
            Refusal::Failed(SidError::Internal("transaction already ended".into()))
        })?;
        let statement = if for_update {
            self.server
                .block_on(tx.execute_for_update(query.to_owned(), params))
        } else {
            self.server
                .block_on(tx.execute_with_params(query.to_owned(), params))
        };
        let rows = statement.map_err(refusal)?;
        rows.into_iter()
            .map(|row| {
                row.into_iter()
                    .map(|(name, value)| from_wire(value).map(|value| (name, value)))
                    .collect::<SidResult<BTreeMap<_, _>>>()
            })
            .collect::<SidResult<Vec<_>>>()
            .map_err(Refusal::Failed)
    }

    /// Commit under a new operation reference; a lost answer is resolved
    /// through it, never by running the change again unresolved.
    pub(crate) fn commit(self, overlap_wait: Option<Duration>) -> SidResult<Committed> {
        let tx = self
            .tx
            .borrow_mut()
            .take()
            .ok_or_else(|| SidError::Internal("transaction already ended".into()))?;
        let operation = self.server.allocate()?;
        let answer = self
            .server
            .block_on(tx.commit(CommitOptions {
                operation: Some(operation),
                expect: Vec::new(),
                overlap_wait,
            }))
            .map(drop);
        match decide(
            &operation,
            answer,
            || self.server.resolve(&operation),
            super::CONFLICT_WAIT,
        ) {
            Resolution::Settled(committed) => {
                self.server.settle(&operation);
                committed
            }
            Resolution::Pending(e) => {
                self.server.defer(operation);
                Err(e)
            }
        }
    }

    /// End it, applying nothing.
    pub(crate) fn rollback(self) -> SidResult<()> {
        match self.tx.borrow_mut().take() {
            Some(tx) => self.server.block_on(tx.rollback()).map_err(client_error),
            None => Ok(()),
        }
    }
}

/// What the commit of `operation` established from its `answer`. An unknown
/// outcome is resolved through `resolve` by the same reference, again after a
/// failed resolution until `wait` passes, and never by running the change
/// again: the commit may have applied, and a new run would apply it twice.
fn decide(
    operation: &OperationRef,
    answer: Result<(), ClientError>,
    mut resolve: impl FnMut() -> SidResult<OperationOutcome>,
    wait: Duration,
) -> Resolution {
    let e = match answer {
        Ok(()) => return Resolution::Settled(Ok(Committed::Yes)),
        Err(e) => e,
    };
    if let ClientError::OperationSettled { outcome, .. } = &e {
        return Resolution::Settled(match outcome {
            OperationOutcome::Committed { .. } => Ok(Committed::Yes),
            outcome => Err(SidError::Storage(format!(
                "CoordiNode operation {operation} settled as {outcome:?}"
            ))),
        });
    }
    // The client reports a lost answer, and a server's own unknown outcome
    // for a commit carrying a reference, as OutcomeUnknown; the predicate
    // covers both forms of a refusal.
    if !e.outcome_unknown() {
        return Resolution::Settled(match refusal(e) {
            Refusal::Contended(class) => Ok(Committed::Again(super::Refused {
                class,
                at: "commit",
            })),
            Refusal::Unique { .. } => Ok(Committed::Again(super::Refused {
                class: "DuplicateKey",
                at: "commit",
            })),
            Refusal::Failed(e) => Err(e),
        });
    }
    let start = std::time::Instant::now();
    let mut attempt = 0;
    loop {
        match resolve() {
            Ok(outcome) => {
                return Resolution::Settled(match outcome {
                    OperationOutcome::Committed { .. } => Ok(Committed::Yes),
                    // Excluded: it never applies, and the change runs again.
                    OperationOutcome::Aborted => Ok(Committed::Again(super::Refused {
                        class: "Aborted",
                        at: "resolution",
                    })),
                    outcome => Err(SidError::Storage(format!(
                        "CoordiNode operation {operation} resolved as {outcome:?}"
                    ))),
                });
            }
            Err(e) if start.elapsed() >= wait => {
                return Resolution::Pending(SidError::Unavailable(format!(
                    "the outcome of CoordiNode operation {operation} is not resolved yet: {e}"
                )));
            }
            Err(_) => {
                attempt += 1;
                std::thread::sleep(super::retry_pause(attempt));
            }
        }
    }
}

/// The publication of SID's schema as the opening reads it: the client
/// reports a constraint its background work could not put in force as
/// `SchemaFailed`, carrying the publication; the opening is refused naming
/// that constraint and its failure, the way the embedded placement does.
fn published(
    answer: Result<coordinode_client::schema::Publication, ClientError>,
) -> SidResult<coordinode_client::schema::Publication> {
    match answer {
        Ok(publication) => Ok(publication),
        Err(ClientError::SchemaFailed { publication }) => {
            let Some(failed) = publication.failed().next() else {
                return Err(SidError::Storage(
                    "CoordiNode reported a failed schema publication naming no object".into(),
                ));
            };
            Err(SidError::Storage(format!(
                "the store cannot hold the constraint {}: {}",
                failed.name, failed.failure
            )))
        }
        Err(e) => Err(client_error(e)),
    }
}

/// Run the catalog statement `run` again while the server refuses it for a
/// concurrent catalog change, until `deadline`. The refusal applied nothing
/// and the server asks for the statement again; SID's schema statements are
/// the same however often they run, so a repeat cannot apply one twice.
fn retry_catalog<T>(
    mut run: impl FnMut() -> Result<T, ClientError>,
    deadline: std::time::Instant,
) -> Result<T, ClientError> {
    let mut attempt = 0;
    loop {
        match run() {
            Err(e)
                if matches!(e.reason(), Some(Reason::TransactionConflict))
                    && std::time::Instant::now() < deadline =>
            {
                attempt += 1;
                std::thread::sleep(super::retry_pause(attempt));
            }
            answer => return answer,
        }
    }
}

/// The refusal `e` is, as the change's retry loop reads it.
fn refusal(e: ClientError) -> Refusal {
    match e.reason() {
        Some(Reason::TransactionConflict) => Refusal::Contended("TransactionConflict"),
        Some(Reason::RevisionMismatch) => Refusal::Contended("RevisionMismatch"),
        Some(Reason::InvariantRefused) => Refusal::Contended("InvariantRefused"),
        Some(Reason::DuplicateKey) => Refusal::Unique {
            index: e
                .server()
                .and_then(|server| server.index())
                .unwrap_or("a unique key")
                .to_owned(),
        },
        _ => Refusal::Failed(client_error(e)),
    }
}

fn client_error(e: ClientError) -> SidError {
    SidError::Storage(format!("CoordiNode: {e}"))
}

/// `value` as the client sends it: a document as the client's typed
/// document, never as bytes or a map, which would store another type.
fn to_wire(value: Value) -> SidResult<Wire> {
    Ok(match value {
        Value::Null => Wire::Null,
        Value::Bool(b) => Wire::Bool(b),
        Value::Int(i) => Wire::Int(i),
        Value::Float(f) => Wire::Float(f),
        Value::String(s) => Wire::String(s),
        Value::Timestamp(t) => Wire::Timestamp(t),
        Value::Binary(b) => Wire::Bytes(b),
        Value::Vector(v) => Wire::Vector(v),
        Value::MultiVector(v) => Wire::MultiVector(v),
        Value::Array(items) => {
            Wire::List(items.into_iter().map(to_wire).collect::<SidResult<_>>()?)
        }
        Value::Map(map) => Wire::Map(
            map.into_iter()
                .map(|(k, v)| to_wire(v).map(|v| (k, v)))
                .collect::<SidResult<_>>()?,
        ),
        Value::Document(document) => Wire::Document(document),
        other => {
            return Err(SidError::Internal(format!(
                "no network form for a {other:?} parameter"
            )));
        }
    })
}

/// A value the client returned, as the adapter reads it.
fn from_wire(value: Wire) -> SidResult<Value> {
    Ok(match value {
        Wire::Null => Value::Null,
        Wire::Bool(b) => Value::Bool(b),
        Wire::Int(i) => Value::Int(i),
        Wire::Float(f) => Value::Float(f),
        Wire::String(s) => Value::String(s),
        Wire::Timestamp(t) => Value::Timestamp(t),
        Wire::Bytes(b) => Value::Binary(b),
        Wire::Document(document) => Value::Document(document),
        Wire::Vector(v) => Value::Vector(v),
        Wire::MultiVector(v) => Value::MultiVector(v),
        Wire::List(items) => {
            Value::Array(items.into_iter().map(from_wire).collect::<SidResult<_>>()?)
        }
        Wire::Map(map) => Value::Map(
            map.into_iter()
                .map(|(k, v)| from_wire(v).map(|v| (k, v)))
                .collect::<SidResult<_>>()?,
        ),
        Wire::Path(_) => {
            return Err(SidError::Storage("a path value in a row SID reads".into()));
        }
    })
}

#[cfg(test)]
mod tests;
