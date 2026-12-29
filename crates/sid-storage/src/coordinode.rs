// SPDX-License-Identifier: AGPL-3.0-only
//! SID's records in CoordiNode, in either placement: the host's own database,
//! through the handle it already holds, or a separately running server,
//! through CoordiNode's network client. Both run under the same contract.
//! Every change runs in one interactive transaction:
//! CoordiNode refuses a commit whose write set another transaction changed
//! since it began, or whose pinned reads ([`Statements::hold`]) changed, and
//! the whole transaction is run again from the start. A plain read is not
//! checked at commit: what a decision rests on is either written or held.
//! A decision on the absence of children cannot hold what is not there, so
//! every child creation claims its parent ([`Statements::claim`]) and the
//! parent's deletion, which writes the parent, conflicts with it.

use std::cell::Cell;
use std::collections::HashMap;
use std::sync::Arc;

#[cfg(feature = "storage-coordinode")]
use coordinode_core::graph::node::NodeId;
use coordinode_core::graph::types::Value;
#[cfg(feature = "storage-coordinode")]
use coordinode_embed::db::TransactionOptions;
#[cfg(feature = "storage-coordinode")]
use coordinode_embed::{Database, DatabaseError, TransactionId};
use jiff::Timestamp;
use sid_core::models::MutationContext;
use sid_core::{Error as SidError, Result as SidResult};

mod audit;
mod authorization_operation;
mod backend;
mod binding;
mod branding;
mod ceremony;
mod consent;
mod credential;
mod device;
mod directory;
mod enrollment;
mod entry_connection;
mod flow;
mod history;
mod history_keys;

pub use history_keys::CoordinodeHistoryKeyStore;
mod admitted_disclosure;
mod binding_disclosure;
mod instance_secret;
mod job_lock;
mod keys;
mod lifecycle;
mod login_policy;
mod machine;
mod maintenance;
#[cfg(feature = "storage-coordinode-network")]
mod network;
mod operation;
mod platform_ca;
mod principal;
mod profile;
mod project;
mod rbac;
mod registry;
mod reset;
mod schema;
mod scim;
mod session;
mod signals;
mod site_enrollment;
mod web_settings;
mod work;

#[cfg(all(test, feature = "storage-coordinode"))]
mod tests;

/// How long one change keeps running again after conflicts before it is
/// reported. A conflict is refused for a claim or commit of another
/// transaction and clears only when that one ends, which under load takes as
/// long as the other's statements do: a bound on time, not on a count of
/// short pauses, lets contending writers each land in turn however slowly
/// they run, and still reports a store that never lets the change through.
const CONFLICT_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The first pause before a run again; it doubles each round up to 512 times
/// this, plus as much again at random.
const RETRY_PAUSE: std::time::Duration = std::time::Duration::from_micros(50);

/// The pause before run `attempt` of a conflicted change: doubles with the
/// round so a long-held claim is waited out with few runs, and a random part
/// of the same size keeps two changes that conflict with each other from
/// waking together and conflicting again every round.
fn retry_pause(attempt: u32) -> std::time::Duration {
    // Only a run again pauses: the first run is attempt 0.
    debug_assert!(attempt > 0);
    let base = RETRY_PAUSE * (1u32 << (attempt - 1).min(9));
    let base_nanos = u64::try_from(base.as_nanos()).unwrap_or(u64::MAX);
    // Any 64 random bits; a v4 identifier carries 122.
    let random = uuid::Uuid::new_v4().as_u64_pair().0;
    base + std::time::Duration::from_nanos(random % base_nanos.max(1))
}

/// How long a commit of a node every change holds waits for the changes
/// already admitted to land. Each of them is one short commit; the bound only
/// keeps a stuck store from pinning the caller's thread.
const SETTING_TURN_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// How long a transaction waits at its start for the commits already under
/// way to land, so that it reads every one answered before it. Each lands in
/// one short write; past this the start fails instead of reading older state.
#[cfg(feature = "storage-coordinode")]
const LANDING_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// SID's storage in CoordiNode.
#[derive(Clone)]
pub struct CoordinodeBackend {
    store: Store,
}

/// Where SID's records are served from.
#[derive(Clone)]
enum Store {
    /// The host's own database.
    #[cfg(feature = "storage-coordinode")]
    Embedded(Arc<Database>),
    /// A separately running server.
    #[cfg(feature = "storage-coordinode-network")]
    Network(Arc<network::Server>),
}

impl CoordinodeBackend {
    /// SID's storage in `db`, the host's own database. Declares the schema
    /// SID's records need, a part declared before kept as it is, and returns
    /// only once its constraints hold: a store that cannot hold them is
    /// refused before anything is served.
    #[cfg(feature = "storage-coordinode")]
    pub async fn new(db: Arc<Database>) -> SidResult<Self> {
        Self::open(Store::Embedded(db)).await
    }

    /// SID's storage on the CoordiNode server at `endpoint`, in its
    /// namespace `namespace`, with the same schema check as [`Self::new`].
    #[cfg(feature = "storage-coordinode-network")]
    pub async fn connect(endpoint: &str, namespace: &str) -> SidResult<Self> {
        let server = network::Server::connect(endpoint, namespace).await?;
        Self::open(Store::Network(Arc::new(server))).await
    }

    async fn open(store: Store) -> SidResult<Self> {
        let backend = Self { store };
        backend
            .blocking(schema::declare)
            .await
            .map_err(|e| at_stage("schema publication", e))?;
        backend
            .transaction(operation::init_state)
            .await
            .map_err(|e| at_stage("operation state", e))?;
        backend
            .transaction(maintenance::init_state)
            .await
            .map_err(|e| at_stage("maintenance level", e))?;
        backend
            .transaction(principal::init_email_policy)
            .await
            .map_err(|e| at_stage("email policy", e))?;
        backend
            .transaction(project::init_system_project)
            .await
            .map_err(|e| at_stage("system project", e))?;
        backend
            .transaction(credential::init_cutoff)
            .await
            .map_err(|e| at_stage("credential cutoff", e))?;
        backend
            .transaction(enrollment::init_policies)
            .await
            .map_err(|e| at_stage("enrollment policies", e))?;
        Ok(backend)
    }

    /// The host's own database this storage is in; refused for a server
    /// placement, which shares no transaction with the host.
    #[cfg(feature = "storage-coordinode")]
    fn embedded(&self) -> SidResult<&Database> {
        match &self.store {
            Store::Embedded(db) => Ok(db),
            #[cfg(feature = "storage-coordinode-network")]
            Store::Network(_) => Err(SidError::InvalidState(
                "a host transaction needs the embedded placement".into(),
            )),
        }
    }

    /// Run `f` on the store off the async runtime: CoordiNode's embedded
    /// API blocks the calling thread, and a server statement blocks on its
    /// answer the same way.
    async fn blocking<T, F>(&self, f: F) -> SidResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&Store) -> SidResult<T> + Send + 'static,
    {
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || f(&store))
            .await
            .map_err(|e| SidError::Internal(format!("CoordiNode call: {e}")))?
    }

    /// Run `change` in a transaction and commit what it decided, again from
    /// the start whenever the commit conflicts.
    async fn transaction<T, F>(&self, change: F) -> SidResult<T>
    where
        T: Send + 'static,
        F: FnMut(&Statements<'_>) -> SidResult<Decision<T>> + Send + 'static,
    {
        self.blocking(move |store| in_transaction(store, None, change))
            .await
    }

    /// [`Self::transaction`] for a write of a node every change holds at its
    /// commit ([`Statements::hold`]): the commit waits its turn behind the
    /// changes already admitted and reserves the node, so changes arriving
    /// later run again after it. Refused at once instead, it loses to
    /// whichever change is in flight and, under steady writes, never commits.
    async fn setting_transaction<T, F>(&self, change: F) -> SidResult<T>
    where
        T: Send + 'static,
        F: FnMut(&Statements<'_>) -> SidResult<Decision<T>> + Send + 'static,
    {
        self.blocking(move |store| in_transaction(store, Some(SETTING_TURN_WAIT), change))
            .await
    }

    /// Run `read` in a transaction that writes nothing.
    async fn read<T, F>(&self, mut read: F) -> SidResult<T>
    where
        T: Send + 'static,
        F: FnMut(&Statements<'_>) -> SidResult<T> + Send + 'static,
    {
        self.transaction(move |tx| read(tx).map(Decision::Abandon))
            .await
    }

    /// [`Self::read`] of the records `keys` name: no keys, no transaction, so
    /// the answer to an empty batch needs no store.
    async fn read_for_keys<T, F>(&self, keys: Vec<Value>, mut read: F) -> SidResult<Vec<T>>
    where
        T: Send + 'static,
        F: FnMut(&Statements<'_>, &[Value]) -> SidResult<Vec<T>> + Send + 'static,
    {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        self.read(move |tx| read(tx, &keys)).await
    }

    /// Commit `ctx` with whatever `change` wrote in the same transaction:
    /// its audit record on `chain`, its command completion and its owed
    /// work, all of it or none.
    async fn mutate<F>(&self, chain: String, ctx: MutationContext, mut change: F) -> SidResult<()>
    where
        F: FnMut(&Statements<'_>) -> SidResult<()> + Send + 'static,
    {
        self.transaction(move |tx| {
            change(tx)?;
            finalize(tx, &chain, ctx.clone())?;
            Ok(Decision::Commit(()))
        })
        .await
    }
}

/// What every mutation commits besides its own state, in its transaction.
fn finalize(tx: &Statements<'_>, chain: &str, ctx: MutationContext) -> SidResult<()> {
    // The authority first: a write whose actor or policy changed commits
    // nothing. What the fence names is held for the commit.
    match ctx.fence {
        Some(sid_core::models::ActorFence::Connector {
            connector,
            revision,
            credential,
        }) => machine::check_connector_fence(tx, connector, revision, credential)?,
        Some(sid_core::models::ActorFence::LoginPolicy { epoch }) => {
            login_policy::check_fence(tx, epoch)?
        }
        Some(sid_core::models::ActorFence::Authority(basis)) => rbac::check_authority(tx, &basis)?,
        Some(sid_core::models::ActorFence::Session {
            session,
            profile,
            fresh_until,
            assignment,
        }) => {
            session::check_fence(tx, session, profile, fresh_until)?;
            if let Some(assignment) = assignment {
                principal::check_fence(tx, &assignment)?;
            }
        }
        Some(sid_core::models::ActorFence::Assignment(assignment)) => {
            principal::check_fence(tx, &assignment)?
        }
        None => {}
    }
    // Then the completion: a keyed command another commit already completed
    // commits nothing, not even its audit or work.
    if let Some(completion) = &ctx.operation {
        operation::record(tx, completion)?;
    }
    // The ceremony it completes, once: a retry of a committed command was
    // answered above, and a ceremony gone or changed meanwhile completes
    // nothing.
    if let Some(ceremony) = &ctx.ceremony {
        ceremony::consume(tx, ceremony)?;
    }
    // The credential state it spends, exactly as read.
    if let Some(spend) = &ctx.spend {
        credential::spend(tx, spend)?;
    }
    // The native session's first generation, beside the session it renews.
    if let Some(generation) = &ctx.generation {
        session::insert_generation(tx, generation)?;
    }
    audit::append(tx, chain, ctx.audit, Timestamp::now())?;
    for owed in &ctx.work {
        work::insert(tx, owed)?;
    }
    // A change under a maintenance level commits nothing.
    maintenance::check(tx, ctx.purpose)
}

/// What a transaction's body decided.
pub(super) enum Decision<T> {
    /// Commit its writes and answer `T`.
    Commit(T),
    /// Write nothing and answer `T`.
    Abandon(T),
}

/// The statements of one open transaction.
/// Why a run of a change was refused and runs again: the store's reason and
/// where it came (a statement, the commit, the resolution of a lost commit
/// answer). Kept for the report once the runs are exhausted; it names no
/// query or value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Refused {
    pub(super) class: &'static str,
    pub(super) at: &'static str,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} at {}", self.class, self.at)
    }
}

pub(super) struct Statements<'a> {
    tx: Tx<'a>,
    /// Set when a statement was refused for a concurrent transaction: the
    /// whole transaction runs again rather than failing.
    contended: Cell<bool>,
    /// Why, for the report once the runs are exhausted.
    refused: Cell<Option<Refused>>,
    /// The turn of the audit chain whose head the transaction wrote, a node
    /// every change of that chain writes: its commit waits behind the commits
    /// already admitted instead of being refused at once, and after a
    /// conflict its runs again queue behind the chain's other writers.
    turn: Cell<Option<usize>>,
}

/// One open transaction in its placement.
enum Tx<'a> {
    #[cfg(feature = "storage-coordinode")]
    Embedded {
        db: &'a Database,
        id: TransactionId,
        /// A time drawn before the transaction began: every commit at or
        /// before it is in the transaction's snapshot, or not yet in the
        /// store at all.
        snapshot_floor: u64,
    },
    #[cfg(feature = "storage-coordinode-network")]
    Network(network::OpenTransaction<'a>),
}

/// Begin a transaction on the host's own database: its id, and the time every
/// commit at or before which is in its snapshot.
#[cfg(feature = "storage-coordinode")]
fn begin_embedded(db: &Database) -> SidResult<(TransactionId, u64)> {
    // Every commit answered before this call is at or below this time.
    let snapshot_floor = db.read_ts().as_raw();
    // Named as the bound of what the transaction reads. Without it the store
    // waits only milliseconds for commits still landing and then hands out an
    // older snapshot, which misses commits already answered: a revocation, a
    // lock or a claim the caller has just made.
    let id = db
        .begin_transaction_with(&TransactionOptions {
            after_ts: Some(snapshot_floor),
            deadline: Some(std::time::Instant::now() + LANDING_WAIT),
            ..TransactionOptions::trusted()
        })
        .map_err(storage)?;
    Ok((id, snapshot_floor))
}

impl<'a> Statements<'a> {
    /// Begin a transaction in `store`.
    fn begin(store: &'a Store) -> SidResult<Self> {
        let tx = match store {
            #[cfg(feature = "storage-coordinode")]
            Store::Embedded(db) => {
                let (id, snapshot_floor) = begin_embedded(db)?;
                Tx::Embedded {
                    db,
                    id,
                    snapshot_floor,
                }
            }
            #[cfg(feature = "storage-coordinode-network")]
            Store::Network(server) => Tx::Network(server.begin()?),
        };
        Ok(Self {
            tx,
            contended: Cell::new(false),
            refused: Cell::new(None),
            turn: Cell::new(None),
        })
    }

    /// Commit what the transaction wrote: `Ok` once it landed, `Err` with
    /// why when it was refused for a concurrent transaction (a unique value
    /// taken after the snapshot included) and applied nothing, so the change
    /// runs again. A commit of the chain's head waits its turn behind the
    /// commits already admitted.
    fn commit(self, overlap_wait: Option<std::time::Duration>) -> SidResult<Result<(), Refused>> {
        let overlap_wait = overlap_wait.or(self.turn.get().is_some().then_some(SETTING_TURN_WAIT));
        match self.tx {
            #[cfg(feature = "storage-coordinode")]
            Tx::Embedded { db, id, .. } => {
                let options = coordinode_embed::db::CommitOptions {
                    overlap_wait,
                    ..Default::default()
                };
                match db.commit_transaction_with(id, &options) {
                    Ok(_) => Ok(Ok(())),
                    // A statement already refuses a value its snapshot shows
                    // held, so a unique value refused at commit was taken by
                    // a commit after the snapshot. The commit applied
                    // nothing; the run again decides on what that commit left.
                    Err(e)
                        if contention(&e) || matches!(e, DatabaseError::UniqueViolation { .. }) =>
                    {
                        Ok(Err(Refused {
                            class: embedded_class(&e),
                            at: "commit",
                        }))
                    }
                    Err(e) => Err(storage(e)),
                }
            }
            #[cfg(feature = "storage-coordinode-network")]
            Tx::Network(tx) => Ok(match tx.commit(overlap_wait)? {
                network::Committed::Yes => Ok(()),
                network::Committed::Again(refused) => Err(refused),
            }),
        }
    }

    /// End the transaction, applying nothing.
    fn rollback(self) -> SidResult<()> {
        match self.tx {
            #[cfg(feature = "storage-coordinode")]
            Tx::Embedded { db, id, .. } => db.rollback_transaction(id).map_err(storage),
            #[cfg(feature = "storage-coordinode-network")]
            Tx::Network(tx) => tx.rollback(),
        }
    }
}

/// The turns of contending writers of one audit chain in this process, one
/// per chain hash bucket: a writer that lost a conflict on its chain's head
/// takes its bucket's turn before running again and keeps it until its
/// change ends, so the chain's writers land one after another instead of
/// each rerun losing to the next. The store still decides every commit (a
/// writer in another process stays contended only by its own conflicts);
/// chains sharing a bucket only queue their reruns together.
static CHAIN_TURNS: [parking_lot::Mutex<()>; 64] = [const { parking_lot::Mutex::new(()) }; 64];

impl Statements<'_> {
    /// Commit this transaction in turn for `chain`: it writes the chain's
    /// head, which every concurrent change of the chain writes too. Refused
    /// at once, a commit loses to whichever one is in flight, and under
    /// steady writers it never lands.
    pub(super) fn take_turn(&self, chain: &str) {
        use std::hash::{Hash as _, Hasher as _};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        chain.hash(&mut hasher);
        const BUCKETS: u64 = CHAIN_TURNS.len() as u64;
        let bucket = usize::try_from(hasher.finish() % BUCKETS)
            .expect("a bucket below the turn count fits a usize");
        self.turn.set(Some(bucket));
    }

    pub(super) fn run(&self, query: &str, params: Params) -> SidResult<Vec<Row>> {
        self.execute(query, params, false)
    }

    /// The rows `query` answers for `keys`, which it names as `$keys`: a
    /// bounded batch of them per statement, not one statement per key, as on
    /// a CoordiNode server each statement is a round trip. No statement runs
    /// for no keys. A key given twice may answer twice.
    pub(super) fn run_for_keys(&self, query: &str, keys: &[Value]) -> SidResult<Vec<Row>> {
        /// Keys per statement: bounds the statement's parameters.
        const BATCH: usize = 1024;
        let mut rows = Vec::new();
        for batch in keys.chunks(BATCH) {
            rows.extend(self.run(
                query,
                Params::default().with("keys", Value::Array(batch.to_vec())),
            )?);
        }
        Ok(rows)
    }

    /// Run a statement creating a uniquely keyed record this transaction
    /// looked for and did not find. A collision on its key means another
    /// commit created it after the snapshot was taken: the transaction runs
    /// again and then finds it, instead of failing.
    pub(super) fn create_absent(&self, query: &str, params: Params) -> SidResult<Vec<Row>> {
        self.execute(query, params, true)
    }

    /// Run a statement; `absent` reads a unique-key collision as a record
    /// created after the snapshot, so the transaction runs again.
    fn execute(&self, query: &str, params: Params, absent: bool) -> SidResult<Vec<Row>> {
        match &self.tx {
            #[cfg(feature = "storage-coordinode")]
            Tx::Embedded { db, id, .. } => db
                .execute_in_transaction(*id, query, Some(params.0))
                .map_err(|e| {
                    if contention(&e)
                        || (absent && matches!(e, DatabaseError::UniqueViolation { .. }))
                    {
                        self.again(embedded_class(&e), "statement");
                    }
                    storage(e)
                }),
            #[cfg(feature = "storage-coordinode-network")]
            Tx::Network(tx) => tx
                .run(query, params.0)
                .map_err(|refusal| self.refused(refusal, absent)),
        }
    }

    /// A network statement's refusal as an error; a refusal for a concurrent
    /// transaction (and, when `absent`, a unique-key collision) marks the
    /// transaction to run again.
    #[cfg(feature = "storage-coordinode-network")]
    fn refused(&self, refusal: network::Refusal, absent: bool) -> SidError {
        match refusal {
            network::Refusal::Contended(class) => {
                self.again(class, "statement");
                SidError::Storage(format!(
                    "CoordiNode: refused for a concurrent transaction ({class})"
                ))
            }
            network::Refusal::Unique { index } => {
                if absent {
                    self.again("DuplicateKey", "statement");
                }
                SidError::Conflict(format!("{index} already exists"))
            }
            network::Refusal::Failed(e) => e,
        }
    }

    /// Mark the transaction to run again, for `class` refused at `at`.
    fn again(&self, class: &'static str, at: &'static str) {
        self.contended.set(true);
        self.refused.set(Some(Refused { class, at }));
    }

    /// Commit only while the node `node` (its `id(n)`) stays as it is now:
    /// a decision built on it is refused, and run again, when another commit
    /// changed or deleted it meanwhile. `false` when it is gone already.
    pub(super) fn hold(&self, node: i64) -> SidResult<bool> {
        match &self.tx {
            #[cfg(feature = "storage-coordinode")]
            Tx::Embedded {
                db,
                id,
                snapshot_floor,
            } => {
                let node = NodeId::from_raw(
                    u64::try_from(node)
                        .map_err(|_| SidError::Storage(format!("bad node id {node}")))?,
                );
                let Some(version) = db.node_version(node).map_err(storage)? else {
                    return Ok(false);
                };
                // A version written after the snapshot is not the one the
                // decision read: holding it would commit that decision over
                // the newer node.
                if version > *snapshot_floor {
                    self.again("RevisionMismatch", "hold");
                    return Err(SidError::Storage(
                        "a held node changed since the transaction began".into(),
                    ));
                }
                db.expect_node_version(*id, node, Some(version))
                    .map_err(storage)?;
                Ok(true)
            }
            // Read for update inside the transaction: the server protects the
            // version this read saw (from the transaction's own view) and
            // refuses the commit when another commit changed or deleted the
            // node, before or after this read.
            #[cfg(feature = "storage-coordinode-network")]
            Tx::Network(tx) => {
                let rows = tx
                    .read_for_update(
                        "MATCH (n) WHERE id(n) = $node RETURN id(n) AS node",
                        Params::default().with("node", Value::Int(node)).0,
                    )
                    .map_err(|refusal| self.refused(refusal, false))?;
                Ok(!rows.is_empty())
            }
        }
    }

    /// Hold the parent node `node` for a child this transaction creates, and
    /// write it: a deletion of the parent that read its children before this
    /// commit then conflicts and runs again, seeing the child. A hold alone
    /// would leave that deletion's decision, built on no child, unchecked.
    pub(super) fn claim(&self, node: i64) -> SidResult<bool> {
        if !self.hold(node)? {
            return Ok(false);
        }
        // The owner's `turn`, as the owners of other records take it.
        self.run(
            "MATCH (n) WHERE id(n) = $node SET n.turn = coalesce(n.turn, 0) + 1",
            Params::default().with("node", Value::Int(node)),
        )?;
        Ok(true)
    }
}

/// Why a write in a [`HostTransaction`] or its commit did not report success.
#[cfg(feature = "storage-coordinode")]
#[derive(Debug)]
pub enum HostWriteError {
    /// Refused for a concurrent transaction: nothing applied, and the host
    /// runs its whole attempt again, beginning a new transaction.
    Contended,
    /// Refused before anything was committed (the registration as it
    /// stands, or a failed statement): nothing applied, and the host ends
    /// its attempt with [`HostTransaction::rollback`].
    Refused(SidError),
    /// The commit failed for a reason that does not establish whether it
    /// applied. The host settles the outcome from its own operation record,
    /// not by assuming a rollback; it neither rolls back nor writes again
    /// before that.
    Unknown(SidError),
}

/// A transaction a host runs on the database SID's records live in, so its
/// own writes and the SID records it asks for commit together or not at all.
/// The host runs its own statements under [`HostTransaction::id`] and has
/// SID's records written through this type's methods. The shared database
/// and transaction give the host's process no access it lacks anyway: this
/// type is how SID's records are written correctly, not an access boundary.
/// CoordiNode's API blocks the calling thread: call it off an async runtime.
#[cfg(feature = "storage-coordinode")]
pub struct HostTransaction<'a> {
    id: TransactionId,
    statements: Statements<'a>,
}

#[cfg(feature = "storage-coordinode")]
impl<'a> HostTransaction<'a> {
    /// Begin one on `db`, a database a [`CoordinodeBackend`] serves.
    pub fn begin(db: &'a Database) -> SidResult<Self> {
        let (id, snapshot_floor) = begin_embedded(db)?;
        Ok(Self {
            id,
            statements: Statements {
                tx: Tx::Embedded {
                    db,
                    id,
                    snapshot_floor,
                },
                contended: Cell::new(false),
                refused: Cell::new(None),
                turn: Cell::new(None),
            },
        })
    }

    /// The transaction the host runs its own statements in.
    pub fn id(&self) -> TransactionId {
        self.id
    }

    /// Write `registration`, already verified, with everything a
    /// [`CoordinodeBackend`] commits with it: its admission under the policy
    /// in force, the uniqueness of its identifier, and `ctx` (its audit,
    /// owed work, operation completion and spent ceremony). Nothing is
    /// committed here, so every error is [`HostWriteError::Contended`] or
    /// [`HostWriteError::Refused`].
    pub fn register_profile(
        &self,
        registration: &sid_core::models::NewRegistration,
        ctx: MutationContext,
    ) -> Result<(), HostWriteError> {
        let written = registration.check_reference().and_then(|()| {
            let chain = format!("profile:{}", registration.profile.id);
            enrollment::register(&self.statements, registration, &ctx.audit)?;
            finalize(&self.statements, &chain, ctx)
        });
        written.map_err(|e| self.refusal(e))
    }

    /// Commit the host's writes and SID's together.
    pub fn commit(self) -> Result<(), HostWriteError> {
        // As `in_transaction`: an audit append commits in turn behind the
        // commits already admitted, and a refusal for a concurrent
        // transaction (a unique value taken after the snapshot included)
        // applied nothing. A host's conflict is reported to the host, which
        // runs its claim again; it takes no chain turn here. Any other
        // failure of the commit itself leaves its outcome unestablished.
        match self.statements.commit(None) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(HostWriteError::Contended),
            Err(e) => Err(HostWriteError::Unknown(e)),
        }
    }

    /// End it, applying nothing.
    pub fn rollback(self) -> SidResult<()> {
        self.statements.rollback()
    }

    fn refusal(&self, e: SidError) -> HostWriteError {
        if self.statements.contended.get() {
            HostWriteError::Contended
        } else {
            HostWriteError::Refused(e)
        }
    }
}

/// One result row, by column name (CoordiNode's row shape).
pub(super) type Row = std::collections::BTreeMap<String, Value>;

/// Statement parameters by name.
#[derive(Default, Clone)]
pub(super) struct Params(HashMap<String, Value>);

impl Params {
    pub(super) fn with(mut self, name: &str, value: Value) -> Self {
        self.0.insert(name.to_owned(), value);
        self
    }
}

fn in_transaction<T, F>(
    store: &Store,
    overlap_wait: Option<std::time::Duration>,
    mut change: F,
) -> SidResult<T>
where
    F: FnMut(&Statements<'_>) -> SidResult<Decision<T>>,
{
    let mut started = std::time::Instant::now();
    // The chain turn this change queued for after a conflict, held until it
    // ends; and the chain the last conflicted run wrote, if any.
    let mut queued: Option<parking_lot::MutexGuard<'static, ()>> = None;
    let mut conflicted_turn: Option<usize> = None;
    // Why the last run was refused, for the report once the runs end.
    let mut last: Option<Refused> = None;
    for attempt in 0u32.. {
        if attempt > 0 {
            // A run that conflicted on its chain's head waits for the chain's
            // other writers in this process first: they land one after
            // another, and the conflicts counted from here are the store's.
            if queued.is_none()
                && let Some(bucket) = conflicted_turn
            {
                queued = Some(CHAIN_TURNS[bucket].lock());
                started = std::time::Instant::now();
            }
            if started.elapsed() >= CONFLICT_WAIT {
                break;
            }
            // A refusal for a claim another transaction holds clears only
            // when that one ends: give it the time, longer each round.
            std::thread::sleep(retry_pause(attempt));
        }
        let statements = Statements::begin(store)?;
        let decided = match change(&statements) {
            Ok(decided) => decided,
            Err(e) => {
                let contended = statements.contended.get();
                let refused = statements.refused.get();
                let turn = statements.turn.get();
                // A failed statement already ended the transaction on the
                // store: its rollback has nothing left to apply.
                if let Err(ended) = statements.rollback() {
                    tracing::debug!(error = %ended, "rollback after a failed CoordiNode statement");
                }
                if contended {
                    conflicted_turn = turn;
                    last = refused;
                    continue;
                }
                return Err(e);
            }
        };
        match decided {
            Decision::Abandon(answer) => {
                statements.rollback()?;
                return Ok(answer);
            }
            Decision::Commit(answer) => {
                let turn = statements.turn.get();
                match statements.commit(overlap_wait)? {
                    Ok(()) => return Ok(answer),
                    Err(refused) => last = Some(refused),
                }
                conflicted_turn = turn;
            }
        }
    }
    Err(SidError::Storage(match last {
        Some(refused) => format!(
            "CoordiNode transaction kept conflicting for {CONFLICT_WAIT:?}; last refused: {refused}"
        ),
        None => format!("CoordiNode transaction kept conflicting for {CONFLICT_WAIT:?}"),
    }))
}

/// A refusal caused by a concurrent transaction, which nothing applied and
/// a run again resolves on what that transaction left.
/// `e` naming the step of opening SID's storage it stopped at; its kind is
/// kept.
fn at_stage(stage: &str, e: SidError) -> SidError {
    match e {
        SidError::Storage(text) => SidError::Storage(format!("opening at {stage}: {text}")),
        SidError::Unavailable(text) => SidError::Unavailable(format!("opening at {stage}: {text}")),
        other => other,
    }
}

/// The reason of an embedded refusal a run again answers, by its name.
#[cfg(feature = "storage-coordinode")]
fn embedded_class(e: &DatabaseError) -> &'static str {
    match e {
        DatabaseError::TransactionConflict { .. } => "TransactionConflict",
        DatabaseError::RevisionMismatch { .. } => "RevisionMismatch",
        DatabaseError::InvariantRefused { .. } => "InvariantRefused",
        DatabaseError::UniqueViolation { .. } => "DuplicateKey",
        _ => "Other",
    }
}

#[cfg(feature = "storage-coordinode")]
fn contention(e: &DatabaseError) -> bool {
    matches!(
        e,
        DatabaseError::TransactionConflict { .. }
            | DatabaseError::RevisionMismatch { .. }
            | DatabaseError::InvariantRefused { .. }
    )
}

#[cfg(feature = "storage-coordinode")]
fn storage(e: DatabaseError) -> SidError {
    match e {
        // A unique key already held: the record exists. The index names it;
        // the value is the caller's input and stays out of the message.
        DatabaseError::UniqueViolation { index, .. } => {
            SidError::Conflict(format!("{index} already exists"))
        }
        e => SidError::Storage(format!("CoordiNode: {e}")),
    }
}

// ─── Values ───

/// The node key of `key` in `namespace`: the namespace's length first, so
/// no two pairs share one.
pub(super) fn slot(namespace: &str, key: &str) -> SidResult<Vec<u8>> {
    let length = u32::try_from(namespace.len())
        .map_err(|_| SidError::Validation("namespace too long".into()))?;
    let mut slot = Vec::with_capacity(4 + namespace.len() + key.len());
    slot.extend_from_slice(&length.to_be_bytes());
    slot.extend_from_slice(namespace.as_bytes());
    slot.extend_from_slice(key.as_bytes());
    Ok(slot)
}

/// A UUID as its 16 bytes.
pub(super) fn uuid(id: &uuid::Uuid) -> Value {
    Value::Binary(id.as_bytes().to_vec())
}

pub(super) fn opt_uuid(id: Option<&uuid::Uuid>) -> Value {
    id.map_or(Value::Null, uuid)
}

/// Key bytes of `parts`, each prefixed by its length, so no two lists of
/// parts share one.
pub(super) fn key(parts: &[&[u8]]) -> SidResult<Value> {
    let mut key = Vec::with_capacity(parts.iter().map(|p| 4 + p.len()).sum());
    for part in parts {
        let length = u32::try_from(part.len())
            .map_err(|_| SidError::Validation("key part too long".into()))?;
        key.extend_from_slice(&length.to_be_bytes());
        key.extend_from_slice(part);
    }
    Ok(Value::Binary(key))
}

/// A structured value as a CoordiNode document, never as serialized text.
pub(super) fn document<T: serde::Serialize>(value: &T, name: &str) -> SidResult<Value> {
    // Structs as maps by field name: positional fields would shift into the
    // place of one left out (`skip_serializing_if`).
    let bytes =
        rmp_serde::to_vec_named(value).map_err(|e| SidError::Validation(format!("{name}: {e}")))?;
    rmpv::decode::read_value(&mut bytes.as_slice())
        .map(Value::Document)
        .map_err(|e| SidError::Internal(format!("{name}: {e}")))
}

/// The structured value the document `name` of `row` holds.
pub(super) fn get_document<T: serde::de::DeserializeOwned>(row: &Row, name: &str) -> SidResult<T> {
    match field(row, name)? {
        // Read back by the codec that wrote it.
        Value::Document(document) => {
            let mut bytes = Vec::new();
            rmpv::encode::write_value(&mut bytes, document)
                .map_err(|e| SidError::Storage(format!("{name}: {e}")))?;
            rmp_serde::from_slice(&bytes).map_err(|e| SidError::Storage(format!("{name}: {e}")))
        }
        other => Err(SidError::Storage(format!(
            "{name} is not a document: {other:?}"
        ))),
    }
}

pub(super) fn texts(values: &[String]) -> Value {
    Value::Array(values.iter().cloned().map(Value::String).collect())
}

pub(super) fn get_uuid(row: &Row, name: &str) -> SidResult<uuid::Uuid> {
    uuid::Uuid::from_slice(&get_bytes(row, name)?)
        .map_err(|e| SidError::Storage(format!("{name} is no UUID: {e}")))
}

pub(super) fn get_opt_uuid(row: &Row, name: &str) -> SidResult<Option<uuid::Uuid>> {
    get_opt_bytes(row, name)?
        .map(|b| {
            uuid::Uuid::from_slice(&b)
                .map_err(|e| SidError::Storage(format!("{name} is no UUID: {e}")))
        })
        .transpose()
}

/// A typed identifier stored in `name`; bytes that are not that kind are an
/// error, never a default.
pub(super) fn get_id<T>(row: &Row, name: &str) -> SidResult<T>
where
    T: TryFrom<uuid::Uuid, Error = sid_ids::IdError>,
{
    T::try_from(get_uuid(row, name)?).map_err(|e| SidError::Storage(format!("{name}: {e}")))
}

/// A typed identifier stored in `name`, or none.
pub(super) fn get_opt_id<T>(row: &Row, name: &str) -> SidResult<Option<T>>
where
    T: TryFrom<uuid::Uuid, Error = sid_ids::IdError>,
{
    get_opt_uuid(row, name)?
        .map(|u| T::try_from(u).map_err(|e| SidError::Storage(format!("{name}: {e}"))))
        .transpose()
}

pub(super) fn get_texts(row: &Row, name: &str) -> SidResult<Vec<String>> {
    match field(row, name)? {
        Value::Array(items) => items
            .iter()
            .map(|item| match item {
                Value::String(s) => Ok(s.clone()),
                other => Err(SidError::Storage(format!("{name} holds {other:?}"))),
            })
            .collect(),
        other => Err(SidError::Storage(format!(
            "{name} is not a list: {other:?}"
        ))),
    }
}

/// A stored name of an owning enum; an unknown one is an error, never a
/// default.
pub(super) fn get_parsed<T: std::str::FromStr<Err = String>>(
    row: &Row,
    name: &str,
) -> SidResult<T> {
    get_text(row, name)?
        .parse()
        .map_err(|e| SidError::Storage(format!("{name}: {e}")))
}

pub(super) fn get_opt_parsed<T: std::str::FromStr<Err = String>>(
    row: &Row,
    name: &str,
) -> SidResult<Option<T>> {
    get_opt_text(row, name)?
        .map(|text| {
            text.parse()
                .map_err(|e| SidError::Storage(format!("{name}: {e}")))
        })
        .transpose()
}

/// Hold the node the first row's `node` column names for the commit:
/// true when there is one and it still stands as read.
pub(super) fn hold_first(tx: &Statements<'_>, rows: &[Row]) -> SidResult<bool> {
    match rows.first() {
        Some(row) => tx.hold(get_int(row, "node")?),
        None => Ok(false),
    }
}

/// Claim the parent node the first row's `node` column names for a child
/// this transaction creates: true when there is one and it still stands.
pub(super) fn claim_first(tx: &Statements<'_>, rows: &[Row]) -> SidResult<bool> {
    match rows.first() {
        Some(row) => tx.claim(get_int(row, "node")?),
        None => Ok(false),
    }
}

/// The count a `count(..) AS n` query returned.
pub(super) fn get_count(rows: &[Row]) -> SidResult<u64> {
    let n = rows
        .first()
        .map(|row| get_int(row, "n"))
        .transpose()?
        .unwrap_or(0);
    u64::try_from(n).map_err(|_| SidError::Storage(format!("bad count: {n}")))
}

/// Page `offset..offset + limit` of `items`, ordered by `key`. CoordiNode
/// orders no binary values (coordinode#84), and ids are 16 bytes: an order
/// they break ties of is taken here.
pub(super) fn sorted_page<T, K: Ord>(
    mut items: Vec<T>,
    key: impl Fn(&T) -> K,
    offset: u64,
    limit: u64,
) -> Vec<T> {
    items.sort_by_key(|item| key(item));
    let offset = usize::try_from(offset).unwrap_or(usize::MAX);
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    items.into_iter().skip(offset).take(limit).collect()
}

/// A page bound as the statement's integer.
pub(super) fn page(value: u64) -> SidResult<Value> {
    i64::try_from(value)
        .map(Value::Int)
        .map_err(|_| SidError::Validation(format!("page bound {value} out of range")))
}

pub(super) fn time(t: Timestamp) -> Value {
    Value::Int(t.as_microsecond())
}

/// `t` as [`time`] stores it and [`get_time`] reads it back: a value the
/// store issues itself is answered as every later reader sees it.
pub(super) fn stored_time(t: Timestamp) -> Timestamp {
    crate::micros(t)
}

pub(super) fn opt_time(t: Option<Timestamp>) -> Value {
    t.map_or(Value::Null, time)
}

pub(super) fn opt_text(t: Option<&str>) -> Value {
    t.map_or(Value::Null, |t| Value::String(t.to_owned()))
}

/// The value `name` of `row`; a missing column is a storage error.
fn field<'r>(row: &'r Row, name: &str) -> SidResult<&'r Value> {
    row.get(name)
        .ok_or_else(|| SidError::Storage(format!("CoordiNode row without {name}")))
}

pub(super) fn get_int(row: &Row, name: &str) -> SidResult<i64> {
    match field(row, name)? {
        Value::Int(v) => Ok(*v),
        other => Err(SidError::Storage(format!(
            "{name} is not an integer: {other:?}"
        ))),
    }
}

pub(super) fn get_bool(row: &Row, name: &str) -> SidResult<bool> {
    match field(row, name)? {
        Value::Bool(v) => Ok(*v),
        other => Err(SidError::Storage(format!(
            "{name} is not a boolean: {other:?}"
        ))),
    }
}

pub(super) fn get_opt_bool(row: &Row, name: &str) -> SidResult<Option<bool>> {
    match row.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(v)) => Ok(Some(*v)),
        Some(other) => Err(SidError::Storage(format!(
            "{name} is not a boolean: {other:?}"
        ))),
    }
}

pub(super) fn get_text(row: &Row, name: &str) -> SidResult<String> {
    match field(row, name)? {
        Value::String(v) => Ok(v.clone()),
        other => Err(SidError::Storage(format!("{name} is not text: {other:?}"))),
    }
}

pub(super) fn get_opt_text(row: &Row, name: &str) -> SidResult<Option<String>> {
    match row.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(v)) => Ok(Some(v.clone())),
        Some(other) => Err(SidError::Storage(format!("{name} is not text: {other:?}"))),
    }
}

pub(super) fn get_opt_int(row: &Row, name: &str) -> SidResult<Option<i64>> {
    match row.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(_) => get_int(row, name).map(Some),
    }
}

pub(super) fn get_opt_bytes(row: &Row, name: &str) -> SidResult<Option<Vec<u8>>> {
    match row.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(_) => get_bytes(row, name).map(Some),
    }
}

pub(super) fn get_bytes(row: &Row, name: &str) -> SidResult<Vec<u8>> {
    match field(row, name)? {
        Value::Binary(v) => Ok(v.clone()),
        other => Err(SidError::Storage(format!(
            "{name} is not binary: {other:?}"
        ))),
    }
}

pub(super) fn get_time(row: &Row, name: &str) -> SidResult<Timestamp> {
    let micros = get_int(row, name)?;
    Timestamp::from_microsecond(micros)
        .map_err(|_| SidError::Storage(format!("{name} is no instant: {micros}")))
}

pub(super) fn get_opt_time(row: &Row, name: &str) -> SidResult<Option<Timestamp>> {
    match row.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(_) => get_time(row, name).map(Some),
    }
}
