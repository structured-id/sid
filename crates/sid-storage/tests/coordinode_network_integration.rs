// SPDX-License-Identifier: AGPL-3.0-only
//! The storage conformance scenarios against SID's CoordiNode backend on a
//! separately running CoordiNode server, each scenario alone in a store with
//! no records, as the PostgreSQL contract gives each an installation of its
//! own: a scenario about the installation as a whole (its enrollment policy,
//! its maintenance level) needs a fresh store. SID's schema is the same for
//! every installation, so the stores come from a pool of namespaces holding
//! it ready: a scenario leases one for its whole process and empties its
//! records first. Publishing the schema in a new namespace for every
//! scenario costs over a hundred catalog commits each, which the server
//! serializes. Opening stores in new namespaces, alone and together, is
//! exercised by its own tests below.
//!
//! Run with: cargo nextest run -p sid-storage --features storage-coordinode-network --test coordinode_network_integration
#![cfg(feature = "storage-coordinode-network")]

use sid_storage::coordinode::CoordinodeBackend;

/// The test server's gRPC endpoint (docker-compose.test.yml).
fn endpoint() -> String {
    std::env::var("SID_TEST_COORDINODE_URL").unwrap_or_else(|_| "http://localhost:7099".into())
}

/// Run the catalog statement `statement` on the test server, as its
/// operator provisions or removes a namespace: SID works in a namespace it
/// is given and never creates one.
///
/// The operator's provisioning is one step at a time across the test
/// processes of a run: namespaces are handed to SID ready, as an operator
/// prepares them, and SID's own work in them stays concurrent. A conflict
/// still fails the scenario; nothing is retried or reused.
async fn catalog(statement: String) {
    let turn = operator_turn().await;
    run_catalog(&statement).await;
    drop(turn);
}

/// The operator's turn across the test processes of a run.
async fn operator_turn() -> std::fs::File {
    tokio::task::spawn_blocking(|| {
        let path = std::env::temp_dir().join("sid-coordinode-operator.lock");
        let file = std::fs::File::create(path).expect("the operator's lock file");
        file.lock().expect("the operator's turn");
        file
    })
    .await
    .unwrap()
}

/// Run `statement` in the operator's session, within a turn already held.
async fn run_catalog(statement: &str) {
    // A catalog statement runs in any session; a fresh server holds the
    // `default` namespace, the one the operator's session works in.
    let mut client = coordinode_client::CoordinodeClient::builder(endpoint())
        .namespace("default")
        .build()
        .await
        .expect("the test CoordiNode server");
    client
        .execute_cypher(statement)
        .await
        .unwrap_or_else(|e| panic!("{statement}: {e}"));
}

/// A namespace no other scenario or run uses, provisioned on the server
/// before SID works in it. Namespaces are never dropped: the run's server
/// is a fresh one (docker-compose.test.yml, recreated per run) and is
/// discarded with them.
async fn provisioned() -> String {
    let namespace = format!("sid_{}", uuid::Uuid::now_v7().simple());
    catalog(format!("CREATE NAMESPACE {namespace}")).await;
    namespace
}

/// How many namespaces the pool holds: at least as many as a run's test
/// processes run at once.
const POOL: usize = 64;

/// The run the pool belongs to: the id nextest gives every process of one
/// run, or this process's own outside nextest. Pool namespaces are named
/// after it, so runs sharing a server (one named by `SID_TEST_COORDINODE_URL`,
/// even from several hosts) never lease or empty each other's namespaces.
fn run() -> String {
    std::env::var("NEXTEST_RUN_ID")
        .ok()
        .and_then(|id| uuid::Uuid::parse_str(&id).ok())
        .unwrap_or_else(uuid::Uuid::now_v7)
        .simple()
        .to_string()
}

/// Lease a namespace of this run's pool for this test process: the first
/// slot whose lock is free, its lock held until the process ends (each test
/// runs in a process of its own). Every slot taken: wait for this process's
/// own. The lock only orders the processes of one run on one host, which are
/// the only ones using its namespaces.
async fn leased() -> String {
    let run = run();
    let lock_run = run.clone();
    let slot = tokio::task::spawn_blocking(move || {
        let lock = |slot: usize| {
            let path =
                std::env::temp_dir().join(format!("sid-coordinode-pool-{lock_run}-{slot}.lock"));
            std::fs::File::create(path).expect("the pool's lock file")
        };
        for slot in 0..POOL {
            let file = lock(slot);
            if file.try_lock().is_ok() {
                std::mem::forget(file);
                return slot;
            }
        }
        let slot = std::process::id() as usize % POOL;
        let file = lock(slot);
        file.lock().expect("the pool slot");
        std::mem::forget(file);
        slot
    })
    .await
    .unwrap();
    format!("sid_pool_{run}_{slot}")
}

/// A fresh store for one scenario of the contract: a namespace of this run's
/// pool leased to this process, provisioned once by the operator, SID's
/// schema published in it (only the first opening publishes; later ones find
/// it in force), then every record an earlier scenario of this same run left
/// there removed. An unreachable server or a refused schema fails the
/// scenario.
async fn setup() -> CoordinodeBackend {
    let namespace = leased().await;
    {
        let turn = operator_turn().await;
        let mut client = coordinode_client::CoordinodeClient::builder(endpoint())
            .namespace("default")
            .build()
            .await
            .expect("the test CoordiNode server");
        // Provisioned by an earlier scenario of this run, or now.
        if let Err(e) = client
            .execute_cypher(&format!("CREATE NAMESPACE {namespace}"))
            .await
            && !matches!(e.reason(), Some(coordinode_client::Reason::NamespaceExists))
        {
            panic!("CREATE NAMESPACE {namespace}: {e}");
        }
        drop(turn);
    }
    let mut client = coordinode_client::CoordinodeClient::builder(endpoint())
        .namespace(&namespace)
        .build()
        .await
        .expect("the test CoordiNode server");
    client
        .execute_cypher("MATCH (n) DETACH DELETE n")
        .await
        .expect("an earlier scenario's records of this run removed");
    CoordinodeBackend::connect(&endpoint(), &namespace)
        .await
        .expect("SID's storage on the test CoordiNode server")
}

/// Report the scenario's outcome once its store is dropped.
async fn finish(backend: CoordinodeBackend, outcome: Result<(), tokio::task::JoinError>) {
    drop(backend);
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic.into_panic());
    }
}

// The complete storage contract, one test per scenario.
sid_plugin::storage_conformance!(setup, finish);

/// The test server behind a local relay: its endpoint, and the task that
/// carries the connections, whose end cuts the server off.
async fn relayed() -> (String, tokio::task::JoinHandle<()>) {
    let server = endpoint()
        .split_once("://")
        .expect("the test server's endpoint is a URL")
        .1
        .trim_end_matches('/')
        .to_owned();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a local port");
    let address = listener.local_addr().unwrap();
    let relay = tokio::spawn(async move {
        // Dropped with the task, and every connection with it.
        let mut connections = tokio::task::JoinSet::new();
        while let Ok((mut near, _)) = listener.accept().await {
            let server = server.clone();
            connections.spawn(async move {
                if let Ok(mut far) = tokio::net::TcpStream::connect(server).await {
                    let _closed = tokio::io::copy_bidirectional(&mut near, &mut far).await;
                }
            });
        }
    });
    (format!("http://{address}"), relay)
}

/// A batch read naming no profile answers nothing without the server, which
/// is cut off here: a read naming one fails.
/// Bug prevented: an empty batch opened a transaction, so a caller with
/// nothing to read failed on an unavailable server.
#[tokio::test(flavor = "multi_thread")]
async fn an_empty_batch_needs_no_server() {
    use sid_core::models::{ProfileId, RoleId};
    use sid_plugin::StorageBackend;

    let namespace = provisioned().await;
    let (endpoint, relay) = relayed().await;
    let backend = CoordinodeBackend::connect(&endpoint, &namespace)
        .await
        .expect("SID's storage through the relay");
    relay.abort();
    assert!(relay.await.unwrap_err().is_cancelled());

    let backend: &dyn StorageBackend = &backend;
    assert!(
        backend
            .profiles_by_ids(&[ProfileId::generate()])
            .await
            .is_err()
    );
    assert_eq!(backend.profiles_by_ids(&[]).await.unwrap(), []);
    assert!(
        backend
            .role_assignments_of_profiles(RoleId::generate(), &[])
            .await
            .unwrap()
            .is_empty()
    );
}

/// A second process opens SID's storage in a namespace that already holds
/// it: the schema it publishes is the one in force, and opening succeeds
/// again rather than failing on its own earlier declaration.
/// Bug prevented: a replica restart, or a second replica, refused because
/// the constraints were already published.
#[tokio::test(flavor = "multi_thread")]
async fn storage_opens_again_in_a_namespace_that_holds_it() {
    let namespace = provisioned().await;
    let first = CoordinodeBackend::connect(&endpoint(), &namespace)
        .await
        .expect("the first opening");
    let second = CoordinodeBackend::connect(&endpoint(), &namespace)
        .await
        .expect("the second opening over the published schema");
    drop((first, second));
}

/// Two replicas open SID's storage at the same moment in one ready, empty
/// namespace: both publish the same schema concurrently and both succeed,
/// on one set of constraints in force.
/// Bug prevented: replicas of one installation starting together refused
/// by each other's schema publication.
#[tokio::test(flavor = "multi_thread")]
async fn two_replicas_open_one_namespace_together() {
    let namespace = provisioned().await;
    let open = || {
        let namespace = namespace.clone();
        tokio::spawn(async move { CoordinodeBackend::connect(&endpoint(), &namespace).await })
    };
    let (first, second) = tokio::join!(open(), open());
    let first = first.unwrap().expect("the first replica opens");
    let second = second.unwrap().expect("the second replica opens");
    drop((first, second));
}

/// Stores in several namespaces of one server open at the same moment, each
/// publishing SID's schema: every opening succeeds, none refused by the
/// others' catalog statements. The namespaces are all provisioned before
/// any opening starts.
/// Bug prevented: replicas or installations starting together on one server
/// failed their start on a concurrent catalog change.
#[tokio::test(flavor = "multi_thread")]
async fn stores_in_several_namespaces_open_together() {
    const STORES: usize = 6;
    let mut namespaces = Vec::with_capacity(STORES);
    for _ in 0..STORES {
        namespaces.push(provisioned().await);
    }
    let openings = namespaces.iter().map(|namespace| {
        let namespace = namespace.clone();
        tokio::spawn(async move { CoordinodeBackend::connect(&endpoint(), &namespace).await })
    });
    let mut refused = Vec::new();
    let mut opened = Vec::new();
    for (namespace, opening) in namespaces
        .iter()
        .zip(futures::future::join_all(openings).await)
    {
        match opening.expect("the opening task") {
            Ok(backend) => opened.push(backend),
            Err(e) => refused.push(format!("{namespace}: {e}")),
        }
    }
    drop(opened);
    assert!(refused.is_empty(), "openings refused: {refused:#?}");
}

/// Opening in a namespace the server does not hold is refused for that
/// reason, not created: the operator provisions SID's namespace. The same
/// name opens once provisioned, so the refusal is not an unreachable server
/// or a refused schema.
#[tokio::test(flavor = "multi_thread")]
async fn an_unprovisioned_namespace_is_refused() {
    let absent = format!("sid_{}", uuid::Uuid::now_v7().simple());
    let refused = CoordinodeBackend::connect(&endpoint(), &absent)
        .await
        .err()
        .expect("an unprovisioned namespace is refused");
    // The server's reason, as the client names it in the storage error.
    assert!(
        matches!(&refused, sid_core::Error::Storage(text) if text.contains("UNKNOWN_NAMESPACE")),
        "{refused:?}"
    );
    catalog(format!("CREATE NAMESPACE {absent}")).await;
    let opened = CoordinodeBackend::connect(&endpoint(), &absent)
        .await
        .expect("the same name opens once provisioned");
    drop(opened);
}
