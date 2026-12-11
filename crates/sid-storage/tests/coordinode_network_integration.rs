// SPDX-License-Identifier: AGPL-3.0-only
//! The storage conformance scenarios against SID's CoordiNode backend on a
//! separately running CoordiNode server, each scenario in a namespace of its
//! own there, as the embedded placement gives each a database of its own.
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
async fn catalog(statement: String) {
    // A catalog statement runs in any session; a fresh server holds the
    // `default` namespace, the one the operator's session works in.
    let mut client = coordinode_client::CoordinodeClient::builder(endpoint())
        .namespace("default")
        .build()
        .await
        .expect("the test CoordiNode server");
    client
        .execute_cypher(statement.as_str())
        .await
        .unwrap_or_else(|e| panic!("{statement}: {e}"));
}

/// A namespace no other scenario or run uses, provisioned on the server.
async fn provisioned() -> String {
    let namespace = format!("sid_{}", uuid::Uuid::now_v7().simple());
    catalog(format!("CREATE NAMESPACE {namespace}")).await;
    namespace
}

/// The scenario's namespace: nextest runs each test in a process of its
/// own, so a process holds one.
static SCENARIO: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// A fresh store for one scenario of the contract, in a namespace of its
/// own. An unreachable server or a refused schema fails the scenario.
async fn setup() -> CoordinodeBackend {
    let namespace = provisioned().await;
    let backend = CoordinodeBackend::connect(&endpoint(), &namespace)
        .await
        .expect("SID's storage on the test CoordiNode server");
    SCENARIO
        .set(namespace)
        .expect("one scenario per test process");
    backend
}

/// Remove the scenario's namespace once its store is dropped, then report
/// its outcome.
async fn finish(backend: CoordinodeBackend, outcome: Result<(), tokio::task::JoinError>) {
    drop(backend);
    // The scenario provisioned it, so it exists and is dropped by name.
    if let Some(namespace) = SCENARIO.get() {
        catalog(format!("DROP NAMESPACE {namespace}")).await;
    }
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic.into_panic());
    }
}

// The complete storage contract, one test per scenario.
sid_plugin::storage_conformance!(setup, finish);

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
    catalog(format!("DROP NAMESPACE {namespace}")).await;
}

/// Stores in several namespaces of one server open at the same moment, each
/// publishing SID's schema: every opening succeeds, none refused by the
/// others' catalog statements. The namespaces are removed only after every
/// opening ended and its connection was released.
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
    for namespace in &namespaces {
        catalog(format!("DROP NAMESPACE {namespace}")).await;
    }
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
    catalog(format!("DROP NAMESPACE {absent}")).await;
}
