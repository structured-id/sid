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

/// A namespace no other scenario or run uses. The test server keeps its data
/// in memory and is discarded with the run, so namespaces are not removed.
fn namespace() -> String {
    format!("sid_{}", uuid::Uuid::now_v7().simple())
}

/// A fresh store for one scenario of the contract. An unreachable server or
/// a refused schema fails the scenario.
async fn setup() -> CoordinodeBackend {
    CoordinodeBackend::connect(&endpoint(), &namespace())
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

/// A second process opens SID's storage in a namespace that already holds
/// it: the schema it publishes is the one in force, and opening succeeds
/// again rather than failing on its own earlier declaration.
/// Bug prevented: a replica restart, or a second replica, refused because
/// the constraints were already published.
#[tokio::test(flavor = "multi_thread")]
async fn storage_opens_again_in_a_namespace_that_holds_it() {
    let namespace = namespace();
    let first = CoordinodeBackend::connect(&endpoint(), &namespace)
        .await
        .expect("the first opening");
    let second = CoordinodeBackend::connect(&endpoint(), &namespace)
        .await
        .expect("the second opening over the published schema");
    drop((first, second));
}
