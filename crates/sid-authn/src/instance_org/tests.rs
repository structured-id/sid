// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use sid_core::models::{OrgStatus, OrgType};
use sid_storage::sqlite::SqliteBackend;

async fn storage() -> SqliteBackend {
    SqliteBackend::new_in_memory()
        .await
        .expect("in-memory SQLite")
}

/// The first start creates the active Community organization, which has
/// proved no domain; later starts get the same one back.
#[tokio::test]
async fn first_start_creates_later_starts_reuse() {
    let storage = storage().await;
    let first = ensure(&storage).await.unwrap();
    assert_eq!(first.org_type, Some(OrgType::Community));
    assert_eq!(first.status, OrgStatus::Active);
    assert_eq!(first.canonical_domain, None);

    let again = ensure(&storage).await.unwrap();
    assert_eq!(again.id, first.id);
}

/// Replicas starting together end up with one organization.
#[tokio::test]
async fn concurrent_starts_agree() {
    let storage = storage().await;
    let (a, b) = tokio::join!(ensure(&storage), ensure(&storage));
    assert_eq!(a.unwrap().id, b.unwrap().id);
}
