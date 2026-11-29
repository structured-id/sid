// SPDX-License-Identifier: AGPL-3.0-only

use super::super::SqliteBackend;

/// The assignments of one account are read with every user of the directory
/// and once per account by a snapshot export: the lookup goes through the
/// account's index, in the order it is answered, never a scan of every
/// assignment and never a sort of what it found.
#[tokio::test]
async fn an_accounts_assignments_are_found_by_an_index() {
    let backend = SqliteBackend::new_in_memory().await.unwrap();
    let plan: Vec<(i64, i64, i64, String)> = sqlx::query_as(
        "EXPLAIN QUERY PLAN
         SELECT group_id, profile_id, added_at, connector_id FROM group_member_origins
         WHERE profile_id = ? ORDER BY group_id, connector_id",
    )
    .bind(uuid::Uuid::now_v7())
    .fetch_all(&backend.pool)
    .await
    .unwrap();
    let details: Vec<&str> = plan.iter().map(|row| row.3.as_str()).collect();
    assert!(
        details
            .iter()
            .any(|d| d.contains("USING INDEX idx_group_member_origins_profile")),
        "{details:?}"
    );
    assert!(
        !details
            .iter()
            .any(|d| d.starts_with("SCAN") || d.contains("TEMP B-TREE")),
        "{details:?}"
    );
}
