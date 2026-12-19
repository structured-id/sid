// SPDX-License-Identifier: AGPL-3.0-only
//! The lease itself on PostgreSQL, past what the backend conformance can
//! reach without waiting out a lease: expiry and a holder that outlived it.

use super::*;

/// A job number no other test uses.
fn unique_job() -> i64 {
    i64::from_le_bytes(Uuid::new_v4().as_bytes()[..8].try_into().unwrap()) & i64::MAX
}

/// End `job`'s lease in `table` now, as the passing of its time would.
async fn expire(pool: &PgPool, table: JobLeaseTable, job: i64) {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE {} SET expires_at = clock_timestamp() - interval '1 second' WHERE job = $1",
        table.0
    )))
    .bind(job)
    .execute(pool)
    .await
    .unwrap();
}

/// A lease that expired is taken over by another holder, and its old holder,
/// finishing late, cannot free the replacement: its release reports that the
/// job may have run twice and the new holder keeps the lease. Bug prevented:
/// a late release freeing a lease another instance now holds, so a third
/// instance runs the job alongside it.
#[tokio::test]
async fn an_old_holder_cannot_free_a_replacement_lease() {
    let backend = crate::testing::prepared_storage_postgres().await;
    let pool = backend.pool();
    let table = JobLeaseTable::INSTALLATION;
    let job = unique_job();

    let old = try_job_lease(pool, table, job).await.unwrap().unwrap();
    assert!(try_job_lease(pool, table, job).await.unwrap().is_none());
    expire(pool, table, job).await;
    let replacement = try_job_lease(pool, table, job).await.unwrap().unwrap();

    assert!(old.release().await.is_err(), "a late release reports it");
    assert!(
        try_job_lease(pool, table, job).await.unwrap().is_none(),
        "the replacement lease is still held"
    );
    replacement.release().await.unwrap();
    assert!(try_job_lease(pool, table, job).await.unwrap().is_some());
}
