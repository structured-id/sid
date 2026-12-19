// SPDX-License-Identifier: AGPL-3.0-only
//! Background job locks on PostgreSQL: one leased row per held job, for every
//! instance sharing the database. A held lock keeps no connection: a session
//! lock would keep one out of the pool for the whole run, and as many running
//! jobs as the pool has connections would stall every other call, the jobs'
//! own work included. An installation leases in its `job_locks`; another
//! owner of the database leases in a table of its own with the same columns,
//! through the same lease.

use async_trait::async_trait;
use sid_core::{Error as SidError, Result as SidResult};
use sid_plugin::storage::{JobLock, JobLockHolder};
use sqlx::PgPool;
use uuid::Uuid;

/// How long a held lock survives a holder that vanished without releasing
/// it, in seconds. A job runs within this time; one that takes longer may be
/// started a second time by another instance.
const JOB_LOCK_LEASE_SECS: f64 = 3600.0;

/// A table of job leases: `job BIGINT PRIMARY KEY, holder UUID NOT NULL,
/// expires_at TIMESTAMPTZ NOT NULL`. Its name is fixed in the code of its
/// owner, never taken from input.
#[derive(Debug, Clone, Copy)]
pub struct JobLeaseTable(&'static str);

impl JobLeaseTable {
    /// An installation's own leases.
    pub const INSTALLATION: Self = Self("job_locks");

    /// The lease table `name` (schema-qualified where needed) of another
    /// owner of the database.
    pub const fn named(name: &'static str) -> Self {
        Self(name)
    }
}

pub(super) async fn try_job_lock(pool: &PgPool, job: i64) -> SidResult<Option<JobLock>> {
    try_job_lease(pool, JobLeaseTable::INSTALLATION, job).await
}

/// Lease `job` in `table` unless another holder leases it now (`None`: the
/// run happens there). The lease is freed by [`JobLock::release`], in the
/// background when dropped, or by its expiry; only its own holder frees it,
/// never one that took it over after it expired.
pub async fn try_job_lease(
    pool: &PgPool,
    table: JobLeaseTable,
    job: i64,
) -> SidResult<Option<JobLock>> {
    let holder = Uuid::new_v4();
    // The database's clock decides expiry, so instances with skewed clocks
    // agree on it. A free or expired row is taken in one statement; a row
    // another holder still leases is left as it is and nothing returns.
    // The table name is a constant of its owner's code (`JobLeaseTable`).
    let taken: Option<Uuid> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "INSERT INTO {table} (job, holder, expires_at)
         VALUES ($1, $2, clock_timestamp() + make_interval(secs => $3))
         ON CONFLICT (job) DO UPDATE
             SET holder = EXCLUDED.holder, expires_at = EXCLUDED.expires_at
             WHERE {table}.expires_at <= clock_timestamp()
         RETURNING holder",
        table = table.0
    )))
    .bind(job)
    .bind(holder)
    .bind(JOB_LOCK_LEASE_SECS)
    .fetch_optional(pool)
    .await
    .map_err(|e| SidError::Storage(format!("job lock: {e}")))?;
    Ok(taken.map(|holder| {
        JobLock::new(PgJobLock {
            pool: pool.clone(),
            table,
            job,
            holder: Some(holder),
        })
    }))
}

/// Free `job`'s lease in `table` while `holder` holds it; `false` when it
/// does not.
async fn release(pool: &PgPool, table: JobLeaseTable, job: i64, holder: Uuid) -> SidResult<bool> {
    let freed = sqlx::query(sqlx::AssertSqlSafe(format!(
        "DELETE FROM {} WHERE job = $1 AND holder = $2",
        table.0
    )))
    .bind(job)
    .bind(holder)
    .execute(pool)
    .await
    .map_err(|e| SidError::Storage(format!("job unlock: {e}")))?;
    Ok(freed.rows_affected() == 1)
}

struct PgJobLock {
    pool: PgPool,
    table: JobLeaseTable,
    job: i64,
    /// `None` once released.
    holder: Option<Uuid>,
}

#[async_trait]
impl JobLockHolder for PgJobLock {
    async fn release(mut self: Box<Self>) -> SidResult<()> {
        let Some(holder) = self.holder.take() else {
            return Ok(());
        };
        if !release(&self.pool, self.table, self.job, holder).await? {
            return Err(SidError::Storage(format!(
                "job lock {} expired before release and may have run twice",
                self.job
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;

impl Drop for PgJobLock {
    fn drop(&mut self) {
        let Some(holder) = self.holder.take() else {
            return;
        };
        // Free it now when a runtime is at hand; otherwise the lease ends it.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let (pool, table, job) = (self.pool.clone(), self.table, self.job);
            runtime.spawn(async move {
                if let Err(e) = release(&pool, table, job, holder).await {
                    tracing::warn!(job, error = %e, "dropped job lock not freed; its lease will end it");
                }
            });
        }
    }
}
