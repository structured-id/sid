// SPDX-License-Identifier: AGPL-3.0-only
//! Background job locks on PostgreSQL: one leased `job_locks` row per held
//! job, for every instance sharing the database. A held lock keeps no
//! connection: a session lock would keep one out of the pool for the whole
//! run, and as many running jobs as the pool has connections would stall
//! every other call, the jobs' own work included.

use async_trait::async_trait;
use sid_core::{Error as SidError, Result as SidResult};
use sid_plugin::storage::{JobLock, JobLockHolder};
use sqlx::PgPool;
use uuid::Uuid;

/// How long a held lock survives a holder that vanished without releasing
/// it, in seconds. A job runs within this time; one that takes longer may be
/// started a second time by another instance.
const JOB_LOCK_LEASE_SECS: f64 = 3600.0;

pub(super) async fn try_job_lock(pool: &PgPool, job: i64) -> SidResult<Option<JobLock>> {
    let holder = Uuid::new_v4();
    // The database's clock decides expiry, so instances with skewed clocks
    // agree on it. A free or expired row is taken in one statement; a row
    // another holder still leases is left as it is and nothing returns.
    let taken: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO job_locks (job, holder, expires_at)
         VALUES ($1, $2, clock_timestamp() + make_interval(secs => $3))
         ON CONFLICT (job) DO UPDATE
             SET holder = EXCLUDED.holder, expires_at = EXCLUDED.expires_at
             WHERE job_locks.expires_at <= clock_timestamp()
         RETURNING holder",
    )
    .bind(job)
    .bind(holder)
    .bind(JOB_LOCK_LEASE_SECS)
    .fetch_optional(pool)
    .await
    .map_err(|e| SidError::Storage(format!("job lock: {e}")))?;
    Ok(taken.map(|holder| {
        JobLock::new(PgJobLock {
            pool: pool.clone(),
            job,
            holder: Some(holder),
        })
    }))
}

/// Free `job`'s lock while `holder` holds it; `false` when it does not.
async fn release(pool: &PgPool, job: i64, holder: Uuid) -> SidResult<bool> {
    let freed = sqlx::query("DELETE FROM job_locks WHERE job = $1 AND holder = $2")
        .bind(job)
        .bind(holder)
        .execute(pool)
        .await
        .map_err(|e| SidError::Storage(format!("job unlock: {e}")))?;
    Ok(freed.rows_affected() == 1)
}

struct PgJobLock {
    pool: PgPool,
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
        if !release(&self.pool, self.job, holder).await? {
            return Err(SidError::Storage(format!(
                "job lock {} expired before release and may have run twice",
                self.job
            )));
        }
        Ok(())
    }
}

impl Drop for PgJobLock {
    fn drop(&mut self) {
        let Some(holder) = self.holder.take() else {
            return;
        };
        // Free it now when a runtime is at hand; otherwise the lease ends it.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let (pool, job) = (self.pool.clone(), self.job);
            runtime.spawn(async move {
                if let Err(e) = release(&pool, job, holder).await {
                    tracing::warn!(job, error = %e, "dropped job lock not freed; its lease will end it");
                }
            });
        }
    }
}
