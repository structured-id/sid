// SPDX-License-Identifier: AGPL-3.0-only
//! Durable work on SQLite: enqueue inside the caller's transaction, claims
//! under the database write lock (`BEGIN IMMEDIATE`) with a lease, outcomes
//! fenced by the claim generation.

use super::{SqliteBackend, col, fmt_dt};
use async_trait::async_trait;
use sid_core::models::{
    ClaimedWork, EndedWork, FailedWorkCursor, NewWork, WorkCompletion, WorkFailure, WorkId,
    WorkKind, WorkRecord, WorkReplay, WorkSnapshot, WorkState,
};
use sid_core::{Error as SidError, Result as SidResult};
use sid_plugin::WorkStore;
use sqlx::SqliteConnection;

fn storage(e: sqlx::Error) -> SidError {
    SidError::Storage(e.to_string())
}

/// A claim's sweep of open work past its validity.
const EXPIRE_SQL: &str = "UPDATE durable_work SET state = 'expired', lease_owner = NULL,
        lease_until = NULL, updated_at = ?
     WHERE kind IN (SELECT value FROM json_each(?))
       AND state IN ('pending', 'claimed')
       AND expires_at IS NOT NULL AND expires_at <= ?";

/// Whether a claim has anything to do: open work past its validity, due, or
/// claimed under a lease that ran out. Read before the write lock is taken,
/// so an idle scan never waits for a writer or holds one up.
const SCAN_SQL: &str = "SELECT EXISTS (SELECT 1 FROM durable_work
         WHERE kind IN (SELECT value FROM json_each(?1))
           AND state IN ('pending', 'claimed')
           AND expires_at IS NOT NULL AND expires_at <= ?2)
     OR EXISTS (SELECT 1 FROM durable_work
         WHERE kind IN (SELECT value FROM json_each(?1))
           AND state = 'pending' AND not_before <= ?2)
     OR EXISTS (SELECT 1 FROM durable_work
         WHERE kind IN (SELECT value FROM json_each(?1))
           AND state = 'claimed' AND lease_until <= ?2)";

/// One kind's first due pending items, read in order from the due index.
const DUE_SQL: &str = "SELECT id, not_before FROM durable_work
     WHERE kind = ? AND state = 'pending' AND not_before <= ?
     ORDER BY not_before LIMIT ?";

/// One kind's first claimed items whose lease ran out, from the lease index.
/// A lapsed last attempt is among them: claimed beyond its maximum, its
/// worker ends it with its dead-letter alert.
const LAPSED_SQL: &str = "SELECT id, not_before FROM durable_work
     WHERE kind = ? AND state = 'claimed' AND lease_until <= ?
     ORDER BY lease_until LIMIT ?";

/// Store `work` through `conn`, inside the transaction of the state change
/// that owes it or on its own. Returns `false` when work with its id already
/// exists: the same obligation again, left as it is.
pub(crate) async fn insert_work_in_tx(
    conn: &mut SqliteConnection,
    work: &NewWork,
) -> SidResult<bool> {
    if work.max_attempts == 0 {
        return Err(SidError::Validation("max_attempts out of range".into()));
    }
    let now = fmt_dt(&jiff::Timestamp::now());
    let inserted = sqlx::query(
        "INSERT INTO durable_work (id, kind, payload, max_attempts, not_before, expires_at,
            created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO NOTHING",
    )
    .bind(work.id.0)
    .bind(work.kind.as_str())
    .bind(&work.payload)
    .bind(i64::from(work.max_attempts))
    .bind(fmt_dt(
        &work.not_before.unwrap_or_else(jiff::Timestamp::now),
    ))
    .bind(work.expires_at.as_ref().map(fmt_dt))
    .bind(&now)
    .bind(&now)
    .execute(&mut *conn)
    .await
    .map_err(storage)?
    .rows_affected()
        == 1;
    Ok(inserted)
}

/// Record work done through `conn` when `generation` is its current claim,
/// storing `owed` with it; inside the caller's transaction when there is
/// owed work. Returns whether the claim was current; nothing is written
/// otherwise.
async fn complete_claimed(
    conn: &mut SqliteConnection,
    id: WorkId,
    generation: i64,
    result: Option<&str>,
    owed: &[NewWork],
    now: &str,
) -> SidResult<bool> {
    let completed = sqlx::query(
        "UPDATE durable_work SET state = 'completed', result = ?, lease_owner = NULL,
            lease_until = NULL, updated_at = ?
         WHERE id = ? AND generation = ? AND state = 'claimed'",
    )
    .bind(result)
    .bind(now)
    .bind(id.0)
    .bind(generation)
    .execute(&mut *conn)
    .await
    .map_err(storage)?
    .rows_affected()
        == 1;
    if completed {
        for work in owed {
            insert_work_in_tx(conn, work).await?;
        }
    }
    Ok(completed)
}

/// The first page of a kind's failed work, read in order from its index.
const FAILED_SQL: &str = "SELECT id, kind, payload, state, attempts, max_attempts, generation,
        last_error, ambiguous, result, not_before, expires_at, created_at, updated_at
     FROM durable_work WHERE kind = ? AND state = 'failed'
     ORDER BY updated_at DESC, id DESC LIMIT ?";

/// A later page: the failed work after the item at the bound time and id.
const FAILED_AFTER_SQL: &str = "SELECT id, kind, payload, state, attempts, max_attempts,
        generation, last_error, ambiguous, result, not_before, expires_at, created_at, updated_at
     FROM durable_work WHERE kind = ? AND state = 'failed' AND (updated_at, id) < (?, ?)
     ORDER BY updated_at DESC, id DESC LIMIT ?";

/// Owe failed work `id` of `kind` one more attempt through `conn`, inside the
/// caller's write transaction: failed work within its validity is due at once
/// for one attempt more than it has used.
pub(crate) async fn replay_failed_in_tx(
    conn: &mut SqliteConnection,
    id: WorkId,
    kind: &WorkKind,
) -> SidResult<WorkReplay> {
    let found: Option<(String, i64, Option<String>)> = sqlx::query_as(
        "SELECT state, attempts, expires_at FROM durable_work WHERE id = ? AND kind = ?",
    )
    .bind(id.0)
    .bind(kind.as_str())
    .fetch_optional(&mut *conn)
    .await
    .map_err(storage)?;
    let Some((state, attempts, expires_at)) = found else {
        return Ok(WorkReplay::Absent);
    };
    if state != WorkState::Failed.as_str() {
        return Ok(WorkReplay::NotFailed);
    }
    let now = jiff::Timestamp::now();
    // Compared as instants, as every validity check of this store is.
    if time_opt(expires_at)?.is_some_and(|expires_at| expires_at <= now) {
        return Ok(WorkReplay::Expired);
    }
    // The attempt count is a signed 32-bit number in every store.
    let max_attempts = i32::try_from(attempts)
        .ok()
        .and_then(|attempts| attempts.checked_add(1))
        .ok_or_else(|| SidError::Validation("attempts out of range".into()))?;
    let now = fmt_dt(&now);
    sqlx::query(
        "UPDATE durable_work SET state = 'pending', max_attempts = ?, not_before = ?,
            updated_at = ?
         WHERE id = ?",
    )
    .bind(i64::from(max_attempts))
    .bind(&now)
    .bind(&now)
    .bind(id.0)
    .execute(&mut *conn)
    .await
    .map_err(storage)?;
    Ok(WorkReplay::Owed)
}

#[async_trait]
impl WorkStore for SqliteBackend {
    async fn enqueue_work(&self, work: &NewWork) -> SidResult<bool> {
        // One statement, atomic on its own.
        let mut conn = self.writer.acquire().await.map_err(storage)?;
        insert_work_in_tx(&mut conn, work).await
    }

    async fn claim_work(
        &self,
        kinds: &[WorkKind],
        worker: &str,
        limit: u32,
        lease: std::time::Duration,
    ) -> SidResult<Vec<ClaimedWork>> {
        if kinds.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        // The kinds travel as one JSON array bound to a fixed statement.
        let kinds_json =
            serde_json::to_string(&kinds.iter().map(WorkKind::as_str).collect::<Vec<_>>())
                .map_err(|e| SidError::Internal(format!("work kinds: {e}")))?;
        let found: bool = sqlx::query_scalar(SCAN_SQL)
            .bind(&kinds_json)
            .bind(fmt_dt(&jiff::Timestamp::now()))
            .fetch_one(&self.pool)
            .await
            .map_err(storage)?;
        if !found {
            return Ok(Vec::new());
        }
        let mut conn = self.writer.acquire().await.map_err(storage)?;
        let mut tx = sqlx::Connection::begin_with(&mut *conn, "BEGIN IMMEDIATE")
            .await
            .map_err(storage)?;
        // The moment of the claim, read under the write lock: work can pass
        // its validity while the claim waits for the writer.
        let now = jiff::Timestamp::now();
        let now_s = fmt_dt(&now);
        let lease_until = fmt_dt(
            &jiff::SignedDuration::try_from(lease)
                .ok()
                .and_then(|lease| now.checked_add(lease).ok())
                .ok_or_else(|| SidError::Validation("lease out of range".into()))?,
        );

        // Past its validity: expired, never attempted again.
        sqlx::query(EXPIRE_SQL)
            .bind(&now_s)
            .bind(&kinds_json)
            .bind(&now_s)
            .execute(&mut *tx)
            .await
            .map_err(storage)?;

        // Each kind's first candidates from its indexes, merged by time: the
        // read is bounded by kinds times the limit whatever the backlog.
        // A set: a kind named twice gave its items twice, claimed twice.
        let mut distinct: Vec<&str> = kinds.iter().map(WorkKind::as_str).collect();
        distinct.sort_unstable();
        distinct.dedup();
        let mut candidates: Vec<(uuid::Uuid, String)> = Vec::new();
        for kind in distinct {
            for sql in [DUE_SQL, LAPSED_SQL] {
                candidates.extend(
                    sqlx::query_as::<_, (uuid::Uuid, String)>(sql)
                        .bind(kind)
                        .bind(&now_s)
                        .bind(i64::from(limit))
                        .fetch_all(&mut *tx)
                        .await
                        .map_err(storage)?,
                );
            }
        }
        candidates.sort_by(|a, b| a.1.cmp(&b.1));
        let due = candidates
            .into_iter()
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .map(|(id, _)| id);

        let mut claimed = Vec::with_capacity(due.len());
        for id in due {
            let row = sqlx::query(
                "UPDATE durable_work SET state = 'claimed', attempts = attempts + 1,
                    generation = generation + 1, lease_owner = ?, lease_until = ?,
                    updated_at = ?
                 WHERE id = ?
                 RETURNING id, kind, payload, attempts, max_attempts, generation, expires_at,
                    created_at, not_before",
            )
            .bind(worker)
            .bind(&lease_until)
            .bind(&now_s)
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .map_err(storage)?;
            claimed.push(ClaimedWork {
                id: WorkId(col(&row, "id")?),
                kind: WorkKind::new(&col::<String>(&row, "kind")?)?,
                payload: col(&row, "payload")?,
                attempt: count(col(&row, "attempts")?)?,
                max_attempts: count(col(&row, "max_attempts")?)?,
                generation: col(&row, "generation")?,
                expires_at: time_opt(col(&row, "expires_at")?)?,
                created_at: time(&col::<String>(&row, "created_at")?)?,
                due_at: time(&col::<String>(&row, "not_before")?)?,
            });
        }
        tx.commit().await.map_err(storage)?;
        Ok(claimed)
    }

    async fn complete_work(
        &self,
        id: WorkId,
        generation: i64,
        result: Option<&str>,
    ) -> SidResult<bool> {
        // One statement, atomic on its own: no transaction.
        let mut conn = self.writer.acquire().await.map_err(storage)?;
        let now = fmt_dt(&jiff::Timestamp::now());
        complete_claimed(&mut conn, id, generation, result, &[], &now).await
    }

    async fn complete_work_owing(
        &self,
        id: WorkId,
        generation: i64,
        result: Option<&str>,
        owed: &[NewWork],
    ) -> SidResult<bool> {
        let mut conn = self.writer.acquire().await.map_err(storage)?;
        let mut tx = sqlx::Connection::begin_with(&mut *conn, "BEGIN IMMEDIATE")
            .await
            .map_err(storage)?;
        let now = fmt_dt(&jiff::Timestamp::now());
        if !complete_claimed(&mut tx, id, generation, result, owed, &now).await? {
            return Ok(false);
        }
        tx.commit().await.map_err(storage)?;
        Ok(true)
    }

    async fn complete_works(&self, works: &[WorkCompletion]) -> SidResult<Vec<bool>> {
        if works.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = self.writer.acquire().await.map_err(storage)?;
        let mut tx = sqlx::Connection::begin_with(&mut *conn, "BEGIN IMMEDIATE")
            .await
            .map_err(storage)?;
        let now = fmt_dt(&jiff::Timestamp::now());
        let mut done = Vec::with_capacity(works.len());
        for work in works {
            done.push(
                complete_claimed(
                    &mut tx,
                    work.id,
                    work.generation,
                    work.result.as_deref(),
                    &work.owed,
                    &now,
                )
                .await?,
            );
        }
        tx.commit().await.map_err(storage)?;
        Ok(done)
    }

    async fn fail_work(
        &self,
        id: WorkId,
        generation: i64,
        failure: &WorkFailure,
    ) -> SidResult<bool> {
        let mut conn = self.writer.acquire().await.map_err(storage)?;
        let mut tx = sqlx::Connection::begin_with(&mut *conn, "BEGIN IMMEDIATE")
            .await
            .map_err(storage)?;
        let retry_at = failure.retry_at.as_ref().map(fmt_dt);
        let state: Option<String> = sqlx::query_scalar(
            "UPDATE durable_work SET
                state = CASE WHEN ? THEN 'cancelled'
                             WHEN ? IS NULL OR attempts >= max_attempts
                             THEN 'failed' ELSE 'pending' END,
                not_before = COALESCE(?, not_before), payload = COALESCE(?, payload),
                last_error = ?, ambiguous = ?, lease_owner = NULL, lease_until = NULL, updated_at = ?
             WHERE id = ? AND generation = ? AND state = 'claimed'
             RETURNING state",
        )
        .bind(failure.cancelled)
        .bind(&retry_at)
        .bind(&retry_at)
        .bind(&failure.progress)
        .bind(&failure.error)
        .bind(failure.ambiguous)
        .bind(fmt_dt(&jiff::Timestamp::now()))
        .bind(id.0)
        .bind(generation)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage)?;
        let Some(state) = state else {
            return Ok(false);
        };
        if state == WorkState::Failed.as_str()
            && let Some(alert) = &failure.on_dead
        {
            // One alert per dead work: the failure it reports is already
            // recorded.
            insert_work_in_tx(&mut tx, alert).await?;
        }
        tx.commit().await.map_err(storage)?;
        Ok(true)
    }

    async fn record_work_plan(
        &self,
        id: WorkId,
        generation: i64,
        payload: &[u8],
    ) -> SidResult<bool> {
        // One statement, atomic on its own.
        let mut conn = self.writer.acquire().await.map_err(storage)?;
        let recorded = sqlx::query(
            "UPDATE durable_work SET payload = ?, updated_at = ?
             WHERE id = ? AND generation = ? AND state = 'claimed'",
        )
        .bind(payload)
        .bind(fmt_dt(&jiff::Timestamp::now()))
        .bind(id.0)
        .bind(generation)
        .execute(&mut *conn)
        .await
        .map_err(storage)?
        .rows_affected();
        Ok(recorded == 1)
    }

    async fn get_work(&self, id: WorkId) -> SidResult<Option<WorkRecord>> {
        let row = sqlx::query(
            "SELECT id, kind, state, attempts, max_attempts, generation, last_error,
                ambiguous, result, not_before, expires_at, created_at, updated_at
             FROM durable_work WHERE id = ?",
        )
        .bind(id.0)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage)?;
        row.as_ref().map(record).transpose()
    }

    async fn list_failed_work(
        &self,
        kind: &WorkKind,
        after: Option<FailedWorkCursor>,
        limit: u32,
    ) -> SidResult<Vec<WorkSnapshot>> {
        // A failure time is always written by this store in one fixed-width
        // form, so the index orders it as text the way it orders in time.
        let query = match after {
            None => sqlx::query(FAILED_SQL)
                .bind(kind.as_str())
                .bind(i64::from(limit)),
            Some(after) => sqlx::query(FAILED_AFTER_SQL)
                .bind(kind.as_str())
                .bind(fmt_dt(&after.failed_at))
                .bind(after.id.0)
                .bind(i64::from(limit)),
        };
        let rows = query.fetch_all(&self.pool).await.map_err(storage)?;
        rows.iter()
            .map(|row| {
                Ok(WorkSnapshot {
                    record: record(row)?,
                    payload: col(row, "payload")?,
                })
            })
            .collect()
    }

    async fn replay_failed_work(&self, id: WorkId, kind: &WorkKind) -> SidResult<WorkReplay> {
        let mut conn = self.writer.acquire().await.map_err(storage)?;
        let mut tx = sqlx::Connection::begin_with(&mut *conn, "BEGIN IMMEDIATE")
            .await
            .map_err(storage)?;
        let replay = replay_failed_in_tx(&mut tx, id, kind).await?;
        if replay == WorkReplay::Owed {
            tx.commit().await.map_err(storage)?;
        }
        Ok(replay)
    }

    async fn export_work(&self) -> SidResult<Vec<WorkSnapshot>> {
        let rows = sqlx::query(
            "SELECT id, kind, payload, state, attempts, max_attempts, generation, last_error,
                ambiguous, result, not_before, expires_at, created_at, updated_at
             FROM durable_work ORDER BY created_at, id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(storage)?;
        rows.iter()
            .map(|row| {
                Ok(WorkSnapshot {
                    record: record(row)?,
                    payload: col(row, "payload")?,
                })
            })
            .collect()
    }

    async fn import_work(&self, work: &WorkSnapshot) -> SidResult<bool> {
        let record = work.at_rest();
        if record.max_attempts == 0 {
            return Err(SidError::Validation("max_attempts out of range".into()));
        }
        let inserted = sqlx::query(
            "INSERT INTO durable_work (id, kind, payload, state, attempts, max_attempts,
                generation, last_error, ambiguous, result, not_before, expires_at,
                created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(record.id.0)
        .bind(record.kind.as_str())
        .bind(&work.payload)
        .bind(record.state.as_str())
        .bind(i64::from(record.attempts))
        .bind(i64::from(record.max_attempts))
        .bind(record.generation)
        .bind(&record.last_error)
        .bind(record.ambiguous)
        .bind(&record.result)
        .bind(fmt_dt(&record.not_before))
        .bind(record.expires_at.as_ref().map(fmt_dt))
        .bind(fmt_dt(&record.created_at))
        .bind(fmt_dt(&record.updated_at))
        .execute(&self.writer)
        .await
        .map_err(storage)?
        .rows_affected()
            == 1;
        Ok(inserted)
    }

    async fn has_work_of_kind(&self, kind: &WorkKind) -> SidResult<bool> {
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM durable_work WHERE kind = ?)")
            .bind(kind.as_str())
            .fetch_one(&self.pool)
            .await
            .map_err(storage)
    }

    async fn purge_ended_work(
        &self,
        kind: &WorkKind,
        ended: EndedWork,
        before: jiff::Timestamp,
    ) -> SidResult<u64> {
        // Read before the write lock is taken, so a purge with nothing to
        // drop holds up no writer.
        let stored: Vec<(uuid::Uuid, String)> = sqlx::query_as(match ended {
            EndedWork::AllButFailed => {
                "SELECT id, updated_at FROM durable_work
                 WHERE kind = ? AND state IN ('completed', 'expired', 'cancelled')"
            }
            EndedWork::Any => {
                "SELECT id, updated_at FROM durable_work
                 WHERE kind = ? AND state IN ('completed', 'expired', 'cancelled', 'failed')"
            }
        })
        .bind(kind.as_str())
        .fetch_all(&self.pool)
        .await
        .map_err(storage)?;
        let mut due = Vec::new();
        for (id, updated_at) in stored {
            // Compared as instants: stored timestamps do not all sort as text.
            if time(&updated_at)? < before {
                due.push((id, updated_at));
            }
        }
        if due.is_empty() {
            return Ok(0);
        }
        let mut conn = self.writer.acquire().await.map_err(storage)?;
        let mut tx = sqlx::Connection::begin_with(&mut *conn, "BEGIN IMMEDIATE")
            .await
            .map_err(storage)?;
        let mut dropped = 0;
        for (id, updated_at) in due {
            // Work replayed since the read has moved on and stays.
            dropped += sqlx::query(
                "DELETE FROM durable_work
                 WHERE id = ? AND updated_at = ? AND state NOT IN ('pending', 'claimed')",
            )
            .bind(id)
            .bind(updated_at)
            .execute(&mut *tx)
            .await
            .map_err(storage)?
            .rows_affected();
        }
        tx.commit().await.map_err(storage)?;
        Ok(dropped)
    }
}

#[cfg(test)]
mod tests;

/// The work record in `row`.
fn record(row: &sqlx::sqlite::SqliteRow) -> SidResult<WorkRecord> {
    Ok(WorkRecord {
        id: WorkId(col(row, "id")?),
        kind: WorkKind::new(&col::<String>(row, "kind")?)?,
        state: WorkState::parse(&col::<String>(row, "state")?)?,
        attempts: count(col(row, "attempts")?)?,
        max_attempts: count(col(row, "max_attempts")?)?,
        generation: col(row, "generation")?,
        last_error: col(row, "last_error")?,
        ambiguous: col(row, "ambiguous")?,
        result: col(row, "result")?,
        not_before: time(&col::<String>(row, "not_before")?)?,
        expires_at: time_opt(col(row, "expires_at")?)?,
        created_at: time(&col::<String>(row, "created_at")?)?,
        updated_at: time(&col::<String>(row, "updated_at")?)?,
    })
}

/// A stored timestamp. A malformed one is an error: expiry and retry times
/// decide whether work runs, so no substitute value is acceptable.
fn time(value: &str) -> SidResult<jiff::Timestamp> {
    value
        .parse()
        .map_err(|e| SidError::Storage(format!("bad work timestamp {value}: {e}")))
}

fn time_opt(value: Option<String>) -> SidResult<Option<jiff::Timestamp>> {
    value.as_deref().map(time).transpose()
}

/// A stored non-negative count.
fn count(value: i64) -> SidResult<u32> {
    u32::try_from(value).map_err(|_| SidError::Storage(format!("bad count: {value}")))
}
