// SPDX-License-Identifier: AGPL-3.0-only
//! Durable work in CoordiNode: one `SidWork` node per item, claimed under a
//! lease and fenced by its claim generation. Enqueues meet only on the
//! item's own unique id, so writers of one kind never wait on each other;
//! claims of one item conflict on its node.

use async_trait::async_trait;
use coordinode_core::graph::types::Value;
use sid_core::models::{
    ClaimedWork, EndedWork, FailedWorkCursor, NewWork, WorkCompletion, WorkFailure, WorkId,
    WorkKind, WorkRecord, WorkReplay, WorkSnapshot, WorkState,
};
use sid_core::{Error as SidError, Result as SidResult};
use sid_plugin::WorkStore;

use super::{
    CoordinodeBackend, Decision, Params, Row, Statements, get_bool, get_bytes, get_int,
    get_opt_text, get_opt_time, get_text, get_time, opt_text, opt_time, time,
};

/// Every property of a work node, as `RETURN` lists them.
const FIELDS: &str = "w.id AS id, w.kind AS kind, w.payload AS payload, w.state AS state,
    w.attempts AS attempts, w.max_attempts AS max_attempts, w.generation AS generation,
    w.last_error AS last_error, w.ambiguous AS ambiguous, w.result AS result,
    w.not_before AS not_before, w.expires_at AS expires_at, w.created_at AS created_at,
    w.updated_at AS updated_at";

fn id_value(id: WorkId) -> Value {
    Value::Binary(id.0.as_bytes().to_vec())
}

fn kinds_value(kinds: &[WorkKind]) -> Value {
    Value::Array(
        kinds
            .iter()
            .map(|k| Value::String(k.as_str().to_owned()))
            .collect(),
    )
}

/// Store `work` in the open transaction `tx`. Returns `false` when work with
/// its id is stored already: the same obligation again, left as it is.
pub(super) fn insert(tx: &Statements<'_>, work: &NewWork) -> SidResult<bool> {
    if work.max_attempts == 0 {
        return Err(SidError::Validation("max_attempts out of range".into()));
    }
    let found = tx.run(
        "MATCH (w:SidWork) WHERE w.id = $id RETURN w.id AS id",
        Params::default().with("id", id_value(work.id)),
    )?;
    if !found.is_empty() {
        return Ok(false);
    }
    let now = jiff::Timestamp::now();
    tx.create_absent(
        "CREATE (w:SidWork {id: $id, kind: $kind, payload: $payload, state: 'pending',
            attempts: 0, max_attempts: $max_attempts, generation: 0, ambiguous: false,
            not_before: $not_before, expires_at: $expires_at, created_at: $now,
            updated_at: $now})",
        Params::default()
            .with("id", id_value(work.id))
            .with("kind", Value::String(work.kind.as_str().to_owned()))
            .with("payload", Value::Binary(work.payload.clone()))
            .with("max_attempts", Value::Int(i64::from(work.max_attempts)))
            .with("not_before", time(work.not_before.unwrap_or(now)))
            .with("expires_at", opt_time(work.expires_at))
            .with("now", time(now)),
    )?;
    Ok(true)
}

/// Record work done in the open transaction `tx` when `generation` is its
/// current claim, storing `owed` with it. Returns whether the claim was
/// current; nothing is written otherwise.
fn complete_claimed(
    tx: &Statements<'_>,
    id: WorkId,
    generation: i64,
    result: Option<&str>,
    owed: &[NewWork],
    now: &Value,
) -> SidResult<bool> {
    let completed = !tx
        .run(
            "MATCH (w:SidWork) WHERE w.id = $id AND w.generation = $generation
               AND w.state = 'claimed'
             SET w.state = 'completed', w.result = $result, w.lease_owner = null,
                 w.lease_until = null, w.updated_at = $now
             RETURN w.id AS id",
            Params::default()
                .with("id", id_value(id))
                .with("generation", Value::Int(generation))
                .with("result", opt_text(result))
                .with("now", now.clone()),
        )?
        .is_empty();
    if completed {
        for work in owed {
            insert(tx, work)?;
        }
    }
    Ok(completed)
}

/// Owe failed work `id` of `kind` one more attempt in the open transaction
/// `tx`: failed work within its validity is due at once for one attempt more
/// than it has used.
pub(super) fn replay_failed(tx: &Statements<'_>, id: WorkId, kind: &str) -> SidResult<WorkReplay> {
    let found = tx.run(
        "MATCH (w:SidWork) WHERE w.id = $id AND w.kind = $kind
         RETURN w.state AS state, w.attempts AS attempts, w.expires_at AS expires_at",
        Params::default()
            .with("id", id_value(id))
            .with("kind", Value::String(kind.to_owned())),
    )?;
    let Some(row) = found.first() else {
        return Ok(WorkReplay::Absent);
    };
    if get_text(row, "state")? != WorkState::Failed.as_str() {
        return Ok(WorkReplay::NotFailed);
    }
    let now = jiff::Timestamp::now();
    if get_opt_time(row, "expires_at")?.is_some_and(|expires_at| expires_at <= now) {
        return Ok(WorkReplay::Expired);
    }
    // The attempt count is a signed 32-bit number in every store.
    let max_attempts = i32::try_from(get_int(row, "attempts")?)
        .ok()
        .and_then(|attempts| attempts.checked_add(1))
        .ok_or_else(|| SidError::Validation("attempts out of range".into()))?;
    tx.run(
        "MATCH (w:SidWork) WHERE w.id = $id
         SET w.state = 'pending', w.max_attempts = $max_attempts, w.not_before = $now,
             w.updated_at = $now",
        Params::default()
            .with("id", id_value(id))
            .with("max_attempts", Value::Int(i64::from(max_attempts)))
            .with("now", time(now)),
    )?;
    Ok(WorkReplay::Owed)
}

impl CoordinodeBackend {
    /// Owe failed work one more attempt with the command's audit and
    /// operation result in the same transaction; anything but an owed
    /// attempt commits nothing.
    pub(super) async fn replay_dead_delivery(
        &self,
        id: WorkId,
        kind: &WorkKind,
        ctx: sid_core::models::MutationContext,
    ) -> SidResult<WorkReplay> {
        let kind = kind.as_str().to_owned();
        self.transaction(move |tx| {
            let replay = replay_failed(tx, id, &kind)?;
            if replay != WorkReplay::Owed {
                return Ok(Decision::Abandon(replay));
            }
            super::finalize(tx, &format!("delivery:{id}"), ctx.clone())?;
            Ok(Decision::Commit(replay))
        })
        .await
    }
}

#[async_trait]
impl WorkStore for CoordinodeBackend {
    async fn enqueue_work(&self, work: &NewWork) -> SidResult<bool> {
        let work = work.clone();
        self.transaction(move |tx| {
            let inserted = insert(tx, &work)?;
            Ok(if inserted {
                Decision::Commit(true)
            } else {
                Decision::Abandon(false)
            })
        })
        .await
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
        let lease = jiff::SignedDuration::try_from(lease)
            .map_err(|_| SidError::Validation("lease out of range".into()))?;
        let kinds = kinds_value(kinds);
        let worker = worker.to_owned();
        self.transaction(move |tx| {
            let now = jiff::Timestamp::now();
            let at = |p: Params| p.with("kinds", kinds.clone()).with("now", time(now));
            // Past its validity: expired, never attempted again. Asked for
            // first, so a scan with nothing to end writes nothing.
            let sweep = !tx
                .run(
                    "MATCH (w:SidWork) WHERE w.kind IN $kinds AND w.state IN ['pending', 'claimed']
                       AND w.expires_at IS NOT NULL AND w.expires_at <= $now
                     RETURN w.id AS id LIMIT 1",
                    at(Params::default()),
                )?
                .is_empty();
            if sweep {
                tx.run(
                    "MATCH (w:SidWork) WHERE w.kind IN $kinds AND w.state IN ['pending', 'claimed']
                       AND w.expires_at IS NOT NULL AND w.expires_at <= $now
                     SET w.state = 'expired', w.lease_owner = null, w.lease_until = null,
                         w.updated_at = $now",
                    at(Params::default()),
                )?;
            }
            // Due pending work and work whose lease ran out, asked apart: each
            // query compares only a property every work it matches holds. A
            // lapsed last attempt is claimed too, beyond its maximum, for its
            // worker to end it with its dead-letter alert.
            let limit_value = Value::Int(i64::from(limit));
            let mut due = tx.run(
                "MATCH (w:SidWork) WHERE w.kind IN $kinds AND w.state = 'pending'
                   AND w.not_before <= $now
                 RETURN w.id AS id, w.not_before AS not_before
                 ORDER BY w.not_before LIMIT $limit",
                at(Params::default()).with("limit", limit_value.clone()),
            )?;
            due.extend(tx.run(
                "MATCH (w:SidWork) WHERE w.kind IN $kinds AND w.state = 'claimed'
                   AND w.lease_until <= $now
                 RETURN w.id AS id, w.not_before AS not_before
                 ORDER BY w.not_before LIMIT $limit",
                at(Params::default()).with("limit", limit_value),
            )?);
            if !sweep && due.is_empty() {
                return Ok(Decision::Abandon(Vec::new()));
            }
            let mut order = Vec::with_capacity(due.len());
            for row in &due {
                order.push((get_int(row, "not_before")?, row));
            }
            order.sort_by_key(|(not_before, _)| *not_before);
            let due: Vec<&Row> = order
                .into_iter()
                .take(usize::try_from(limit).unwrap_or(usize::MAX))
                .map(|(_, row)| row)
                .collect();
            let mut claimed = Vec::with_capacity(due.len());
            for row in &due {
                let rows = tx.run(
                    &format!(
                        "MATCH (w:SidWork) WHERE w.id = $id
                         SET w.state = 'claimed', w.attempts = w.attempts + 1,
                             w.generation = w.generation + 1, w.lease_owner = $worker,
                             w.lease_until = $until, w.updated_at = $now
                         RETURN {FIELDS}"
                    ),
                    Params::default()
                        .with("id", Value::Binary(get_bytes(row, "id")?))
                        .with("worker", Value::String(worker.clone()))
                        .with("until", time(now + lease))
                        .with("now", time(now)),
                )?;
                let row = rows
                    .first()
                    .ok_or_else(|| SidError::Storage("claimed work vanished".into()))?;
                let record = record(row)?;
                claimed.push(ClaimedWork {
                    id: record.id,
                    kind: record.kind,
                    payload: get_bytes(row, "payload")?,
                    attempt: record.attempts,
                    max_attempts: record.max_attempts,
                    generation: record.generation,
                    expires_at: record.expires_at,
                    created_at: record.created_at,
                    due_at: record.not_before,
                });
            }
            // Committed even with nothing claimed: the expiry recorded above
            // stands.
            Ok(Decision::Commit(claimed))
        })
        .await
    }

    async fn complete_work(
        &self,
        id: WorkId,
        generation: i64,
        result: Option<&str>,
    ) -> SidResult<bool> {
        self.complete_work_owing(id, generation, result, &[]).await
    }

    async fn complete_work_owing(
        &self,
        id: WorkId,
        generation: i64,
        result: Option<&str>,
        owed: &[NewWork],
    ) -> SidResult<bool> {
        let (result, owed) = (result.map(str::to_owned), owed.to_vec());
        self.transaction(move |tx| {
            let now = time(jiff::Timestamp::now());
            Ok(
                if complete_claimed(tx, id, generation, result.as_deref(), &owed, &now)? {
                    Decision::Commit(true)
                } else {
                    Decision::Abandon(false)
                },
            )
        })
        .await
    }

    async fn complete_works(&self, works: &[WorkCompletion]) -> SidResult<Vec<bool>> {
        if works.is_empty() {
            return Ok(Vec::new());
        }
        let works = works.to_vec();
        self.transaction(move |tx| {
            let now = time(jiff::Timestamp::now());
            let mut done = Vec::with_capacity(works.len());
            for work in &works {
                done.push(complete_claimed(
                    tx,
                    work.id,
                    work.generation,
                    work.result.as_deref(),
                    &work.owed,
                    &now,
                )?);
            }
            Ok(if done.contains(&true) {
                Decision::Commit(done)
            } else {
                Decision::Abandon(done)
            })
        })
        .await
    }

    async fn fail_work(
        &self,
        id: WorkId,
        generation: i64,
        failure: &WorkFailure,
    ) -> SidResult<bool> {
        let failure = failure.clone();
        self.transaction(move |tx| {
            let current = tx.run(
                "MATCH (w:SidWork) WHERE w.id = $id AND w.generation = $generation
                   AND w.state = 'claimed'
                 RETURN w.attempts AS attempts, w.max_attempts AS max_attempts",
                Params::default()
                    .with("id", id_value(id))
                    .with("generation", Value::Int(generation)),
            )?;
            let Some(row) = current.first() else {
                return Ok(Decision::Abandon(false));
            };
            let dead = failure.retry_at.is_none()
                || get_int(row, "attempts")? >= get_int(row, "max_attempts")?;
            // Cancelled work is neither dead nor due again: no alert.
            let dead = dead && !failure.cancelled;
            let state = if failure.cancelled {
                WorkState::Cancelled
            } else if dead {
                WorkState::Failed
            } else {
                WorkState::Pending
            };
            tx.run(
                "MATCH (w:SidWork) WHERE w.id = $id
                 SET w.state = $state, w.not_before = coalesce($retry_at, w.not_before),
                     w.payload = coalesce($progress, w.payload), w.last_error = $error, w.ambiguous = $ambiguous, w.lease_owner = null,
                     w.lease_until = null, w.updated_at = $now",
                Params::default()
                    .with("id", id_value(id))
                    .with("state", Value::String(state.as_str().to_owned()))
                    .with("retry_at", opt_time(failure.retry_at))
                    .with(
                        "progress",
                        failure.progress.clone().map_or(Value::Null, Value::Binary),
                    )
                    .with("error", Value::String(failure.error.clone()))
                    .with("ambiguous", Value::Bool(failure.ambiguous))
                    .with("now", time(jiff::Timestamp::now())),
            )?;
            if dead && let Some(alert) = &failure.on_dead {
                // One alert per dead work: the failure it reports is already
                // recorded.
                insert(tx, alert)?;
            }
            Ok(Decision::Commit(true))
        })
        .await
    }

    async fn record_work_plan(
        &self,
        id: WorkId,
        generation: i64,
        payload: &[u8],
    ) -> SidResult<bool> {
        let payload = payload.to_vec();
        self.transaction(move |tx| {
            let recorded = tx.run(
                "MATCH (w:SidWork) WHERE w.id = $id AND w.generation = $generation
                   AND w.state = 'claimed'
                 SET w.payload = $payload, w.updated_at = $now
                 RETURN w.id AS id",
                Params::default()
                    .with("id", id_value(id))
                    .with("generation", Value::Int(generation))
                    .with("payload", Value::Binary(payload.clone()))
                    .with("now", time(jiff::Timestamp::now())),
            )?;
            if recorded.is_empty() {
                return Ok(Decision::Abandon(false));
            }
            Ok(Decision::Commit(true))
        })
        .await
    }

    async fn get_work(&self, id: WorkId) -> SidResult<Option<WorkRecord>> {
        self.transaction(move |tx| {
            let rows = tx.run(
                &format!("MATCH (w:SidWork) WHERE w.id = $id RETURN {FIELDS}"),
                Params::default().with("id", id_value(id)),
            )?;
            Ok(Decision::Abandon(rows.first().map(record).transpose()?))
        })
        .await
    }

    async fn list_failed_work(
        &self,
        kind: &WorkKind,
        after: Option<FailedWorkCursor>,
        limit: u32,
    ) -> SidResult<Vec<WorkSnapshot>> {
        let kind = kind.as_str().to_owned();
        self.transaction(move |tx| {
            // The page is chosen from the places alone, a failure time and
            // an id each; the time bound of the cursor is applied by the
            // query, and items failed at that same instant are told apart
            // here by id, which this code orders rather than the query
            // language. No payload is read for work outside the page.
            let mut places = Params::default().with("kind", Value::String(kind.clone()));
            let bound = match after {
                Some(after) => {
                    places = places.with("at", time(after.failed_at));
                    "AND w.updated_at <= $at"
                }
                None => "",
            };
            let rows = tx.run(
                &format!(
                    "MATCH (w:SidWork) WHERE w.kind = $kind AND w.state = 'failed' {bound}
                     RETURN w.id AS id, w.updated_at AS updated_at"
                ),
                places,
            )?;
            let mut failed = rows
                .iter()
                .map(|row| {
                    let id = get_bytes(row, "id")?;
                    let id = uuid::Uuid::from_slice(&id)
                        .map_err(|e| SidError::Storage(format!("bad work id: {e}")))?;
                    Ok((get_time(row, "updated_at")?, id))
                })
                .collect::<SidResult<Vec<_>>>()?;
            failed.sort_unstable_by_key(|place| std::cmp::Reverse(*place));
            let chosen = failed
                .into_iter()
                .filter(|place| after.is_none_or(|after| *place < (after.failed_at, after.id.0)))
                .take(usize::try_from(limit).unwrap_or(usize::MAX));
            let mut page = Vec::new();
            for (failed_at, id) in chosen {
                // Read as it was chosen: work replayed or purged since, or
                // failed again at another time, belongs to a later listing.
                let rows = tx.run(
                    &format!(
                        "MATCH (w:SidWork) WHERE w.id = $id AND w.state = 'failed'
                           AND w.updated_at = $at
                         RETURN {FIELDS}"
                    ),
                    Params::default()
                        .with("id", id_value(WorkId(id)))
                        .with("at", time(failed_at)),
                )?;
                if let Some(row) = rows.first() {
                    page.push(WorkSnapshot {
                        record: record(row)?,
                        payload: get_bytes(row, "payload")?,
                    });
                }
            }
            Ok(Decision::Abandon(page))
        })
        .await
    }

    async fn replay_failed_work(&self, id: WorkId, kind: &WorkKind) -> SidResult<WorkReplay> {
        let kind = kind.as_str().to_owned();
        self.transaction(move |tx| {
            let replay = replay_failed(tx, id, &kind)?;
            Ok(if replay == WorkReplay::Owed {
                Decision::Commit(replay)
            } else {
                Decision::Abandon(replay)
            })
        })
        .await
    }

    async fn purge_ended_work(
        &self,
        kind: &WorkKind,
        ended: EndedWork,
        before: jiff::Timestamp,
    ) -> SidResult<u64> {
        let kind = kind.as_str().to_owned();
        self.transaction(move |tx| {
            let rows = tx.run(
                match ended {
                    EndedWork::AllButFailed => {
                        "MATCH (w:SidWork) WHERE w.kind = $kind
                           AND w.state IN ['completed', 'expired', 'cancelled']
                           AND w.updated_at < $before
                         DETACH DELETE w RETURN count(*) AS n"
                    }
                    EndedWork::Any => {
                        "MATCH (w:SidWork) WHERE w.kind = $kind
                           AND NOT w.state IN ['pending', 'claimed'] AND w.updated_at < $before
                         DETACH DELETE w RETURN count(*) AS n"
                    }
                },
                Params::default()
                    .with("kind", Value::String(kind.clone()))
                    .with("before", time(before)),
            )?;
            let dropped = rows
                .first()
                .map(|row| get_int(row, "n"))
                .transpose()?
                .unwrap_or(0);
            let dropped = u64::try_from(dropped)
                .map_err(|_| SidError::Storage(format!("bad purge count: {dropped}")))?;
            Ok(if dropped == 0 {
                Decision::Abandon(0)
            } else {
                Decision::Commit(dropped)
            })
        })
        .await
    }

    async fn has_work_of_kind(&self, kind: &WorkKind) -> SidResult<bool> {
        let kind = kind.as_str().to_owned();
        self.transaction(move |tx| {
            let rows = tx.run(
                "MATCH (w:SidWork) WHERE w.kind = $kind RETURN w.id AS id LIMIT 1",
                Params::default().with("kind", Value::String(kind.clone())),
            )?;
            Ok(Decision::Abandon(!rows.is_empty()))
        })
        .await
    }

    async fn export_work(&self) -> SidResult<Vec<WorkSnapshot>> {
        self.transaction(|tx| {
            let rows = tx.run(
                &format!("MATCH (w:SidWork) RETURN {FIELDS}"),
                Params::default(),
            )?;
            let work = rows
                .iter()
                .map(|row| {
                    Ok(WorkSnapshot {
                        record: record(row)?,
                        payload: get_bytes(row, "payload")?,
                    })
                })
                .collect::<SidResult<Vec<_>>>()?;
            Ok(Decision::Abandon(super::sorted_page(
                work,
                |w| (w.record.created_at, w.record.id.0),
                0,
                u64::MAX,
            )))
        })
        .await
    }

    async fn import_work(&self, work: &WorkSnapshot) -> SidResult<bool> {
        let record = work.at_rest();
        let payload = work.payload.clone();
        if record.max_attempts == 0 {
            return Err(SidError::Validation("max_attempts out of range".into()));
        }
        self.transaction(move |tx| {
            let found = tx.run(
                "MATCH (w:SidWork) WHERE w.id = $id RETURN w.id AS id",
                Params::default().with("id", id_value(record.id)),
            )?;
            if !found.is_empty() {
                return Ok(Decision::Abandon(false));
            }
            tx.run(
                "CREATE (w:SidWork {id: $id, kind: $kind, payload: $payload, state: $state,
                    attempts: $attempts, max_attempts: $max_attempts, generation: $generation,
                    last_error: $last_error, ambiguous: $ambiguous, result: $result,
                    not_before: $not_before, expires_at: $expires_at,
                    created_at: $created_at, updated_at: $updated_at})",
                Params::default()
                    .with("id", id_value(record.id))
                    .with("kind", Value::String(record.kind.as_str().to_owned()))
                    .with("payload", Value::Binary(payload.clone()))
                    .with("state", Value::String(record.state.as_str().to_owned()))
                    .with("attempts", Value::Int(i64::from(record.attempts)))
                    .with("max_attempts", Value::Int(i64::from(record.max_attempts)))
                    .with("generation", Value::Int(record.generation))
                    .with("last_error", opt_text(record.last_error.as_deref()))
                    .with("ambiguous", Value::Bool(record.ambiguous))
                    .with("result", opt_text(record.result.as_deref()))
                    .with("not_before", time(record.not_before))
                    .with("expires_at", opt_time(record.expires_at))
                    .with("created_at", time(record.created_at))
                    .with("updated_at", time(record.updated_at)),
            )?;
            Ok(Decision::Commit(true))
        })
        .await
    }
}

/// The work record `row` holds.
fn record(row: &Row) -> SidResult<WorkRecord> {
    let id = get_bytes(row, "id")?;
    let id =
        uuid::Uuid::from_slice(&id).map_err(|e| SidError::Storage(format!("bad work id: {e}")))?;
    Ok(WorkRecord {
        id: WorkId(id),
        kind: WorkKind::new(&get_text(row, "kind")?)?,
        state: WorkState::parse(&get_text(row, "state")?)?,
        attempts: count(get_int(row, "attempts")?)?,
        max_attempts: count(get_int(row, "max_attempts")?)?,
        generation: get_int(row, "generation")?,
        last_error: get_opt_text(row, "last_error")?,
        ambiguous: get_bool(row, "ambiguous")?,
        result: get_opt_text(row, "result")?,
        not_before: get_time(row, "not_before")?,
        expires_at: get_opt_time(row, "expires_at")?,
        created_at: get_time(row, "created_at")?,
        updated_at: get_time(row, "updated_at")?,
    })
}

/// A stored non-negative count.
fn count(value: i64) -> SidResult<u32> {
    u32::try_from(value).map_err(|_| SidError::Storage(format!("bad count: {value}")))
}
