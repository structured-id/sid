// SPDX-License-Identifier: AGPL-3.0-only
//! Ceremony state and single-use admissions. Every statement is one atomic
//! step on its row, and every deadline is the server's `clock_timestamp()`:
//! `NOW()` is fixed when the transaction began, so a statement that waited
//! on a row lock past an expiry would still see the row live. The current
//! clock is read when the row is reached, its lock held, and a conflict
//! update computes its new deadline then, never from `EXCLUDED`, whose value
//! the insert computed before the wait.

use std::time::Duration;

use async_trait::async_trait;
use sid_core::models::CeremonyKey;
use sid_core::{Error as SidError, Result as SidResult};
use sid_plugin::{
    CeremonyCount, CeremonyEntry, CeremonyRecords, CeremonyStateStore, CountedEvent,
    SingleUseAdmissions,
};
use uuid::Uuid;

use super::PostgresBackend;
use crate::ceremony_key::{KeyParam, key_of, keyed};
use crate::pg_time::{FromPg, PgTime, ToPg};

fn failure(what: &str) -> impl FnOnce(sqlx::Error) -> SidError + '_ {
    move |e| SidError::Storage(format!("{what}: {e}"))
}

/// Lock the state row of namespace $1 and key $2, if it exists.
fn lock_sql(key: &CeremonyKey<'_>) -> &'static str {
    keyed!(
        key,
        "SELECT 1 FROM ceremony_states WHERE namespace = $1 AND " KEY " = $2 FOR UPDATE"
    )
}

/// Hold value $3 for $4 seconds under namespace $1 and key $2, over whatever
/// they held.
fn put_sql(key: &CeremonyKey<'_>) -> &'static str {
    keyed!(
        key,
        "INSERT INTO ceremony_states (namespace, " KEY ", value, expires_at)
         VALUES ($1, $2, $3, clock_timestamp() + make_interval(secs => $4))
         ON CONFLICT (namespace, " KEY ") WHERE " KEY " IS NOT NULL DO UPDATE SET
             value = EXCLUDED.value,
             expires_at = clock_timestamp() + make_interval(secs => $4)"
    )
}

/// [`put_sql`] only while the key holds no live state.
fn create_sql(key: &CeremonyKey<'_>) -> &'static str {
    keyed!(
        key,
        "INSERT INTO ceremony_states (namespace, " KEY ", value, expires_at)
         VALUES ($1, $2, $3, clock_timestamp() + make_interval(secs => $4))
         ON CONFLICT (namespace, " KEY ") WHERE " KEY " IS NOT NULL DO UPDATE SET
             value = EXCLUDED.value,
             expires_at = clock_timestamp() + make_interval(secs => $4)
         WHERE ceremony_states.expires_at <= clock_timestamp()"
    )
}

/// Hold value $4 for $5 seconds under namespace $1 and key $2 while they
/// hold exactly $3, live.
fn replace_sql(key: &CeremonyKey<'_>) -> &'static str {
    keyed!(
        key,
        "UPDATE ceremony_states
         SET value = $4, expires_at = clock_timestamp() + make_interval(secs => $5)
         WHERE namespace = $1 AND " KEY " = $2 AND value = $3 AND expires_at > clock_timestamp()"
    )
}

/// Count one event under namespace $1 and key $2 in its window, opening one
/// of $3 seconds when none is open; returns the count and the window's end.
fn count_sql(key: &CeremonyKey<'_>) -> &'static str {
    keyed!(
        key,
        "INSERT INTO ceremony_counts (namespace, " KEY ", count, window_ends)
         VALUES ($1, $2, 1, clock_timestamp() + make_interval(secs => $3))
         ON CONFLICT (namespace, " KEY ") WHERE " KEY " IS NOT NULL DO UPDATE SET
             count = CASE WHEN ceremony_counts.window_ends <= clock_timestamp() THEN 1
                          ELSE ceremony_counts.count + 1 END,
             window_ends = CASE WHEN ceremony_counts.window_ends <= clock_timestamp()
                                THEN clock_timestamp() + make_interval(secs => $3)
                                ELSE ceremony_counts.window_ends END
         RETURNING count, date_trunc('milliseconds', window_ends)"
    )
}

/// The stored count of `key` as the contract counts it.
fn count_of(key: &CeremonyKey<'_>, count: i64) -> SidResult<u64> {
    u64::try_from(count).map_err(|_| SidError::Storage(format!("count of {key} is {count}")))
}

impl PostgresBackend {
    /// A transaction holding the lock of the state row `key`, if it exists.
    /// A statement whose row lock merely waited is not re-evaluated by
    /// PostgreSQL when the row is unchanged, so its expiry check would rest
    /// on a read made before the wait; the check runs after this instead.
    async fn lock_state(
        &self,
        namespace: &str,
        key: &CeremonyKey<'_>,
        what: &str,
    ) -> SidResult<sqlx::Transaction<'static, sqlx::Postgres>> {
        let mut tx = self.pool.begin().await.map_err(failure(what))?;
        sqlx::query(lock_sql(key))
            .bind(namespace)
            .bind(KeyParam(key))
            .execute(&mut *tx)
            .await
            .map_err(failure(what))?;
        Ok(tx)
    }
}

/// Remove `ceremony` inside a mutation's transaction, while it is live and
/// exactly as read; otherwise `Error::Expired`, and the mutation commits
/// nothing. The row is locked first, so the condition is evaluated on the
/// version a concurrent consumer left (see [`PostgresBackend::lock_state`]).
pub(crate) async fn consume_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ceremony: &sid_core::models::CeremonyConsumption,
) -> SidResult<()> {
    sqlx::query(lock_sql(&ceremony.key))
        .bind(ceremony.namespace)
        .bind(KeyParam(&ceremony.key))
        .execute(&mut **tx)
        .await
        .map_err(failure("lock ceremony state"))?;
    let removed = sqlx::query(keyed!(
        &ceremony.key,
        "DELETE FROM ceremony_states
         WHERE namespace = $1 AND " KEY " = $2 AND value = $3 AND expires_at > clock_timestamp()"
    ))
    .bind(ceremony.namespace)
    .bind(KeyParam(&ceremony.key))
    .bind(&ceremony.stored)
    .execute(&mut **tx)
    .await
    .map_err(failure("consume ceremony state"))?
    .rows_affected();
    if removed == 1 {
        Ok(())
    } else {
        Err(SidError::Expired(format!(
            "ceremony {}:{} is no longer pending",
            ceremony.namespace, ceremony.key
        )))
    }
}

/// `ttl` in seconds, as `make_interval` takes it.
fn seconds(ttl: Duration) -> f64 {
    ttl.as_secs_f64()
}

#[async_trait]
impl SingleUseAdmissions for PostgresBackend {
    async fn admit_once(
        &self,
        namespace: &str,
        key: &CeremonyKey<'_>,
        ttl: Duration,
    ) -> SidResult<bool> {
        // A concurrent insert of the key waits for this one; the conflict
        // then takes the key over only from an expired admission.
        let admitted = sqlx::query(create_sql(key))
            .bind(namespace)
            .bind(KeyParam(key))
            .bind(&[][..] as &[u8])
            .bind(seconds(ttl))
            .execute(&self.pool)
            .await
            .map_err(failure("admit once"))?
            .rows_affected();
        Ok(admitted == 1)
    }

    async fn admit_for(
        &self,
        namespace: &str,
        key: &CeremonyKey<'_>,
        holder: &[u8],
        ttl: Duration,
    ) -> SidResult<bool> {
        // One statement: an expired admission is taken over, the holder's own
        // live one is touched without a new deadline, another holder's live
        // one leaves the row unchanged and no row affected.
        let held = sqlx::query(keyed!(
            key,
            "INSERT INTO ceremony_states (namespace, " KEY ", value, expires_at)
             VALUES ($1, $2, $3, clock_timestamp() + make_interval(secs => $4))
             ON CONFLICT (namespace, " KEY ") WHERE " KEY " IS NOT NULL DO UPDATE SET
                 value = CASE WHEN ceremony_states.expires_at <= clock_timestamp()
                              THEN EXCLUDED.value ELSE ceremony_states.value END,
                 expires_at = CASE WHEN ceremony_states.expires_at <= clock_timestamp()
                                   THEN clock_timestamp() + make_interval(secs => $4)
                                   ELSE ceremony_states.expires_at END
             WHERE ceremony_states.expires_at <= clock_timestamp() OR ceremony_states.value = EXCLUDED.value"
        ))
        .bind(namespace)
        .bind(KeyParam(key))
        .bind(holder)
        .bind(seconds(ttl))
        .execute(&self.pool)
        .await
        .map_err(failure("admit for holder"))?
        .rows_affected();
        Ok(held == 1)
    }
}

#[async_trait]
impl CeremonyStateStore for PostgresBackend {
    async fn put_ceremony_state(
        &self,
        namespace: &str,
        key: &CeremonyKey<'_>,
        value: &[u8],
        ttl: Duration,
    ) -> SidResult<()> {
        sqlx::query(put_sql(key))
            .bind(namespace)
            .bind(KeyParam(key))
            .bind(value)
            .bind(seconds(ttl))
            .execute(&self.pool)
            .await
            .map_err(failure("store ceremony state"))?;
        Ok(())
    }

    async fn put_ceremony_state_owing(
        &self,
        namespace: &str,
        key: &CeremonyKey<'_>,
        value: &[u8],
        ttl: Duration,
        owed: &sid_core::models::NewWork,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(failure("store ceremony state"))?;
        sqlx::query(put_sql(key))
            .bind(namespace)
            .bind(KeyParam(key))
            .bind(value)
            .bind(seconds(ttl))
            .execute(&mut *tx)
            .await
            .map_err(failure("store ceremony state"))?;
        super::work::insert_owed_work_in_tx(&mut tx, std::slice::from_ref(owed)).await?;
        tx.commit().await.map_err(failure("store ceremony state"))?;
        Ok(())
    }

    async fn create_ceremony_state(
        &self,
        namespace: &str,
        key: &CeremonyKey<'_>,
        value: &[u8],
        ttl: Duration,
        limit: &sid_plugin::WindowLimit<'_>,
        ctx: sid_core::models::MutationContext,
    ) -> SidResult<sid_plugin::Creation> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(failure("create ceremony state"))?;
        // An expired state is no state: it is replaced; a live one stays.
        let created = sqlx::query(create_sql(key))
            .bind(namespace)
            .bind(KeyParam(key))
            .bind(value)
            .bind(seconds(ttl))
            .execute(&mut *tx)
            .await
            .map_err(failure("create ceremony state"))?
            .rows_affected()
            == 1;
        if !created {
            return Ok(sid_plugin::Creation::Held);
        }
        // Counted in the same transaction: a limited or failed creation
        // rolls its count back with it.
        let count: i64 = sqlx::query_scalar(count_sql(limit.key))
            .bind(limit.namespace)
            .bind(KeyParam(limit.key))
            .bind(seconds(limit.window))
            .fetch_one(&mut *tx)
            .await
            .map_err(failure("count in window"))?;
        if count_of(limit.key, count)? > limit.max {
            return Ok(sid_plugin::Creation::Limited);
        }
        Self::audit_in_tx(&mut tx, &format!("ceremony:{namespace}:{key}"), ctx).await?;
        tx.commit()
            .await
            .map_err(failure("create ceremony state"))?;
        Ok(sid_plugin::Creation::Created)
    }

    async fn replace_ceremony_state_owing(
        &self,
        namespace: &str,
        key: &CeremonyKey<'_>,
        expected: &[u8],
        value: &[u8],
        ttl: Duration,
        owed: &sid_core::models::NewWork,
    ) -> SidResult<bool> {
        let mut tx = self
            .lock_state(namespace, key, "replace ceremony state")
            .await?;
        let replaced = sqlx::query(replace_sql(key))
            .bind(namespace)
            .bind(KeyParam(key))
            .bind(expected)
            .bind(value)
            .bind(seconds(ttl))
            .execute(&mut *tx)
            .await
            .map_err(failure("replace ceremony state"))?
            .rows_affected();
        if replaced != 1 {
            return Ok(false);
        }
        super::work::insert_owed_work_in_tx(&mut tx, std::slice::from_ref(owed)).await?;
        tx.commit()
            .await
            .map_err(failure("replace ceremony state"))?;
        Ok(true)
    }

    async fn take_ceremony_state(
        &self,
        namespace: &str,
        key: &CeremonyKey<'_>,
    ) -> SidResult<Option<Vec<u8>>> {
        // A concurrent delete of the same row waits for this one and then
        // finds nothing, so one taker gets the value.
        let mut tx = self
            .lock_state(namespace, key, "take ceremony state")
            .await?;
        let value = sqlx::query_scalar(keyed!(
            key,
            "DELETE FROM ceremony_states
             WHERE namespace = $1 AND " KEY " = $2 AND expires_at > clock_timestamp()
             RETURNING value"
        ))
        .bind(namespace)
        .bind(KeyParam(key))
        .fetch_optional(&mut *tx)
        .await
        .map_err(failure("take ceremony state"))?;
        tx.commit().await.map_err(failure("take ceremony state"))?;
        Ok(value)
    }

    async fn read_ceremony_state(
        &self,
        namespace: &str,
        key: &CeremonyKey<'_>,
    ) -> SidResult<Option<Vec<u8>>> {
        sqlx::query_scalar(keyed!(
            key,
            "SELECT value FROM ceremony_states
             WHERE namespace = $1 AND " KEY " = $2 AND expires_at > clock_timestamp()"
        ))
        .bind(namespace)
        .bind(KeyParam(key))
        .fetch_optional(&self.pool)
        .await
        .map_err(failure("read ceremony state"))
    }

    async fn replace_ceremony_state(
        &self,
        namespace: &str,
        key: &CeremonyKey<'_>,
        expected: &[u8],
        value: &[u8],
        ttl: Duration,
    ) -> SidResult<bool> {
        // A concurrent update of the row waits on its lock, then evaluates
        // the condition on the version it left: only the first one applies.
        let mut tx = self
            .lock_state(namespace, key, "replace ceremony state")
            .await?;
        let replaced = sqlx::query(replace_sql(key))
            .bind(namespace)
            .bind(KeyParam(key))
            .bind(expected)
            .bind(value)
            .bind(seconds(ttl))
            .execute(&mut *tx)
            .await
            .map_err(failure("replace ceremony state"))?
            .rows_affected();
        tx.commit()
            .await
            .map_err(failure("replace ceremony state"))?;
        Ok(replaced == 1)
    }

    async fn count_event(
        &self,
        namespace: &str,
        key: &CeremonyKey<'_>,
        window: Duration,
    ) -> SidResult<CountedEvent> {
        // Concurrent upserts of the key serialize on its row, so each event
        // adds exactly one.
        let (count, window_ends): (i64, PgTime) = sqlx::query_as(count_sql(key))
            .bind(namespace)
            .bind(KeyParam(key))
            .bind(seconds(window))
            .fetch_one(&self.pool)
            .await
            .map_err(failure("count event"))?;
        Ok(CountedEvent {
            count: count_of(key, count)?,
            window_ends: window_ends.jiff(),
        })
    }

    async fn uncount_event(
        &self,
        namespace: &str,
        key: &CeremonyKey<'_>,
        event: &CountedEvent,
    ) -> SidResult<()> {
        sqlx::query(keyed!(
            key,
            "UPDATE ceremony_counts SET count = count - 1
             WHERE namespace = $1 AND " KEY " = $2 AND count > 0
               AND date_trunc('milliseconds', window_ends) = $3"
        ))
        .bind(namespace)
        .bind(KeyParam(key))
        .bind(event.window_ends.pg())
        .execute(&self.pool)
        .await
        .map_err(failure("uncount event"))?;
        Ok(())
    }

    async fn read_count(&self, namespace: &str, key: &CeremonyKey<'_>) -> SidResult<u64> {
        let count: Option<i64> = sqlx::query_scalar(keyed!(
            key,
            "SELECT count FROM ceremony_counts
             WHERE namespace = $1 AND " KEY " = $2 AND window_ends > clock_timestamp()"
        ))
        .bind(namespace)
        .bind(KeyParam(key))
        .fetch_optional(&self.pool)
        .await
        .map_err(failure("read count"))?;
        count_of(key, count.unwrap_or(0))
    }

    async fn clear_count(&self, namespace: &str, key: &CeremonyKey<'_>) -> SidResult<()> {
        sqlx::query(keyed!(
            key,
            "DELETE FROM ceremony_counts WHERE namespace = $1 AND " KEY " = $2"
        ))
        .bind(namespace)
        .bind(KeyParam(key))
        .execute(&self.pool)
        .await
        .map_err(failure("clear count"))?;
        Ok(())
    }

    // Use refuses expired rows already; the engine's maintenance calls this
    // to reclaim them.
    async fn purge_expired_ceremony_state(&self) -> SidResult<u64> {
        let states =
            sqlx::query("DELETE FROM ceremony_states WHERE expires_at <= clock_timestamp()")
                .execute(&self.pool)
                .await
                .map_err(failure("purge ceremony state"))?
                .rows_affected();
        let counts =
            sqlx::query("DELETE FROM ceremony_counts WHERE window_ends <= clock_timestamp()")
                .execute(&self.pool)
                .await
                .map_err(failure("purge ceremony counts"))?
                .rows_affected();
        Ok(states + counts)
    }

    async fn export_ceremony_state(&self) -> SidResult<CeremonyRecords> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(failure("export ceremony state"))?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(failure("export ceremony state"))?;
        type State = (
            String,
            Option<Uuid>,
            Option<Vec<u8>>,
            Option<String>,
            Vec<u8>,
            PgTime,
        );
        let states: Vec<State> = sqlx::query_as(
            // Milliseconds: the precision every store keeps a deadline at.
            "SELECT namespace, key_uuid, key_bytes, key_text, value,
                    date_trunc('milliseconds', expires_at)
             FROM ceremony_states
             WHERE expires_at > clock_timestamp()
             ORDER BY namespace, key_uuid, key_bytes, key_text",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(failure("export ceremony state"))?;
        type Count = (
            String,
            Option<Uuid>,
            Option<Vec<u8>>,
            Option<String>,
            i64,
            PgTime,
        );
        let counts: Vec<Count> = sqlx::query_as(
            "SELECT namespace, key_uuid, key_bytes, key_text, count,
                    date_trunc('milliseconds', window_ends)
             FROM ceremony_counts
             WHERE window_ends > clock_timestamp()
             ORDER BY namespace, key_uuid, key_bytes, key_text",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(failure("export ceremony counts"))?;
        tx.commit()
            .await
            .map_err(failure("export ceremony state"))?;
        Ok(CeremonyRecords {
            states: states
                .into_iter()
                .map(|(namespace, id, bytes, text, value, expires_at)| {
                    Ok(CeremonyEntry {
                        namespace,
                        key: key_of((id, bytes, text))?,
                        value,
                        expires_at: expires_at.jiff(),
                    })
                })
                .collect::<SidResult<_>>()?,
            counts: counts
                .into_iter()
                .map(|(namespace, id, bytes, text, count, window_ends)| {
                    let key = key_of((id, bytes, text))?;
                    Ok(CeremonyCount {
                        namespace,
                        count: count_of(&key, count)?,
                        key,
                        window_ends: window_ends.jiff(),
                    })
                })
                .collect::<SidResult<_>>()?,
        })
    }

    async fn import_ceremony_state(&self, records: &CeremonyRecords) -> SidResult<u64> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(failure("import ceremony state"))?;
        let mut stored = 0;
        for entry in &records.states {
            // The row lock orders this with a concurrent writer of the key.
            let held: Option<(Vec<u8>, PgTime)> = sqlx::query_as(keyed!(
                &entry.key,
                "SELECT value, date_trunc('milliseconds', expires_at) FROM ceremony_states
                 WHERE namespace = $1 AND " KEY " = $2 AND expires_at > clock_timestamp()
                 FOR UPDATE"
            ))
            .bind(&entry.namespace)
            .bind(KeyParam(&entry.key))
            .fetch_optional(&mut *tx)
            .await
            .map_err(failure("import ceremony state"))?;
            if let Some((value, expires_at)) = held {
                crate::transfer_repeat(
                    &(value, expires_at.jiff()),
                    &(entry.value.clone(), entry.expires_at),
                    "ceremony state",
                )?;
                continue;
            }
            sqlx::query(keyed!(
                &entry.key,
                "INSERT INTO ceremony_states (namespace, " KEY ", value, expires_at)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (namespace, " KEY ") WHERE " KEY " IS NOT NULL DO UPDATE SET
                     value = EXCLUDED.value, expires_at = EXCLUDED.expires_at"
            ))
            .bind(&entry.namespace)
            .bind(KeyParam(&entry.key))
            .bind(&entry.value)
            .bind(entry.expires_at.pg())
            .execute(&mut *tx)
            .await
            .map_err(failure("import ceremony state"))?;
            stored += 1;
        }
        for count in &records.counts {
            let value = i64::try_from(count.count).map_err(|_| {
                SidError::Validation(format!("count of {} is too large", count.key))
            })?;
            let held: Option<(i64, PgTime)> = sqlx::query_as(keyed!(
                &count.key,
                "SELECT count, date_trunc('milliseconds', window_ends) FROM ceremony_counts
                 WHERE namespace = $1 AND " KEY " = $2 AND window_ends > clock_timestamp()
                 FOR UPDATE"
            ))
            .bind(&count.namespace)
            .bind(KeyParam(&count.key))
            .fetch_optional(&mut *tx)
            .await
            .map_err(failure("import ceremony count"))?;
            if let Some((held_count, window_ends)) = held {
                crate::transfer_repeat(
                    &(held_count, window_ends.jiff()),
                    &(value, count.window_ends),
                    "ceremony count",
                )?;
                continue;
            }
            sqlx::query(keyed!(
                &count.key,
                "INSERT INTO ceremony_counts (namespace, " KEY ", count, window_ends)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (namespace, " KEY ") WHERE " KEY " IS NOT NULL DO UPDATE SET
                     count = EXCLUDED.count, window_ends = EXCLUDED.window_ends"
            ))
            .bind(&count.namespace)
            .bind(KeyParam(&count.key))
            .bind(value)
            .bind(count.window_ends.pg())
            .execute(&mut *tx)
            .await
            .map_err(failure("import ceremony count"))?;
            stored += 1;
        }
        tx.commit()
            .await
            .map_err(failure("import ceremony state"))?;
        Ok(stored)
    }
}
