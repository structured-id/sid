// SPDX-License-Identifier: AGPL-3.0-only
//! The installation's maintenance setting in PostgreSQL and the barrier every
//! mutation commit passes.
//!
//! A commit takes the maintenance lock shared as its last statement and then
//! reads the level; a transition takes it exclusively. The lock lives in the
//! lock manager, so the barrier writes no tuple and no WAL on the commit
//! path. A holder of the shared lock waits on nothing afterwards, so a
//! transition waits only for commits about to finish and never closes a
//! cycle. The key includes the schema: installations sharing a database by
//! schema do not hold each other's barrier.

use sid_core::models::{
    MaintenanceHolding, MaintenanceLevel, MaintenanceState, MaintenanceTransition, MutationContext,
    MutationPurpose,
};
use sid_core::{Error as SidError, Result as SidResult};

use super::PostgresBackend;

type Tx<'a> = sqlx::Transaction<'a, sqlx::Postgres>;

/// The lock key of this schema's maintenance setting.
const LOCK_KEY: &str = "hashtextextended('sid.maintenance.' || current_schema(), 0)";

/// The stored setting with its holder, read on `executor`.
async fn holding<'e, E>(executor: E) -> SidResult<MaintenanceHolding>
where
    E: sqlx::PgExecutor<'e>,
{
    let (level, revision, holder): (i16, i64, Option<String>) =
        sqlx::query_as("SELECT level, revision, held_by FROM maintenance_state WHERE id")
            .fetch_one(executor)
            .await
            .map_err(|e| SidError::Storage(format!("read maintenance state: {e}")))?;
    let corrupt = |what: &str| SidError::Storage(format!("stored maintenance state: {what}"));
    Ok(MaintenanceHolding {
        state: MaintenanceState {
            level: MaintenanceLevel::from_tag(level).ok_or_else(|| corrupt("unknown level"))?,
            revision: u64::try_from(revision).map_err(|_| corrupt("negative revision"))?,
        },
        holder,
    })
}

/// The stored setting read on `executor`.
async fn stored<'e, E>(executor: E) -> SidResult<MaintenanceState>
where
    E: sqlx::PgExecutor<'e>,
{
    holding(executor).await.map(|h| h.state)
}

impl PostgresBackend {
    /// Refuse the commit of a change while a maintenance level holds. Run as
    /// the last statement of a mutation's transaction: the shared lock keeps
    /// a transition from committing until this transaction ends, and a
    /// transition committed before it was granted is what this read sees.
    pub(super) async fn check_maintenance_in_tx(
        tx: &mut Tx<'_>,
        purpose: MutationPurpose,
    ) -> SidResult<()> {
        if purpose == MutationPurpose::Control {
            return Ok(());
        }
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT pg_advisory_xact_lock_shared({LOCK_KEY})"
        )))
        .execute(&mut **tx)
        .await
        .map_err(|e| SidError::Storage(format!("hold maintenance barrier: {e}")))?;
        let state = stored(&mut **tx).await?;
        if purpose.commits_at(state.level) {
            Ok(())
        } else {
            Err(SidError::Maintenance(format!(
                "maintenance at revision {} refuses changes",
                state.revision
            )))
        }
    }

    pub(super) async fn maintenance_state_impl(&self) -> SidResult<MaintenanceState> {
        stored(&self.pool).await
    }

    pub(super) async fn maintenance_holding_impl(&self) -> SidResult<MaintenanceHolding> {
        holding(&self.pool).await
    }

    pub(super) async fn set_maintenance_state_impl(
        &self,
        level: MaintenanceLevel,
        expected_revision: u64,
        holder: Option<&str>,
        ctx: MutationContext,
    ) -> SidResult<MaintenanceTransition> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("set maintenance state: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        // Waits for every commit holding the barrier shared; later commits
        // wait for this one and then read the level it stores.
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT pg_advisory_xact_lock({LOCK_KEY})"
        )))
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
        let current = stored(&mut *tx).await?;
        if current.revision != expected_revision {
            return Ok(MaintenanceTransition::Stale(current));
        }
        let revision = current
            .revision
            .checked_add(1)
            .and_then(|r| i64::try_from(r).ok())
            .ok_or_else(|| SidError::Storage("maintenance revision exhausted".into()))?;
        sqlx::query(
            "UPDATE maintenance_state SET level = $1, revision = $2, held_by = $3, \
             updated_at = NOW() WHERE id",
        )
        .bind(level.tag())
        .bind(revision)
        .bind(holder)
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
        Self::audit_in_tx(
            &mut tx,
            "installation:maintenance",
            ctx.for_purpose(MutationPurpose::Control),
        )
        .await?;
        tx.commit().await.map_err(storage)?;
        Ok(MaintenanceTransition::Set(MaintenanceState {
            level,
            // Checked to fit above.
            revision: current.revision + 1,
        }))
    }
}
