// SPDX-License-Identifier: AGPL-3.0-only
//! The installation's maintenance setting for the SQLite backend and the
//! barrier every mutation commit passes. Every write transaction holds the
//! database write lock from its start, so a level read inside one cannot be
//! overtaken by a transition before it commits.

use sid_core::models::{
    MaintenanceHolding, MaintenanceLevel, MaintenanceState, MaintenanceTransition, MutationContext,
    MutationPurpose,
};
use sid_core::{Error as SidError, Result as SidResult};

use super::SqliteBackend;

type Tx<'a> = sqlx::Transaction<'a, sqlx::Sqlite>;

/// The stored setting with its holder, read on `executor`.
async fn holding<'e, E>(executor: E) -> SidResult<MaintenanceHolding>
where
    E: sqlx::SqliteExecutor<'e>,
{
    let (level, revision, holder): (i64, i64, Option<String>) =
        sqlx::query_as("SELECT level, revision, held_by FROM maintenance_state WHERE id = 1")
            .fetch_one(executor)
            .await
            .map_err(|e| SidError::Storage(format!("read maintenance state: {e}")))?;
    let corrupt = |what: &str| SidError::Storage(format!("stored maintenance state: {what}"));
    Ok(MaintenanceHolding {
        state: MaintenanceState {
            level: i16::try_from(level)
                .ok()
                .and_then(MaintenanceLevel::from_tag)
                .ok_or_else(|| corrupt("unknown level"))?,
            revision: u64::try_from(revision).map_err(|_| corrupt("negative revision"))?,
        },
        holder,
    })
}

/// The stored setting read on `executor`.
async fn stored<'e, E>(executor: E) -> SidResult<MaintenanceState>
where
    E: sqlx::SqliteExecutor<'e>,
{
    holding(executor).await.map(|h| h.state)
}

/// Refuse the commit of a change while a maintenance level holds, read in
/// the write transaction.
pub(super) async fn check_in_tx(tx: &mut Tx<'_>, purpose: MutationPurpose) -> SidResult<()> {
    if purpose == MutationPurpose::Control {
        return Ok(());
    }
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

impl SqliteBackend {
    pub(crate) async fn maintenance_state_impl(&self) -> SidResult<MaintenanceState> {
        stored(&self.pool).await
    }

    pub(crate) async fn maintenance_holding_impl(&self) -> SidResult<MaintenanceHolding> {
        holding(&self.pool).await
    }

    pub(crate) async fn set_maintenance_state_impl(
        &self,
        level: MaintenanceLevel,
        expected_revision: u64,
        holder: Option<&str>,
        ctx: MutationContext,
    ) -> SidResult<MaintenanceTransition> {
        let mut tx = self.begin_write().await?;
        let current = stored(&mut *tx).await?;
        if current.revision != expected_revision {
            return Ok(MaintenanceTransition::Stale(current));
        }
        let next = current
            .revision
            .checked_add(1)
            .ok_or_else(|| SidError::Storage("maintenance revision exhausted".into()))?;
        let stored_next = i64::try_from(next)
            .map_err(|_| SidError::Storage("maintenance revision exhausted".into()))?;
        sqlx::query(
            "UPDATE maintenance_state SET level = ?, revision = ?, held_by = ?,
                 updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
             WHERE id = 1",
        )
        .bind(i64::from(level.tag()))
        .bind(stored_next)
        .bind(holder)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("set maintenance state: {e}")))?;
        Self::commit_mutation(
            tx,
            "installation:maintenance",
            ctx.for_purpose(MutationPurpose::Control),
        )
        .await?;
        Ok(MaintenanceTransition::Set(MaintenanceState {
            level,
            revision: next,
        }))
    }
}
