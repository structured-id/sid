// SPDX-License-Identifier: AGPL-3.0-only
//! The installation's maintenance setting in CoordiNode and the barrier
//! every mutation commit passes. The setting is one node, created when the
//! store opens, so a commit always has a node to hold: a transition
//! committed while a commit was open changes the node, and that commit runs
//! again and reads the new level.

use coordinode_core::graph::types::Value;
use sid_core::models::{
    MaintenanceHolding, MaintenanceLevel, MaintenanceState, MaintenanceTransition, MutationContext,
    MutationPurpose,
};
use sid_core::{Error as SidError, Result as SidResult};

use super::{
    CoordinodeBackend, Decision, Params, Row, Statements, get_int, get_opt_text, hold_first,
    opt_text,
};

/// The setting node with its level, revision and holder.
const STATE: &str = "MATCH (m:SidMaintenance) WHERE m.id = 1
    RETURN id(m) AS node, m.level AS level, m.revision AS revision, m.held_by AS held_by";

/// The setting `row` holds, read with [`STATE`].
fn stored(row: &Row) -> SidResult<MaintenanceState> {
    let corrupt = |what: &str| SidError::Storage(format!("stored maintenance state: {what}"));
    Ok(MaintenanceState {
        level: i16::try_from(get_int(row, "level")?)
            .ok()
            .and_then(MaintenanceLevel::from_tag)
            .ok_or_else(|| corrupt("unknown level"))?,
        revision: u64::try_from(get_int(row, "revision")?)
            .map_err(|_| corrupt("negative revision"))?,
    })
}

/// The setting read in `tx`, with the rows that name its node.
fn read(tx: &Statements<'_>) -> SidResult<(MaintenanceState, Vec<Row>)> {
    let rows = tx.run(STATE, Params::default())?;
    let state = rows
        .first()
        .map(stored)
        .transpose()?
        .ok_or_else(|| SidError::Storage("the maintenance setting is missing".into()))?;
    Ok((state, rows))
}

/// Create the setting of an empty store: OFF at revision 0. Concurrent
/// openers meet on the unique node.
pub(super) fn init_state(tx: &Statements<'_>) -> SidResult<Decision<()>> {
    if !tx.run(STATE, Params::default())?.is_empty() {
        return Ok(Decision::Abandon(()));
    }
    tx.create_absent(
        "CREATE (m:SidMaintenance {id: 1, level: 0, revision: 0})",
        Params::default(),
    )?;
    Ok(Decision::Commit(()))
}

/// Refuse the commit of a change while a maintenance level holds; the
/// setting is held for the commit.
pub(super) fn check(tx: &Statements<'_>, purpose: MutationPurpose) -> SidResult<()> {
    if purpose == MutationPurpose::Control {
        return Ok(());
    }
    let (state, rows) = read(tx)?;
    if !hold_first(tx, &rows)? {
        return Err(SidError::Storage(
            "the maintenance setting is missing".into(),
        ));
    }
    if purpose.commits_at(state.level) {
        Ok(())
    } else {
        Err(SidError::Maintenance(format!(
            "maintenance at revision {} refuses changes",
            state.revision
        )))
    }
}

impl CoordinodeBackend {
    pub(super) async fn maintenance_state(&self) -> SidResult<MaintenanceState> {
        self.read(|tx| read(tx).map(|(state, _)| state)).await
    }

    pub(super) async fn maintenance_holding(&self) -> SidResult<MaintenanceHolding> {
        self.read(|tx| {
            let (state, rows) = read(tx)?;
            let holder = rows
                .first()
                .map(|row| get_opt_text(row, "held_by"))
                .transpose()?
                .flatten();
            Ok(MaintenanceHolding { state, holder })
        })
        .await
    }

    pub(super) async fn set_maintenance_state(
        &self,
        level: MaintenanceLevel,
        expected_revision: u64,
        holder: Option<&str>,
        ctx: MutationContext,
    ) -> SidResult<MaintenanceTransition> {
        let holder = opt_text(holder);
        // Every change holds the setting at its commit: the transition takes
        // its turn behind them instead of losing to the one in flight.
        self.setting_transaction(move |tx| {
            let (current, rows) = read(tx)?;
            if current.revision != expected_revision {
                return Ok(Decision::Abandon(MaintenanceTransition::Stale(current)));
            }
            // A transition committed meanwhile makes this one run again.
            if !hold_first(tx, &rows)? {
                return Err(SidError::Storage(
                    "the maintenance setting is missing".into(),
                ));
            }
            let next = current
                .revision
                .checked_add(1)
                .ok_or_else(|| SidError::Storage("maintenance revision exhausted".into()))?;
            let stored_next = i64::try_from(next)
                .map_err(|_| SidError::Storage("maintenance revision exhausted".into()))?;
            tx.run(
                "MATCH (m:SidMaintenance) WHERE m.id = 1
                 SET m.level = $level, m.revision = $revision, m.held_by = $held_by
                 RETURN m.id AS id",
                Params::default()
                    .with("level", Value::Int(i64::from(level.tag())))
                    .with("revision", Value::Int(stored_next))
                    .with("held_by", holder.clone()),
            )?;
            super::finalize(
                tx,
                "installation:maintenance",
                ctx.clone().for_purpose(MutationPurpose::Control),
            )?;
            Ok(Decision::Commit(MaintenanceTransition::Set(
                MaintenanceState {
                    level,
                    revision: next,
                },
            )))
        })
        .await
    }
}
