// SPDX-License-Identifier: AGPL-3.0-only
//! A Binding's approved disclosure for the PostgreSQL backend: one row per
//! Profile and recipient, replaced only by an approval over the revision
//! its review read.

use jiff::Timestamp;
use sid_core::models::binding_disclosure::{
    ApprovedBindingDisclosure, BindingDisclosureDecisionId, BindingDisclosureReplacement,
    DisclosureCommit, commit_standing,
};
use sid_core::models::consent::ClaimRequest;
use sid_core::models::{BindingScope, ProfileId};
use sid_core::{Error as SidError, Result as SidResult};

use super::PostgresBackend;
use crate::pg_time::{FromPg, PgTime, ToPg};

type Tx<'c> = sqlx::Transaction<'c, sqlx::Postgres>;

fn storage(what: &'static str) -> impl Fn(sqlx::Error) -> SidError {
    move |e| SidError::Storage(format!("{what}: {e}"))
}

/// Commit `replacement` for `profile`, decided by `decided_by`, in `tx`.
/// Nothing is written when the relationship's disclosure is no longer at
/// the revision the review read: replayed when this decision itself
/// committed the next one, stale otherwise. When `shown` is given, the
/// values the holder saw are checked again under share locks once the
/// decision's own commit is ruled out: a source changed since is stale too.
pub(super) async fn replace_in_tx(
    tx: &mut Tx<'_>,
    profile: ProfileId,
    replacement: &BindingDisclosureReplacement,
    decided_by: BindingDisclosureDecisionId,
    shown: Option<&[(String, Option<sid_core::models::DisclosedValue>)]>,
    now: Timestamp,
) -> SidResult<DisclosureCommit> {
    replacement.check()?;
    let held: Option<(i64, uuid::Uuid)> = sqlx::query_as(
        "SELECT revision, decided_by FROM binding_disclosures
         WHERE profile_id = $1 AND recipient = $2 FOR UPDATE",
    )
    .bind(profile)
    .bind(replacement.recipient.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(storage("read a binding disclosure"))?;
    let held_at = held
        .map(|(revision, by)| {
            u64::try_from(revision)
                .map(|revision| (revision, BindingDisclosureDecisionId(by)))
                .map_err(|_| SidError::Storage("a negative disclosure revision".into()))
        })
        .transpose()?;
    if let Some(outcome) = commit_standing(replacement.reviewed_revision, held_at, decided_by) {
        return Ok(outcome);
    }
    if let Some(shown) = shown {
        let values = super::authorization_operation::shared_values(tx, profile).await?;
        if sid_core::models::consent::reshown(&[], shown, &values) != shown {
            return Ok(DisclosureCommit::Stale);
        }
    }
    let current = held.map_or(0, |(revision, _)| revision);
    let next = current
        .checked_add(1)
        .ok_or_else(|| SidError::Validation("a disclosure revision".into()))?;
    let absent = absent_json(&replacement.absent)?;
    let written = if held.is_none() {
        // A first approval racing another: the row's key admits one.
        sqlx::query(
            "INSERT INTO binding_disclosures
                (profile_id, recipient, revision, source, sealed, absent, decided_by, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (profile_id, recipient) DO NOTHING",
        )
        .bind(profile)
        .bind(replacement.recipient.as_str())
        .bind(next)
        .bind(&replacement.source)
        .bind(&replacement.sealed)
        .bind(&absent)
        .bind(decided_by.0)
        .bind(now.pg())
        .execute(&mut **tx)
        .await
    } else {
        sqlx::query(
            "UPDATE binding_disclosures
             SET revision = $3, source = $4, sealed = $5, absent = $6, decided_by = $7,
                 updated_at = $8
             WHERE profile_id = $1 AND recipient = $2 AND revision = $9",
        )
        .bind(profile)
        .bind(replacement.recipient.as_str())
        .bind(next)
        .bind(&replacement.source)
        .bind(&replacement.sealed)
        .bind(&absent)
        .bind(decided_by.0)
        .bind(now.pg())
        .bind(current)
        .execute(&mut **tx)
        .await
    }
    .map_err(storage("write a binding disclosure"))?;
    // A first approval that lost the insert race to another decision.
    Ok(if written.rows_affected() == 1 {
        DisclosureCommit::Committed
    } else {
        DisclosureCommit::Stale
    })
}

/// The claims reviewed without a value, in the encoding the operation's
/// claim requests are kept in.
fn absent_json(absent: &[ClaimRequest]) -> SidResult<serde_json::Value> {
    serde_json::to_value(absent)
        .map_err(|e| SidError::Internal(format!("encode absent claims: {e}")))
}

type Row = (
    String,
    i64,
    Vec<u8>,
    Vec<u8>,
    serde_json::Value,
    uuid::Uuid,
    PgTime,
);

macro_rules! select_disclosures {
    ($filter:literal) => {
        concat!(
            "SELECT recipient, revision, source, sealed, absent, decided_by, updated_at
             FROM binding_disclosures WHERE ",
            $filter
        )
    };
}

fn disclosure_of(profile: ProfileId, row: Row) -> SidResult<ApprovedBindingDisclosure> {
    let (recipient, revision, source, sealed, absent, decided_by, updated_at) = row;
    Ok(ApprovedBindingDisclosure {
        profile_id: profile,
        recipient: BindingScope::try_from(recipient)
            .map_err(|_| SidError::Storage("a binding disclosure's recipient".into()))?,
        revision: u64::try_from(revision)
            .map_err(|_| SidError::Storage("a negative disclosure revision".into()))?,
        source,
        sealed,
        absent: serde_json::from_value(absent)
            .map_err(|e| SidError::Storage(format!("a binding disclosure's absent claims: {e}")))?,
        decided_by: BindingDisclosureDecisionId(decided_by),
        updated_at: updated_at.jiff(),
    })
}

impl PostgresBackend {
    pub(super) async fn commit_binding_disclosure_impl(
        &self,
        profile: ProfileId,
        replacement: &BindingDisclosureReplacement,
        decided_by: BindingDisclosureDecisionId,
        shown: &[(String, Option<sid_core::models::DisclosedValue>)],
        now: Timestamp,
        ctx: sid_core::models::MutationContext,
    ) -> SidResult<DisclosureCommit> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(storage("begin a binding disclosure commit"))?;
        let outcome =
            replace_in_tx(&mut tx, profile, replacement, decided_by, Some(shown), now).await?;
        if outcome != DisclosureCommit::Committed {
            return Ok(outcome);
        }
        Self::audit_in_tx(
            &mut tx,
            &format!("profile:{profile}:binding_disclosure"),
            ctx,
        )
        .await?;
        tx.commit()
            .await
            .map_err(storage("commit a binding disclosure"))?;
        Ok(outcome)
    }

    pub(super) async fn keep_binding_disclosure_evidence_impl(
        &self,
        profile: ProfileId,
        recipient: &BindingScope,
        evidence: &sid_core::models::binding_disclosure::DisclosureEvidence<'_>,
        ctx: sid_core::models::MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(storage("begin keeping disclosure evidence"))?;
        let kept = sqlx::query(
            "UPDATE binding_disclosures SET sealed = $6
             WHERE profile_id = $1 AND recipient = $2 AND revision = $3 AND decided_by = $4
               AND sealed = $5",
        )
        .bind(profile)
        .bind(recipient.as_str())
        .bind(
            i64::try_from(evidence.revision)
                .map_err(|_| SidError::Validation("a disclosure revision".into()))?,
        )
        .bind(evidence.decided_by.0)
        .bind(evidence.expected)
        .bind(evidence.sealed)
        .execute(&mut *tx)
        .await
        .map_err(storage("keep disclosure evidence"))?
        .rows_affected()
            == 1;
        if !kept {
            return Ok(false);
        }
        Self::audit_in_tx(
            &mut tx,
            &format!("profile:{profile}:binding_disclosure"),
            ctx,
        )
        .await?;
        tx.commit()
            .await
            .map_err(storage("commit disclosure evidence"))?;
        Ok(true)
    }

    pub(super) async fn binding_disclosures_of_impl(
        &self,
        profile: ProfileId,
    ) -> SidResult<Vec<ApprovedBindingDisclosure>> {
        let rows: Vec<Row> =
            sqlx::query_as(select_disclosures!("profile_id = $1 ORDER BY recipient"))
                .bind(profile)
                .fetch_all(&self.pool)
                .await
                .map_err(storage("list binding disclosures"))?;
        rows.into_iter()
            .map(|row| disclosure_of(profile, row))
            .collect()
    }

    pub(super) async fn import_binding_disclosure_impl(
        &self,
        disclosure: &ApprovedBindingDisclosure,
        ctx: sid_core::models::MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(storage("begin a binding disclosure import"))?;
        let written = sqlx::query(
            "INSERT INTO binding_disclosures
                (profile_id, recipient, revision, source, sealed, absent, decided_by, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (profile_id, recipient) DO NOTHING",
        )
        .bind(disclosure.profile_id)
        .bind(disclosure.recipient.as_str())
        .bind(
            i64::try_from(disclosure.revision)
                .map_err(|_| SidError::Validation("a disclosure revision".into()))?,
        )
        .bind(&disclosure.source)
        .bind(&disclosure.sealed)
        .bind(absent_json(&disclosure.absent)?)
        .bind(disclosure.decided_by.0)
        .bind(disclosure.updated_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(storage("import a binding disclosure"))?;
        if written.rows_affected() == 0 {
            drop(tx);
            let held = self
                .approved_binding_disclosure_impl(disclosure.profile_id, &disclosure.recipient)
                .await?;
            return crate::transfer_repeat(&held.as_ref(), &Some(disclosure), "binding disclosure");
        }
        Self::audit_in_tx(
            &mut tx,
            &format!("profile:{}:binding_disclosure", disclosure.profile_id),
            ctx,
        )
        .await?;
        tx.commit()
            .await
            .map_err(storage("commit a binding disclosure import"))?;
        Ok(true)
    }

    pub(super) async fn approved_absent_claims_impl(
        &self,
        profile: ProfileId,
        recipient: &BindingScope,
    ) -> SidResult<Vec<ClaimRequest>> {
        let absent: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT absent FROM binding_disclosures WHERE profile_id = $1 AND recipient = $2",
        )
        .bind(profile)
        .bind(recipient.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(storage("read a binding disclosure's absent claims"))?;
        absent
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| SidError::Storage(format!("a binding disclosure's absent claims: {e}")))
            .map(Option::unwrap_or_default)
    }

    pub(super) async fn approved_binding_disclosure_impl(
        &self,
        profile: ProfileId,
        recipient: &BindingScope,
    ) -> SidResult<Option<ApprovedBindingDisclosure>> {
        let row: Option<Row> =
            sqlx::query_as(select_disclosures!("profile_id = $1 AND recipient = $2"))
                .bind(profile)
                .bind(recipient.as_str())
                .fetch_optional(&self.pool)
                .await
                .map_err(storage("read a binding disclosure"))?;
        row.map(|row| disclosure_of(profile, row)).transpose()
    }
}
