// SPDX-License-Identifier: AGPL-3.0-only
//! A Binding's approved disclosure for the SQLite backend: one row per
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

use super::{SqliteBackend, fmt_dt};

type Tx = sqlx::Transaction<'static, sqlx::Sqlite>;

fn storage(what: &'static str) -> impl Fn(sqlx::Error) -> SidError {
    move |e| SidError::Storage(format!("{what}: {e}"))
}

fn corrupt_disclosure(what: &str) -> SidError {
    SidError::Storage(format!("stored binding disclosure: {what}"))
}

/// The claims reviewed without a value, in the encoding the operation's
/// claim requests are kept in.
fn absent_json(absent: &[ClaimRequest]) -> SidResult<String> {
    serde_json::to_string(absent)
        .map_err(|e| SidError::Internal(format!("encode absent claims: {e}")))
}

/// Commit `replacement` for `profile`, decided by `decided_by`, in `tx`,
/// which holds the write lock. Nothing is written when the relationship's
/// disclosure is no longer at the revision the review read: replayed when
/// this decision itself committed the next one, stale otherwise. When
/// `shown` is given, the values the holder saw are checked again under the
/// same lock once the decision's own commit is ruled out: a source changed
/// since is stale too.
pub(super) async fn replace_in_tx(
    tx: &mut Tx,
    profile: ProfileId,
    replacement: &BindingDisclosureReplacement,
    decided_by: BindingDisclosureDecisionId,
    shown: Option<&[(String, Option<sid_core::models::DisclosedValue>)]>,
    now: Timestamp,
) -> SidResult<DisclosureCommit> {
    replacement.check()?;
    let profile_bytes = profile.into_uuid().as_bytes().to_vec();
    let held: Option<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT revision, decided_by FROM binding_disclosures
         WHERE profile_id = ? AND recipient = ?",
    )
    .bind(&profile_bytes)
    .bind(replacement.recipient.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(storage("read a binding disclosure"))?;
    let held = held
        .map(|(revision, by)| {
            Ok::<_, SidError>((
                u64::try_from(revision).map_err(|_| corrupt_disclosure("revision"))?,
                BindingDisclosureDecisionId(
                    uuid::Uuid::from_slice(&by).map_err(|_| corrupt_disclosure("decided_by"))?,
                ),
            ))
        })
        .transpose()?;
    if let Some(outcome) = commit_standing(replacement.reviewed_revision, held, decided_by) {
        return Ok(outcome);
    }
    if let Some(shown) = shown {
        let values = SqliteBackend::claim_values_on(tx, profile).await?;
        if sid_core::models::consent::reshown(&[], shown, &values) != shown {
            return Ok(DisclosureCommit::Stale);
        }
    }
    let current = i64::try_from(replacement.reviewed_revision)
        .map_err(|_| SidError::Validation("a disclosure revision".into()))?;
    let next = current
        .checked_add(1)
        .ok_or_else(|| SidError::Validation("a disclosure revision".into()))?;
    sqlx::query(
        "INSERT INTO binding_disclosures
            (profile_id, recipient, revision, source, sealed, absent, decided_by, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (profile_id, recipient) DO UPDATE SET
            revision = excluded.revision, source = excluded.source,
            sealed = excluded.sealed, absent = excluded.absent,
            decided_by = excluded.decided_by, updated_at = excluded.updated_at",
    )
    .bind(&profile_bytes)
    .bind(replacement.recipient.as_str())
    .bind(next)
    .bind(&replacement.source)
    .bind(&replacement.sealed)
    .bind(absent_json(&replacement.absent)?)
    .bind(decided_by.0.as_bytes().as_slice())
    .bind(fmt_dt(&now))
    .execute(&mut **tx)
    .await
    .map_err(storage("write a binding disclosure"))?;
    Ok(DisclosureCommit::Committed)
}

impl SqliteBackend {
    pub(crate) async fn commit_binding_disclosure_impl(
        &self,
        profile: ProfileId,
        replacement: &BindingDisclosureReplacement,
        decided_by: BindingDisclosureDecisionId,
        shown: &[(String, Option<sid_core::models::DisclosedValue>)],
        now: Timestamp,
        ctx: sid_core::models::MutationContext,
    ) -> SidResult<DisclosureCommit> {
        let mut tx = self.begin_write().await?;
        let outcome =
            replace_in_tx(&mut tx, profile, replacement, decided_by, Some(shown), now).await?;
        if outcome != DisclosureCommit::Committed {
            tx.rollback()
                .await
                .map_err(storage("roll back a binding disclosure commit"))?;
            return Ok(outcome);
        }
        Self::commit_mutation(tx, &format!("profile:{profile}:binding_disclosure"), ctx).await?;
        Ok(outcome)
    }

    pub(crate) async fn keep_binding_disclosure_evidence_impl(
        &self,
        profile: ProfileId,
        recipient: &BindingScope,
        evidence: &sid_core::models::binding_disclosure::DisclosureEvidence<'_>,
        ctx: sid_core::models::MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self.begin_write().await?;
        let kept = sqlx::query(
            "UPDATE binding_disclosures SET sealed = ?
             WHERE profile_id = ? AND recipient = ? AND revision = ? AND decided_by = ?
               AND sealed = ?",
        )
        .bind(evidence.sealed)
        .bind(profile.into_uuid().as_bytes().as_slice())
        .bind(recipient.as_str())
        .bind(
            i64::try_from(evidence.revision)
                .map_err(|_| SidError::Validation("a disclosure revision".into()))?,
        )
        .bind(evidence.decided_by.0.as_bytes().as_slice())
        .bind(evidence.expected)
        .execute(&mut *tx)
        .await
        .map_err(storage("keep disclosure evidence"))?
        .rows_affected()
            == 1;
        if !kept {
            tx.rollback()
                .await
                .map_err(storage("roll back keeping disclosure evidence"))?;
            return Ok(false);
        }
        Self::commit_mutation(tx, &format!("profile:{profile}:binding_disclosure"), ctx).await?;
        Ok(true)
    }

    pub(crate) async fn binding_disclosures_of_impl(
        &self,
        profile: ProfileId,
    ) -> SidResult<Vec<ApprovedBindingDisclosure>> {
        let recipients: Vec<String> = sqlx::query_scalar(
            "SELECT recipient FROM binding_disclosures WHERE profile_id = ? ORDER BY recipient",
        )
        .bind(profile.into_uuid().as_bytes().as_slice())
        .fetch_all(&self.pool)
        .await
        .map_err(storage("list binding disclosures"))?;
        let mut held = Vec::with_capacity(recipients.len());
        for recipient in recipients {
            let recipient = BindingScope::try_from(recipient)
                .map_err(|_| SidError::Storage("a binding disclosure's recipient".into()))?;
            if let Some(disclosure) = self
                .approved_binding_disclosure_impl(profile, &recipient)
                .await?
            {
                held.push(disclosure);
            }
        }
        Ok(held)
    }

    pub(crate) async fn import_binding_disclosure_impl(
        &self,
        disclosure: &ApprovedBindingDisclosure,
        ctx: sid_core::models::MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self.begin_write().await?;
        let written = sqlx::query(
            "INSERT INTO binding_disclosures
                (profile_id, recipient, revision, source, sealed, absent, decided_by, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT (profile_id, recipient) DO NOTHING",
        )
        .bind(disclosure.profile_id.into_uuid().as_bytes().as_slice())
        .bind(disclosure.recipient.as_str())
        .bind(
            i64::try_from(disclosure.revision)
                .map_err(|_| SidError::Validation("a disclosure revision".into()))?,
        )
        .bind(&disclosure.source)
        .bind(&disclosure.sealed)
        .bind(absent_json(&disclosure.absent)?)
        .bind(disclosure.decided_by.0.as_bytes().as_slice())
        .bind(fmt_dt(&disclosure.updated_at))
        .execute(&mut *tx)
        .await
        .map_err(storage("import a binding disclosure"))?;
        if written.rows_affected() == 0 {
            tx.rollback()
                .await
                .map_err(storage("roll back a binding disclosure import"))?;
            let held = self
                .approved_binding_disclosure_impl(disclosure.profile_id, &disclosure.recipient)
                .await?;
            return crate::transfer_repeat(&held.as_ref(), &Some(disclosure), "binding disclosure");
        }
        Self::commit_mutation(
            tx,
            &format!("profile:{}:binding_disclosure", disclosure.profile_id),
            ctx,
        )
        .await?;
        Ok(true)
    }

    pub(crate) async fn approved_absent_claims_impl(
        &self,
        profile: ProfileId,
        recipient: &BindingScope,
    ) -> SidResult<Vec<ClaimRequest>> {
        let absent: Option<String> = sqlx::query_scalar(
            "SELECT absent FROM binding_disclosures WHERE profile_id = ? AND recipient = ?",
        )
        .bind(profile.into_uuid().as_bytes().as_slice())
        .bind(recipient.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(storage("read a binding disclosure's absent claims"))?;
        absent
            .map(|absent| serde_json::from_str(&absent))
            .transpose()
            .map_err(|_| SidError::Storage("stored binding disclosure: absent".into()))
            .map(Option::unwrap_or_default)
    }

    pub(crate) async fn approved_binding_disclosure_impl(
        &self,
        profile: ProfileId,
        recipient: &BindingScope,
    ) -> SidResult<Option<ApprovedBindingDisclosure>> {
        // Revision, source, sealed, absent claims, deciding operation and
        // time, as stored.
        type Row = (i64, Vec<u8>, Vec<u8>, String, Vec<u8>, String);
        let row: Option<Row> = sqlx::query_as(
            "SELECT revision, source, sealed, absent, decided_by, updated_at
             FROM binding_disclosures WHERE profile_id = ? AND recipient = ?",
        )
        .bind(profile.into_uuid().as_bytes().as_slice())
        .bind(recipient.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(storage("read a binding disclosure"))?;
        let corrupt = |what: &str| SidError::Storage(format!("stored binding disclosure: {what}"));
        row.map(
            |(revision, source, sealed, absent, decided_by, updated_at)| {
                Ok(ApprovedBindingDisclosure {
                    profile_id: profile,
                    recipient: recipient.clone(),
                    revision: u64::try_from(revision).map_err(|_| corrupt("revision"))?,
                    source,
                    sealed,
                    absent: serde_json::from_str(&absent).map_err(|_| corrupt("absent"))?,
                    decided_by: uuid::Uuid::from_slice(&decided_by)
                        .map(BindingDisclosureDecisionId)
                        .map_err(|_| corrupt("decided_by"))?,
                    updated_at: updated_at.parse().map_err(|_| corrupt("updated_at"))?,
                })
            },
        )
        .transpose()
    }
}
