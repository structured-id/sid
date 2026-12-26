// SPDX-License-Identifier: AGPL-3.0-only
//! A Binding's approved disclosure for the SQLite backend: one row per
//! Profile and recipient, replaced only by an approval over the revision
//! its review read. An ended approval leaves its row with the revision alone.

use jiff::Timestamp;
use sid_core::models::binding_disclosure::{
    ApprovalDisclosure, ApprovedBindingDisclosure, BindingDisclosure, BindingDisclosureDecisionId,
    BindingDisclosureReplacement, DisclosureCommit, EndedBindingDisclosure, commit_standing,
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
    let held: Option<(i64, Option<Vec<u8>>)> = sqlx::query_as(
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
                by.map(|by| uuid::Uuid::from_slice(&by).map(BindingDisclosureDecisionId))
                    .transpose()
                    .map_err(|_| corrupt_disclosure("decided_by"))?,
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

/// Settle in `tx`, which holds the write lock, what the approval
/// `decided_by` does with the disclosure of `profile`: whether it still
/// stands on the revision its review read.
pub(super) async fn settle_in_tx(
    tx: &mut Tx,
    profile: ProfileId,
    disclosure: &ApprovalDisclosure,
    decided_by: BindingDisclosureDecisionId,
    now: Timestamp,
) -> SidResult<bool> {
    match disclosure {
        ApprovalDisclosure::Replaced(replacement) => {
            replace_in_tx(tx, profile, replacement, decided_by, None, now)
                .await
                .map(|outcome| outcome == DisclosureCommit::Committed)
        }
        ApprovalDisclosure::Unchanged {
            recipient,
            revision,
        } => {
            let in_force: Option<i64> = sqlx::query_scalar(
                "SELECT revision FROM binding_disclosures
                 WHERE profile_id = ? AND recipient = ? AND decided_by IS NOT NULL",
            )
            .bind(profile.into_uuid().as_bytes().as_slice())
            .bind(recipient.as_str())
            .fetch_optional(&mut **tx)
            .await
            .map_err(storage("read a binding disclosure"))?;
            Ok(in_force.and_then(|held| u64::try_from(held).ok()) == Some(*revision))
        }
    }
}

/// End in `tx`, which holds the write lock, every approval of `profile`:
/// each keeps its revision and nothing it approved.
pub(super) async fn end_in_tx(tx: &mut Tx, profile: ProfileId) -> SidResult<()> {
    sqlx::query(
        "UPDATE binding_disclosures
         SET source = NULL, sealed = NULL, absent = NULL, decided_by = NULL, updated_at = ?
         WHERE profile_id = ? AND decided_by IS NOT NULL",
    )
    .bind(fmt_dt(&Timestamp::now()))
    .bind(profile.into_uuid().as_bytes().as_slice())
    .execute(&mut **tx)
    .await
    .map_err(storage("end binding disclosures"))?;
    Ok(())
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
    ) -> SidResult<Vec<BindingDisclosure>> {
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
            if let Some(disclosure) = self.binding_disclosure_impl(profile, &recipient).await? {
                held.push(disclosure);
            }
        }
        Ok(held)
    }

    pub(crate) async fn import_binding_disclosure_impl(
        &self,
        disclosure: &BindingDisclosure,
        ctx: sid_core::models::MutationContext,
    ) -> SidResult<bool> {
        let approved = disclosure.approved();
        let at = match disclosure {
            BindingDisclosure::Approved(approved) => &approved.updated_at,
            BindingDisclosure::Ended(ended) => &ended.ended_at,
        };
        let mut tx = self.begin_write().await?;
        let written = sqlx::query(
            "INSERT INTO binding_disclosures
                (profile_id, recipient, revision, source, sealed, absent, decided_by, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT (profile_id, recipient) DO NOTHING",
        )
        .bind(disclosure.profile_id().into_uuid().as_bytes().as_slice())
        .bind(disclosure.recipient().as_str())
        .bind(
            i64::try_from(disclosure.revision())
                .map_err(|_| SidError::Validation("a disclosure revision".into()))?,
        )
        .bind(approved.map(|a| a.source.as_slice()))
        .bind(approved.map(|a| a.sealed.as_slice()))
        .bind(approved.map(|a| absent_json(&a.absent)).transpose()?)
        .bind(approved.map(|a| a.decided_by.0.as_bytes().as_slice()))
        .bind(fmt_dt(at))
        .execute(&mut *tx)
        .await
        .map_err(storage("import a binding disclosure"))?;
        if written.rows_affected() == 0 {
            tx.rollback()
                .await
                .map_err(storage("roll back a binding disclosure import"))?;
            let held = self
                .binding_disclosure_impl(disclosure.profile_id(), disclosure.recipient())
                .await?;
            return crate::transfer_repeat(&held.as_ref(), &Some(disclosure), "binding disclosure");
        }
        Self::commit_mutation(
            tx,
            &format!("profile:{}:binding_disclosure", disclosure.profile_id()),
            ctx,
        )
        .await?;
        Ok(true)
    }

    pub(crate) async fn binding_disclosure_impl(
        &self,
        profile: ProfileId,
        recipient: &BindingScope,
    ) -> SidResult<Option<BindingDisclosure>> {
        // Revision, source, sealed, absent claims, deciding operation and
        // time, as stored.
        type Row = (
            i64,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            Option<String>,
            Option<Vec<u8>>,
            String,
        );
        let row: Option<Row> = sqlx::query_as(
            "SELECT revision, source, sealed, absent, decided_by, updated_at
             FROM binding_disclosures WHERE profile_id = ? AND recipient = ?",
        )
        .bind(profile.into_uuid().as_bytes().as_slice())
        .bind(recipient.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(storage("read a binding disclosure"))?;
        let corrupt = corrupt_disclosure;
        row.map(
            |(revision, source, sealed, absent, decided_by, updated_at)| {
                let revision = u64::try_from(revision).map_err(|_| corrupt("revision"))?;
                let updated_at = updated_at.parse().map_err(|_| corrupt("updated_at"))?;
                match (source, sealed, absent, decided_by) {
                    (Some(source), Some(sealed), Some(absent), Some(decided_by)) => {
                        Ok(BindingDisclosure::Approved(ApprovedBindingDisclosure {
                            profile_id: profile,
                            recipient: recipient.clone(),
                            revision,
                            source,
                            sealed,
                            absent: serde_json::from_str(&absent).map_err(|_| corrupt("absent"))?,
                            decided_by: uuid::Uuid::from_slice(&decided_by)
                                .map(BindingDisclosureDecisionId)
                                .map_err(|_| corrupt("decided_by"))?,
                            updated_at,
                        }))
                    }
                    (None, None, None, None) => {
                        Ok(BindingDisclosure::Ended(EndedBindingDisclosure {
                            profile_id: profile,
                            recipient: recipient.clone(),
                            revision,
                            ended_at: updated_at,
                        }))
                    }
                    _ => Err(corrupt("half an approval")),
                }
            },
        )
        .transpose()
    }
}
