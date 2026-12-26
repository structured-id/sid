// SPDX-License-Identifier: AGPL-3.0-only
//! A Binding's approved disclosure in CoordiNode: one node per Profile and
//! recipient, replaced only by an approval over the revision its review
//! read. An ended approval leaves its node with the revision alone.

use coordinode_core::graph::types::Value;
use jiff::Timestamp;
use sid_core::models::binding_disclosure::{
    ApprovalDisclosure, ApprovedBindingDisclosure, BindingDisclosure, BindingDisclosureDecisionId,
    BindingDisclosureReplacement, DisclosureCommit, EndedBindingDisclosure, commit_standing,
};
use sid_core::models::{BindingScope, ProfileId};
use sid_core::{Error as SidError, Result as SidResult};

use super::profile::profile_value;
use super::{
    CoordinodeBackend, Params, Statements, get_bytes, get_int, get_time, hold_first, key, time,
    uuid,
};

fn corrupt(what: &str) -> SidError {
    SidError::Storage(format!("stored binding disclosure: {what}"))
}

/// The node key of `profile`'s disclosure for `recipient`.
fn node_key(profile: ProfileId, recipient: &BindingScope) -> SidResult<Value> {
    key(&[
        profile.into_uuid().as_bytes(),
        recipient.as_str().as_bytes(),
    ])
}

const FIELDS: &str = "d.revision AS revision, d.source AS source, d.sealed AS sealed,
     d.absent AS absent, d.decided_by AS decided_by, d.updated_at AS updated_at";

fn read(
    row: &super::Row,
    profile: ProfileId,
    recipient: &BindingScope,
) -> SidResult<BindingDisclosure> {
    let revision = u64::try_from(get_int(row, "revision")?).map_err(|_| corrupt("revision"))?;
    let updated_at = get_time(row, "updated_at")?;
    let Some(decided_by) = super::get_opt_uuid(row, "decided_by")? else {
        return Ok(BindingDisclosure::Ended(EndedBindingDisclosure {
            profile_id: profile,
            recipient: recipient.clone(),
            revision,
            ended_at: updated_at,
        }));
    };
    Ok(BindingDisclosure::Approved(ApprovedBindingDisclosure {
        profile_id: profile,
        recipient: recipient.clone(),
        revision,
        source: get_bytes(row, "source")?,
        sealed: get_bytes(row, "sealed")?,
        absent: super::get_document(row, "absent")?,
        decided_by: BindingDisclosureDecisionId(decided_by),
        updated_at,
    }))
}

/// Commit `replacement` for `profile`, decided by `decided_by`, in `tx`.
/// Nothing is written when the relationship's disclosure is no longer at
/// the revision the review read: replayed when this decision itself
/// committed the next one, stale otherwise. When `shown` is given, the
/// values the holder saw are checked again, held, once the decision's own
/// commit is ruled out: a source changed since is stale too. The node held
/// for the commit makes a concurrent replacement conflict and run again.
pub(super) fn replace_in_tx(
    tx: &Statements<'_>,
    profile: ProfileId,
    replacement: &BindingDisclosureReplacement,
    decided_by: BindingDisclosureDecisionId,
    shown: Option<&[(String, Option<sid_core::models::DisclosedValue>)]>,
    now: Timestamp,
) -> SidResult<DisclosureCommit> {
    replacement.check()?;
    let node = node_key(profile, &replacement.recipient)?;
    let rows = tx.run(
        &format!(
            "MATCH (d:SidBindingDisclosure) WHERE d.key = $key RETURN id(d) AS node, {FIELDS}"
        ),
        Params::default().with("key", node.clone()),
    )?;
    let held = match rows.first() {
        Some(row) => {
            if !hold_first(tx, &rows)? {
                return Ok(DisclosureCommit::Stale);
            }
            Some((
                u64::try_from(get_int(row, "revision")?).map_err(|_| corrupt("revision"))?,
                super::get_opt_uuid(row, "decided_by")?.map(BindingDisclosureDecisionId),
            ))
        }
        None => None,
    };
    if let Some(outcome) = commit_standing(replacement.reviewed_revision, held, decided_by) {
        return Ok(outcome);
    }
    if let Some(shown) = shown
        && sid_core::models::consent::reshown(
            &[],
            shown,
            &super::profile::held_claim_values(tx, profile)?,
        ) != shown
    {
        return Ok(DisclosureCommit::Stale);
    }
    let current = replacement.reviewed_revision;
    let next = i64::try_from(
        current
            .checked_add(1)
            .ok_or_else(|| SidError::Validation("a disclosure revision".into()))?,
    )
    .map_err(|_| SidError::Validation("a disclosure revision".into()))?;
    let params = Params::default()
        .with("key", node)
        .with("profile_id", profile_value(profile))
        .with(
            "recipient",
            Value::String(replacement.recipient.as_str().into()),
        )
        .with("revision", Value::Int(next))
        .with("source", Value::Binary(replacement.source.clone()))
        .with("sealed", Value::Binary(replacement.sealed.clone()))
        .with(
            "absent",
            super::document(&replacement.absent, "disclosure absent claims")?,
        )
        .with("decided_by", uuid(&decided_by.0))
        .with("now", time(now));
    if current == 0 {
        // A concurrent first approval creating the node first makes this
        // run again, find a revision it did not review and write nothing.
        tx.create_absent(
            "CREATE (d:SidBindingDisclosure {key: $key, profile_id: $profile_id,
                 recipient: $recipient, revision: $revision, source: $source,
                 sealed: $sealed, absent: $absent, decided_by: $decided_by,
                 updated_at: $now})",
            params,
        )?;
    } else {
        tx.run(
            "MATCH (d:SidBindingDisclosure) WHERE d.key = $key
             SET d.revision = $revision, d.source = $source, d.sealed = $sealed,
                 d.absent = $absent, d.decided_by = $decided_by, d.updated_at = $now",
            params,
        )?;
    }
    Ok(DisclosureCommit::Committed)
}

/// Settle in `tx` what the approval `decided_by` does with the disclosure
/// of `profile`: whether it still stands on the revision its review read. An
/// unchanged one is held, so a concurrent replacement makes this run again.
pub(super) fn settle_in_tx(
    tx: &Statements<'_>,
    profile: ProfileId,
    disclosure: &ApprovalDisclosure,
    decided_by: BindingDisclosureDecisionId,
    now: Timestamp,
) -> SidResult<bool> {
    match disclosure {
        ApprovalDisclosure::Replaced(replacement) => {
            replace_in_tx(tx, profile, replacement, decided_by, None, now)
                .map(|outcome| outcome == DisclosureCommit::Committed)
        }
        ApprovalDisclosure::Unchanged {
            recipient,
            revision,
        } => {
            let rows = tx.run(
                "MATCH (d:SidBindingDisclosure) WHERE d.key = $key
                 RETURN id(d) AS node, d.revision AS revision, d.decided_by AS decided_by",
                Params::default().with("key", node_key(profile, recipient)?),
            )?;
            let Some(row) = rows.first() else {
                return Ok(false);
            };
            let in_force = super::get_opt_uuid(row, "decided_by")?.is_some()
                && u64::try_from(get_int(row, "revision")?).map_err(|_| corrupt("revision"))?
                    == *revision;
            Ok(in_force && hold_first(tx, &rows)?)
        }
    }
}

impl CoordinodeBackend {
    pub(super) async fn commit_binding_disclosure(
        &self,
        profile: ProfileId,
        replacement: &BindingDisclosureReplacement,
        decided_by: BindingDisclosureDecisionId,
        shown: &[(String, Option<sid_core::models::DisclosedValue>)],
        now: Timestamp,
        ctx: sid_core::models::MutationContext,
    ) -> SidResult<DisclosureCommit> {
        let replacement = replacement.clone();
        let shown = shown.to_vec();
        let chain = format!("profile:{profile}:binding_disclosure");
        self.transaction(move |tx| {
            let outcome = replace_in_tx(tx, profile, &replacement, decided_by, Some(&shown), now)?;
            if outcome != DisclosureCommit::Committed {
                return Ok(super::Decision::Abandon(outcome));
            }
            super::finalize(tx, &chain, ctx.clone())?;
            Ok(super::Decision::Commit(outcome))
        })
        .await
    }

    pub(super) async fn keep_binding_disclosure_evidence(
        &self,
        profile: ProfileId,
        recipient: &BindingScope,
        evidence: &sid_core::models::binding_disclosure::DisclosureEvidence<'_>,
        ctx: sid_core::models::MutationContext,
    ) -> SidResult<bool> {
        let node = node_key(profile, recipient)?;
        let (revision, decided_by) = (evidence.revision, evidence.decided_by);
        let (expected, sealed) = (evidence.expected.to_vec(), evidence.sealed.to_vec());
        let chain = format!("profile:{profile}:binding_disclosure");
        self.transaction(move |tx| {
            let rows = tx.run(
                &format!(
                    "MATCH (d:SidBindingDisclosure) WHERE d.key = $key RETURN id(d) AS node, {FIELDS}"
                ),
                Params::default().with("key", node.clone()),
            )?;
            let Some(row) = rows.first() else {
                return Ok(super::Decision::Abandon(false));
            };
            let standing = u64::try_from(get_int(row, "revision")?).map_err(|_| corrupt("revision"))?
                == revision
                && super::get_opt_uuid(row, "decided_by")? == Some(decided_by.0)
                && get_bytes(row, "sealed")? == expected;
            // The node held for the write: a concurrent keeper or
            // replacement conflicts and runs again on what this one left.
            if !standing || !hold_first(tx, &rows)? {
                return Ok(super::Decision::Abandon(false));
            }
            tx.run(
                "MATCH (d:SidBindingDisclosure) WHERE d.key = $key SET d.sealed = $sealed",
                Params::default()
                    .with("key", node.clone())
                    .with("sealed", Value::Binary(sealed.clone())),
            )?;
            super::finalize(tx, &chain, ctx.clone())?;
            Ok(super::Decision::Commit(true))
        })
        .await
    }

    pub(super) async fn binding_disclosures_of(
        &self,
        profile: ProfileId,
    ) -> SidResult<Vec<BindingDisclosure>> {
        self.read(move |tx| {
            let rows = tx.run(
                &format!(
                    "MATCH (d:SidBindingDisclosure) WHERE d.profile_id = $profile
                     RETURN d.recipient AS recipient, {FIELDS}"
                ),
                Params::default().with("profile", profile_value(profile)),
            )?;
            let mut held = rows
                .iter()
                .map(|row| {
                    let recipient = BindingScope::try_from(super::get_text(row, "recipient")?)
                        .map_err(|_| corrupt("recipient"))?;
                    read(row, profile, &recipient)
                })
                .collect::<SidResult<Vec<_>>>()?;
            held.sort_by(|a, b| a.recipient().as_str().cmp(b.recipient().as_str()));
            Ok(held)
        })
        .await
    }

    pub(super) async fn import_binding_disclosure(
        &self,
        disclosure: &BindingDisclosure,
        ctx: sid_core::models::MutationContext,
    ) -> SidResult<bool> {
        let disclosure = disclosure.clone();
        let chain = format!("profile:{}:binding_disclosure", disclosure.profile_id());
        self.transaction(move |tx| {
            let (profile, recipient) = (disclosure.profile_id(), disclosure.recipient());
            let approved = disclosure.approved();
            let at = match &disclosure {
                BindingDisclosure::Approved(approved) => approved.updated_at,
                BindingDisclosure::Ended(ended) => ended.ended_at,
            };
            let node = node_key(profile, recipient)?;
            let rows = tx.run(
                &format!(
                    "MATCH (d:SidBindingDisclosure) WHERE d.key = $key RETURN id(d) AS node, {FIELDS}"
                ),
                Params::default().with("key", node.clone()),
            )?;
            if let Some(row) = rows.first() {
                let held = read(row, profile, recipient)?;
                return crate::transfer_repeat(&held, &disclosure, "binding disclosure")
                    .map(super::Decision::Abandon);
            }
            super::profile::claim_profile(tx, profile)?;
            tx.create_absent(
                "CREATE (d:SidBindingDisclosure {key: $key, profile_id: $profile_id,
                     recipient: $recipient, revision: $revision, source: $source,
                     sealed: $sealed, absent: $absent, decided_by: $decided_by,
                     updated_at: $now})",
                Params::default()
                    .with("key", node)
                    .with("profile_id", profile_value(profile))
                    .with("recipient", Value::String(recipient.as_str().into()))
                    .with(
                        "revision",
                        Value::Int(
                            i64::try_from(disclosure.revision())
                                .map_err(|_| corrupt("revision"))?,
                        ),
                    )
                    .with(
                        "source",
                        approved.map_or(Value::Null, |a| Value::Binary(a.source.clone())),
                    )
                    .with(
                        "sealed",
                        approved.map_or(Value::Null, |a| Value::Binary(a.sealed.clone())),
                    )
                    .with(
                        "absent",
                        match approved {
                            Some(a) => super::document(&a.absent, "disclosure absent claims")?,
                            None => Value::Null,
                        },
                    )
                    .with(
                        "decided_by",
                        super::opt_uuid(approved.map(|a| &a.decided_by.0)),
                    )
                    .with("now", time(at)),
            )?;
            super::finalize(tx, &chain, ctx.clone())?;
            Ok(super::Decision::Commit(true))
        })
        .await
    }

    pub(super) async fn binding_disclosure(
        &self,
        profile: ProfileId,
        recipient: &BindingScope,
    ) -> SidResult<Option<BindingDisclosure>> {
        let recipient = recipient.clone();
        self.read(move |tx| {
            let rows = tx.run(
                &format!("MATCH (d:SidBindingDisclosure) WHERE d.key = $key RETURN {FIELDS}"),
                Params::default().with("key", node_key(profile, &recipient)?),
            )?;
            rows.first()
                .map(|row| read(row, profile, &recipient))
                .transpose()
        })
        .await
    }
}
