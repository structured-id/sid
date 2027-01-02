// SPDX-License-Identifier: AGPL-3.0-only
//! What an application's users accepted of its invites, and the data the
//! application attached to them, in CoordiNode. An acceptance is written with
//! the code's redemption and read back by the one rule of
//! [`Invite::admits_acceptance`]; its invite is claimed for it, so a purge
//! freeing the invite's data at the same time runs again and sees it.

use coordinode_core::graph::types::Value;
use jiff::{SignedDuration, Timestamp};
use sid_core::models::{
    AcceptedInvitation, ApplicationPayload, InvitationResults, InvitationStanding, Invite,
    InviteId, MutationContext, ProfileId,
};
use sid_core::{Error as SidError, Result as SidResult};

use super::enrollment::{INVITE, invite};
use super::{
    CoordinodeBackend, Decision, Params, Row, Statements, claim_first, finalize, get_bytes, get_id,
    get_opt_bytes, get_opt_time, get_time, key, sorted_page, time, uuid,
};

const ACCEPTED: &str =
    "a.invite_id AS invite_id, a.profile_id AS profile_id, a.accepted_at AS accepted_at";

fn accepted(row: &Row) -> SidResult<AcceptedInvitation> {
    Ok(AcceptedInvitation {
        invite_id: get_id(row, "invite_id")?,
        profile_id: get_id(row, "profile_id")?,
        accepted_at: get_time(row, "accepted_at")?,
    })
}

/// The instant after which a result of an ended command is still recovered:
/// `now` less the store's retention of operation results.
fn recoverable_since(tx: &Statements<'_>, now: Timestamp) -> SidResult<Timestamp> {
    let retention = super::operation::retention_seconds(tx)?;
    now.checked_sub(SignedDuration::from_secs(retention))
        .map_err(|_| SidError::Storage("operation result retention out of range".into()))
}

/// The pair one Profile and one invite are stored under.
fn pair(id: InviteId, profile: ProfileId) -> SidResult<Value> {
    key(&[id.as_bytes(), profile.as_bytes()])
}

fn invite_by_id(tx: &Statements<'_>, id: InviteId) -> SidResult<Option<Invite>> {
    let rows = tx.run(
        &format!("MATCH (i:SidInvite) WHERE i.id = $id RETURN {INVITE}"),
        Params::default().with("id", uuid(id.as_uuid())),
    )?;
    rows.first().map(invite).transpose()
}

fn standing(
    tx: &Statements<'_>,
    profile: ProfileId,
    id: InviteId,
) -> SidResult<InvitationStanding> {
    let of_invite = pair(id, profile)?;
    let received = tx.run(
        "MATCH (r:SidReceivedInvitation) WHERE r.pair = $pair RETURN r.pair AS pair",
        Params::default().with("pair", key(&[profile.as_bytes(), id.as_bytes()])?),
    )?;
    let redeemed = tx.run(
        "MATCH (r:SidInviteRedemption) WHERE r.pair = $pair RETURN r.redeemed_at AS at",
        Params::default().with("pair", of_invite.clone()),
    )?;
    let accepted = tx.run(
        "MATCH (a:SidAcceptedInvitation) WHERE a.pair = $pair RETURN a.accepted_at AS at",
        Params::default().with("pair", of_invite),
    )?;
    let at = |rows: &[Row]| -> SidResult<Option<Timestamp>> {
        Ok(rows
            .first()
            .map(|row| get_opt_time(row, "at"))
            .transpose()?
            .flatten())
    };
    Ok(InvitationStanding {
        received: !received.is_empty(),
        redeemed_at: at(&redeemed)?,
        accepted_at: at(&accepted)?,
    })
}

/// Create the record of `a`, claiming its invite and its Profile.
fn insert(tx: &Statements<'_>, a: &AcceptedInvitation) -> SidResult<()> {
    let node = tx.run(
        "MATCH (i:SidInvite) WHERE i.id = $id RETURN id(i) AS node",
        Params::default().with("id", uuid(a.invite_id.as_uuid())),
    )?;
    if !claim_first(tx, &node)? {
        return Err(SidError::NotFound("the accepted invite".into()));
    }
    super::profile::claim_profile(tx, a.profile_id)?;
    tx.run(
        "CREATE (a:SidAcceptedInvitation {pair: $pair, invite_id: $invite,
            profile_id: $profile, accepted_at: $at})",
        Params::default()
            .with("pair", pair(a.invite_id, a.profile_id)?)
            .with("invite", uuid(a.invite_id.as_uuid()))
            .with("profile", Value::Binary(a.profile_id.as_bytes().to_vec()))
            .with("at", time(a.accepted_at)),
    )?;
    Ok(())
}

/// Record in `tx` that `profile` accepts invite `id`, unless it did before or
/// the invite does not admit it.
pub(super) fn accept(tx: &Statements<'_>, profile: ProfileId, id: InviteId) -> SidResult<()> {
    let Some(invite) = invite_by_id(tx, id)? else {
        return Ok(());
    };
    let standing = standing(tx, profile, id)?;
    let now = Timestamp::now();
    if standing.accepted_at.is_some()
        || !invite.admits_acceptance(standing, recoverable_since(tx, now)?)
    {
        return Ok(());
    }
    insert(
        tx,
        &AcceptedInvitation {
            invite_id: id,
            profile_id: profile,
            accepted_at: now,
        },
    )
}

impl CoordinodeBackend {
    pub(super) async fn invitation_standing(
        &self,
        profile: ProfileId,
        id: InviteId,
    ) -> SidResult<InvitationStanding> {
        self.read(move |tx| standing(tx, profile, id)).await
    }

    pub(super) async fn accepted_invitation(
        &self,
        profile: ProfileId,
        id: InviteId,
    ) -> SidResult<Option<(AcceptedInvitation, Option<ApplicationPayload>)>> {
        self.read(move |tx| {
            let Some(invite) = invite_by_id(tx, id)? else {
                return Ok(None);
            };
            let standing = standing(tx, profile, id)?;
            let since = recoverable_since(tx, Timestamp::now())?;
            let Some(accepted_at) = standing
                .accepted_at
                .filter(|_| invite.admits_acceptance(standing, since))
            else {
                return Ok(None);
            };
            let rows = tx.run(
                "MATCH (i:SidInvite) WHERE i.id = $id
                 RETURN i.application_payload AS payload",
                Params::default().with("id", uuid(id.as_uuid())),
            )?;
            let payload = rows
                .first()
                .map(|row| get_opt_bytes(row, "payload"))
                .transpose()?
                .flatten()
                .map(crate::stored_payload)
                .transpose()?;
            Ok(Some((
                AcceptedInvitation {
                    invite_id: id,
                    profile_id: profile,
                    accepted_at,
                },
                payload,
            )))
        })
        .await
    }

    pub(super) async fn export_invitation_results(&self) -> SidResult<InvitationResults> {
        self.read(|tx| {
            let rows = tx.run(
                &format!("MATCH (a:SidAcceptedInvitation) RETURN {ACCEPTED}"),
                Params::default(),
            )?;
            let accepted = rows.iter().map(accepted).collect::<SidResult<Vec<_>>>()?;
            let rows = tx.run(
                "MATCH (i:SidInvite) WHERE i.application_payload IS NOT NULL
                 RETURN i.id AS id, i.application_payload AS payload",
                Params::default(),
            )?;
            let payloads = rows
                .iter()
                .map(|row| {
                    Ok((
                        get_id(row, "id")?,
                        crate::stored_payload(get_bytes(row, "payload")?)?,
                    ))
                })
                .collect::<SidResult<Vec<(InviteId, ApplicationPayload)>>>()?;
            Ok(InvitationResults {
                accepted: sorted_page(accepted, |a| (a.invite_id, a.profile_id), 0, u64::MAX),
                payloads: sorted_page(payloads, |(id, _)| *id, 0, u64::MAX),
            })
        })
        .await
    }

    pub(super) async fn import_accepted_invitation(
        &self,
        a: &AcceptedInvitation,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let a = a.clone();
        self.transaction(move |tx| {
            let held = tx.run(
                &format!("MATCH (a:SidAcceptedInvitation) WHERE a.pair = $pair RETURN {ACCEPTED}"),
                Params::default().with("pair", pair(a.invite_id, a.profile_id)?),
            )?;
            if let Some(row) = held.first() {
                return crate::transfer_repeat(&accepted(row)?, &a, "accepted invitation")
                    .map(Decision::Abandon);
            }
            insert(tx, &a)?;
            finalize(tx, &format!("invite:{}", a.invite_id), ctx.clone())?;
            Ok(Decision::Commit(true))
        })
        .await
    }

    pub(super) async fn purge_invitation_results(&self, now: Timestamp) -> SidResult<u64> {
        let results = self.export_invitation_results().await?;
        let ids: std::collections::BTreeSet<InviteId> = results
            .accepted
            .iter()
            .map(|a| a.invite_id)
            .chain(results.payloads.iter().map(|(id, _)| *id))
            .collect();
        let mut purged = 0;
        for id in ids {
            // An ended invite never becomes usable again.
            if self
                .get_invite(id)
                .await?
                .is_none_or(|invite| invite.is_usable())
            {
                continue;
            }
            purged += self
                .transaction(move |tx| drop_unrecoverable(tx, id, now))
                .await?;
        }
        Ok(purged)
    }
}

/// Drop in `tx` what ended invite `id` no longer gives back: its acceptances
/// past recovery, and its data once neither an acceptance nor a registration
/// can still ask for it. Returns how many payloads went.
fn drop_unrecoverable(
    tx: &Statements<'_>,
    id: InviteId,
    now: Timestamp,
) -> SidResult<Decision<u64>> {
    let since = recoverable_since(tx, now)?;
    let invite = || Params::default().with("invite", uuid(id.as_uuid()));
    let accepted = tx.run(
        &format!("MATCH (a:SidAcceptedInvitation) WHERE a.invite_id = $invite RETURN {ACCEPTED}"),
        invite(),
    )?;
    let redeemed = tx.run(
        "MATCH (r:SidInviteRedemption) WHERE r.invite_id = $invite RETURN r.redeemed_at AS at",
        invite(),
    )?;
    let mut recoverable = false;
    for row in &redeemed {
        recoverable |= get_time(row, "at")? > since;
    }
    let mut dropped = false;
    for row in &accepted {
        let a = self::accepted(row)?;
        if a.accepted_at > since {
            recoverable = true;
            continue;
        }
        tx.run(
            "MATCH (a:SidAcceptedInvitation) WHERE a.pair = $pair DETACH DELETE a",
            Params::default().with("pair", pair(id, a.profile_id)?),
        )?;
        dropped = true;
    }
    let held = tx.run(
        "MATCH (i:SidInvite) WHERE i.id = $invite AND i.application_payload IS NOT NULL
         RETURN id(i) AS node",
        invite(),
    )?;
    let clears = !recoverable && !held.is_empty();
    if clears {
        tx.run(
            "MATCH (i:SidInvite) WHERE i.id = $invite SET i.application_payload = NULL",
            invite(),
        )?;
    }
    Ok(if clears || dropped {
        Decision::Commit(u64::from(clears))
    } else {
        Decision::Abandon(0)
    })
}
