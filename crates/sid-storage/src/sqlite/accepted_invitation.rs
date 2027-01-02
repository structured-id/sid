// SPDX-License-Identifier: AGPL-3.0-only
//! What an application's users accepted of its invites, and the data the
//! application attached to them. An acceptance is written with the code's
//! redemption and read back by the one rule of [`Invite::admits_acceptance`].

use jiff::Timestamp;
use sid_core::{
    Error as SidError, Result as SidResult,
    models::{
        AcceptedInvitation, ApplicationPayload, InvitationResults, InvitationStanding, Invite,
        InviteId, MutationContext, ProfileId,
    },
};
use sqlx::SqliteConnection;

use super::{SqliteBackend, col, dt_col, dt_col_opt, fmt_dt, insert_error};

fn storage(what: &'static str) -> impl Fn(sqlx::Error) -> SidError {
    move |e| SidError::Storage(format!("{what}: {e}"))
}

/// The instant after which a result of an ended command is still recovered:
/// `now` less the store's retention of operation results.
async fn recoverable_since(conn: &mut SqliteConnection, now: Timestamp) -> SidResult<Timestamp> {
    let retention: i64 =
        sqlx::query_scalar("SELECT retention_seconds FROM operation_period_state WHERE id = 1")
            .fetch_optional(conn)
            .await
            .map_err(storage("operation result retention"))?
            .ok_or_else(|| SidError::Storage("operation period state missing".into()))?;
    now.checked_sub(jiff::SignedDuration::from_secs(retention))
        .map_err(|_| SidError::Storage("operation result retention out of range".into()))
}

async fn standing(
    conn: &mut SqliteConnection,
    profile: ProfileId,
    id: InviteId,
) -> SidResult<InvitationStanding> {
    let row = sqlx::query(
        "SELECT EXISTS (SELECT 1 FROM received_invitations
                        WHERE profile_id = ?1 AND invite_id = ?2) AS received,
                (SELECT redeemed_at FROM invite_redemptions
                 WHERE invite_id = ?2 AND profile_id = ?1) AS redeemed_at,
                (SELECT accepted_at FROM accepted_invitations
                 WHERE invite_id = ?2 AND profile_id = ?1) AS accepted_at",
    )
    .bind(profile)
    .bind(id)
    .fetch_one(conn)
    .await
    .map_err(storage("read an invitation's standing"))?;
    Ok(InvitationStanding {
        received: col(&row, "received")?,
        redeemed_at: dt_col_opt(&row, "redeemed_at")?,
        accepted_at: dt_col_opt(&row, "accepted_at")?,
    })
}

/// Record that `profile` accepts invite `id`, unless it did before or the
/// invite does not admit it; the writer's transaction keeps the invite as
/// read.
pub(super) async fn accept(
    conn: &mut SqliteConnection,
    profile: ProfileId,
    id: InviteId,
) -> SidResult<()> {
    let Some(invite) = super::enrollment::invite_by_id(&mut *conn, id).await? else {
        return Ok(());
    };
    let standing = standing(&mut *conn, profile, id).await?;
    let now = Timestamp::now();
    if standing.accepted_at.is_some()
        || !invite.admits_acceptance(standing, recoverable_since(&mut *conn, now).await?)
    {
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO accepted_invitations (invite_id, profile_id, accepted_at) VALUES (?, ?, ?)",
    )
    .bind(id)
    .bind(profile)
    .bind(fmt_dt(&now))
    .execute(conn)
    .await
    .map_err(|e| insert_error("accepted invitation", e))?;
    Ok(())
}

impl SqliteBackend {
    pub(crate) async fn create_invite_with_payload_impl(
        &self,
        invite: &Invite,
        payload: &ApplicationPayload,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self.begin_write().await?;
        super::enrollment::insert_invite(&mut tx, invite, Some(payload)).await?;
        Self::commit_mutation(tx, &format!("invite:{}", invite.id), ctx).await
    }

    pub(crate) async fn invitation_standing_impl(
        &self,
        profile: ProfileId,
        id: InviteId,
    ) -> SidResult<InvitationStanding> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(storage("read an invitation's standing"))?;
        standing(&mut conn, profile, id).await
    }

    pub(crate) async fn accepted_invitation_impl(
        &self,
        profile: ProfileId,
        id: InviteId,
    ) -> SidResult<Option<(AcceptedInvitation, Option<ApplicationPayload>)>> {
        // One snapshot, so the data is never read after its purge while the
        // acceptance was read before it.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(storage("read an accepted invitation"))?;
        let Some(invite) = super::enrollment::invite_by_id(&mut *tx, id).await? else {
            return Ok(None);
        };
        let standing = standing(&mut tx, profile, id).await?;
        let since = recoverable_since(&mut tx, Timestamp::now()).await?;
        let Some(accepted_at) = standing
            .accepted_at
            .filter(|_| invite.admits_acceptance(standing, since))
        else {
            return Ok(None);
        };
        let payload: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT application_payload FROM invites WHERE id = ?")
                .bind(id)
                .fetch_one(&mut *tx)
                .await
                .map_err(storage("read an application payload"))?;
        Ok(Some((
            AcceptedInvitation {
                invite_id: id,
                profile_id: profile,
                accepted_at,
            },
            payload.map(crate::stored_payload).transpose()?,
        )))
    }

    pub(crate) async fn export_invitation_results_impl(&self) -> SidResult<InvitationResults> {
        let accepted = sqlx::query(
            "SELECT invite_id, profile_id, accepted_at FROM accepted_invitations
             ORDER BY invite_id, profile_id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(storage("export accepted invitations"))?
        .iter()
        .map(|row| {
            Ok(AcceptedInvitation {
                invite_id: col(row, "invite_id")?,
                profile_id: col(row, "profile_id")?,
                accepted_at: dt_col(row, "accepted_at")?,
            })
        })
        .collect::<SidResult<Vec<_>>>()?;
        let payloads = sqlx::query_as::<_, (InviteId, Vec<u8>)>(
            "SELECT id, application_payload FROM invites
             WHERE application_payload IS NOT NULL ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(storage("export application payloads"))?
        .into_iter()
        .map(|(id, bytes)| Ok((id, crate::stored_payload(bytes)?)))
        .collect::<SidResult<Vec<_>>>()?;
        Ok(InvitationResults { accepted, payloads })
    }

    pub(crate) async fn import_accepted_invitation_impl(
        &self,
        accepted: &AcceptedInvitation,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self.begin_write().await?;
        let stored = sqlx::query(
            "INSERT INTO accepted_invitations (invite_id, profile_id, accepted_at)
             VALUES (?, ?, ?) ON CONFLICT (invite_id, profile_id) DO NOTHING",
        )
        .bind(accepted.invite_id)
        .bind(accepted.profile_id)
        .bind(fmt_dt(&accepted.accepted_at))
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("accepted invitation", e))?;
        if stored.rows_affected() == 0 {
            let held = standing(&mut tx, accepted.profile_id, accepted.invite_id).await?;
            return crate::transfer_repeat(
                &held.accepted_at,
                &Some(accepted.accepted_at),
                "accepted invitation",
            );
        }
        Self::commit_mutation(tx, &format!("invite:{}", accepted.invite_id), ctx).await?;
        Ok(true)
    }

    pub(crate) async fn purge_invitation_results_impl(&self, now: Timestamp) -> SidResult<u64> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(storage("purge invitation results"))?;
        let since = recoverable_since(&mut conn, now).await?;
        drop(conn);
        // An ended invite never becomes usable again, so what nothing gives
        // back now is never given back later.
        sqlx::query(concat!(
            "DELETE FROM accepted_invitations WHERE accepted_at <= ?1 AND invite_id IN
             (SELECT id FROM invites WHERE ",
            super::enrollment::invite_status_sql!(),
            " <> 'active')"
        ))
        .bind(fmt_dt(&since))
        .bind(fmt_dt(&now))
        .execute(&self.pool)
        .await
        .map_err(storage("purge accepted invitations"))?;
        let cleared = sqlx::query(concat!(
            "UPDATE invites SET application_payload = NULL
             WHERE application_payload IS NOT NULL AND ",
            super::enrollment::invite_status_sql!(),
            " <> 'active'
               AND NOT EXISTS (SELECT 1 FROM accepted_invitations a
                               WHERE a.invite_id = invites.id AND a.accepted_at > ?1)
               AND NOT EXISTS (SELECT 1 FROM invite_redemptions r
                               WHERE r.invite_id = invites.id AND r.redeemed_at > ?1)"
        ))
        .bind(fmt_dt(&since))
        .bind(fmt_dt(&now))
        .execute(&self.pool)
        .await
        .map_err(storage("purge application payloads"))?;
        Ok(cleared.rows_affected())
    }
}
