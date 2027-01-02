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
use sqlx::PgConnection;

use super::{PostgresBackend, insert_error};
use crate::pg_time::{FromPg, PgTime, ToPg};

/// An ended invite still holding data that no acceptance or registration
/// later than `$1` can ask for.
macro_rules! unrecoverable_payload_sql {
    () => {
        concat!(
            "application_payload IS NOT NULL AND ",
            invite_status_sql!(),
            " <> 'active'
               AND NOT EXISTS (SELECT 1 FROM accepted_invitations a
                               WHERE a.invite_id = invites.id AND a.accepted_at > $1)
               AND NOT EXISTS (SELECT 1 FROM invite_redemptions r
                               WHERE r.invite_id = invites.id AND r.redeemed_at > $1)"
        )
    };
}

fn storage(what: &'static str) -> impl Fn(sqlx::Error) -> SidError {
    move |e| SidError::Storage(format!("{what}: {e}"))
}

/// The instant after which a result of an ended command is still recovered:
/// `now` less the store's retention of operation results.
async fn recoverable_since(conn: &mut PgConnection, now: Timestamp) -> SidResult<Timestamp> {
    let retention: i64 = sqlx::query_scalar("SELECT retention_seconds FROM operation_period_state")
        .fetch_optional(conn)
        .await
        .map_err(storage("operation result retention"))?
        .ok_or_else(|| SidError::Storage("operation period state missing".into()))?;
    now.checked_sub(jiff::SignedDuration::from_secs(retention))
        .map_err(|_| SidError::Storage("operation result retention out of range".into()))
}

/// Invite `id`, its row share-locked for the rest of the transaction: a
/// revocation, a use and a purge wait for it.
async fn held_invite(conn: &mut PgConnection, id: InviteId) -> SidResult<Option<Invite>> {
    sqlx::query_as::<_, crate::pg_row::InviteRow>(concat!(
        "SELECT ",
        invite_columns!(),
        " FROM invites WHERE id = $1 FOR SHARE"
    ))
    .bind(id)
    .fetch_optional(conn)
    .await
    .map_err(storage("read an invite"))?
    .map(|row| row.into_domain())
    .transpose()
}

async fn standing(
    conn: &mut PgConnection,
    profile: ProfileId,
    id: InviteId,
) -> SidResult<InvitationStanding> {
    let (received, redeemed_at, accepted_at): (bool, Option<PgTime>, Option<PgTime>) =
        sqlx::query_as(
            "SELECT EXISTS (SELECT 1 FROM received_invitations
                            WHERE profile_id = $1 AND invite_id = $2),
                    (SELECT redeemed_at FROM invite_redemptions
                     WHERE invite_id = $2 AND profile_id = $1),
                    (SELECT accepted_at FROM accepted_invitations
                     WHERE invite_id = $2 AND profile_id = $1)",
        )
        .bind(profile)
        .bind(id)
        .fetch_one(conn)
        .await
        .map_err(storage("read an invitation's standing"))?;
    Ok(InvitationStanding {
        received,
        redeemed_at: redeemed_at.jiff(),
        accepted_at: accepted_at.jiff(),
    })
}

/// Record that `profile` accepts invite `id`, unless it did before or the
/// invite does not admit it. The invite stays as read until the commit.
pub(super) async fn accept(
    conn: &mut PgConnection,
    profile: ProfileId,
    id: InviteId,
) -> SidResult<()> {
    let Some(invite) = held_invite(&mut *conn, id).await? else {
        return Ok(());
    };
    let standing = standing(&mut *conn, profile, id).await?;
    let now = Timestamp::now();
    if standing.accepted_at.is_some()
        || !invite.admits_acceptance(standing, recoverable_since(&mut *conn, now).await?)
    {
        return Ok(());
    }
    // Two sign-ins of one Profile may complete at once: the first stays.
    sqlx::query(
        "INSERT INTO accepted_invitations (invite_id, profile_id, accepted_at)
         VALUES ($1, $2, $3) ON CONFLICT (invite_id, profile_id) DO NOTHING",
    )
    .bind(id)
    .bind(profile)
    .bind(now.pg())
    .execute(conn)
    .await
    .map_err(|e| insert_error("accepted invitation", e))?;
    Ok(())
}

impl PostgresBackend {
    pub(super) async fn standing_of_invitation(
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

    pub(super) async fn read_accepted_invitation(
        &self,
        profile: ProfileId,
        id: InviteId,
    ) -> SidResult<Option<(AcceptedInvitation, Option<ApplicationPayload>)>> {
        let read = || storage("read an accepted invitation");
        // The held row keeps a purge from dropping the data between the two
        // reads.
        let mut tx = self.pool.begin().await.map_err(read())?;
        let Some(invite) = held_invite(&mut tx, id).await? else {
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
            sqlx::query_scalar("SELECT application_payload FROM invites WHERE id = $1")
                .bind(id)
                .fetch_one(&mut *tx)
                .await
                .map_err(read())?;
        Ok(Some((
            AcceptedInvitation {
                invite_id: id,
                profile_id: profile,
                accepted_at,
            },
            payload.map(crate::stored_payload).transpose()?,
        )))
    }

    pub(super) async fn all_invitation_results(&self) -> SidResult<InvitationResults> {
        let accepted = sqlx::query_as::<_, (InviteId, ProfileId, PgTime)>(
            "SELECT invite_id, profile_id, accepted_at FROM accepted_invitations
             ORDER BY invite_id, profile_id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(storage("export accepted invitations"))?
        .into_iter()
        .map(|(invite_id, profile_id, accepted_at)| AcceptedInvitation {
            invite_id,
            profile_id,
            accepted_at: accepted_at.jiff(),
        })
        .collect();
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

    pub(super) async fn store_accepted_invitation(
        &self,
        accepted: &AcceptedInvitation,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let import = || storage("import an accepted invitation");
        let mut tx = self.pool.begin().await.map_err(import())?;
        let stored = sqlx::query(
            "INSERT INTO accepted_invitations (invite_id, profile_id, accepted_at)
             VALUES ($1, $2, $3) ON CONFLICT (invite_id, profile_id) DO NOTHING",
        )
        .bind(accepted.invite_id)
        .bind(accepted.profile_id)
        .bind(accepted.accepted_at.pg())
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
        Self::audit_in_tx(&mut tx, &format!("invite:{}", accepted.invite_id), ctx).await?;
        tx.commit().await.map_err(import())?;
        Ok(true)
    }

    pub(super) async fn drop_ended_invitation_results(&self, now: Timestamp) -> SidResult<u64> {
        let purge = || storage("purge invitation results");
        let mut tx = self.pool.begin().await.map_err(purge())?;
        let since = recoverable_since(&mut tx, now).await?;
        // An ended invite never becomes usable again, so what nothing gives
        // back now is never given back later.
        sqlx::query(concat!(
            "DELETE FROM accepted_invitations WHERE accepted_at <= $1 AND invite_id IN
             (SELECT id FROM invites WHERE ",
            invite_status_sql!(),
            " <> 'active')"
        ))
        .bind(since.pg())
        .execute(&mut *tx)
        .await
        .map_err(purge())?;
        // Locking the found invites waits for an acceptance still holding
        // one; the update then reads what that acceptance committed.
        let found: Vec<uuid::Uuid> = sqlx::query_scalar(concat!(
            "SELECT id FROM invites WHERE ",
            unrecoverable_payload_sql!(),
            " ORDER BY id FOR UPDATE"
        ))
        .bind(since.pg())
        .fetch_all(&mut *tx)
        .await
        .map_err(purge())?;
        let mut cleared = 0;
        if !found.is_empty() {
            cleared = sqlx::query(concat!(
                "UPDATE invites SET application_payload = NULL WHERE id = ANY($2) AND ",
                unrecoverable_payload_sql!(),
            ))
            .bind(since.pg())
            .bind(&found)
            .execute(&mut *tx)
            .await
            .map_err(purge())?
            .rows_affected();
        }
        tx.commit().await.map_err(purge())?;
        Ok(cleared)
    }
}
