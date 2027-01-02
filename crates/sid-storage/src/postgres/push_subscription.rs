//! The browsers profiles' notifications reach.

use sid_core::models::{
    MAX_PUSH_SUBSCRIPTIONS, MutationContext, ProfileId, PushEndpointDigest, PushSubscription,
    Session, SessionEnd, SessionId,
};
use sid_core::{Error as SidError, Result as SidResult};

use super::PostgresBackend;
use crate::pg_time::{FromPg, PgTime, ToPg};

fn failed(what: &str) -> impl Fn(sqlx::Error) -> SidError + '_ {
    move |e| SidError::Storage(format!("{what}: {e}"))
}

/// Drop in `tx` the subscriptions `ended` set, when `end` ends them.
pub(super) async fn drop_of_ended(
    tx: &mut sqlx::PgConnection,
    end: &SessionEnd,
    ended: &[Session],
) -> SidResult<()> {
    if ended.is_empty() || !end.reason.ends_notifications() {
        return Ok(());
    }
    let sessions: Vec<uuid::Uuid> = ended.iter().map(|s| *s.id.as_uuid()).collect();
    sqlx::query("DELETE FROM push_subscriptions WHERE session_id = ANY($1)")
        .bind(&sessions)
        .execute(tx)
        .await
        .map_err(failed("drop push subscriptions of ended sessions"))?;
    Ok(())
}

/// Drop in `tx` every subscription of `profile`, all of whose sessions
/// `end` ends: also those set by sessions that ran out earlier.
pub(super) async fn drop_of_profile(
    tx: &mut sqlx::PgConnection,
    end: &SessionEnd,
    profile: ProfileId,
) -> SidResult<()> {
    if !end.reason.ends_notifications() {
        return Ok(());
    }
    sqlx::query("DELETE FROM push_subscriptions WHERE profile_id = $1")
        .bind(profile)
        .execute(tx)
        .await
        .map_err(failed("drop push subscriptions of a profile"))?;
    Ok(())
}

impl PostgresBackend {
    pub(super) async fn set_push_subscription_impl(
        &self,
        subscription: &PushSubscription,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let storage = failed("set push subscription");
        let mut tx = self.pool.begin().await.map_err(&storage)?;
        // One profile's browsers are counted under its row. Taken before
        // the session's, as the paths ending a profile's sessions do.
        sqlx::query("SELECT 1 FROM profiles WHERE id = $1 FOR UPDATE")
            .bind(subscription.profile_id)
            .execute(&mut *tx)
            .await
            .map_err(&storage)?;
        if let Some(session) = subscription.session_id {
            // Held until the commit: a sign-out running meanwhile either
            // ends the session first or finds this subscription to drop.
            let live = sqlx::query(
                "SELECT 1 FROM sessions
                 WHERE id = $1 AND profile_id = $2 AND expires_at > NOW() FOR SHARE",
            )
            .bind(session)
            .bind(subscription.profile_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(&storage)?;
            if live.is_none() {
                return Ok(false);
            }
        }
        sqlx::query(
            "INSERT INTO push_subscriptions (endpoint, profile_id, session_id, sealed, set_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (endpoint) DO UPDATE SET
                profile_id = excluded.profile_id, session_id = excluded.session_id,
                sealed = excluded.sealed, set_at = excluded.set_at",
        )
        .bind(subscription.endpoint.as_bytes().as_slice())
        .bind(subscription.profile_id)
        .bind(subscription.session_id)
        .bind(&subscription.sealed)
        .bind(subscription.set_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(&storage)?;
        sqlx::query(
            "DELETE FROM push_subscriptions WHERE endpoint IN (
                SELECT endpoint FROM push_subscriptions WHERE profile_id = $1
                ORDER BY set_at DESC, endpoint OFFSET $2)",
        )
        .bind(subscription.profile_id)
        .bind(MAX_PUSH_SUBSCRIPTIONS as i64)
        .execute(&mut *tx)
        .await
        .map_err(&storage)?;
        let chain = format!("profile:{}", subscription.profile_id);
        Self::audit_in_tx(&mut tx, &chain, ctx).await?;
        tx.commit().await.map_err(&storage)?;
        Ok(true)
    }

    pub(super) async fn list_push_subscriptions_impl(
        &self,
        profile: ProfileId,
    ) -> SidResult<Vec<PushSubscription>> {
        /// `endpoint, session_id, sealed, set_at`.
        type Row = (Vec<u8>, Option<SessionId>, Vec<u8>, PgTime);
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT endpoint, session_id, sealed, set_at FROM push_subscriptions
             WHERE profile_id = $1 ORDER BY set_at DESC, endpoint",
        )
        .bind(profile)
        .fetch_all(&self.pool)
        .await
        .map_err(failed("list push subscriptions"))?;
        rows.into_iter()
            .map(|(endpoint, session_id, sealed, set_at)| {
                Ok(PushSubscription {
                    endpoint: crate::push_endpoint(&endpoint)?,
                    profile_id: profile,
                    session_id,
                    sealed,
                    set_at: set_at.jiff(),
                })
            })
            .collect()
    }

    pub(super) async fn remove_push_subscription_impl(
        &self,
        profile: ProfileId,
        endpoint: PushEndpointDigest,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let storage = failed("remove push subscription");
        let mut tx = self.pool.begin().await.map_err(&storage)?;
        let removed =
            sqlx::query("DELETE FROM push_subscriptions WHERE endpoint = $1 AND profile_id = $2")
                .bind(endpoint.as_bytes().as_slice())
                .bind(profile)
                .execute(&mut *tx)
                .await
                .map_err(&storage)?;
        if removed.rows_affected() == 0 {
            return Ok(false);
        }
        Self::audit_in_tx(&mut tx, &format!("profile:{profile}"), ctx).await?;
        tx.commit().await.map_err(&storage)?;
        Ok(true)
    }
}
