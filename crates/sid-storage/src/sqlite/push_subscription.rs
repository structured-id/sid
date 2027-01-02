// SPDX-License-Identifier: AGPL-3.0-only
//! The browsers profiles' notifications reach.

use sid_core::models::{
    MAX_PUSH_SUBSCRIPTIONS, MutationContext, ProfileId, PushEndpointDigest, PushSubscription,
    Session, SessionEnd,
};
use sid_core::{Error as SidError, Result as SidResult};

use super::{SqliteBackend, col, dt_col, fmt_dt, insert_error};

/// Drop on `conn` the subscriptions `ended` set, when `end` ends them.
pub(super) async fn drop_of_ended(
    conn: &mut sqlx::SqliteConnection,
    end: &SessionEnd,
    ended: &[Session],
) -> SidResult<()> {
    if !end.reason.ends_notifications() {
        return Ok(());
    }
    for session in ended {
        sqlx::query("DELETE FROM push_subscriptions WHERE session_id = ?")
            .bind(session.id)
            .execute(&mut *conn)
            .await
            .map_err(|e| {
                SidError::Storage(format!("drop push subscriptions of ended sessions: {e}"))
            })?;
    }
    Ok(())
}

/// Drop on `conn` every subscription of `profile`, all of whose sessions
/// `end` ends: also those set by sessions that ran out earlier.
pub(super) async fn drop_of_profile(
    conn: &mut sqlx::SqliteConnection,
    end: &SessionEnd,
    profile: ProfileId,
) -> SidResult<()> {
    if !end.reason.ends_notifications() {
        return Ok(());
    }
    sqlx::query("DELETE FROM push_subscriptions WHERE profile_id = ?")
        .bind(profile)
        .execute(conn)
        .await
        .map_err(|e| SidError::Storage(format!("drop push subscriptions of a profile: {e}")))?;
    Ok(())
}

impl SqliteBackend {
    pub(crate) async fn set_push_subscription_impl(
        &self,
        subscription: &PushSubscription,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("set push subscription: {e}"));
        let mut tx = self.begin_write().await?;
        if let Some(session) = subscription.session_id {
            let live = sqlx::query(
                "SELECT 1 FROM sessions WHERE id = ? AND profile_id = ? AND expires_at > ?",
            )
            .bind(session)
            .bind(subscription.profile_id)
            .bind(fmt_dt(&jiff::Timestamp::now()))
            .fetch_optional(&mut *tx)
            .await
            .map_err(storage)?;
            if live.is_none() {
                return Ok(false);
            }
        }
        sqlx::query(
            "INSERT INTO push_subscriptions (endpoint, profile_id, session_id, sealed, set_at) \
             VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT (endpoint) DO UPDATE SET \
                profile_id = excluded.profile_id, session_id = excluded.session_id, \
                sealed = excluded.sealed, set_at = excluded.set_at",
        )
        .bind(subscription.endpoint.as_bytes().as_slice())
        .bind(subscription.profile_id)
        .bind(subscription.session_id)
        .bind(&subscription.sealed)
        .bind(fmt_dt(&subscription.set_at))
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("push subscription", e))?;
        sqlx::query(
            "DELETE FROM push_subscriptions WHERE endpoint IN ( \
                SELECT endpoint FROM push_subscriptions WHERE profile_id = ? \
                ORDER BY set_at DESC, endpoint LIMIT -1 OFFSET ?)",
        )
        .bind(subscription.profile_id)
        .bind(MAX_PUSH_SUBSCRIPTIONS as i64)
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
        Self::commit_mutation(tx, &format!("profile:{}", subscription.profile_id), ctx).await?;
        Ok(true)
    }

    pub(crate) async fn list_push_subscriptions_impl(
        &self,
        profile: ProfileId,
    ) -> SidResult<Vec<PushSubscription>> {
        let rows = sqlx::query(
            "SELECT endpoint, session_id, sealed, set_at FROM push_subscriptions \
             WHERE profile_id = ? ORDER BY set_at DESC, endpoint",
        )
        .bind(profile)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("list push subscriptions: {e}")))?;
        rows.iter()
            .map(|row| {
                Ok(PushSubscription {
                    endpoint: crate::push_endpoint(&col::<Vec<u8>>(row, "endpoint")?)?,
                    profile_id: profile,
                    session_id: col(row, "session_id")?,
                    sealed: col(row, "sealed")?,
                    set_at: dt_col(row, "set_at")?,
                })
            })
            .collect()
    }

    pub(crate) async fn remove_push_subscription_impl(
        &self,
        profile: ProfileId,
        endpoint: PushEndpointDigest,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self.begin_write().await?;
        let removed =
            sqlx::query("DELETE FROM push_subscriptions WHERE endpoint = ? AND profile_id = ?")
                .bind(endpoint.as_bytes().as_slice())
                .bind(profile)
                .execute(&mut *tx)
                .await
                .map_err(|e| SidError::Storage(format!("remove push subscription: {e}")))?;
        if removed.rows_affected() == 0 {
            return Ok(false);
        }
        Self::commit_mutation(tx, &format!("profile:{profile}"), ctx).await?;
        Ok(true)
    }
}
