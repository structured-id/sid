// SPDX-License-Identifier: AGPL-3.0-only
//! The browsers profiles' notifications reach, in CoordiNode.

use coordinode_core::graph::types::Value;
use jiff::Timestamp;
use sid_core::Result as SidResult;
use sid_core::models::{
    MAX_PUSH_SUBSCRIPTIONS, MutationContext, ProfileId, PushEndpointDigest, PushSubscription,
    Session, SessionEnd,
};

use super::profile::{claim_profile, profile_value};
use super::session::session_value;
use super::{
    CoordinodeBackend, Decision, Params, Statements, claim_first, finalize, get_bytes, get_opt_id,
    get_time, time,
};

fn digest(endpoint: PushEndpointDigest) -> Value {
    Value::Binary(endpoint.as_bytes().to_vec())
}

/// Drop in `tx` the subscriptions `ended` set, when `end` ends them.
pub(super) fn drop_of_ended(
    tx: &Statements<'_>,
    end: &SessionEnd,
    ended: &[Session],
) -> SidResult<()> {
    if !end.reason.ends_notifications() {
        return Ok(());
    }
    for session in ended {
        tx.run(
            "MATCH (s:SidPushSubscription) WHERE s.session_id = $id DETACH DELETE s",
            Params::default().with("id", session_value(session.id)),
        )?;
    }
    Ok(())
}

/// Drop in `tx` every subscription of `profile`, all of whose sessions
/// `end` ends: also those set by sessions that ran out earlier.
pub(super) fn drop_of_profile(
    tx: &Statements<'_>,
    end: &SessionEnd,
    profile: ProfileId,
) -> SidResult<()> {
    if !end.reason.ends_notifications() {
        return Ok(());
    }
    tx.run(
        "MATCH (s:SidPushSubscription) WHERE s.profile_id = $id DETACH DELETE s",
        Params::default().with("id", profile_value(profile)),
    )?;
    Ok(())
}

/// The subscriptions of `profile` in `tx`, the one set last first.
fn of_profile(tx: &Statements<'_>, profile: ProfileId) -> SidResult<Vec<PushSubscription>> {
    let rows = tx.run(
        "MATCH (s:SidPushSubscription) WHERE s.profile_id = $id
         RETURN s.endpoint AS endpoint, s.session_id AS session_id, s.sealed AS sealed,
            s.set_at AS set_at",
        Params::default().with("id", profile_value(profile)),
    )?;
    let mut held = rows
        .iter()
        .map(|row| {
            Ok(PushSubscription {
                endpoint: crate::push_endpoint(&get_bytes(row, "endpoint")?)?,
                profile_id: profile,
                session_id: get_opt_id(row, "session_id")?,
                sealed: get_bytes(row, "sealed")?,
                set_at: get_time(row, "set_at")?,
            })
        })
        .collect::<SidResult<Vec<_>>>()?;
    held.sort_by_key(|s| (std::cmp::Reverse(s.set_at), s.endpoint));
    Ok(held)
}

fn delete(tx: &Statements<'_>, endpoint: PushEndpointDigest) -> SidResult<()> {
    tx.run(
        "MATCH (s:SidPushSubscription) WHERE s.endpoint = $endpoint DETACH DELETE s",
        Params::default().with("endpoint", digest(endpoint)),
    )?;
    Ok(())
}

impl CoordinodeBackend {
    pub(super) async fn set_push_subscription(
        &self,
        subscription: &PushSubscription,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let s = subscription.clone();
        self.transaction(move |tx| {
            claim_profile(tx, s.profile_id)?;
            if let Some(session) = s.session_id {
                // Held for the commit: a sign-out running meanwhile either
                // ends the session first or finds this subscription to drop.
                let live = tx.run(
                    "MATCH (s:SidSession) WHERE s.id = $id AND s.profile_id = $profile
                        AND s.expires_at > $now RETURN id(s) AS node",
                    Params::default()
                        .with("id", session_value(session))
                        .with("profile", profile_value(s.profile_id))
                        .with("now", time(Timestamp::now())),
                )?;
                if !claim_first(tx, &live)? {
                    return Ok(Decision::Abandon(false));
                }
            }
            delete(tx, s.endpoint)?;
            tx.run(
                "CREATE (s:SidPushSubscription {endpoint: $endpoint, profile_id: $profile,
                    session_id: $session, sealed: $sealed, set_at: $at})",
                Params::default()
                    .with("endpoint", digest(s.endpoint))
                    .with("profile", profile_value(s.profile_id))
                    .with("session", s.session_id.map_or(Value::Null, session_value))
                    .with("sealed", Value::Binary(s.sealed.clone()))
                    .with("at", time(s.set_at)),
            )?;
            for over in of_profile(tx, s.profile_id)?
                .iter()
                .skip(MAX_PUSH_SUBSCRIPTIONS)
            {
                delete(tx, over.endpoint)?;
            }
            finalize(tx, &format!("profile:{}", s.profile_id), ctx.clone())?;
            Ok(Decision::Commit(true))
        })
        .await
    }

    pub(super) async fn list_push_subscriptions(
        &self,
        profile: ProfileId,
    ) -> SidResult<Vec<PushSubscription>> {
        self.read(move |tx| of_profile(tx, profile)).await
    }

    pub(super) async fn remove_push_subscription(
        &self,
        profile: ProfileId,
        endpoint: PushEndpointDigest,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.transaction(move |tx| {
            if !of_profile(tx, profile)?
                .iter()
                .any(|s| s.endpoint == endpoint)
            {
                return Ok(Decision::Abandon(false));
            }
            delete(tx, endpoint)?;
            finalize(tx, &format!("profile:{profile}"), ctx.clone())?;
            Ok(Decision::Commit(true))
        })
        .await
    }
}
