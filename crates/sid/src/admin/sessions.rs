// SPDX-License-Identifier: AGPL-3.0-only
//! The administrator's view of every session of the installation: the
//! listing and counts of the active sessions, and ending one session, every
//! session of an application, or every session at once. Each ended session
//! owes its client a back-channel logout and its access tokens stop in every
//! process.

use std::collections::{HashMap, HashSet};

use sid_authn::caller::Caller;
use sid_authn::operation::CommandError;
use sid_core::models::{
    AuditEntry, MutationContext, MutationPurpose, OperationContext, ProfileId, RevocationReason,
    Session, SessionFilter, SessionId,
};
use sid_proto::keyed::admin::session_service as keyed;
use sid_proto::sid::v1::admin::{
    AdminListSessionsRequest, AdminListSessionsResponse, AdminRevokeSessionRequest, AdminSession,
    ClientSessionCount, RevokeApplicationSessionsRequest, RevokeRealmSessionsRequest,
    RevokeSessionsResult, SessionAuthMethod, SessionStats,
};
use tracing::info;

use super::{Admin, AdminError, admin_command, invalid};
use crate::wire::{to_timestamp, wire_id};

/// The text an administrator types to end every session of the installation.
pub const REVOKE_ALL_CONFIRMATION: &str = "REVOKE ALL SESSIONS";

/// Sessions in a page when the request names no size.
const DEFAULT_PAGE_SIZE: usize = 50;
/// Sessions in a page at most.
const MAX_PAGE_SIZE: usize = 100;

/// How `session` was signed in: single sign-on when another identity
/// provider signed the user in (an upstream provider, or a trusted issuer's
/// evidence, whatever methods that evidence attests); otherwise read from
/// the methods SID verified (RFC 8176 `amr`): multi-factor (`mfa` as a
/// passkey records it with user verification, a one-time code, or more than
/// one factor), a passkey (hardware or software key), a password, and last
/// mailbox possession (`mca`). A recovery code records `mca` too and is no
/// independent factor, so it never outranks the method that signed in. The
/// listing's row and its filter both read this.
pub fn auth_method(session: &Session) -> SessionAuthMethod {
    if session.external_sign_in.is_some() {
        return SessionAuthMethod::Sso;
    }
    let amr = &session.amr;
    let has = |m: &str| amr.iter().any(|a| a == m);
    let factors = ["pwd", "hwk", "swk", "otp"]
        .iter()
        .filter(|m| has(m))
        .count();
    if has("mfa") || has("otp") || factors > 1 {
        SessionAuthMethod::Mfa
    } else if has("hwk") || has("swk") {
        SessionAuthMethod::Passkey
    } else if has("pwd") {
        SessionAuthMethod::Password
    } else if has("mca") {
        SessionAuthMethod::MagicLink
    } else {
        SessionAuthMethod::Unspecified
    }
}

/// The most sessions active at once within `[since, now]`, from when each
/// was active: a session active at `since` counts from it, and one ending
/// at the instant another starts is not active with it.
pub fn peak_active(
    intervals: &[(jiff::Timestamp, jiff::Timestamp)],
    since: jiff::Timestamp,
    now: jiff::Timestamp,
) -> u32 {
    let mut events: Vec<(jiff::Timestamp, i32)> = Vec::with_capacity(intervals.len() * 2);
    for &(start, end) in intervals {
        let start = start.max(since);
        if end <= since || start > now || end <= start {
            continue;
        }
        events.push((start, 1));
        if end <= now {
            events.push((end, -1));
        }
    }
    // At one instant an end comes before a start: -1 sorts before +1.
    events.sort_unstable();
    let (mut active, mut peak) = (0i64, 0i64);
    for (_, change) in events {
        active += i64::from(change);
        peak = peak.max(active);
    }
    u32::try_from(peak).unwrap_or(u32::MAX)
}

/// The start of the UTC day `now` falls in.
fn day_start(now: jiff::Timestamp) -> jiff::Timestamp {
    let day = now.as_second().div_euclid(86_400) * 86_400;
    jiff::Timestamp::from_second(day).expect("a day start within the range of `now`")
}

/// Who a session belongs to, as the listing shows and searches it.
#[derive(Default)]
struct Holder {
    display_name: String,
    username: String,
    email: String,
}

impl Holder {
    /// Whether `needle` (lowercase) is in the name, login or email.
    fn matches(&self, needle: &str) -> bool {
        [&self.display_name, &self.username, &self.email]
            .iter()
            .any(|v| v.to_lowercase().contains(needle))
    }
}

/// The position after which a page continues: the last listed session's
/// start and id, in the listing's order.
fn cursor(session: &Session) -> String {
    format!("{}|{}", session.created_at, session.id)
}

fn parse_cursor(token: &str) -> Result<(jiff::Timestamp, SessionId), AdminError> {
    let bad = || invalid("page_token", "not a token this listing issued");
    let (at, id) = token.split_once('|').ok_or_else(bad)?;
    let at = at.parse::<jiff::Timestamp>().map_err(|_| bad())?;
    let id = id.parse::<SessionId>().map_err(|_| bad())?;
    Ok((at, id))
}

impl Admin {
    /// The active sessions an administrator asks for, newest first, one page
    /// at a time, with the size of the whole matching set.
    pub async fn list_all_sessions(
        &self,
        caller: &Caller,
        req: AdminListSessionsRequest,
    ) -> Result<AdminListSessionsResponse, AdminError> {
        caller.require_admin()?;
        let filter = SessionFilter {
            client_id: Some(req.client_id.clone()).filter(|c| !c.is_empty()),
            profiles: match req.profile_id.as_ref() {
                Some(id) => {
                    let id: ProfileId = wire_id(Some(id), "profile_id")?;
                    Some(vec![id])
                }
                None => None,
            },
            ip: match req.ip_address.as_str() {
                "" => None,
                ip => Some(
                    ip.parse()
                        .map_err(|_| invalid("ip_address", "not an IP address"))?,
                ),
            },
            started_after: req
                .started_after
                .as_ref()
                .map(|t| timestamp("started_after", t))
                .transpose()?,
            started_before: req
                .started_before
                .as_ref()
                .map(|t| timestamp("started_before", t))
                .transpose()?,
        };
        let method = SessionAuthMethod::try_from(req.auth_method)
            .map_err(|_| invalid("auth_method", "not a sign-in method"))?;
        let mut sessions = self
            .storage
            .list_active_sessions(&filter, jiff::Timestamp::now())
            .await?;
        if method != SessionAuthMethod::Unspecified {
            sessions.retain(|s| auth_method(s) == method);
        }
        let mut holders = HashMap::new();
        let search = req.search.trim().to_lowercase();
        if !search.is_empty() {
            self.read_holders(&sessions, &mut holders).await?;
            sessions.retain(|s| {
                holders
                    .get(&s.profile_id)
                    .is_some_and(|h| h.matches(&search))
            });
        }
        let total = sessions.len();
        let start = match req.page_token.as_str() {
            "" => 0,
            token => {
                let after = parse_cursor(token)?;
                sessions
                    .iter()
                    .position(|s| (s.created_at, s.id) < after)
                    .unwrap_or(sessions.len())
            }
        };
        let size = match usize::try_from(req.page_size).unwrap_or(MAX_PAGE_SIZE) {
            0 => DEFAULT_PAGE_SIZE,
            n => n.min(MAX_PAGE_SIZE),
        };
        let page: Vec<Session> = sessions.into_iter().skip(start).take(size).collect();
        let next_page_token = if start + page.len() < total {
            page.last().map(cursor).unwrap_or_default()
        } else {
            String::new()
        };
        self.read_holders(&page, &mut holders).await?;
        let mut clients = HashMap::new();
        let mut rows = Vec::with_capacity(page.len());
        for session in &page {
            let client_name = match &session.client_id {
                Some(client) => self.client_name(client, &mut clients).await?,
                None => String::new(),
            };
            let holder = holders.get(&session.profile_id);
            rows.push(AdminSession {
                session_id: Some(session.id.into()),
                profile_id: Some(session.profile_id.into()),
                display_name: holder.map(|h| h.display_name.clone()).unwrap_or_default(),
                email: holder.map(|h| h.email.clone()).unwrap_or_default(),
                client_id: session.client_id.clone().unwrap_or_default(),
                client_name,
                ip_address: session
                    .ip_address
                    .map(|ip| ip.to_string())
                    .unwrap_or_default(),
                user_agent: session.user_agent.clone().unwrap_or_default(),
                auth_method: auth_method(session).into(),
                started_at: Some(to_timestamp(session.created_at)),
                last_activity: session.last_activity_at.map(to_timestamp),
            });
        }
        Ok(AdminListSessionsResponse {
            sessions: rows,
            next_page_token,
            // A count of active sessions is far below u32::MAX.
            total_count: u32::try_from(total).unwrap_or(u32::MAX),
        })
    }

    /// The counts of the active sessions: in all, of distinct users, and per
    /// application.
    pub async fn session_stats(&self, caller: &Caller) -> Result<SessionStats, AdminError> {
        caller.require_admin()?;
        let now = jiff::Timestamp::now();
        let sessions = self
            .storage
            .list_active_sessions(&SessionFilter::default(), now)
            .await?;
        let since = day_start(now);
        let peak_today = peak_active(
            &self.storage.session_activity(since, now).await?,
            since,
            now,
        );
        let users: HashSet<ProfileId> = sessions.iter().map(|s| s.profile_id).collect();
        let mut by_client: HashMap<&str, (u32, HashSet<ProfileId>)> = HashMap::new();
        for session in &sessions {
            if let Some(client) = session.client_id.as_deref() {
                let entry = by_client.entry(client).or_default();
                entry.0 += 1;
                entry.1.insert(session.profile_id);
            }
        }
        let mut clients = HashMap::new();
        let mut counts = Vec::with_capacity(by_client.len());
        for (client, (active, users)) in by_client {
            counts.push(ClientSessionCount {
                client_id: client.to_owned(),
                client_name: self.client_name(client, &mut clients).await?,
                active_sessions: active,
                unique_users: u32::try_from(users.len()).unwrap_or(u32::MAX),
            });
        }
        counts.sort_by(|a, b| {
            b.active_sessions
                .cmp(&a.active_sessions)
                .then_with(|| a.client_id.cmp(&b.client_id))
        });
        Ok(SessionStats {
            total_active: u32::try_from(sessions.len()).unwrap_or(u32::MAX),
            active_users: u32::try_from(users.len()).unwrap_or(u32::MAX),
            peak_today,
            by_client: counts,
        })
    }

    /// End one session of any user. A repeat finds none and answers as the
    /// first: an ended session is never resumed.
    pub async fn revoke_user_session(
        &self,
        caller: &Caller,
        req: AdminRevokeSessionRequest,
    ) -> Result<(), AdminError> {
        caller.require_admin()?;
        let session_id: SessionId = wire_id(req.session_id.as_ref(), "session_id")?;
        self.cascade
            .revoke_session(
                session_id,
                RevocationReason::Admin,
                &caller.profile_id.to_string(),
                "session.admin_revoke",
                MutationPurpose::Change,
            )
            .await?;
        info!("Admin: revoked session {}", session_id);
        Ok(())
    }

    /// End every session issued to an application's client. A retry answers
    /// with the count the first ended and never ends sessions signed in
    /// after it.
    pub async fn revoke_application_sessions(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: RevokeApplicationSessionsRequest,
    ) -> Result<RevokeSessionsResult, AdminError> {
        caller.require_admin()?;
        if req.client_id.is_empty() {
            return Err(invalid("client_id", "names no client"));
        }
        let actor = caller.profile_id.to_string();
        let command = admin_command::<keyed::RevokeApplicationSessions>(caller, operation, &req);
        let ended: usize = command
            .execute_recorded(&*self.storage, || async {
                let ctx = MutationContext::from(AuditEntry::admin(
                    actor.clone(),
                    "session.revoke_application",
                    req.client_id.clone(),
                ))
                .with_operation(command.effect_completion());
                Ok(self
                    .cascade
                    .revoke_client_sessions(&req.client_id, RevocationReason::Admin, &actor, ctx)
                    .await?)
            })
            .await
            .map_err(CommandError::<AdminError>::refusal)?;
        Ok(RevokeSessionsResult {
            revoked_count: u32::try_from(ended).unwrap_or(u32::MAX),
        })
    }

    /// End every session of the installation: an emergency step, taken only
    /// with the exact confirmation text. A retry answers with the count the
    /// first ended and never ends sessions signed in after it.
    pub async fn revoke_realm_sessions(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: RevokeRealmSessionsRequest,
    ) -> Result<RevokeSessionsResult, AdminError> {
        caller.require_admin()?;
        if req.confirmation != REVOKE_ALL_CONFIRMATION {
            return Err(invalid(
                "confirmation",
                "must be exactly \"REVOKE ALL SESSIONS\"",
            ));
        }
        let actor = caller.profile_id.to_string();
        let command = admin_command::<keyed::RevokeRealmSessions>(caller, operation, &req);
        let ended: usize = command
            .execute_recorded(&*self.storage, || async {
                let ctx = MutationContext::from(AuditEntry::admin(
                    actor.clone(),
                    "session.revoke_all_installation",
                    "installation",
                ))
                .with_operation(command.effect_completion());
                Ok(self
                    .cascade
                    .revoke_all_sessions(RevocationReason::Emergency, &actor, ctx)
                    .await?)
            })
            .await
            .map_err(CommandError::<AdminError>::refusal)?;
        Ok(RevokeSessionsResult {
            revoked_count: u32::try_from(ended).unwrap_or(u32::MAX),
        })
    }

    /// Read the holder of each of `sessions` not read yet into `holders`:
    /// one profile and its emails per distinct user.
    async fn read_holders(
        &self,
        sessions: &[Session],
        holders: &mut HashMap<ProfileId, Holder>,
    ) -> Result<(), AdminError> {
        for session in sessions {
            if holders.contains_key(&session.profile_id) {
                continue;
            }
            let mut holder = Holder::default();
            if let Some(profile) = self.storage.get_profile(session.profile_id).await? {
                holder.display_name = profile
                    .formatted_name()
                    .or_else(|| profile.username.clone())
                    .unwrap_or_default();
                holder.username = profile.username.unwrap_or_default();
            }
            holder.email = self
                .storage
                .list_profile_emails(session.profile_id)
                .await?
                .into_iter()
                .find(|e| e.is_primary)
                .map(|e| e.email)
                .unwrap_or_default();
            holders.insert(session.profile_id, holder);
        }
        Ok(())
    }

    /// The name of client `client_id` as registered, read once per listing;
    /// empty for a client no longer registered.
    async fn client_name(
        &self,
        client_id: &str,
        names: &mut HashMap<String, String>,
    ) -> Result<String, AdminError> {
        if let Some(name) = names.get(client_id) {
            return Ok(name.clone());
        }
        let name = self
            .storage
            .get_oauth2_client(client_id)
            .await?
            .map(|c| c.client_name)
            .unwrap_or_default();
        names.insert(client_id.to_owned(), name.clone());
        Ok(name)
    }
}

#[cfg(test)]
mod tests;

/// The wire timestamp of `field` as an instant; one out of range is refused.
fn timestamp(
    field: &'static str,
    ts: &prost_types::Timestamp,
) -> Result<jiff::Timestamp, AdminError> {
    jiff::Timestamp::new(ts.seconds, ts.nanos)
        .map_err(|_| invalid(field, "not a representable time"))
}
