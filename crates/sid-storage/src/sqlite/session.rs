// SPDX-License-Identifier: AGPL-3.0-only
//! Session operations for SQLite backend.

use super::{SqliteBackend, col, dt_col, dt_col_opt, fmt_dt, fmt_dt_opt, insert_error};
use sid_core::{
    Error as SidError, Result as SidResult,
    models::{
        ApplicationSessionReport, AuthLevel, BrowserCsrfToken, BrowserSecretHash, DeviceId,
        IssuedSessionState, IssuedSubject, MutationContext, ProfileId, REPORT_KEPT_AFTER_EXPIRY,
        ReportOutcome, ReportWrite, ReportedApplicationSession, ReportedState, RevocationReason,
        Session, SessionAuthentication, SessionEnd, SessionId, StoredReport, session::Elevation,
    },
};

/// A stored assurance level; an unknown one is an error, never `Basic`.
pub(super) fn auth_level(column: &str, value: &str) -> SidResult<AuthLevel> {
    AuthLevel::from_acr_value(value)
        .ok_or_else(|| SidError::Storage(format!("column {column}: unknown level {value}")))
}

/// The step-up stored in `elevation_level` / `elevation_until`: both or
/// neither.
pub(super) fn elevation_col(row: &sqlx::sqlite::SqliteRow) -> SidResult<Option<Elevation>> {
    let elevation_level: Option<String> = col(row, "elevation_level")?;
    match (elevation_level, dt_col_opt(row, "elevation_until")?) {
        (Some(level), Some(until)) => Ok(Some(Elevation {
            level: auth_level("elevation_level", &level)?,
            until,
        })),
        (None, None) => Ok(None),
        _ => Err(SidError::Storage(
            "elevation level and time must be stored together".into(),
        )),
    }
}

pub(super) fn row_to_session(row: &sqlx::sqlite::SqliteRow) -> SidResult<Session> {
    let assurance_level: String = col(row, "assurance_level")?;
    let elevation = elevation_col(row)?;
    let browser_secret_hash: Option<Vec<u8>> = col(row, "browser_secret_hash")?;
    let browser_csrf: Option<Vec<u8>> = col(row, "browser_csrf")?;
    let scopes: String = col(row, "scopes")?;
    let amr: String = col(row, "amr")?;

    Ok(Session {
        id: col(row, "id")?,
        profile_id: col(row, "profile_id")?,
        client_id: col(row, "client_id")?,
        user_agent_fingerprint: col(row, "user_agent_fingerprint")?,
        device: col(row, "device_id")?,
        ip_address: super::ip_col(row, "ip_address")?,
        user_agent: col(row, "user_agent")?,
        scopes: Session::parse_scopes(&scopes),
        assurance_level: auth_level("assurance_level", &assurance_level)?,
        elevation,
        authenticated_at: dt_col(row, "authenticated_at")?,
        amr: amr.split_whitespace().map(String::from).collect(),
        is_provisional: col(row, "is_provisional")?,
        passkey_prompt: col(row, "passkey_prompt")?,
        policy_grace: col(row, "policy_grace")?,
        grace_deadline: dt_col_opt(row, "grace_deadline")?,
        created_at: dt_col(row, "created_at")?,
        expires_at: dt_col(row, "expires_at")?,
        last_activity_at: dt_col_opt(row, "last_activity_at")?,
        browser_secret_hash: browser_secret_hash
            .as_deref()
            .map(BrowserSecretHash::try_from)
            .transpose()?,
        browser_csrf: browser_csrf
            .as_deref()
            .map(BrowserCsrfToken::try_from)
            .transpose()?,
        authenticated_by: col(row, "authenticated_by")?,
        issued: issued_col(row)?,
        external_sign_in: external_sign_in_col(row)?,
        own_use: own_use_col(row)?,
        invitation: col(row, "invitation")?,
    })
}

/// The stored own-use record of a row; one this version cannot read is an
/// error, never absent.
pub(super) fn own_use_col(
    row: &sqlx::sqlite::SqliteRow,
) -> SidResult<Option<sid_core::models::own_use::OwnUse>> {
    col::<Option<i64>>(row, "own_use")?
        .map(sid_core::models::own_use::OwnUse::from_stored)
        .transpose()
        .map_err(|e| SidError::Storage(format!("column own_use: {e}")))
}

/// The stored external sign-in of a row; an unknown one is an error, never
/// absent.
pub(super) fn external_sign_in_col(
    row: &sqlx::sqlite::SqliteRow,
) -> SidResult<Option<sid_core::models::ExternalSignIn>> {
    let value: Option<String> = col(row, "external_sign_in")?;
    value
        .map(|v| {
            v.parse()
                .map_err(|e: String| SidError::Storage(format!("column external_sign_in: {e}")))
        })
        .transpose()
}

/// The issuer and subject a session's tokens carried: stored together or not
/// at all.
fn issued_col(row: &sqlx::sqlite::SqliteRow) -> SidResult<Option<IssuedSubject>> {
    match (col(row, "issuer_id")?, col(row, "issued_sub")?) {
        (Some(issuer_id), Some(sub)) => Ok(Some(IssuedSubject { issuer_id, sub })),
        (None, None) => Ok(None),
        _ => Err(SidError::Storage(
            "a session's issuer and issued subject must be stored together".into(),
        )),
    }
}

/// Insert `session` through `executor`; an existing session with its id is a
/// `Conflict`, never replaced.
pub(super) async fn insert_session<'e, E>(executor: E, session: &Session) -> SidResult<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    sqlx::query(
        "INSERT INTO sessions (id, profile_id, client_id, user_agent_fingerprint, ip_address,
            user_agent, scopes, assurance_level, elevation_level, elevation_until, is_provisional,
            passkey_prompt, authenticated_at, amr, policy_grace, grace_deadline, created_at,
            expires_at, last_activity_at, browser_secret_hash, browser_csrf, authenticated_by,
            issuer_id, issued_sub, external_sign_in, device_id, own_use, invitation)
         VALUES (?, ?, ?,?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(session.id)
    .bind(session.profile_id)
    .bind(&session.client_id)
    .bind(session.user_agent_fingerprint)
    .bind(session.ip_address.map(super::ip_to_bytes))
    .bind(&session.user_agent)
    .bind(session.scopes_string())
    .bind(session.assurance_level.as_str())
    .bind(session.elevation.map(|e| e.level.as_str()))
    .bind(fmt_dt_opt(session.elevation.map(|e| e.until)))
    .bind(session.is_provisional)
    .bind(session.passkey_prompt)
    .bind(fmt_dt(&session.authenticated_at))
    .bind(session.amr.join(" "))
    .bind(session.policy_grace)
    .bind(fmt_dt_opt(session.grace_deadline))
    .bind(fmt_dt(&session.created_at))
    .bind(fmt_dt(&session.expires_at))
    .bind(fmt_dt_opt(session.last_activity_at))
    .bind(session.browser_secret_hash.map(|h| h.as_bytes().to_vec()))
    .bind(session.browser_csrf.map(|t| t.as_bytes().to_vec()))
    .bind(session.authenticated_by)
    .bind(session.issued.map(|i| i.issuer_id))
    .bind(session.issued.map(|i| i.sub))
    .bind(session.external_sign_in.map(|e| e.as_str()))
    // A removed device fails its foreign key: the session is refused.
    .bind(session.device)
    .bind(session.own_use.map(|own| own.stored()))
    .bind(session.invitation)
    .execute(executor)
    .await
    .map_err(|e| insert_error("session", e))?;
    Ok(())
}

/// Drop the push subscriptions `ended` set, when `end` ends them, and add to
/// `work` what each of `ended` owes. A relying party's logout is
/// tried as often as its client is set to when the session ends: the
/// distinct clients of the sessions owing a logout are read once on `conn`,
/// the transaction ending them, and nothing is read when none owes one. A
/// failed read fails the end; it is never taken for the default.
pub(super) async fn owe_ends(
    conn: &mut sqlx::SqliteConnection,
    end: &SessionEnd,
    ended: &[Session],
    work: &mut Vec<sid_core::models::NewWork>,
) -> SidResult<()> {
    super::push_subscription::drop_of_ended(conn, end, ended).await?;
    let mut clients: Vec<&str> = ended
        .iter()
        .filter(|session| session.issued.is_some())
        .filter_map(|session| session.client_id.as_deref())
        .collect();
    clients.sort_unstable();
    clients.dedup();
    let mut retries = sid_core::models::LogoutRetriesByClient::new();
    if !clients.is_empty() {
        let named = serde_json::to_string(&clients)
            .map_err(|e| SidError::Internal(format!("client ids: {e}")))?;
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT client_id, backchannel_logout_retries FROM oauth2_clients \
             WHERE client_id IN (SELECT value FROM json_each(?))",
        )
        .bind(named)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| SidError::Storage(format!("logout retries of ended sessions: {e}")))?;
        for (client_id, stored) in rows {
            retries.insert(client_id, super::project::logout_retries(stored)?);
        }
    }
    for session in ended {
        work.extend(end.owed_by(session, &retries));
    }
    Ok(())
}

/// Delete session `id` and the sessions it authenticated in `tx`; returns
/// every session ended.
async fn end_with_dependents(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    id: SessionId,
) -> SidResult<Vec<Session>> {
    sqlx::query("DELETE FROM sessions WHERE id = ?1 OR authenticated_by = ?1 RETURNING *")
        .bind(id)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| SidError::Storage(format!("end session: {e}")))?
        .iter()
        .map(row_to_session)
        .collect()
}

impl SqliteBackend {
    pub(crate) async fn create_session_impl(
        &self,
        session: &Session,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self.begin_write().await?;
        insert_session(&mut *tx, session).await?;
        Self::commit_mutation(tx, &format!("session:{}", session.id), ctx).await
    }

    /// Write `new` over the authentication of session `id` while the stored
    /// one equals `expected` and the session has not expired, replacing its
    /// browser credential with `browser` while it still stores the replaced
    /// hash.
    pub(crate) async fn record_session_authentication_impl(
        &self,
        id: SessionId,
        expected: &SessionAuthentication,
        new: &SessionAuthentication,
        browser: Option<&sid_core::models::BrowserRotation>,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self.begin_write().await?;
        let replaced = browser.map(|b| b.replaced.as_bytes().to_vec());
        // Without a rotation the credential columns keep their value and the
        // replaced-hash guard is off.
        let applied = sqlx::query(
            "UPDATE sessions SET assurance_level = ?, elevation_level = ?, elevation_until = ?,
                authenticated_at = ?, amr = ?,
                browser_secret_hash = COALESCE(?, browser_secret_hash),
                browser_csrf = COALESCE(?, browser_csrf)
             WHERE id = ? AND expires_at > ?
               AND assurance_level = ? AND elevation_level IS ? AND elevation_until IS ?
               AND authenticated_at = ? AND amr = ?
               AND (? IS NULL OR browser_secret_hash = ?)",
        )
        .bind(new.assurance_level.as_str())
        .bind(new.elevation.map(|e| e.level.as_str()))
        .bind(fmt_dt_opt(new.elevation.map(|e| e.until)))
        .bind(fmt_dt(&new.authenticated_at))
        .bind(new.amr.join(" "))
        .bind(browser.map(|b| b.secret_hash.as_bytes().to_vec()))
        .bind(browser.map(|b| b.csrf.as_bytes().to_vec()))
        .bind(id)
        .bind(fmt_dt(&jiff::Timestamp::now()))
        .bind(expected.assurance_level.as_str())
        .bind(expected.elevation.map(|e| e.level.as_str()))
        .bind(fmt_dt_opt(expected.elevation.map(|e| e.until)))
        .bind(fmt_dt(&expected.authenticated_at))
        .bind(expected.amr.join(" "))
        .bind(replaced.clone())
        .bind(replaced)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("record session authentication: {e}")))?
        .rows_affected()
            == 1;
        if !applied {
            return Ok(false);
        }
        Self::commit_mutation(tx, &format!("session:{id}"), ctx).await?;
        Ok(true)
    }

    /// Insert `session`, first evicting the profile's oldest active sessions
    /// so that at most `max_sessions` remain (0 is unlimited). The write lock
    /// taken by `BEGIN IMMEDIATE` makes the count and the insert one step for
    /// concurrent sign-ins; each evicted session owes its client a logout,
    /// committed with the eviction. With `pending`, the sign-in's pending
    /// second-factor context it completes ends in the same step, owing what
    /// its end names, and must still exist; the credential that completion
    /// registers, if any, is stored in the same step. A pending context is
    /// neither counted nor evicted.
    pub(crate) async fn create_session_atomic_impl(
        &self,
        session: &Session,
        max_sessions: u32,
        proved_by: Option<sid_core::models::SignInProof<'_>>,
        pending: Option<(
            SessionId,
            &SessionEnd,
            Option<&sid_core::models::Credential>,
        )>,
        mut ctx: MutationContext,
    ) -> SidResult<Vec<SessionId>> {
        let storage = |e: sqlx::Error| SidError::Storage(e.to_string());
        if let Some((_, _, Some(credential))) = pending
            && credential.profile_id != session.profile_id
        {
            return Err(SidError::Internal(
                "a completion binds a credential of another account".into(),
            ));
        }
        // The write transaction excludes every other writer, a reset
        // included, until it commits: the credential read here stays current.
        let mut tx = self.begin_write().await?;
        // Under the same lock a status change is either committed and read
        // here, or waits: a profile that can no longer authenticate gets no
        // session.
        let status: Option<String> = sqlx::query_scalar("SELECT status FROM profiles WHERE id = ?")
            .bind(session.profile_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(storage)?;
        if status.as_deref() != Some(sid_core::models::ProfileStatus::Active.as_str()) {
            return Err(SidError::Fenced(
                "the profile can no longer authenticate".into(),
            ));
        }
        let assignment = proved_by.and_then(sid_core::models::SignInProof::assignment);
        match (proved_by, assignment) {
            (Some(sid_core::models::SignInProof::Credential(fence)), _) => {
                let current: Option<i64> = sqlx::query_scalar(
                    "SELECT 1 FROM credentials
                     WHERE id = ? AND profile_id = ? AND status = 'active' AND data = ?",
                )
                .bind(fence.id.0)
                .bind(session.profile_id)
                .bind(fence.data.expose())
                .fetch_optional(&mut *tx)
                .await
                .map_err(storage)?;
                if current.is_none() {
                    return Err(SidError::Fenced(
                        "the credential the sign-in proved changed before its session".into(),
                    ));
                }
            }
            (Some(sid_core::models::SignInProof::UpstreamLink(link)), _) => {
                let current: Option<i64> = sqlx::query_scalar(
                    "SELECT 1 FROM upstream_identities
                     WHERE id = ? AND profile_id = ? AND provider_id = ?
                       AND upstream_subject = ?",
                )
                .bind(link.link.0)
                .bind(session.profile_id)
                .bind(link.provider)
                .bind(&link.subject)
                .fetch_optional(&mut *tx)
                .await
                .map_err(storage)?;
                if link.profile != session.profile_id || current.is_none() {
                    return Err(SidError::Fenced(
                        "the upstream link the sign-in resolved was removed before its session"
                            .into(),
                    ));
                }
            }
            (_, Some((fence, kept))) => {
                if fence.profile != session.profile_id
                    || !super::assignment_stands_in_tx(&mut tx, &fence).await?
                {
                    return Err(SidError::Fenced(
                        "the assignment the sign-in resolved changed before its session".into(),
                    ));
                }
                // The write transaction excludes a write of the kept
                // snapshot until this commit.
                if let Some(kept) = kept
                    && super::admitted_disclosure::kept(&mut *tx, session.profile_id)
                        .await?
                        .as_ref()
                        != Some(kept)
                {
                    return Err(SidError::Fenced(
                        "the held answer the sign-in referred to changed before its session".into(),
                    ));
                }
            }
            _ => {}
        }
        if let Some((pending, end, binds)) = pending {
            let ended = end_with_dependents(&mut tx, pending).await?;
            // The claim holds only for the owner's context still within its
            // time: one that expired after its last read completes nothing.
            if !ended
                .iter()
                .any(|s| s.id == pending && s.profile_id == session.profile_id && !s.is_expired())
            {
                return Err(SidError::Fenced("the pending sign-in has ended".into()));
            }
            owe_ends(&mut tx, end, &ended, &mut ctx.work).await?;
            // The credential the completion registers, only with its session.
            if let Some(credential) = binds {
                super::profile::insert_credential(&mut *tx, credential).await?;
            }
        }
        let mut evicted = Vec::new();
        // A pending second-factor context takes no place, so it evicts nothing.
        if max_sessions > 0 && !session.awaits_second_factor() {
            let now = fmt_dt(&jiff::Timestamp::now());
            let active: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM sessions WHERE profile_id = ? AND expires_at > ?
                 AND NOT (is_provisional AND scopes = ?)",
            )
            .bind(session.profile_id)
            .bind(&now)
            .bind(sid_core::models::session::SECOND_FACTOR_SCOPE)
            .fetch_one(&mut *tx)
            .await
            .map_err(storage)?;
            // One slot is taken by the new session.
            let excess = active - i64::from(max_sessions) + 1;
            if excess > 0 {
                let oldest: Vec<SessionId> = sqlx::query_scalar(
                    "SELECT id FROM sessions WHERE profile_id = ? AND expires_at > ?
                     AND NOT (is_provisional AND scopes = ?)
                     ORDER BY created_at ASC LIMIT ?",
                )
                .bind(session.profile_id)
                .bind(&now)
                .bind(sid_core::models::session::SECOND_FACTOR_SCOPE)
                .bind(excess)
                .fetch_all(&mut *tx)
                .await
                .map_err(storage)?;
                // An evicted session ends like any other and owes the same,
                // and so do the sessions it authenticated. Refresh tokens go
                // with them (foreign key cascade).
                let end = SessionEnd::new(RevocationReason::SessionLimit, "system");
                let mut ended = Vec::new();
                for id in oldest {
                    ended.extend(end_with_dependents(&mut tx, id).await?);
                }
                owe_ends(&mut tx, &end, &ended, &mut ctx.work).await?;
                evicted.extend(ended.iter().map(|ended| ended.id));
            }
        }
        // A native session whose application key is the live enrolled key
        // of exactly one of the owner's devices is that device's; the write
        // transaction orders this with an enrollment of the key.
        let bound;
        let session = match (&ctx.generation, session.device) {
            (Some(generation), None) => {
                let devices: Vec<DeviceId> = sqlx::query_scalar(
                    "SELECT a.device_id FROM device_attestations a
                     JOIN devices d ON d.id = a.device_id
                     WHERE a.profile_id = ? AND a.key_thumbprint = ? AND a.status != 'revoked'
                     LIMIT 2",
                )
                .bind(session.profile_id)
                .bind(&generation.key_jkt)
                .fetch_all(&mut *tx)
                .await
                .map_err(storage)?;
                match devices.as_slice() {
                    [device] => {
                        bound = Session {
                            device: Some(*device),
                            ..session.clone()
                        };
                        &bound
                    }
                    _ => session,
                }
            }
            _ => session,
        };
        insert_session(&mut *tx, session).await?;
        Self::commit_mutation(tx, &format!("profile:{}", session.profile_id), ctx).await?;
        Ok(evicted)
    }

    pub(crate) async fn get_session_impl(&self, id: SessionId) -> SidResult<Option<Session>> {
        let row = sqlx::query("SELECT * FROM sessions WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        row.as_ref().map(row_to_session).transpose()
    }

    pub(crate) async fn get_session_by_browser_secret_impl(
        &self,
        hash: &BrowserSecretHash,
    ) -> SidResult<Option<Session>> {
        let row = sqlx::query("SELECT * FROM sessions WHERE browser_secret_hash = ?")
            .bind(hash.as_bytes().as_slice())
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| SidError::Storage(format!("session by browser secret: {e}")))?;
        row.as_ref().map(row_to_session).transpose()
    }

    /// Stored times share one fixed-width UTC format, so they order as text.
    pub(crate) async fn touch_session_impl(
        &self,
        id: SessionId,
        at: jiff::Timestamp,
    ) -> SidResult<()> {
        sqlx::query(
            "UPDATE sessions SET last_activity_at = ?
             WHERE id = ? AND (last_activity_at IS NULL OR last_activity_at < ?)",
        )
        .bind(fmt_dt(&at))
        .bind(id)
        .bind(fmt_dt(&at))
        .execute(&self.writer)
        .await
        .map_err(|e| SidError::Storage(format!("touch session: {e}")))?;
        Ok(())
    }

    /// Delete the session and the sessions it authenticated, and commit the
    /// work each owes under `end`, with the caller's work, in the same
    /// transaction.
    pub(crate) async fn delete_session_impl(
        &self,
        id: SessionId,
        end: &SessionEnd,
        mut ctx: MutationContext,
    ) -> SidResult<Vec<SessionId>> {
        let mut tx = self.begin_write().await?;
        let ended = end_with_dependents(&mut tx, id).await?;
        owe_ends(&mut tx, end, &ended, &mut ctx.work).await?;
        Self::commit_mutation(tx, &format!("session:{id}"), ctx).await?;
        Ok(ended.into_iter().map(|session| session.id).collect())
    }

    /// Delete the profile's sessions and commit the work they owe under
    /// `end` in the same transaction.
    pub(crate) async fn delete_sessions_by_profile_impl(
        &self,
        profile_id: ProfileId,
        end: &SessionEnd,
        mut ctx: MutationContext,
    ) -> SidResult<Vec<Session>> {
        let mut tx = self.begin_write().await?;
        let sessions = super::directory::end_sessions(&mut tx, profile_id, end, &mut ctx).await?;
        ctx.record_effect(&sessions.len())?;
        Self::commit_mutation(tx, &format!("profile:{profile_id}"), ctx).await?;
        Ok(sessions)
    }

    /// The sessions valid at `now` that `filter` selects, newest first. The
    /// profile set is applied to the rows the other conditions read: a list
    /// of BLOB keys has no single SQLite parameter.
    pub(crate) async fn list_active_sessions_impl(
        &self,
        filter: &sid_core::models::SessionFilter,
        now: jiff::Timestamp,
    ) -> SidResult<Vec<Session>> {
        let rows = sqlx::query(
            "SELECT * FROM sessions
             WHERE expires_at > ?
               AND (? IS NULL OR client_id = ?)
               AND (? IS NULL OR ip_address = ?)
               AND (? IS NULL OR created_at >= ?)
               AND (? IS NULL OR created_at < ?)
             ORDER BY created_at DESC, id DESC",
        )
        .bind(fmt_dt(&now))
        .bind(filter.client_id.as_deref())
        .bind(filter.client_id.as_deref())
        .bind(filter.ip.map(super::ip_to_bytes))
        .bind(filter.ip.map(super::ip_to_bytes))
        .bind(fmt_dt_opt(filter.started_after))
        .bind(fmt_dt_opt(filter.started_after))
        .bind(fmt_dt_opt(filter.started_before))
        .bind(fmt_dt_opt(filter.started_before))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("list active sessions: {e}")))?;
        let sessions = rows
            .iter()
            .map(row_to_session)
            .collect::<SidResult<Vec<Session>>>()?;
        Ok(match &filter.profiles {
            Some(profiles) => sessions
                .into_iter()
                .filter(|s| profiles.contains(&s.profile_id))
                .collect(),
            None => sessions,
        })
    }

    /// The activity intervals overlapping `[since, now]`: stored sessions up
    /// to the earlier of expiry and `now`, and kept intervals of deleted ones.
    pub(crate) async fn session_activity_impl(
        &self,
        since: jiff::Timestamp,
        now: jiff::Timestamp,
    ) -> SidResult<Vec<(jiff::Timestamp, jiff::Timestamp)>> {
        let (since, now) = (fmt_dt(&since), fmt_dt(&now));
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT created_at, min(expires_at, ?2) FROM sessions
              WHERE expires_at > ?1 AND created_at <= ?2
             UNION ALL
             SELECT started_at, ended_at FROM session_intervals
              WHERE ended_at > ?1 AND started_at <= ?2",
        )
        .bind(&since)
        .bind(&now)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("session activity: {e}")))?;
        let parse = |s: &str| {
            s.parse::<jiff::Timestamp>()
                .map_err(|e| SidError::Storage(format!("session activity time {s}: {e}")))
        };
        rows.iter()
            .map(|(start, end)| Ok((parse(start)?, parse(end)?)))
            .collect()
    }

    pub(crate) async fn export_session_intervals_impl(
        &self,
    ) -> SidResult<Vec<sid_core::models::SessionInterval>> {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT started_at, ended_at FROM session_intervals ORDER BY ended_at, started_at",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("export session intervals: {e}")))?;
        let parse = |s: &str| {
            s.parse::<jiff::Timestamp>()
                .map_err(|e| SidError::Storage(format!("session interval time {s}: {e}")))
        };
        rows.iter()
            .map(|(s, e)| {
                Ok(sid_core::models::SessionInterval {
                    started_at: parse(s)?,
                    ended_at: parse(e)?,
                })
            })
            .collect()
    }

    pub(crate) async fn import_session_intervals_impl(
        &self,
        intervals: &[sid_core::models::SessionInterval],
        audit: MutationContext,
    ) -> SidResult<()> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("import session intervals: {e}"));
        let mut tx = self.begin_write().await?;
        sqlx::query("DELETE FROM session_intervals")
            .execute(&mut *tx)
            .await
            .map_err(storage)?;
        for interval in intervals {
            sqlx::query("INSERT INTO session_intervals (started_at, ended_at) VALUES (?, ?)")
                .bind(fmt_dt(&interval.started_at))
                .bind(fmt_dt(&interval.ended_at))
                .execute(&mut *tx)
                .await
                .map_err(storage)?;
        }
        Self::commit_mutation(tx, "sessions:intervals", audit).await?;
        Ok(())
    }

    pub(crate) async fn prune_session_intervals_impl(
        &self,
        before: jiff::Timestamp,
        audit: MutationContext,
    ) -> SidResult<u64> {
        let mut tx = self.begin_write().await?;
        let pruned = sqlx::query("DELETE FROM session_intervals WHERE ended_at < ?")
            .bind(fmt_dt(&before))
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("prune session intervals: {e}")))?
            .rows_affected();
        Self::commit_mutation(tx, "sessions:intervals", audit).await?;
        Ok(pruned)
    }

    /// Delete the sessions issued to `client` (every session when `None`)
    /// and commit the work they owe under `end` in the same transaction.
    pub(crate) async fn end_sessions_where(
        &self,
        client: Option<&str>,
        end: &SessionEnd,
        mut ctx: MutationContext,
        chain: &str,
    ) -> SidResult<Vec<Session>> {
        let mut tx = self.begin_write().await?;
        let rows = match client {
            Some(client) => {
                sqlx::query("DELETE FROM sessions WHERE client_id = ? RETURNING *")
                    .bind(client)
                    .fetch_all(&mut *tx)
                    .await
            }
            None => {
                sqlx::query("DELETE FROM sessions RETURNING *")
                    .fetch_all(&mut *tx)
                    .await
            }
        }
        .map_err(|e| SidError::Storage(format!("end sessions: {e}")))?;
        let sessions = rows
            .iter()
            .map(row_to_session)
            .collect::<SidResult<Vec<Session>>>()?;
        owe_ends(&mut tx, end, &sessions, &mut ctx.work).await?;
        ctx.record_effect(&sessions.len())?;
        Self::commit_mutation(tx, chain, ctx).await?;
        Ok(sessions)
    }

    pub(crate) async fn list_sessions_impl(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Vec<Session>> {
        let rows =
            sqlx::query("SELECT * FROM sessions WHERE profile_id = ? ORDER BY created_at DESC")
                .bind(profile_id)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| SidError::Storage(e.to_string()))?;
        rows.iter().map(row_to_session).collect()
    }

    /// See `GrantStore::report_application_session`. `BEGIN IMMEDIATE`
    /// holds the write lock, so the session's end and other reports of the
    /// same local session serialize with this one.
    pub(crate) async fn report_application_session_impl(
        &self,
        report: &ApplicationSessionReport,
        ctx: MutationContext,
    ) -> SidResult<ReportOutcome> {
        let mut tx = self.begin_write().await?;
        let issued =
            sqlx::query("SELECT client_id, profile_id, expires_at FROM sessions WHERE id = ?")
                .bind(report.session_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| SidError::Storage(format!("read the reported session: {e}")))?;
        let issued: Option<(Option<String>, ProfileId, jiff::Timestamp)> = issued
            .map(|row| -> SidResult<_> {
                Ok((
                    col(&row, "client_id")?,
                    col(&row, "profile_id")?,
                    dt_col(&row, "expires_at")?,
                ))
            })
            .transpose()?;
        let stored = sqlx::query(
            "SELECT state, observed_at FROM reported_application_sessions
             WHERE session_id = ? AND client_id = ? AND application_session = ?",
        )
        .bind(report.session_id)
        .bind(&report.client_id)
        .bind(&report.application_session)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("read the stored report: {e}")))?;
        let stored = stored
            .map(|row| -> SidResult<_> {
                Ok(StoredReport {
                    state: reported_state(col(&row, "state")?)?,
                    observed_at: dt_col(&row, "observed_at")?,
                })
            })
            .transpose()?;
        let state = match &issued {
            Some((client_id, _, expires_at)) if *expires_at > report.received_at => {
                IssuedSessionState::Live {
                    client_id: client_id.as_deref(),
                }
            }
            Some((client_id, _, _)) => IssuedSessionState::Expired {
                client_id: client_id.as_deref(),
            },
            None => IssuedSessionState::Gone,
        };
        match report.decide(state, stored) {
            ReportWrite::Nothing(outcome) => return Ok(outcome),
            ReportWrite::Insert => {
                let Some((_, owner, expires_at)) = issued else {
                    return Err(SidError::Internal(
                        "a report stored without its session".into(),
                    ));
                };
                // Reports of this owner past their retention go first.
                sqlx::query(
                    "DELETE FROM reported_application_sessions
                     WHERE profile_id = ? AND session_expires_at < ?",
                )
                .bind(owner)
                .bind(fmt_dt(&(report.received_at - REPORT_KEPT_AFTER_EXPIRY)))
                .execute(&mut *tx)
                .await
                .map_err(|e| SidError::Storage(format!("purge reports past retention: {e}")))?;
                sqlx::query(
                    "INSERT INTO reported_application_sessions
                     (session_id, client_id, application_session, profile_id, state,
                      observed_at, received_at, session_expires_at)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                )
                .bind(report.session_id)
                .bind(&report.client_id)
                .bind(&report.application_session)
                .bind(owner)
                .bind(reported_state_code(report.state))
                .bind(fmt_dt(&report.observed_at))
                .bind(fmt_dt(&report.received_at))
                .bind(fmt_dt(&expires_at))
                .execute(&mut *tx)
                .await
                .map_err(|e| SidError::Storage(format!("store the report: {e}")))?;
            }
            ReportWrite::Update => {
                sqlx::query(
                    "UPDATE reported_application_sessions
                     SET state = ?, observed_at = ?, received_at = ?
                     WHERE session_id = ? AND client_id = ? AND application_session = ?",
                )
                .bind(reported_state_code(report.state))
                .bind(fmt_dt(&report.observed_at))
                .bind(fmt_dt(&report.received_at))
                .bind(report.session_id)
                .bind(&report.client_id)
                .bind(&report.application_session)
                .execute(&mut *tx)
                .await
                .map_err(|e| SidError::Storage(format!("update the report: {e}")))?;
            }
        }
        Self::commit_mutation(tx, &format!("session:{}", report.session_id), ctx).await?;
        Ok(ReportOutcome::Recorded)
    }

    pub(crate) async fn list_application_sessions_impl(
        &self,
        owner: ProfileId,
    ) -> SidResult<Vec<ReportedApplicationSession<ProfileId>>> {
        let rows = sqlx::query(
            "SELECT * FROM reported_application_sessions
             WHERE profile_id = ? AND session_expires_at >= ?
             ORDER BY received_at DESC",
        )
        .bind(owner)
        .bind(fmt_dt(&(jiff::Timestamp::now() - REPORT_KEPT_AFTER_EXPIRY)))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("list reported sessions: {e}")))?;
        rows.iter()
            .map(|row| {
                Ok(ReportedApplicationSession {
                    session_id: col(row, "session_id")?,
                    owner: col(row, "profile_id")?,
                    client_id: col(row, "client_id")?,
                    application_session: col(row, "application_session")?,
                    state: reported_state(col(row, "state")?)?,
                    observed_at: dt_col(row, "observed_at")?,
                    received_at: dt_col(row, "received_at")?,
                    session_expires_at: dt_col(row, "session_expires_at")?,
                })
            })
            .collect()
    }
}

impl SqliteBackend {
    /// See `GrantStore::import_application_session`.
    pub(crate) async fn import_application_session_impl(
        &self,
        report: &ReportedApplicationSession<ProfileId>,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self.begin_write().await?;
        let inserted = sqlx::query(
            "INSERT INTO reported_application_sessions
             (session_id, client_id, application_session, profile_id, state,
              observed_at, received_at, session_expires_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT (session_id, client_id, application_session) DO NOTHING",
        )
        .bind(report.session_id)
        .bind(&report.client_id)
        .bind(&report.application_session)
        .bind(report.owner)
        .bind(reported_state_code(report.state))
        .bind(fmt_dt(&report.observed_at))
        .bind(fmt_dt(&report.received_at))
        .bind(fmt_dt(&report.session_expires_at))
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("import a reported session: {e}")))?
        .rows_affected()
            == 1;
        if !inserted {
            let row = sqlx::query(
                "SELECT * FROM reported_application_sessions
                 WHERE session_id = ? AND client_id = ? AND application_session = ?",
            )
            .bind(report.session_id)
            .bind(&report.client_id)
            .bind(&report.application_session)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("read the stored report: {e}")))?;
            let stored = ReportedApplicationSession {
                session_id: col(&row, "session_id")?,
                owner: col(&row, "profile_id")?,
                client_id: col(&row, "client_id")?,
                application_session: col(&row, "application_session")?,
                state: reported_state(col(&row, "state")?)?,
                observed_at: dt_col(&row, "observed_at")?,
                received_at: dt_col(&row, "received_at")?,
                session_expires_at: dt_col(&row, "session_expires_at")?,
            };
            if &stored != report {
                return Err(SidError::Conflict(
                    "a different report is stored for this local session".into(),
                ));
            }
            return Ok(false);
        }
        Self::commit_mutation(tx, &format!("session:{}", report.session_id), ctx).await?;
        Ok(true)
    }
}

/// `reported_application_sessions.state`: 1 signed in, 2 signed out.
fn reported_state_code(state: ReportedState) -> i64 {
    match state {
        ReportedState::SignedIn => 1,
        ReportedState::SignedOut => 2,
    }
}

fn reported_state(code: i64) -> SidResult<ReportedState> {
    match code {
        1 => Ok(ReportedState::SignedIn),
        2 => Ok(ReportedState::SignedOut),
        other => Err(SidError::Storage(format!(
            "reported application session state {other}"
        ))),
    }
}
