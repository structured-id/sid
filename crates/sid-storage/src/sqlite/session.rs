// SPDX-License-Identifier: AGPL-3.0-only
//! Session operations for SQLite backend.

use super::{SqliteBackend, col, dt_col, dt_col_opt, fmt_dt, fmt_dt_opt, insert_error};
use sid_core::{
    Error as SidError, Result as SidResult,
    models::{
        AuthLevel, BrowserCsrfToken, BrowserSecretHash, IssuedSubject, MutationContext, ProfileId,
        RevocationReason, Session, SessionAuthentication, SessionEnd, SessionId,
        session::Elevation,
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
        device_id: col(row, "device_id")?,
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
    })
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
        "INSERT INTO sessions (id, profile_id, client_id, device_id, ip_address, user_agent,
            scopes, assurance_level, elevation_level, elevation_until, is_provisional,
            passkey_prompt, authenticated_at, amr, policy_grace, grace_deadline, created_at,
            expires_at, last_activity_at, browser_secret_hash, browser_csrf, authenticated_by,
            issuer_id, issued_sub)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(session.id)
    .bind(session.profile_id)
    .bind(&session.client_id)
    .bind(session.device_id)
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
    .execute(executor)
    .await
    .map_err(|e| insert_error("session", e))?;
    Ok(())
}

/// Add to `work` what each of `ended` owes. A relying party's logout is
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
    /// its end names, and must still exist. A pending context is neither
    /// counted nor evicted.
    pub(crate) async fn create_session_atomic_impl(
        &self,
        session: &Session,
        max_sessions: u32,
        proved_by: Option<sid_core::models::SignInProof<'_>>,
        pending: Option<(SessionId, &SessionEnd)>,
        mut ctx: MutationContext,
    ) -> SidResult<Vec<SessionId>> {
        let storage = |e: sqlx::Error| SidError::Storage(e.to_string());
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
        match proved_by {
            Some(sid_core::models::SignInProof::Credential(fence)) => {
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
            Some(sid_core::models::SignInProof::Assignment(fence)) => {
                let current: Option<i64> = sqlx::query_scalar(
                    "SELECT 1 FROM principals
                     WHERE id = ? AND assigned_profile_id = ? AND assignment_revision = ?",
                )
                .bind(fence.principal.0)
                .bind(session.profile_id)
                .bind(fence.revision)
                .fetch_optional(&mut *tx)
                .await
                .map_err(storage)?;
                if fence.profile != session.profile_id || current.is_none() {
                    return Err(SidError::Fenced(
                        "the assignment the sign-in resolved changed before its session".into(),
                    ));
                }
            }
            None => {}
        }
        if let Some((pending, end)) = pending {
            let ended = end_with_dependents(&mut tx, pending).await?;
            if !ended
                .iter()
                .any(|s| s.id == pending && s.profile_id == session.profile_id)
            {
                return Err(SidError::Fenced("the pending sign-in has ended".into()));
            }
            owe_ends(&mut tx, end, &ended, &mut ctx.work).await?;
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
}
