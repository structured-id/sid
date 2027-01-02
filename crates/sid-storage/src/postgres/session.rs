// SPDX-License-Identifier: AGPL-3.0-only
//! Writing a session row: one statement for every path that stores one.

use sid_core::models::{BrowserRotation, Session, SessionAuthentication, SessionId};
use sid_core::{Error as SidError, Result as SidResult};

use crate::pg_time::ToPg;

/// Insert `session` in `tx`; an existing session with its id is a
/// `Conflict`, never replaced.
pub(super) async fn write(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    session: &Session,
) -> SidResult<()> {
    sqlx::query(
        "INSERT INTO sessions (
            id, profile_id, client_id, user_agent_fingerprint, ip_address, user_agent,
            scopes, assurance_level, elevation_level, elevation_until,
            authenticated_at, amr, is_provisional, passkey_prompt, policy_grace,
            grace_deadline, created_at, expires_at, last_activity_at, browser_secret_hash,
            browser_csrf, authenticated_by, issuer_id, issued_sub, external_sign_in, device_id,
            own_use, invitation
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28)",
    )
    .bind(session.id)
    .bind(session.profile_id)
    .bind(&session.client_id)
    .bind(session.user_agent_fingerprint)
    .bind(session.ip_address)
    .bind(&session.user_agent)
    .bind(session.scopes_string())
    .bind(session.assurance_level.as_str())
    .bind(session.elevation.map(|e| e.level.as_str()))
    .bind(session.elevation.map(|e| e.until.pg()))
    .bind(session.authenticated_at.pg())
    .bind(session.amr.join(" "))
    .bind(session.is_provisional)
    .bind(session.passkey_prompt)
    .bind(session.policy_grace)
    .bind(session.grace_deadline.pg())
    .bind(session.created_at.pg())
    .bind(session.expires_at.pg())
    .bind(session.last_activity_at.pg())
    .bind(session.browser_secret_hash.map(|h| h.as_bytes().to_vec()))
    .bind(session.browser_csrf.map(|t| t.as_bytes().to_vec()))
    .bind(session.authenticated_by)
    .bind(session.issued.map(|i| i.issuer_id))
    .bind(session.issued.map(|i| i.sub))
    .bind(session.external_sign_in.map(|e| e.as_str()))
    // A device removed meanwhile fails its foreign key: the session is
    // refused rather than left live on a device its owner took away.
    .bind(session.device)
    .bind(session.own_use.map(|own| own.stored()))
    .bind(session.invitation)
    .execute(&mut **tx)
    .await
    .map_err(|e| super::insert_error("session", e))?;
    Ok(())
}

/// Drop the push subscriptions `ended` set, when `end` ends them, and add to
/// `work` what each of `ended` owes. A relying party's logout is
/// tried as often as its client is set to when the session ends: the
/// distinct clients of the sessions owing a logout are read once in `tx`,
/// and nothing is read when none owes one. A failed read fails the end; it
/// is never taken for the default.
pub(super) async fn owe_ends(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    end: &sid_core::models::SessionEnd,
    ended: &[Session],
    work: &mut Vec<sid_core::models::NewWork>,
) -> SidResult<()> {
    super::push_subscription::drop_of_ended(tx, end, ended).await?;
    let mut clients: Vec<&str> = ended
        .iter()
        .filter(|session| session.issued.is_some())
        .filter_map(|session| session.client_id.as_deref())
        .collect();
    clients.sort_unstable();
    clients.dedup();
    let mut retries = sid_core::models::LogoutRetriesByClient::new();
    if !clients.is_empty() {
        let rows: Vec<(String, i32)> = sqlx::query_as(
            "SELECT client_id, backchannel_logout_retries FROM oauth2_clients \
             WHERE client_id = ANY($1)",
        )
        .bind(&clients)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| SidError::Storage(format!("logout retries of ended sessions: {e}")))?;
        for (client_id, stored) in rows {
            retries.insert(client_id, crate::pg_row::logout_retries(stored)?);
        }
    }
    for session in ended {
        work.extend(end.owed_by(session, &retries));
    }
    Ok(())
}

/// Delete session `id` and the sessions it authenticated in `tx`; returns
/// every session ended.
pub(super) async fn end_with_dependents(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: SessionId,
) -> SidResult<Vec<Session>> {
    sqlx::query_as::<_, crate::pg_row::SessionRow>(
        "DELETE FROM sessions WHERE id = $1 OR authenticated_by = $1 RETURNING *",
    )
    .bind(id)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| SidError::Storage(format!("end session: {e}")))?
    .into_iter()
    .map(crate::pg_row::SessionRow::into_domain)
    .collect()
}

/// Write `new` over the authentication of session `id` while the stored one
/// equals `expected` and the session has not expired, replacing its browser
/// credential with `browser` while it still stores the replaced hash; true
/// when it did.
pub(super) async fn record_authentication(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: SessionId,
    expected: &SessionAuthentication,
    new: &SessionAuthentication,
    browser: Option<&BrowserRotation>,
) -> SidResult<bool> {
    // Without a rotation the credential columns keep their value and the
    // replaced-hash guard is off (`$12` NULL).
    let applied = sqlx::query(
        "UPDATE sessions SET assurance_level = $6, elevation_level = $7, elevation_until = $8,
            authenticated_at = $9, amr = $10,
            browser_secret_hash = COALESCE($13, browser_secret_hash),
            browser_csrf = COALESCE($14, browser_csrf)
         WHERE id = $1 AND expires_at > NOW()
           AND assurance_level = $2
           AND elevation_level IS NOT DISTINCT FROM $3
           AND elevation_until IS NOT DISTINCT FROM $4
           AND authenticated_at = $5 AND amr = $11
           AND ($12::bytea IS NULL OR browser_secret_hash = $12)",
    )
    .bind(id)
    .bind(expected.assurance_level.as_str())
    .bind(expected.elevation.map(|e| e.level.as_str()))
    .bind(expected.elevation.map(|e| e.until.pg()))
    .bind(expected.authenticated_at.pg())
    .bind(new.assurance_level.as_str())
    .bind(new.elevation.map(|e| e.level.as_str()))
    .bind(new.elevation.map(|e| e.until.pg()))
    .bind(new.authenticated_at.pg())
    .bind(new.amr.join(" "))
    .bind(expected.amr.join(" "))
    .bind(browser.map(|b| b.replaced.as_bytes().to_vec()))
    .bind(browser.map(|b| b.secret_hash.as_bytes().to_vec()))
    .bind(browser.map(|b| b.csrf.as_bytes().to_vec()))
    .execute(&mut **tx)
    .await
    .map_err(|e| SidError::Storage(format!("record session authentication: {e}")))?
    .rows_affected()
        == 1;
    Ok(applied)
}
