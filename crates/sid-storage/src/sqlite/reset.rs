// SPDX-License-Identifier: AGPL-3.0-only
//! Password reset sessions for SQLite backend.

use super::password_history::fixed32;
use super::profile::insert_credential;
use super::session::row_to_session;
use super::{SqliteBackend, col, dt_col, dt_col_opt, fmt_dt, fmt_dt_opt, uuid_col};
use sid_core::{
    Error as SidError, Result as SidResult,
    models::{
        Credential, CredentialType, MutationContext, PasswordResetSession, ProfileId,
        ResetSessionId, Session, SessionEnd,
    },
};

fn row_to_reset_session(row: &sqlx::sqlite::SqliteRow) -> SidResult<PasswordResetSession> {
    Ok(PasswordResetSession {
        id: ResetSessionId(uuid_col(row, "id")?),
        profile_id: col(row, "profile_id")?,
        email: col(row, "email")?,
        destination: col(row, "destination")?,
        page: crate::stored_page::bound_page(
            &col::<String>(row, "page_url")?,
            col(row, "application_id")?,
            col(row, "page_registration")?,
        )?,
        token_hash: fixed32(row, "token_hash")?,
        sealed_token: col(row, "sealed_token")?,
        status: col::<String>(row, "status")?
            .parse()
            .map_err(SidError::Storage)?,
        created_at: dt_col(row, "created_at")?,
        expires_at: dt_col(row, "expires_at")?,
        verified_at: dt_col_opt(row, "verified_at")?,
        completed_at: dt_col_opt(row, "completed_at")?,
    })
}

impl SqliteBackend {
    pub(crate) async fn create_reset_session_impl(
        &self,
        session: &PasswordResetSession,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self.begin_write().await?;
        sqlx::query(
            "INSERT INTO password_reset_sessions \
                (id, profile_id, email, destination, page_url, application_id, token_hash, \
                 sealed_token, status, created_at, expires_at, verified_at, completed_at, \
                 page_registration) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(session.id.0)
        .bind(session.profile_id)
        .bind(&session.email)
        .bind(&session.destination)
        .bind(session.page.url.as_str())
        .bind(session.page.application())
        .bind(session.token_hash.as_slice())
        .bind(&session.sealed_token)
        .bind(session.status.as_str())
        .bind(fmt_dt(&session.created_at))
        .bind(fmt_dt(&session.expires_at))
        .bind(fmt_dt_opt(session.verified_at))
        .bind(fmt_dt_opt(session.completed_at))
        .bind(session.page.registration())
        .execute(&mut *tx)
        .await
        .map_err(|e| super::insert_error("reset session", e))?;
        Self::commit_mutation(tx, &format!("reset_session:{}", session.id.0), audit).await
    }

    pub(crate) async fn get_reset_session_impl(
        &self,
        id: ResetSessionId,
    ) -> SidResult<Option<PasswordResetSession>> {
        let row = sqlx::query(
            "SELECT id, profile_id, email, destination, page_url, application_id, token_hash, \
                    page_registration, sealed_token, status, created_at, expires_at, verified_at, \
                    completed_at \
             FROM password_reset_sessions WHERE id = ?",
        )
        .bind(id.0)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?;
        row.as_ref().map(row_to_reset_session).transpose()
    }

    pub(crate) async fn export_reset_sessions_impl(&self) -> SidResult<Vec<PasswordResetSession>> {
        let rows = sqlx::query(
            "SELECT id, profile_id, email, destination, page_url, application_id, token_hash, \
                    page_registration, sealed_token, status, created_at, expires_at, verified_at, \
                    completed_at \
             FROM password_reset_sessions ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?;
        rows.iter().map(row_to_reset_session).collect()
    }

    pub(crate) async fn verify_reset_session_impl(
        &self,
        id: ResetSessionId,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let now = fmt_dt(&jiff::Timestamp::now());
        let mut tx = self.begin_write().await?;
        let verified = sqlx::query(
            "UPDATE password_reset_sessions \
             SET status = 'verified', verified_at = ?1, sealed_token = X'' \
             WHERE id = ?2 AND status = 'pending' AND expires_at > ?1",
        )
        .bind(&now)
        .bind(id.0)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("Verify reset_session failed: {e}")))?
        .rows_affected()
            == 1;
        // Not pending or expired: nothing written, nothing audited.
        if !verified {
            return Ok(false);
        }
        Self::commit_mutation(tx, &format!("reset_session:{}", id.0), audit).await?;
        Ok(true)
    }

    pub(crate) async fn complete_password_reset_impl(
        &self,
        id: ResetSessionId,
        credential: &Credential,
        history: Option<&sid_core::models::HistoryCommit>,
        end: &SessionEnd,
        mut ctx: MutationContext,
    ) -> SidResult<Option<Vec<Session>>> {
        if history.is_some_and(|h| h.owner != credential.profile_id) {
            return Err(SidError::Validation(
                "password history belongs to the credential's profile".into(),
            ));
        }
        if credential.credential_type != CredentialType::Opaque {
            return Err(SidError::Validation(
                "a password replacement installs an OPAQUE credential".into(),
            ));
        }
        let now = fmt_dt(&jiff::Timestamp::now());
        let mut tx = self.begin_write().await?;
        let completed: Option<ProfileId> = sqlx::query_scalar(
            "UPDATE password_reset_sessions SET status = 'completed', completed_at = ?1 \
             WHERE id = ?2 AND status = 'verified' AND expires_at > ?1 \
             RETURNING profile_id",
        )
        .bind(&now)
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("Complete reset_session failed: {e}")))?;
        // Not verified or expired: nothing written.
        let Some(profile_id) = completed else {
            return Ok(None);
        };
        if profile_id != credential.profile_id {
            return Err(SidError::Validation(
                "the new password belongs to another profile than the reset".into(),
            ));
        }
        if let Some(history) = history
            && !super::password_history::apply_in_tx(&mut tx, history).await?
        {
            return Ok(None);
        }
        sqlx::query("DELETE FROM credentials WHERE profile_id = ? AND credential_type IN (?, ?)")
            .bind(profile_id)
            .bind(CredentialType::Opaque.as_str())
            .bind(CredentialType::LegacyHash.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        insert_credential(&mut *tx, credential).await?;
        let sessions = sqlx::query("DELETE FROM sessions WHERE profile_id = ? RETURNING *")
            .bind(profile_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?
            .iter()
            .map(row_to_session)
            .collect::<SidResult<Vec<Session>>>()?;
        super::session::owe_ends(&mut tx, end, &sessions, &mut ctx.work).await?;
        Self::commit_mutation(tx, &format!("profile:{profile_id}"), ctx).await?;
        Ok(Some(sessions))
    }

    pub(crate) async fn count_active_reset_sessions_impl(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<u32> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM password_reset_sessions \
             WHERE profile_id = ? AND status IN ('pending', 'verified') AND expires_at > ?",
        )
        .bind(profile_id)
        .bind(fmt_dt(&jiff::Timestamp::now()))
        .fetch_one(&self.pool)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?;
        u32::try_from(count).map_err(|e| SidError::Storage(e.to_string()))
    }

    pub(crate) async fn delete_expired_reset_sessions_impl(
        &self,
        audit: MutationContext,
    ) -> SidResult<u64> {
        let mut tx = self.begin_write().await?;
        let deleted = sqlx::query(
            "DELETE FROM password_reset_sessions WHERE expires_at < ? AND status = 'pending'",
        )
        .bind(fmt_dt(&jiff::Timestamp::now()))
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?
        .rows_affected();
        Self::commit_bulk(tx, deleted, "reset_sessions:cleanup", audit).await
    }

    /// Drop expired proofs; the assignment and its revision stay.
    pub(crate) async fn expire_principal_verifications_impl(
        &self,
        ctx: MutationContext,
    ) -> SidResult<i64> {
        let now = fmt_dt(&jiff::Timestamp::now());
        let mut tx = self.begin_write().await?;
        let expired = sqlx::query(
            "UPDATE principals SET verified = 0, updated_at = ?1 \
             WHERE verified = 1 AND verification_expires IS NOT NULL AND verification_expires < ?1",
        )
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("Expire failed: {e}")))?
        .rows_affected();
        let expired = Self::commit_bulk(tx, expired, "principals:expiry", ctx).await?;
        i64::try_from(expired).map_err(|e| SidError::Storage(e.to_string()))
    }
}
