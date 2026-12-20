// SPDX-License-Identifier: AGPL-3.0-only
//! Consent and claim grant operations for SQLite backend.

use sid_core::{
    Error as SidError, Result as SidResult,
    models::{
        MutationContext, ProfileId,
        consent::{
            ClaimDecision, ClaimGrant, ClaimGrantChange, ClaimGrantId, ConsentId, ConsentRecord,
            DisclosedValue, ScopeGrant,
        },
    },
};
use uuid::Uuid;

use super::{
    SqliteBackend, WriteTx, col, dt_col, dt_col_opt, fmt_dt, fmt_dt_opt, insert_error, uuid_col,
};

/// Revoke the active consents of `profile_id` in `tx` and return how many.
/// A revoked consent shares nothing: its claim grants end with it.
pub(super) async fn revoke_consents_in(tx: &mut WriteTx, profile_id: ProfileId) -> SidResult<u64> {
    let now = fmt_dt(&jiff::Timestamp::now());
    let revoked = sqlx::query(
        "UPDATE consents SET status = 'revoked', revoked_at = ?, updated_at = ? \
         WHERE profile_id = ? AND status = 'active'",
    )
    .bind(&now)
    .bind(&now)
    .bind(profile_id)
    .execute(&mut **tx)
    .await
    .map_err(|e| SidError::Storage(format!("revoke consents: {e}")))?
    .rows_affected();
    sqlx::query(
        "UPDATE claim_grants SET revoked_at = ? \
         WHERE revoked_at IS NULL AND consent_id IN \
           (SELECT id FROM consents WHERE profile_id = ? AND status = 'revoked')",
    )
    .bind(&now)
    .bind(profile_id)
    .execute(&mut **tx)
    .await
    .map_err(|e| SidError::Storage(format!("revoke claim grants: {e}")))?;
    Ok(revoked)
}

macro_rules! select_consents {
    ($where:literal) => {
        concat!(
            "SELECT id, profile_id, client_id, status, consented_at, revoked_at, updated_at \
             FROM consents WHERE ",
            $where
        )
    };
}

pub(super) fn row_to_grant(row: &sqlx::sqlite::SqliteRow) -> SidResult<ClaimGrant> {
    Ok(ClaimGrant {
        id: ClaimGrantId(uuid_col(row, "id")?),
        consent_id: ConsentId(uuid_col(row, "consent_id")?),
        claim_name: col(row, "claim_name")?,
        claim_type: col::<String>(row, "claim_type")?
            .parse()
            .map_err(SidError::Storage)?,
        mode: col::<String>(row, "mode")?
            .parse()
            .map_err(SidError::Storage)?,
        granted_at: dt_col(row, "granted_at")?,
        revoked_at: dt_col_opt(row, "revoked_at")?,
        disclosed: col::<Option<String>>(row, "disclosed_value")?
            .map(|value| -> SidResult<DisclosedValue> {
                Ok(DisclosedValue {
                    value,
                    verified: col(row, "disclosed_verified")?,
                })
            })
            .transpose()?,
        requires_verification: col(row, "requires_verification")?,
    })
}

/// The columns [`row_to_grant`] reads, as a literal for `concat!`.
macro_rules! claim_grant_columns {
    () => {
        "id, consent_id, claim_name, claim_type, mode, granted_at, revoked_at, \
         disclosed_value, disclosed_verified, requires_verification"
    };
}
pub(super) use claim_grant_columns;

impl SqliteBackend {
    async fn claim_grants(
        conn: &mut sqlx::SqliteConnection,
        consent_id: Uuid,
    ) -> SidResult<Vec<ClaimGrant>> {
        let rows = sqlx::query(concat!(
            "SELECT ",
            claim_grant_columns!(),
            " FROM claim_grants WHERE consent_id = ? ORDER BY granted_at"
        ))
        .bind(consent_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?;
        rows.iter().map(row_to_grant).collect()
    }

    async fn scope_grants(
        conn: &mut sqlx::SqliteConnection,
        consent_id: Uuid,
    ) -> SidResult<Vec<ScopeGrant>> {
        let rows = sqlx::query(
            "SELECT resource_id, scopes, granted_at FROM consent_scope_grants \
             WHERE consent_id = ? ORDER BY granted_at, resource_id",
        )
        .bind(consent_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| SidError::Storage(format!("load scope grants: {e}")))?;
        rows.iter()
            .map(|row| {
                Ok(ScopeGrant {
                    resource_id: col(row, "resource_id")?,
                    scopes: col::<String>(row, "scopes")?
                        .split_whitespace()
                        .map(str::to_owned)
                        .collect(),
                    granted_at: dt_col(row, "granted_at")?,
                })
            })
            .collect()
    }

    /// The consent `row` names with its grants, read on `conn`: inside one
    /// transaction, all from one snapshot.
    async fn consent_from_row(
        conn: &mut sqlx::SqliteConnection,
        row: &sqlx::sqlite::SqliteRow,
    ) -> SidResult<ConsentRecord> {
        let id = uuid_col(row, "id")?;
        Ok(ConsentRecord {
            id: ConsentId(id),
            profile_id: col(row, "profile_id")?,
            client_id: col(row, "client_id")?,
            status: col::<String>(row, "status")?
                .parse()
                .map_err(SidError::Storage)?,
            grants: Self::claim_grants(conn, id).await?,
            scope_grants: Self::scope_grants(conn, id).await?,
            consented_at: dt_col(row, "consented_at")?,
            revoked_at: dt_col_opt(row, "revoked_at")?,
            updated_at: dt_col(row, "updated_at")?,
        })
    }

    pub(crate) async fn create_consent_impl(
        &self,
        consent: &ConsentRecord,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self.begin_write().await?;
        sqlx::query(
            "INSERT INTO consents (id, profile_id, client_id, status, consented_at, revoked_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(consent.id.0)
        .bind(consent.profile_id)
        .bind(&consent.client_id)
        .bind(consent.status.as_str())
        .bind(fmt_dt(&consent.consented_at))
        .bind(fmt_dt_opt(consent.revoked_at))
        .bind(fmt_dt(&consent.updated_at))
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("consent", e))?;
        for grant in &consent.grants {
            sqlx::query(
                "INSERT INTO claim_grants (id, consent_id, claim_name, claim_type, mode, granted_at, \
                 revoked_at, disclosed_value, disclosed_verified, requires_verification) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(grant.id.0)
            .bind(consent.id.0)
            .bind(&grant.claim_name)
            .bind(grant.claim_type.as_str())
            .bind(grant.mode.as_str())
            .bind(fmt_dt(&grant.granted_at))
            .bind(fmt_dt_opt(grant.revoked_at))
            .bind(grant.disclosed.as_ref().map(|d| d.value.as_str()))
            .bind(grant.disclosed.as_ref().and_then(|d| d.verified))
            .bind(grant.requires_verification)
            .execute(&mut *tx)
            .await
            .map_err(|e| insert_error("claim grant", e))?;
        }
        for grant in &consent.scope_grants {
            sqlx::query(
                "INSERT INTO consent_scope_grants (consent_id, resource_id, scopes, granted_at) \
                 VALUES (?, ?, ?, ?)",
            )
            .bind(consent.id.0)
            .bind(grant.resource_id)
            .bind(grant.scopes.join(" "))
            .bind(fmt_dt(&grant.granted_at))
            .execute(&mut *tx)
            .await
            .map_err(|e| insert_error("scope grant", e))?;
        }
        Self::commit_mutation(tx, &format!("consent:{}", consent.id.0), audit).await
    }

    /// Apply `decision` to one claim of the active consent `id`; the write
    /// lock of `BEGIN IMMEDIATE` orders it with every other decision and with
    /// the consent's revocation or deletion.
    pub(crate) async fn change_claim_grant_impl(
        &self,
        id: ConsentId,
        claim_name: &str,
        decision: ClaimDecision,
        audit: MutationContext,
    ) -> SidResult<ClaimGrantChange> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("change claim grant: {e}"));
        let now = fmt_dt(&jiff::Timestamp::now());
        let mut tx = self.begin_write().await?;
        let active = sqlx::query_scalar::<_, String>("SELECT status FROM consents WHERE id = ?")
            .bind(id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(storage)?
            .is_some_and(|status| status == "active");
        if !active {
            return Ok(ClaimGrantChange::ConsentNotActive);
        }
        let changed = match decision {
            ClaimDecision::Grant(claim_type) => sqlx::query(
                "INSERT INTO claim_grants (id, consent_id, claim_name, claim_type, granted_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT (consent_id, claim_name) DO UPDATE SET \
                   claim_type = excluded.claim_type, granted_at = ?5, revoked_at = NULL, \
                   mode = 'static', disclosed_value = NULL, disclosed_verified = NULL \
                 WHERE claim_grants.revoked_at IS NOT NULL",
            )
            .bind(Uuid::now_v7())
            .bind(id.0)
            .bind(claim_name)
            .bind(claim_type.as_str())
            .bind(&now),
            ClaimDecision::Revoke => sqlx::query(
                "UPDATE claim_grants SET revoked_at = ?1 \
                 WHERE consent_id = ?2 AND claim_name = ?3 AND revoked_at IS NULL",
            )
            .bind(&now)
            .bind(id.0)
            .bind(claim_name),
        }
        .execute(&mut *tx)
        .await
        .map_err(storage)?
        .rows_affected()
            == 1;
        if !changed {
            Self::commit_unchanged(tx, &audit).await?;
            return Ok(ClaimGrantChange::Unchanged);
        }
        sqlx::query("UPDATE consents SET updated_at = ? WHERE id = ?")
            .bind(&now)
            .bind(id.0)
            .execute(&mut *tx)
            .await
            .map_err(storage)?;
        Self::commit_mutation(tx, &format!("consent:{}", id.0), audit).await?;
        Ok(ClaimGrantChange::Changed)
    }

    /// Deliver a subscription's replacement of the active consent `id`'s
    /// disclosure, all or nothing, under the write lock of `BEGIN IMMEDIATE`.
    pub(crate) async fn deliver_subscribed_impl(
        &self,
        held: &ConsentRecord,
        updates: &[sid_core::models::consent::DisclosureUpdate],
        audit: MutationContext,
    ) -> SidResult<Option<ConsentRecord>> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("deliver subscribed: {e}"));
        let id = held.id;
        let mut tx = self.begin_write().await?;
        // Under the write lock of `BEGIN IMMEDIATE` no other writer commits,
        // so the consent read whole on this transaction is the committed
        // state; the delivery applies only over exactly the state `held` was.
        let unchanged = Self::consent_by_id(&mut tx, id)
            .await?
            .is_some_and(|stored| stored.status.is_active() && stored.same_state(held));
        if !unchanged {
            tx.rollback().await.map_err(storage)?;
            return Ok(None);
        }
        let delivered = held.with_delivery(updates);
        for update in updates {
            let written = sqlx::query(
                "UPDATE claim_grants SET disclosed_value = ?3, disclosed_verified = ?4 \
                 WHERE consent_id = ?1 AND claim_name = ?2 AND revoked_at IS NULL",
            )
            .bind(id.0)
            .bind(&update.claim_name)
            .bind(update.next.as_ref().map(|v| v.value.as_str()))
            .bind(update.next.as_ref().and_then(|v| v.verified))
            .execute(&mut *tx)
            .await
            .map_err(storage)?
            .rows_affected();
            if written != 1 {
                tx.rollback().await.map_err(storage)?;
                return Err(SidError::Storage(format!(
                    "deliver subscribed: claim {} is not active in the consent read",
                    update.claim_name
                )));
            }
        }
        sqlx::query("UPDATE consents SET updated_at = ? WHERE id = ?")
            .bind(fmt_dt(&delivered.updated_at))
            .bind(id.0)
            .execute(&mut *tx)
            .await
            .map_err(storage)?;
        Self::commit_mutation(tx, &format!("consent:{}", id.0), audit).await?;
        Ok(Some(delivered))
    }

    /// The consent `id` read whole on `conn`.
    async fn consent_by_id(
        conn: &mut sqlx::SqliteConnection,
        id: ConsentId,
    ) -> SidResult<Option<ConsentRecord>> {
        let row = sqlx::query(select_consents!("id = ?"))
            .bind(id.0)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        match row {
            Some(row) => Self::consent_from_row(conn, &row).await.map(Some),
            None => Ok(None),
        }
    }

    /// A read transaction: everything read on it comes from one snapshot.
    async fn begin_read(&self) -> SidResult<sqlx::Transaction<'static, sqlx::Sqlite>> {
        self.pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(format!("begin read: {e}")))
    }

    pub(crate) async fn get_consent_impl(&self, id: ConsentId) -> SidResult<Option<ConsentRecord>> {
        let mut tx = self.begin_read().await?;
        let consent = Self::consent_by_id(&mut tx, id).await?;
        tx.rollback()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(consent)
    }

    pub(crate) async fn get_consent_by_client_impl(
        &self,
        profile_id: ProfileId,
        client_id: &str,
    ) -> SidResult<Option<ConsentRecord>> {
        let mut tx = self.begin_read().await?;
        let row = sqlx::query(select_consents!("profile_id = ? AND client_id = ?"))
            .bind(profile_id)
            .bind(client_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let consent = match row {
            Some(row) => Some(Self::consent_from_row(&mut tx, &row).await?),
            None => None,
        };
        tx.rollback()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(consent)
    }

    pub(crate) async fn list_consents_by_profile_impl(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Vec<ConsentRecord>> {
        let mut tx = self.begin_read().await?;
        let rows = sqlx::query(select_consents!(
            "profile_id = ? ORDER BY consented_at DESC"
        ))
        .bind(profile_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?;
        let mut consents = Vec::with_capacity(rows.len());
        for row in &rows {
            consents.push(Self::consent_from_row(&mut tx, row).await?);
        }
        tx.rollback()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(consents)
    }

    pub(crate) async fn revoke_consents_by_profile_impl(
        &self,
        profile_id: ProfileId,
        audit: MutationContext,
    ) -> SidResult<u64> {
        let mut tx = self.begin_write().await?;
        let revoked = revoke_consents_in(&mut tx, profile_id).await?;
        Self::commit_mutation(tx, &format!("profile:{profile_id}:consents"), audit).await?;
        Ok(revoked)
    }

    pub(crate) async fn delete_consent_impl(
        &self,
        id: ConsentId,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self.begin_write().await?;
        let Some((profile_id, client_id)) = sqlx::query_as::<_, (uuid::Uuid, String)>(
            "SELECT profile_id, client_id FROM consents WHERE id = ?",
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?
        else {
            return Ok(false);
        };
        // The disconnect supersedes the pair's requests still awaiting a
        // decision: an approval reviewed before it never restores access
        // after it, even when the consent it was reviewed over (none) reads
        // the same again (consent-flow.md, a delayed submission never undoes
        // a later change).
        sqlx::query(
            "UPDATE authorization_operations SET status = ?
             WHERE profile_id = ? AND client_id = ? AND status = ?",
        )
        .bind(sid_core::models::AuthorizationStatus::Expired.as_str())
        .bind(profile_id)
        .bind(&client_id)
        .bind(sid_core::models::AuthorizationStatus::AwaitingConsent.as_str())
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("supersede awaiting authorizations: {e}")))?;
        // Its claim grants go with it (ON DELETE CASCADE).
        let deleted = sqlx::query("DELETE FROM consents WHERE id = ?")
            .bind(id.0)
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?
            .rows_affected()
            == 1;
        if !deleted {
            return Ok(false);
        }
        Self::commit_mutation(tx, &format!("consent:{}", id.0), audit).await?;
        Ok(true)
    }
}
