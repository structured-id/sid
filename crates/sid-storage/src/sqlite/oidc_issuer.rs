// SPDX-License-Identifier: AGPL-3.0-only
//! OIDC issuers: one per authority and recipient organization, with their
//! token-signing keys.

use sid_core::models::{
    IssuerAuthority, IssuerHandle, IssuerId, IssuerPublicKey, IssuerSigningKey,
    KeyActivationRefusal, MutationContext, OidcIssuer, OrgId,
};
use sid_core::{Error as SidError, Result as SidResult};

use super::{SqliteBackend, col, dt_col, dt_col_opt, fmt_dt, fmt_dt_opt, insert_error, parsed_col};

const ISSUER_COLUMNS: &str = "id, handle, canonical_url, authority, recipient_org, created_at";

fn issuer_from_row(row: &sqlx::sqlite::SqliteRow) -> SidResult<OidcIssuer> {
    let id: IssuerId = col(row, "id")?;
    let handle: String = col(row, "handle")?;
    Ok(OidcIssuer {
        id,
        handle: IssuerHandle::parse(&handle)
            .map_err(|e| SidError::Storage(format!("oidc issuer {id}: {e}")))?,
        canonical_url: col(row, "canonical_url")?,
        authority: parsed_col(row, "authority")?,
        recipient_org: col(row, "recipient_org")?,
        created_at: dt_col(row, "created_at")?,
    })
}

impl SqliteBackend {
    pub(crate) async fn oidc_issuer_for_impl(
        &self,
        authority: IssuerAuthority,
        recipient_org: OrgId,
    ) -> SidResult<Option<OidcIssuer>> {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {ISSUER_COLUMNS} FROM oidc_issuers WHERE authority = ? AND recipient_org = ?"
        )))
        .bind(authority.as_str())
        .bind(recipient_org)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("oidc issuer: {e}")))?
        .as_ref()
        .map(issuer_from_row)
        .transpose()
    }

    pub(crate) async fn oidc_issuer_by_handle_impl(
        &self,
        handle: &IssuerHandle,
    ) -> SidResult<Option<OidcIssuer>> {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {ISSUER_COLUMNS} FROM oidc_issuers WHERE handle = ?"
        )))
        .bind(handle.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("oidc issuer by handle: {e}")))?
        .as_ref()
        .map(issuer_from_row)
        .transpose()
    }

    pub(crate) async fn insert_oidc_issuer_impl(
        &self,
        issuer: &OidcIssuer,
        first_keys: &[IssuerSigningKey],
        audit: MutationContext,
    ) -> SidResult<bool> {
        issuer.check_provisioned_keys(first_keys)?;
        let mut tx = self.begin_write().await?;
        let inserted = sqlx::query(
            "INSERT INTO oidc_issuers (id, handle, canonical_url, authority, recipient_org, created_at)
             VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT (authority, recipient_org) DO NOTHING",
        )
        .bind(issuer.id)
        .bind(issuer.handle.as_str())
        .bind(&issuer.canonical_url)
        .bind(issuer.authority.as_str())
        .bind(issuer.recipient_org)
        .bind(fmt_dt(&issuer.created_at))
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("oidc issuer", e))?
        .rows_affected()
            == 1;
        if !inserted {
            return Ok(false);
        }
        for key in first_keys {
            insert_signing_key(&mut tx, key).await?;
        }
        Self::commit_mutation(tx, &format!("oidc_issuer:{}", issuer.id), audit).await?;
        Ok(true)
    }

    pub(crate) async fn add_oidc_issuer_signing_key_impl(
        &self,
        key: &IssuerSigningKey,
        audit: MutationContext,
    ) -> SidResult<()> {
        if key.activated_at.is_some() || key.published_at.is_some() {
            return Err(SidError::Validation(
                "a created signing key starts as an unpublished Standby key".into(),
            ));
        }
        // The write transaction holds the database write lock, which
        // serializes key changes.
        let mut tx = self.begin_write().await?;
        let known = sqlx::query("SELECT 1 FROM oidc_issuers WHERE id = ?")
            .bind(key.issuer_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("add issuer signing key: {e}")))?;
        if known.is_none() {
            return Err(SidError::NotFound(format!("issuer {}", key.issuer_id)));
        }
        let highest = signing_keys(&mut tx, key.issuer_id)
            .await?
            .last()
            .map(|k| k.generation);
        if highest.and_then(|g| g.checked_add(1)) != Some(key.generation) {
            return Err(SidError::Conflict(format!(
                "generation {} of issuer {} is not the next one",
                key.generation, key.issuer_id
            )));
        }
        insert_signing_key(&mut tx, key).await?;
        Self::commit_mutation(tx, &format!("oidc_issuer:{}", key.issuer_id), audit).await
    }

    pub(crate) async fn record_oidc_issuer_signing_key_published_impl(
        &self,
        issuer: IssuerId,
        key_id: &str,
        at: jiff::Timestamp,
        audit: MutationContext,
    ) -> SidResult<Option<jiff::Timestamp>> {
        let mut tx = self.begin_write().await?;
        // The first record stays: a later observation never moves it.
        let recorded: Option<String> = sqlx::query_scalar(
            "UPDATE oidc_issuer_signing_keys
             SET published_at = COALESCE(published_at, ?)
             WHERE issuer_id = ? AND key_id = ?
             RETURNING published_at",
        )
        .bind(fmt_dt(&at))
        .bind(issuer)
        .bind(key_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("record key publication: {e}")))?;
        let Some(recorded) = recorded else {
            return Ok(None);
        };
        let recorded = recorded
            .parse()
            .map_err(|e| SidError::Storage(format!("key publication {recorded}: {e}")))?;
        Self::commit_mutation(tx, &format!("oidc_issuer:{issuer}"), audit).await?;
        Ok(Some(recorded))
    }

    pub(crate) async fn activate_oidc_issuer_signing_key_impl(
        &self,
        issuer: IssuerId,
        key_id: &str,
        published_by: jiff::Timestamp,
        now: jiff::Timestamp,
        audit: MutationContext,
    ) -> SidResult<Result<IssuerSigningKey, KeyActivationRefusal>> {
        let mut tx = self.begin_write().await?;
        let keys = signing_keys(&mut tx, issuer).await?;
        let Some(target) = keys.iter().find(|key| key.key_id == key_id) else {
            return Ok(Err(KeyActivationRefusal::Unknown));
        };
        if let Some(refusal) = target.activation_refusal(&keys, published_by) {
            return Ok(Err(refusal));
        }
        let at = IssuerSigningKey::activation_time(&keys, now);
        sqlx::query(
            "UPDATE oidc_issuer_signing_keys SET activated_at = ?
             WHERE issuer_id = ? AND generation = ?",
        )
        .bind(fmt_dt(&at))
        .bind(issuer)
        .bind(i64::from(target.generation))
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("activate issuer signing key: {e}")))?;
        let activated = IssuerSigningKey {
            activated_at: Some(at),
            ..target.clone()
        };
        Self::commit_mutation(tx, &format!("oidc_issuer:{issuer}"), audit).await?;
        Ok(Ok(activated))
    }

    pub(crate) async fn oidc_issuer_signing_keys_impl(
        &self,
        issuer: IssuerId,
    ) -> SidResult<Vec<IssuerSigningKey>> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| SidError::Storage(format!("oidc issuer signing keys: {e}")))?;
        signing_keys(&mut conn, issuer).await
    }

    pub(crate) async fn list_oidc_issuers_impl(&self) -> SidResult<Vec<OidcIssuer>> {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {ISSUER_COLUMNS} FROM oidc_issuers ORDER BY created_at, id"
        )))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("oidc issuers: {e}")))?
        .iter()
        .map(issuer_from_row)
        .collect()
    }

    pub(crate) async fn import_oidc_issuer_impl(
        &self,
        issuer: &OidcIssuer,
        keys: &[IssuerSigningKey],
        audit: MutationContext,
    ) -> SidResult<bool> {
        issuer.check_keys(keys)?;
        // The write transaction holds the database write lock: what is read
        // here is what the restore commits against.
        let mut tx = self.begin_write().await?;
        let stored = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {ISSUER_COLUMNS} FROM oidc_issuers WHERE id = ?"
        )))
        .bind(issuer.id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("import oidc issuer: {e}")))?;
        if let Some(stored) = stored {
            let same = issuer_from_row(&stored)? == *issuer
                && signing_keys(&mut tx, issuer.id).await? == keys;
            return if same {
                Ok(false)
            } else {
                Err(SidError::Conflict(format!(
                    "issuer {} is stored differently",
                    issuer.id
                )))
            };
        }
        sqlx::query(
            "INSERT INTO oidc_issuers (id, handle, canonical_url, authority, recipient_org, created_at)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(issuer.id)
        .bind(issuer.handle.as_str())
        .bind(&issuer.canonical_url)
        .bind(issuer.authority.as_str())
        .bind(issuer.recipient_org)
        .bind(fmt_dt(&issuer.created_at))
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("oidc issuer", e))?;
        for key in keys {
            insert_signing_key(&mut tx, key).await?;
        }
        Self::commit_mutation(tx, &format!("oidc_issuer:{}", issuer.id), audit).await?;
        Ok(true)
    }
}

/// Insert one signing key row on `conn`.
async fn insert_signing_key(
    conn: &mut sqlx::SqliteConnection,
    key: &IssuerSigningKey,
) -> SidResult<()> {
    let (public_key, public_exponent) = key.public_key.stored();
    sqlx::query(
        "INSERT INTO oidc_issuer_signing_keys
             (issuer_id, generation, key_id, algorithm, public_key, public_exponent,
              sealed_private_key, created_at, published_at, activated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(key.issuer_id)
    .bind(i64::from(key.generation))
    .bind(&key.key_id)
    .bind(key.algorithm().as_str())
    .bind(public_key)
    .bind(public_exponent)
    .bind(&key.sealed_private_key)
    .bind(fmt_dt(&key.created_at))
    .bind(fmt_dt_opt(key.published_at))
    .bind(fmt_dt_opt(key.activated_at))
    .execute(&mut *conn)
    .await
    .map_err(|e| insert_error("oidc issuer signing key", e))?;
    Ok(())
}

/// Every signing key of `issuer` on `conn`, ascending by generation.
async fn signing_keys(
    conn: &mut sqlx::SqliteConnection,
    issuer: IssuerId,
) -> SidResult<Vec<IssuerSigningKey>> {
    let rows = sqlx::query(
        "SELECT issuer_id, generation, key_id, algorithm, public_key, public_exponent,
                sealed_private_key, created_at, published_at, activated_at
         FROM oidc_issuer_signing_keys WHERE issuer_id = ? ORDER BY generation",
    )
    .bind(issuer)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| SidError::Storage(format!("oidc issuer signing keys: {e}")))?;
    rows.iter()
        .map(|row| {
            let issuer_id: IssuerId = col(row, "issuer_id")?;
            let stored = |what: &str| {
                SidError::Storage(format!("signing key of issuer {issuer_id}: {what}"))
            };
            let generation: i64 = col(row, "generation")?;
            Ok(IssuerSigningKey {
                issuer_id,
                generation: u32::try_from(generation)
                    .map_err(|_| stored("generation out of range"))?,
                key_id: col(row, "key_id")?,
                public_key: IssuerPublicKey::from_stored(
                    parsed_col(row, "algorithm")?,
                    col(row, "public_key")?,
                    col(row, "public_exponent")?,
                )?,
                sealed_private_key: col(row, "sealed_private_key")?,
                created_at: dt_col(row, "created_at")?,
                published_at: dt_col_opt(row, "published_at")?,
                activated_at: dt_col_opt(row, "activated_at")?,
            })
        })
        .collect()
}
