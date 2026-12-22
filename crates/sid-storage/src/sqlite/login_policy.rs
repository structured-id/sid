// SPDX-License-Identifier: AGPL-3.0-only
//! The installation's login-policy epoch for the SQLite backend: advanced by
//! every policy write of the host, checked by every session or code decided
//! under a policy, both inside the single writer's transaction.

use sid_core::{Error as SidError, Result as SidResult};

use super::SqliteBackend;

type Tx<'a> = sqlx::Transaction<'a, sqlx::Sqlite>;

/// The stored login settings row: both admission switches, the admitted
/// sources, the status policy, the revision, the sources' local names and
/// why the settings wait for comparison and with what, if they do.
type SettingsRow = (
    bool,
    bool,
    Vec<u8>,
    Vec<u8>,
    i64,
    Vec<u8>,
    Option<i64>,
    Option<Vec<u8>>,
);

/// The stored login settings read on `executor`; none before they were set.
async fn stored_settings<'e, E>(executor: E) -> SidResult<Option<sid_core::models::LoginSettings>>
where
    E: sqlx::SqliteExecutor<'e>,
{
    let row: Option<SettingsRow> = sqlx::query_as(
        "SELECT allow_personal_profiles, allow_foreign_corporate_profiles,
                admitted_sources, status_policy, revision, source_names, pending_comparison,
                platform_admissions
         FROM login_settings WHERE scope = 'installation'",
    )
    .fetch_optional(executor)
    .await
    .map_err(|e| SidError::Storage(format!("read login settings: {e}")))?;
    row.map(
        |(personal, corporate, sources, policy, revision, names, pending, platform)| {
            let corrupt = |what: &str| SidError::Storage(format!("stored login settings: {what}"));
            let reason = pending
                .map(|code| u8::try_from(code).map_err(|_| corrupt("an unknown comparison reason")))
                .transpose()?;
            let pending_comparison =
                sid_core::models::PendingComparison::from_columns(reason, platform.as_deref())
                    .map_err(|e| corrupt(&e.to_string()))?;
            Ok(sid_core::models::LoginSettings {
                pending_comparison,
                allow_personal_profiles: personal,
                allow_foreign_corporate_profiles: corporate,
                admitted_sources: sid_core::models::AdmittedSources::from_bytes(&sources)
                    .map_err(|e| corrupt(&e.to_string()))?,
                status_policy: sid_core::models::StatusPolicy::from_tag(&policy)
                    .ok_or_else(|| corrupt("a status policy no policy encodes"))?,
                revision: u64::try_from(revision).map_err(|_| corrupt("negative revision"))?,
                source_names: sid_core::models::SourceNames::from_bytes(&names)
                    .map_err(|e| corrupt(&e.to_string()))?,
            })
        },
    )
    .transpose()
}

/// Why the settings wait for comparison and with what, as the INTEGER and
/// BLOB columns hold it.
fn pending_comparison(
    settings: &sid_core::models::LoginSettings,
) -> (Option<i64>, Option<Vec<u8>>) {
    let (reason, platform) =
        sid_core::models::PendingComparison::columns(settings.pending_comparison.as_ref());
    (reason.map(i64::from), platform)
}

/// The settings' revision as the INTEGER column holds it.
fn revision(settings: &sid_core::models::LoginSettings) -> SidResult<i64> {
    i64::try_from(settings.revision)
        .map_err(|_| SidError::Validation("login settings revision out of range".into()))
}

/// Fail with `Fenced` unless the login-policy epoch is still `epoch`, read in
/// the write transaction (which holds the database write lock, so no policy
/// write lands before this commit).
pub(super) async fn check_fence(tx: &mut Tx<'_>, epoch: i64) -> SidResult<()> {
    let current: Option<i64> =
        sqlx::query_scalar("SELECT epoch FROM login_policy_epoch WHERE id = 1")
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| SidError::Storage(format!("check login policy fence: {e}")))?;
    if current == Some(epoch) {
        Ok(())
    } else {
        Err(SidError::Fenced(
            "the login policy changed since it was read".into(),
        ))
    }
}

impl SqliteBackend {
    /// Advance the login-policy epoch in `tx`, a host's policy write started
    /// with [`SqliteBackend::begin_write_on`], and return the new epoch:
    /// decisions taken under the earlier one no longer commit. The first
    /// write starts it at 1.
    pub async fn advance_login_policy_epoch(tx: &mut Tx<'_>) -> SidResult<i64> {
        sqlx::query_scalar(
            "INSERT INTO login_policy_epoch (id, epoch) VALUES (1, 1)
             ON CONFLICT (id) DO UPDATE SET epoch = login_policy_epoch.epoch + 1
             RETURNING epoch",
        )
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| SidError::Storage(format!("advance login policy epoch: {e}")))
    }

    /// Hold `reference` as an organization this installation issues to, in
    /// `tx`, the transaction of the write that makes it known (started with
    /// [`SqliteBackend::begin_write_on`]); the audit is that write's. Returns
    /// whether it was written: one already held writes nothing, and this
    /// installation's own organization is a `Conflict`.
    pub async fn hold_organization_reference_in(
        tx: &mut Tx<'_>,
        reference: &sid_core::models::OrganizationReference,
    ) -> SidResult<bool> {
        let org = reference.id;
        let held: Option<bool> =
            sqlx::query_scalar("SELECT is_instance FROM organizations WHERE id = ?")
                .bind(org)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| SidError::Storage(e.to_string()))?;
        match held {
            Some(true) => Err(SidError::Conflict(format!(
                "organization {org} is this installation's own"
            ))),
            Some(false) => Ok(false),
            None => {
                sqlx::query(
                    "INSERT INTO organizations (id, is_instance, created_at) VALUES (?, 0, ?)",
                )
                .bind(org)
                .bind(super::fmt_dt(&reference.created_at))
                .execute(&mut **tx)
                .await
                .map_err(|e| SidError::Storage(e.to_string()))?;
                Ok(true)
            }
        }
    }

    /// The current login-policy epoch read on `executor`; none before any
    /// policy write.
    pub async fn login_policy_epoch<'e, E>(executor: E) -> SidResult<Option<i64>>
    where
        E: sqlx::SqliteExecutor<'e>,
    {
        sqlx::query_scalar("SELECT epoch FROM login_policy_epoch WHERE id = 1")
            .fetch_optional(executor)
            .await
            .map_err(|e| SidError::Storage(format!("read login policy epoch: {e}")))
    }

    pub(crate) async fn login_settings_impl(
        &self,
    ) -> SidResult<Option<sid_core::models::LoginSettings>> {
        stored_settings(&self.pool).await
    }

    pub(crate) async fn set_login_settings_impl(
        &self,
        settings: &sid_core::models::LoginSettings,
        expected: Option<&sid_core::models::LoginSettings>,
        mut ctx: sid_core::models::MutationContext,
    ) -> SidResult<bool> {
        // The write lock is held from here: what is read below is what this
        // write replaces.
        let pending = pending_comparison(settings);
        let mut tx = self.begin_write().await?;
        if stored_settings(&mut *tx).await?.as_ref() != expected {
            return Ok(false);
        }
        // A confirmation commits only while its record's certificate is
        // held, read under the same write lock as any renewal takes.
        if let Some(record) = sid_core::models::LoginSettings::confirmed_record(expected, settings)
            && !record.is_for(
                super::site_enrollment::held_certificate(&mut *tx)
                    .await?
                    .as_deref(),
            )
        {
            return Ok(false);
        }
        sqlx::query(
            "INSERT INTO login_settings (scope, allow_personal_profiles,
                 allow_foreign_corporate_profiles, admitted_sources, status_policy, revision,
                 source_names, pending_comparison, platform_admissions, updated_at)
             VALUES ('installation', ?, ?, ?, ?, ?, ?, ?, ?,
                     strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
             ON CONFLICT (scope) DO UPDATE SET
                 allow_personal_profiles = excluded.allow_personal_profiles,
                 allow_foreign_corporate_profiles = excluded.allow_foreign_corporate_profiles,
                 admitted_sources = excluded.admitted_sources,
                 status_policy = excluded.status_policy,
                 revision = excluded.revision,
                 source_names = excluded.source_names,
                 pending_comparison = excluded.pending_comparison,
                 platform_admissions = excluded.platform_admissions,
                 updated_at = excluded.updated_at",
        )
        .bind(settings.allow_personal_profiles)
        .bind(settings.allow_foreign_corporate_profiles)
        .bind(settings.admitted_sources.to_bytes())
        .bind(settings.status_policy.tag().as_slice())
        .bind(revision(settings)?)
        .bind(settings.source_names.to_bytes())
        .bind(pending.0)
        .bind(pending.1)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("write login settings: {e}")))?;
        // A change of local names alone decides no sign-in differently: the
        // epoch, and the sign-ins in progress under it, stay.
        if expected.is_some_and(|held| held.same_admission(settings)) {
            Self::commit_mutation(tx, "installation:login_settings", ctx).await?;
            return Ok(true);
        }
        // A sign-in decided under the earlier settings no longer commits.
        Self::advance_login_policy_epoch(&mut tx).await?;
        // The sessions of outside identities this write no longer admits end
        // with it, owing what every ended session owes; their accounts,
        // assignments, rights and kept disclosures stay.
        let end = sid_core::models::LoginSettings::withdrawal_end();
        for origin in sid_core::models::LoginSettings::withdrawn_by(expected, settings) {
            super::directory::end_admitted_sessions(&mut tx, origin, &end, &mut ctx).await?;
        }
        Self::commit_mutation(tx, "installation:login_settings", ctx).await?;
        Ok(true)
    }

    pub(crate) async fn import_login_settings_impl(
        &self,
        settings: &sid_core::models::LoginSettings,
        ctx: sid_core::models::MutationContext,
    ) -> SidResult<bool> {
        let pending = pending_comparison(settings);
        let mut tx = self.begin_write().await?;
        if let Some(held) = stored_settings(&mut *tx).await? {
            return crate::transfer_repeat(&held, settings, "login settings");
        }
        sqlx::query(
            "INSERT INTO login_settings (scope, allow_personal_profiles,
                 allow_foreign_corporate_profiles, admitted_sources, status_policy, revision,
                 source_names, pending_comparison, platform_admissions)
             VALUES ('installation', ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(settings.allow_personal_profiles)
        .bind(settings.allow_foreign_corporate_profiles)
        .bind(settings.admitted_sources.to_bytes())
        .bind(settings.status_policy.tag().as_slice())
        .bind(revision(settings)?)
        .bind(settings.source_names.to_bytes())
        .bind(pending.0)
        .bind(pending.1)
        .execute(&mut *tx)
        .await
        .map_err(|e| super::insert_error("login settings", e))?;
        Self::commit_mutation(tx, "installation:login_settings", ctx).await?;
        Ok(true)
    }

    pub(crate) async fn import_login_policy_epoch_impl(
        &self,
        epoch: i64,
        ctx: sid_core::models::MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self.begin_write().await?;
        if let Some(held) = Self::login_policy_epoch(&mut *tx).await? {
            return crate::transfer_repeat(&held, &epoch, "login policy epoch");
        }
        sqlx::query("INSERT INTO login_policy_epoch (id, epoch) VALUES (1, ?)")
            .bind(epoch)
            .execute(&mut *tx)
            .await
            .map_err(|e| super::insert_error("login policy epoch", e))?;
        Self::commit_mutation(tx, "installation:login_policy", ctx).await?;
        Ok(true)
    }
}
