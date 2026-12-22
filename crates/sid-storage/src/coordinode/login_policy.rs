// SPDX-License-Identifier: AGPL-3.0-only
//! The installation's login-policy epoch in CoordiNode: one node, advanced
//! by every policy write of the host and held by every session or code
//! decided under a policy, so a policy write committed meanwhile refuses it.

#[cfg(feature = "storage-coordinode")]
use coordinode_embed::TransactionId;
use sid_core::{Error as SidError, Result as SidResult};

#[cfg(feature = "storage-coordinode")]
use super::storage;
use super::{CoordinodeBackend, Params, Statements, get_int, hold_first};

/// Fail with `Fenced` unless the login-policy epoch is still `epoch`; the
/// epoch is held for the commit.
pub(super) fn check_fence(tx: &Statements<'_>, epoch: i64) -> SidResult<()> {
    let rows = tx.run(
        "MATCH (e:SidLoginPolicyEpoch) WHERE e.id = 1 RETURN id(e) AS node, e.epoch AS epoch",
        Params::default(),
    )?;
    let current = rows.first().map(|row| get_int(row, "epoch")).transpose()?;
    if current != Some(epoch) || !hold_first(tx, &rows)? {
        return Err(SidError::Fenced(
            "the login policy changed since it was read".into(),
        ));
    }
    Ok(())
}

/// Advance the login-policy epoch in `tx`: a sign-in decided under the
/// earlier one no longer commits. The first policy write of any kind starts
/// it; one racing this one makes the transaction run again.
pub(super) fn advance_epoch(tx: &Statements<'_>) -> SidResult<()> {
    let advanced = tx.run(
        "MATCH (e:SidLoginPolicyEpoch) WHERE e.id = 1 SET e.epoch = e.epoch + 1
         RETURN e.epoch AS epoch",
        Params::default(),
    )?;
    if advanced.is_empty() {
        tx.create_absent(
            "CREATE (e:SidLoginPolicyEpoch {id: 1, epoch: 1})",
            Params::default(),
        )?;
    }
    Ok(())
}

/// The one scope login settings are stored for.
fn settings_scope() -> coordinode_core::graph::types::Value {
    coordinode_core::graph::types::Value::String("installation".into())
}

/// What a read of the stored settings returns of them.
const SETTINGS: &str = "s.allow_personal_profiles AS personal,
    s.allow_foreign_corporate_profiles AS corporate,
    s.admitted_sources AS sources, s.status_policy AS status_policy,
    s.revision AS revision, s.source_names AS source_names,
    s.pending_comparison AS pending_comparison,
    s.platform_admissions AS platform_admissions";

/// The stored settings of `row`, read with [`SETTINGS`].
fn stored(row: &super::Row) -> SidResult<sid_core::models::LoginSettings> {
    let corrupt = |what: &str| SidError::Storage(format!("stored login settings: {what}"));
    let reason = super::get_opt_int(row, "pending_comparison")?
        .map(|code| u8::try_from(code).map_err(|_| corrupt("an unknown comparison reason")))
        .transpose()?;
    let platform = super::get_opt_bytes(row, "platform_admissions")?;
    let pending_comparison =
        sid_core::models::PendingComparison::from_columns(reason, platform.as_deref())
            .map_err(|e| corrupt(&e.to_string()))?;
    Ok(sid_core::models::LoginSettings {
        pending_comparison,
        allow_personal_profiles: super::get_bool(row, "personal")?,
        allow_foreign_corporate_profiles: super::get_bool(row, "corporate")?,
        admitted_sources: sid_core::models::AdmittedSources::from_bytes(&super::get_bytes(
            row, "sources",
        )?)
        .map_err(|e| corrupt(&e.to_string()))?,
        status_policy: sid_core::models::StatusPolicy::from_tag(&super::get_bytes(
            row,
            "status_policy",
        )?)
        .ok_or_else(|| corrupt("a status policy no policy encodes"))?,
        revision: u64::try_from(get_int(row, "revision")?)
            .map_err(|_| corrupt("negative revision"))?,
        source_names: sid_core::models::SourceNames::from_bytes(&super::get_bytes(
            row,
            "source_names",
        )?)
        .map_err(|e| corrupt(&e.to_string()))?,
    })
}

/// The values of `settings` as a write binds them.
fn values(settings: &sid_core::models::LoginSettings) -> SidResult<Params> {
    use coordinode_core::graph::types::Value;
    let revision = i64::try_from(settings.revision)
        .map_err(|_| SidError::Validation("login settings revision out of range".into()))?;
    let (reason, platform) =
        sid_core::models::PendingComparison::columns(settings.pending_comparison.as_ref());
    Ok(Params::default()
        .with("scope", settings_scope())
        .with("personal", Value::Bool(settings.allow_personal_profiles))
        .with(
            "corporate",
            Value::Bool(settings.allow_foreign_corporate_profiles),
        )
        // Organization ids one after another, 16 bytes each, in id order.
        .with(
            "sources",
            Value::Binary(settings.admitted_sources.to_bytes()),
        )
        // What must be known of withdrawals, as the policy's encoding.
        .with(
            "status_policy",
            Value::Binary(settings.status_policy.tag().to_vec()),
        )
        .with("revision", Value::Int(revision))
        // Local names of the admitted organizations, as SourceNames writes them.
        .with(
            "source_names",
            Value::Binary(settings.source_names.to_bytes()),
        )
        // Why the settings wait for comparison, as ComparisonReason::code,
        // and what the platform accepted, as PlatformAdmissions writes it.
        .with(
            "pending_comparison",
            reason.map_or(Value::Null, |code| Value::Int(i64::from(code))),
        )
        .with(
            "platform_admissions",
            platform.map_or(Value::Null, Value::Binary),
        )
        .with("now", super::time(jiff::Timestamp::now())))
}

/// Creates the settings node from [`values`].
const CREATE_SETTINGS: &str = "CREATE (s:SidLoginSettings {scope: $scope,
    allow_personal_profiles: $personal,
    allow_foreign_corporate_profiles: $corporate,
    admitted_sources: $sources, status_policy: $status_policy,
    revision: $revision, source_names: $source_names,
    pending_comparison: $pending_comparison,
    platform_admissions: $platform_admissions, updated_at: $now})";

/// The reference accounts of the outside identities admitted from `origin`
/// that hold a session now, read in `tx`: the assignment of their trusted
/// issuer's subject names the origin. Accounts without a session are not
/// visited, and the installation's own Profiles are never among them.
fn admitted_from(
    tx: &super::Statements<'_>,
    origin: sid_core::models::Origin,
) -> SidResult<Vec<sid_core::models::ProfileId>> {
    let rows = match origin {
        sid_core::models::Origin::Personal => tx.run(
            "MATCH (p:SidPrincipal), (s:SidSession)
             WHERE p.principal_type = 'federated_subject'
               AND p.issuing_organization IS NULL
               AND s.profile_id = p.assigned_profile_id
             RETURN DISTINCT p.assigned_profile_id AS profile",
            Params::default(),
        )?,
        sid_core::models::Origin::Corporate(org) => tx.run(
            "MATCH (p:SidPrincipal), (s:SidSession)
             WHERE p.principal_type = 'federated_subject'
               AND p.issuing_organization = $source
               AND s.profile_id = p.assigned_profile_id
             RETURN DISTINCT p.assigned_profile_id AS profile",
            Params::default().with("source", super::uuid(&org.into_uuid())),
        )?,
    };
    let mut profiles = Vec::new();
    for row in &rows {
        let profile: sid_core::models::ProfileId = super::get_id(row, "profile")?;
        if super::profile::get(tx, profile)?
            .is_some_and(|p| p.profile_type == sid_core::models::ProfileType::Federated)
        {
            profiles.push(profile);
        }
    }
    Ok(profiles)
}

impl CoordinodeBackend {
    /// Advance the login-policy epoch in `tx`, a transaction of the host's
    /// policy write on this database, and return the new epoch: decisions
    /// taken under the earlier one no longer commit. The first write starts
    /// it at 1. Blocks the calling thread, as the host's own statements do.
    #[cfg(feature = "storage-coordinode")]
    pub fn advance_login_policy_epoch_in(&self, tx: TransactionId) -> SidResult<i64> {
        let db = self.embedded()?;
        let run = |query: &str| {
            db.execute_in_transaction(tx, query, Some(Params::default().0))
                .map_err(storage)
        };
        let advanced = run(
            "MATCH (e:SidLoginPolicyEpoch) WHERE e.id = 1 SET e.epoch = e.epoch + 1
             RETURN e.epoch AS epoch",
        )?;
        let rows = if advanced.is_empty() {
            // Concurrent first writes create one unique node: all but one
            // commit conflict.
            run("CREATE (e:SidLoginPolicyEpoch {id: 1, epoch: 1}) RETURN e.epoch AS epoch")?
        } else {
            advanced
        };
        rows.first()
            .map(|row| get_int(row, "epoch"))
            .transpose()?
            .ok_or_else(|| SidError::Storage("login policy epoch not written".into()))
    }

    /// The current login-policy epoch; none before any policy write.
    pub async fn login_policy_epoch(&self) -> SidResult<Option<i64>> {
        self.read(|tx| {
            let rows = tx.run(
                "MATCH (e:SidLoginPolicyEpoch) WHERE e.id = 1 RETURN e.epoch AS epoch",
                Params::default(),
            )?;
            rows.first().map(|row| get_int(row, "epoch")).transpose()
        })
        .await
    }

    pub(super) async fn login_settings(
        &self,
    ) -> SidResult<Option<sid_core::models::LoginSettings>> {
        self.read(|tx| {
            let rows = tx.run(
                &format!("MATCH (s:SidLoginSettings) WHERE s.scope = $scope RETURN {SETTINGS}"),
                Params::default().with("scope", settings_scope()),
            )?;
            rows.first().map(stored).transpose()
        })
        .await
    }

    pub(super) async fn set_login_settings(
        &self,
        settings: &sid_core::models::LoginSettings,
        expected: Option<&sid_core::models::LoginSettings>,
        ctx: sid_core::models::MutationContext,
    ) -> SidResult<bool> {
        let settings = settings.clone();
        let expected = expected.cloned();
        self.transaction(move |tx| {
            let mut ctx = ctx.clone();
            // The stored settings, held for the commit: a write committed
            // meanwhile conflicts with this one.
            let rows = tx.run(
                &format!(
                    "MATCH (s:SidLoginSettings) WHERE s.scope = $scope
                     RETURN id(s) AS node, {SETTINGS}"
                ),
                Params::default().with("scope", settings_scope()),
            )?;
            let held = rows.first().map(stored).transpose()?;
            if held != expected || (held.is_some() && !hold_first(tx, &rows)?) {
                return Ok(super::Decision::Abandon(false));
            }
            // A confirmation commits only while its record's certificate is
            // held, the enrollment held with it for the commit.
            if let Some(record) =
                sid_core::models::LoginSettings::confirmed_record(expected.as_ref(), &settings)
                && !record.is_for(super::site_enrollment::held_certificate(tx)?.as_deref())
            {
                return Ok(super::Decision::Abandon(false));
            }
            let updated = tx.run(
                "MATCH (s:SidLoginSettings) WHERE s.scope = $scope
                 SET s.allow_personal_profiles = $personal,
                     s.allow_foreign_corporate_profiles = $corporate,
                     s.admitted_sources = $sources, s.status_policy = $status_policy,
                     s.revision = $revision, s.source_names = $source_names,
                     s.pending_comparison = $pending_comparison,
                     s.platform_admissions = $platform_admissions,
                     s.updated_at = $now
                 RETURN s.scope AS scope",
                values(&settings)?,
            )?;
            if updated.is_empty() {
                // Another first write may have created the node since this
                // transaction looked: it then runs again, finds settings it
                // did not expect and writes nothing.
                tx.create_absent(CREATE_SETTINGS, values(&settings)?)?;
            }
            // A change of local names alone decides no sign-in differently:
            // the epoch, and the sign-ins in progress under it, stay.
            if expected
                .as_ref()
                .is_some_and(|held| held.same_admission(&settings))
            {
                super::finalize(tx, "installation:login_settings", ctx)?;
                return Ok(super::Decision::Commit(true));
            }
            // A sign-in decided under the earlier settings no longer commits.
            advance_epoch(tx)?;
            // The sessions of outside identities this write no longer admits
            // end with it, owing what every ended session owes; their
            // accounts, assignments, rights and kept disclosures stay.
            let end = sid_core::models::LoginSettings::withdrawal_end();
            for origin in
                sid_core::models::LoginSettings::withdrawn_by(expected.as_ref(), &settings)
            {
                for profile in admitted_from(tx, origin)? {
                    super::session::end_profile_sessions(tx, profile, &end, &mut ctx)?;
                }
            }
            super::finalize(tx, "installation:login_settings", ctx)?;
            Ok(super::Decision::Commit(true))
        })
        .await
    }

    pub(super) async fn import_login_settings(
        &self,
        settings: &sid_core::models::LoginSettings,
        ctx: sid_core::models::MutationContext,
    ) -> SidResult<bool> {
        let settings = settings.clone();
        self.transaction(move |tx| {
            let rows = tx.run(
                &format!("MATCH (s:SidLoginSettings) WHERE s.scope = $scope RETURN {SETTINGS}"),
                Params::default().with("scope", settings_scope()),
            )?;
            if let Some(row) = rows.first() {
                return crate::transfer_repeat(&stored(row)?, &settings, "login settings")
                    .map(super::Decision::Abandon);
            }
            // Concurrent importers meet on the unique node.
            tx.create_absent(CREATE_SETTINGS, values(&settings)?)?;
            super::finalize(tx, "installation:login_settings", ctx.clone())?;
            Ok(super::Decision::Commit(true))
        })
        .await
    }

    pub(super) async fn import_login_policy_epoch(
        &self,
        epoch: i64,
        ctx: sid_core::models::MutationContext,
    ) -> SidResult<bool> {
        self.transaction(move |tx| {
            let rows = tx.run(
                "MATCH (e:SidLoginPolicyEpoch) WHERE e.id = 1 RETURN e.epoch AS epoch",
                Params::default(),
            )?;
            if let Some(row) = rows.first() {
                return crate::transfer_repeat(
                    &get_int(row, "epoch")?,
                    &epoch,
                    "login policy epoch",
                )
                .map(super::Decision::Abandon);
            }
            // Concurrent importers meet on the unique node.
            tx.run(
                "CREATE (e:SidLoginPolicyEpoch {id: 1, epoch: $epoch})",
                Params::default().with("epoch", coordinode_core::graph::types::Value::Int(epoch)),
            )?;
            super::finalize(tx, "installation:login_policy", ctx.clone())?;
            Ok(super::Decision::Commit(true))
        })
        .await
    }
}
