// SPDX-License-Identifier: AGPL-3.0-only
//! Profile, Principal, Credential, and ProfileMetadata operations for SQLite backend.

use sid_core::{
    Error as SidError, Result as SidResult,
    models::{
        Credential, CredentialData, CredentialId, CredentialType, HistoryCommit, MutationContext,
        NewRegistration, Principal, PrincipalId, PrincipalType, Profile, ProfileEmail,
        ProfileEmailId, ProfileId, ProfileMetadata, ProfilePhone, ProfilePhoneId,
        RegistrationTarget,
    },
};
use sqlx::Row;

use crate::CENTRALLY_MANAGED_SQL;

/// Consumes the admin claim stored under the first bound name with the second
/// bound (sealed) value, only on a self-managed installation; the PostgreSQL
/// backend's statement states the contract.
const CONSUME_ADMIN_CLAIM_SQL: &str = "DELETE FROM instance_secrets
     WHERE name = ? AND sealed = ? AND NOT EXISTS (SELECT 1 FROM bootstrap_policy)";

use super::{
    SqliteBackend, col, dt_col, dt_col_opt, fmt_dt, fmt_dt_opt, insert_error, parsed_col, uuid_col,
};

/// The installation's prepared administrative account and whether its claim
/// was completed, read on `executor`; `None` until one is prepared.
async fn administrative_work<'e, E>(
    executor: E,
) -> SidResult<Option<sid_core::models::AdministrativeWork>>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let row: Option<(ProfileId, bool, Option<ProfileId>)> = sqlx::query_as(
        "SELECT administrative_work, claimed_at IS NOT NULL, holder FROM installation_claim",
    )
    .fetch_optional(executor)
    .await
    .map_err(|e| SidError::Storage(format!("installation claim: {e}")))?;
    Ok(row.map(
        |(profile, claimed, holder)| sid_core::models::AdministrativeWork {
            profile,
            claimed,
            holder,
        },
    ))
}

/// Complete the claim of the prepared account `profile` on `conn`, inside
/// the write transaction that consumed the claim. `false`, with nothing
/// written, unless `profile` is the prepared account and its claim is still
/// open.
async fn complete_installation_claim(
    conn: &mut sqlx::SqliteConnection,
    profile: ProfileId,
) -> SidResult<bool> {
    let completed = sqlx::query(
        "UPDATE installation_claim
         SET claimed_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE administrative_work = ? AND claimed_at IS NULL",
    )
    .bind(profile)
    .execute(conn)
    .await
    .map_err(|e| SidError::Storage(format!("complete the installation claim: {e}")))?
    .rows_affected();
    Ok(completed == 1)
}

/// The stored enrollment policy, read on `conn`; the allowed domains are a
/// JSON array.
pub(super) async fn stored_enrollment_policy(
    conn: &mut sqlx::SqliteConnection,
) -> SidResult<Option<sid_core::models::EnrollmentPolicy>> {
    let row: Option<(String, String, bool, i64, i64)> =
        sqlx::query_as(crate::ENROLLMENT_POLICY_SQL)
            .fetch_optional(conn)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
    row.map(|(mode, domains, track_source, max_uses, expiry_hours)| {
        let allowed_domains = serde_json::from_str(&domains)
            .map_err(|e| SidError::Storage(format!("stored enrollment policy domains: {e}")))?;
        crate::enrollment_policy_from_row(
            &mode,
            allowed_domains,
            track_source,
            max_uses,
            expiry_hours,
        )
    })
    .transpose()
}

/// Admit a self-registration in its own write transaction `tx`, which holds
/// the database lock: decide it by the policy stored now and spend its
/// invite when the mode asks for one, recording that use in the invite's
/// audit chain as `registration`'s actor; returns the source that same
/// policy records and the invite spent. The PostgreSQL backend states the
/// contract.
async fn admit_registration(
    tx: &mut sqlx::SqliteConnection,
    gate: &sid_core::models::EnrollmentGate,
    given: Option<&sid_core::models::RegistrationSource>,
    registration: &sid_core::models::AuditEntry,
) -> SidResult<(
    Option<sid_core::models::RegistrationSource>,
    Option<sid_core::models::InviteId>,
)> {
    use sid_core::enrollment::EnrollmentDenialReason;
    use sid_core::models::PresentedInvite;
    let stored = stored_enrollment_policy(&mut *tx).await?;
    let admission = gate
        .admit(stored)
        .map_err(SidError::RegistrationRestricted)?;
    // Before the use below, which may be the invite's last.
    if let Some(invite) = gate.mailbox_confirmed_by {
        let now = fmt_dt(&jiff::Timestamp::now());
        let marked = sqlx::query(
            "UPDATE invites SET mailbox_confirmed_at = ?1 \
             WHERE id = ?2 AND mailbox_confirmed_at IS NULL AND active = 1 \
               AND (max_uses = 0 OR use_count < max_uses) \
               AND (expires_at IS NULL OR expires_at > ?1)",
        )
        .bind(now)
        .bind(invite)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("use a mailbox confirmation: {e}")))?;
        if marked.rows_affected() == 0 {
            return Err(SidError::RegistrationRestricted(
                EnrollmentDenialReason::InviteInvalid,
            ));
        }
        super::audit::SqliteAuditLog::log_in_conn(
            tx,
            &format!("invite:{invite}"),
            crate::invite_mailbox_entry(registration, invite),
        )
        .await
        .map_err(|e| SidError::Storage(format!("Audit log failed: {e}")))?;
    }
    let Some(presented) = admission.invite else {
        return Ok((admission.source(given, None), None));
    };
    let spend = match presented {
        PresentedInvite::Code(code) => sqlx::query(
            "UPDATE invites SET use_count = use_count + 1 \
             WHERE UPPER(code) = ? AND active = 1 \
               AND (max_uses = 0 OR use_count < max_uses) \
               AND (expires_at IS NULL OR expires_at > ?) \
             RETURNING id",
        )
        .bind(code.trim().to_uppercase()),
        PresentedInvite::ConfirmedHolder(id) => sqlx::query(
            "UPDATE invites SET use_count = use_count + 1 \
             WHERE id = ? AND active = 1 \
               AND (max_uses = 0 OR use_count < max_uses) \
               AND (expires_at IS NULL OR expires_at > ?) \
             RETURNING id",
        )
        .bind(*id),
    };
    let spent = spend
        .bind(fmt_dt(&jiff::Timestamp::now()))
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("spend invite: {e}")))?;
    let Some(spent) = spent else {
        return Err(SidError::RegistrationRestricted(
            EnrollmentDenialReason::InviteInvalid,
        ));
    };
    let invite: sid_core::models::InviteId = col(&spent, "id")?;
    super::audit::SqliteAuditLog::log_in_conn(
        tx,
        &format!("invite:{invite}"),
        crate::invite_use_entry(registration, invite),
    )
    .await
    .map_err(|e| SidError::Storage(format!("Audit log failed: {e}")))?;
    Ok((admission.source(given, Some(invite)), Some(invite)))
}

/// Whether the policy stored now tracks registration sources, read in the
/// write transaction `tx`, which holds the database lock.
async fn policy_tracks_source(tx: &mut sqlx::SqliteConnection) -> SidResult<bool> {
    Ok(stored_enrollment_policy(&mut *tx).await?.map_or(
        sid_core::models::security_policy::CE_ENROLLMENT_TRACK_SOURCE,
        |p| p.track_source,
    ))
}

/// Insert a new credential; an existing id is a `Conflict`, never an update.
pub(super) async fn insert_credential<'e, E>(exec: E, credential: &Credential) -> SidResult<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let (verified, policy_version, artifact) =
        crate::policy_evidence::columns(&credential.policy_evidence)?;
    // A federated reference authenticates at its issuer: it holds no
    // credential here, by whichever path one would be added. Decided in the
    // statement that writes.
    let written = sqlx::query(
        "INSERT INTO credentials (id, profile_id, credential_type, status, data, label, policy_version, zkpp_verified, opaque_curve, legacy_algorithm, opaque_credential_identifier, zkpp_artifact, created_at, last_used_at)
         SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14
         WHERE NOT EXISTS (SELECT 1 FROM profiles WHERE id = ?2 AND profile_type = 'federated')",
    )
    .bind(credential.id.0)
    .bind(credential.profile_id)
    .bind(credential.credential_type.as_str())
    .bind(credential.status.as_str())
    .bind(credential.data.expose())
    .bind(&credential.label)
    .bind(policy_version)
    .bind(verified)
    .bind(credential.opaque_curve.map(|c| c as i32))
    .bind(&credential.legacy_algorithm)
    .bind(credential.opaque_credential_identifier.map(|id| id.to_vec()))
    .bind(artifact)
    .bind(fmt_dt(&credential.created_at))
    .bind(fmt_dt_opt(credential.last_used_at))
    .execute(exec)
    .await
    .map_err(|e| insert_error("credential", e))?
    .rows_affected();
    if written == 0 {
        return Err(SidError::InvalidState(
            crate::FEDERATED_HOLDS_NO_CREDENTIAL.into(),
        ));
    }
    Ok(())
}

/// Replace the profile's credentials of the types `credential` replaces (its
/// one password, its recovery-code set) with it, inside `tx`.
async fn replace_credential_in_tx(
    tx: &mut super::WriteTx,
    credential: &Credential,
) -> SidResult<()> {
    let replaced = credential.credential_type.replaces();
    if replaced.is_empty() {
        return Err(SidError::Validation(format!(
            "a {} credential is added, not replaced",
            credential.credential_type.as_str()
        )));
    }
    for kind in replaced {
        sqlx::query("DELETE FROM credentials WHERE profile_id = ? AND credential_type = ?")
            .bind(credential.profile_id)
            .bind(kind.as_str())
            .execute(&mut **tx)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
    }
    insert_credential(&mut **tx, credential).await
}

// ─── Row → Model converters ───

/// An unknown type, status, assurance or visibility is an error: reading an
/// unknown status as active would reopen a closed or suspended account.
fn row_to_profile(row: &sqlx::sqlite::SqliteRow) -> SidResult<Profile> {
    let roles: String = col(row, "roles")?;
    let revision: i64 = col(row, "revision")?;
    Ok(Profile {
        id: col(row, "id")?,
        profile_type: parsed_col(row, "profile_type")?,
        username: col(row, "username")?,
        given_name: col(row, "given_name")?,
        family_name: col(row, "family_name")?,
        middle_name: col(row, "middle_name")?,
        honorific_prefix: col(row, "honorific_prefix")?,
        honorific_suffix: col(row, "honorific_suffix")?,
        roles: roles.split_whitespace().map(String::from).collect(),
        status: parsed_col(row, "status")?,
        max_assurance: parsed_col(row, "max_assurance")?,
        visibility: parsed_col(row, "visibility")?,
        manager_id: col(row, "manager_id")?,
        migration_pending: col(row, "migration_pending")?,
        migration_started_at: dt_col_opt(row, "migration_started_at")?,
        migration_completed_at: dt_col_opt(row, "migration_completed_at")?,
        revision: u64::try_from(revision)
            .map_err(|e| SidError::Storage(format!("column revision: {e}")))?,
        created_at: dt_col(row, "created_at")?,
        updated_at: dt_col(row, "updated_at")?,
    })
}

/// Convert a JOINed row (principals + principal_bindings) to Principal domain model.
/// Expected aliases: pr.* for principal columns, pb.* for binding columns.
/// Query must SELECT pr.*, pb.profile_id AS pb_profile_id,
/// pb.is_primary AS pb_is_primary, pb.source_field AS pb_source_field, etc.
/// The principal is returned as its claiming Profile sees it (proof only for
/// the holder).
fn row_to_principal(row: &sqlx::sqlite::SqliteRow) -> SidResult<Principal> {
    let principal = Principal {
        id: principal_id(row)?,
        profile_id: col(row, "pb_profile_id")?,
        principal_type: principal_type(row)?,
        value: row.get("value"),
        verified: row.get::<bool, _>("verified"),
        verified_at: dt_col_opt(row, "verified_at")?,
        verification_expires: dt_col_opt(row, "verification_expires")?,
        assigned_profile_id: col(row, "assigned_profile_id")?,
        assignment_revision: col(row, "assignment_revision")?,
        email_policy_revision: col(row, "email_policy_revision")?,
        issuing_organization: col(row, "issuing_organization")?,
        // A binding's flag and source field are read as stored: one that
        // does not decode is damage, never "not primary" or "no source".
        is_primary: col(row, "pb_is_primary")?,
        source_field: col(row, "pb_source_field")?,
        source_email_id: opt_binding_source(row, "pb_source_email_id")?.map(ProfileEmailId),
        source_phone_id: opt_binding_source(row, "pb_source_phone_id")?.map(ProfilePhoneId),
        created_at: dt_col(row, "created_at")?,
        updated_at: dt_col(row, "updated_at")?,
    };
    Ok(principal.as_seen_by_subject())
}

/// The binding's source contact id `name`; `None` when the query selects no
/// binding columns or the binding has no such source.
fn opt_binding_source(row: &sqlx::sqlite::SqliteRow, name: &str) -> SidResult<Option<uuid::Uuid>> {
    use sqlx::Row;
    if row.try_column(name).is_err() {
        return Ok(None);
    }
    col(row, name)
}

fn principal_id(row: &sqlx::sqlite::SqliteRow) -> SidResult<PrincipalId> {
    Ok(PrincipalId(uuid_col(row, "id")?))
}

fn principal_type(row: &sqlx::sqlite::SqliteRow) -> SidResult<PrincipalType> {
    col::<String>(row, "principal_type")?
        .parse()
        .map_err(|e| SidError::Storage(format!("principal: {e}")))
}

fn row_to_credential(row: &sqlx::sqlite::SqliteRow) -> SidResult<Credential> {
    use sid_core::models::credential::CredentialStatus;

    // A type, status or id this build cannot read is refused: read as a
    // default it would sign in as a password or stay active after revocation.
    let credential_type: CredentialType = row
        .get::<String, _>("credential_type")
        .parse()
        .map_err(SidError::Storage)?;
    let status: CredentialStatus = row
        .get::<String, _>("status")
        .parse()
        .map_err(SidError::Storage)?;

    let data: Vec<u8> = row.get("data");

    Ok(Credential {
        id: CredentialId(uuid_col(row, "id")?),
        profile_id: col(row, "profile_id")?,
        credential_type,
        status,
        data: CredentialData::from(data),
        label: row.get("label"),
        created_at: dt_col(row, "created_at")?,
        last_used_at: dt_col_opt(row, "last_used_at")?,
        policy_evidence: crate::policy_evidence::from_columns(
            row.get::<bool, _>("zkpp_verified"),
            row.get::<Option<i32>, _>("policy_version"),
            row.get::<Option<Vec<u8>>, _>("zkpp_artifact"),
        )?,
        opaque_curve: row.get::<Option<i32>, _>("opaque_curve").map(|v| v as u8),
        opaque_credential_identifier: row
            .get::<Option<Vec<u8>>, _>("opaque_credential_identifier")
            .map(|bytes| {
                <[u8; 16]>::try_from(bytes).map_err(|_| {
                    SidError::Storage("column opaque_credential_identifier: not 16 bytes".into())
                })
            })
            .transpose()?,
        legacy_algorithm: row.get("legacy_algorithm"),
    })
}

fn row_to_profile_metadata(row: &sqlx::sqlite::SqliteRow) -> SidResult<ProfileMetadata> {
    // Stored metadata that is not JSON is corrupt, never a null value.
    let value: serde_json::Value = serde_json::from_str(&col::<String>(row, "value")?)
        .map_err(|e| SidError::Storage(format!("column value: not JSON: {e}")))?;

    Ok(ProfileMetadata {
        profile_id: col(row, "profile_id")?,
        key: row.get("key"),
        value,
        created_at: dt_col(row, "created_at")?,
        updated_at: dt_col(row, "updated_at")?,
    })
}

pub(super) fn row_to_profile_phone(row: &sqlx::sqlite::SqliteRow) -> SidResult<ProfilePhone> {
    Ok(ProfilePhone {
        id: ProfilePhoneId(uuid_col(row, "id")?),
        profile_id: col(row, "profile_id")?,
        e164: row.get::<i64, _>("e164") as u64,
        extension: row.get::<Option<i32>, _>("extension").map(|e| e as u32),
        label: parsed_col(row, "label")?,
        custom_label: row.get("custom_label"),
        is_primary: row.get::<bool, _>("is_primary"),
        can_receive_sms: row.get::<bool, _>("can_receive_sms"),
        can_receive_fax: row.get::<bool, _>("can_receive_fax"),
        can_receive_voice: row.get::<bool, _>("can_receive_voice"),
        verified: row.get::<bool, _>("verified"),
        verified_at: dt_col_opt(row, "verified_at")?,
        created_at: dt_col(row, "created_at")?,
        updated_at: dt_col(row, "updated_at")?,
    })
}

pub(super) fn row_to_profile_email(row: &sqlx::sqlite::SqliteRow) -> SidResult<ProfileEmail> {
    Ok(ProfileEmail {
        id: ProfileEmailId(uuid_col(row, "id")?),
        profile_id: col(row, "profile_id")?,
        email: row.get("email"),
        label: parsed_col(row, "label")?,
        custom_label: row.get("custom_label"),
        is_primary: row.get::<bool, _>("is_primary"),
        verified: row.get::<bool, _>("verified"),
        verified_at: dt_col_opt(row, "verified_at")?,
        code_confirmed_at: dt_col_opt(row, "code_confirmed_at")?,
        created_at: dt_col(row, "created_at")?,
        updated_at: dt_col(row, "updated_at")?,
    })
}

#[cfg(test)]
mod tests;

// ─── SqliteBackend impl methods ───

impl SqliteBackend {
    // === Profile ===

    pub(crate) async fn get_profile_impl(&self, id: ProfileId) -> SidResult<Option<Profile>> {
        let row = sqlx::query("SELECT * FROM profiles WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        row.as_ref().map(row_to_profile).transpose()
    }

    /// One query per bounded run of ids, not one per profile.
    pub(crate) async fn profiles_by_ids_impl(&self, ids: &[ProfileId]) -> SidResult<Vec<Profile>> {
        let ids = super::rbac::each_once(ids);
        let mut profiles = Vec::with_capacity(ids.len());
        for run in ids.chunks(super::rbac::IN_LIST_CHUNK) {
            let list = super::rbac::placeholders(run.len());
            let mut read = sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT * FROM profiles WHERE id IN ({list})"
            )));
            for id in run {
                read = read.bind(*id);
            }
            let rows = read
                .fetch_all(&self.pool)
                .await
                .map_err(|e| SidError::Storage(format!("read profiles by id: {e}")))?;
            for row in &rows {
                profiles.push(row_to_profile(row)?);
            }
        }
        Ok(profiles)
    }

    /// Profile `id` with its primary contacts, from one read transaction:
    /// SQLite keeps its snapshot from the first read to the end of the
    /// transaction (SQLite, Isolation In SQLite: WAL readers).
    pub(crate) async fn get_profile_with_primary_contacts_impl(
        &self,
        id: ProfileId,
    ) -> SidResult<Option<sid_plugin::storage::ProfileContacts>> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("profile with contacts: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        let found = Self::profile_contacts_on(&mut tx, id).await?;
        tx.rollback().await.map_err(storage)?;
        Ok(found)
    }

    /// The claim values of Profile `id` read on `conn`, which a caller holds
    /// in one transaction under the write lock: none for a Profile that is
    /// gone. A Federated reference answers only from the disclosure its
    /// identity proved, read under the same lock.
    pub(crate) async fn claim_values_on(
        conn: &mut sqlx::SqliteConnection,
        id: ProfileId,
    ) -> SidResult<sid_core::models::consent::ClaimValues> {
        let Some(found) = Self::profile_contacts_on(conn, id).await? else {
            return Ok(sid_core::models::consent::ClaimValues {
                values: Vec::new(),
                confirmed: Vec::new(),
                whole: false,
                uses: Some(Vec::new()),
            });
        };
        let admitted = if found.profile.profile_type == sid_core::models::ProfileType::Federated {
            super::admitted_disclosure::kept(&mut *conn, id).await?
        } else {
            None
        };
        Ok(sid_core::models::consent::claim_values(
            &found.profile,
            found.email.as_ref(),
            found.phone.as_ref(),
            admitted.as_ref(),
            jiff::Timestamp::now(),
        ))
    }

    /// Profile `id` with its primary contacts read on `conn`, which a caller
    /// holds in one transaction.
    pub(crate) async fn profile_contacts_on(
        conn: &mut sqlx::SqliteConnection,
        id: ProfileId,
    ) -> SidResult<Option<sid_plugin::storage::ProfileContacts>> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("profile with contacts: {e}"));
        let Some(profile) = sqlx::query("SELECT * FROM profiles WHERE id = ?")
            .bind(id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(storage)?
        else {
            return Ok(None);
        };
        let email =
            sqlx::query("SELECT * FROM profile_emails WHERE profile_id = ? AND is_primary = 1")
                .bind(id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(storage)?;
        let phone =
            sqlx::query("SELECT * FROM profile_phones WHERE profile_id = ? AND is_primary = 1")
                .bind(id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(storage)?;
        Ok(Some(sid_plugin::storage::ProfileContacts {
            profile: row_to_profile(&profile)?,
            email: email.as_ref().map(row_to_profile_email).transpose()?,
            phone: phone.as_ref().map(row_to_profile_phone).transpose()?,
        }))
    }

    pub(crate) async fn get_profile_by_username_impl(
        &self,
        username: &str,
    ) -> SidResult<Option<Profile>> {
        let row = sqlx::query("SELECT * FROM profiles WHERE username = ?")
            .bind(username)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        row.as_ref().map(row_to_profile).transpose()
    }

    pub(crate) async fn get_profile_by_email_impl(
        &self,
        email: &str,
    ) -> SidResult<Option<Profile>> {
        let row = sqlx::query(
            "SELECT p.* FROM profiles p
             INNER JOIN profile_emails pe ON pe.profile_id = p.id
             WHERE pe.email = ?",
        )
        .bind(email)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?;
        row.as_ref().map(row_to_profile).transpose()
    }

    pub(crate) async fn create_profile_impl(
        &self,
        profile: &Profile,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self.begin_write().await?;
        super::directory::insert_profile(&mut tx, profile).await?;
        Self::commit_mutation(tx, &format!("profile:{}", profile.id), audit).await
    }

    pub(crate) async fn update_profile_impl(
        &self,
        profile: &Profile,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self.begin_write().await?;
        if !super::directory::update_profile(&mut tx, profile).await? {
            return Ok(false);
        }
        Self::commit_mutation(tx, &format!("profile:{}", profile.id), audit).await?;
        Ok(true)
    }

    pub(crate) async fn delete_profile_impl(
        &self,
        id: ProfileId,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self.begin_write().await?;
        sqlx::query("DELETE FROM profiles WHERE id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Self::commit_mutation(tx, &format!("profile:{id}"), audit).await
    }

    pub(crate) async fn register_profile_impl(
        &self,
        registration: &NewRegistration,
        audit: MutationContext,
    ) -> SidResult<()> {
        registration.check_reference()?;
        let NewRegistration {
            profile,
            principal,
            email,
            phone,
            credential,
            source,
            target,
            history,
            enrollment,
            source_recording,
            webauthn_user_handle,
        } = registration;
        let mut tx = self.begin_write().await?;

        // The first factor of an assigned account goes only to an account
        // without one; the write lock orders concurrent commits.
        if *target == RegistrationTarget::AssignedAccount
            && !super::directory::first_factor_target(&mut tx, profile.id).await?
        {
            return Err(SidError::InvalidState(
                "the account already has a sign-in factor".into(),
            ));
        }

        // The write transaction holds the database lock: the policy read here
        // is the one in force when the account commits. A self-registration
        // records the source its admitting policy decides; one recorded while
        // tracked asks the policy here.
        let decided_source;
        let mut spent_invite = None;
        let source = match (enrollment, source_recording) {
            (Some(gate), _) => {
                let (admitted, invite) =
                    admit_registration(&mut tx, gate, source.as_ref(), &audit.audit).await?;
                decided_source = admitted;
                spent_invite = invite;
                &decided_source
            }
            (None, sid_core::models::SourceRecording::WhilePolicyTracks) => {
                decided_source = if policy_tracks_source(&mut tx).await? {
                    source.clone()
                } else {
                    None
                };
                &decided_source
            }
            (None, sid_core::models::SourceRecording::AsGiven) => source,
        };

        // The first administrator's registration consumes the claim first; a
        // refusal drops the transaction with nothing written.
        if let RegistrationTarget::InstanceClaim(claim) = target {
            let consumed = sqlx::query(CONSUME_ADMIN_CLAIM_SQL)
                .bind(sid_core::models::InstanceSecret::AdminClaim.as_str())
                .bind(claim)
                .execute(&mut *tx)
                .await
                .map_err(|e| SidError::Storage(format!("consume admin claim: {e}")))?
                .rows_affected()
                == 1;
            // The claim enrolls the account the installation prepared and no
            // other; an installation claimed before stays claimed, whoever
            // administers it now.
            let closed = super::rbac::administrator_exists(&mut *tx, None).await?;
            if !consumed || closed || !complete_installation_claim(&mut tx, profile.id).await? {
                return Err(SidError::InvalidState(
                    "the installation has no open administrator claim".into(),
                ));
            }
        }

        // Principal first: the (principal_type, value) key decides a registration race,
        // and a taken identifier drops the transaction with nothing written.
        // A new identifier is first used here: it is assigned to the registrant.
        let inserted: Option<uuid::Uuid> = sqlx::query_scalar(
            "INSERT INTO principals (id, principal_type, value, verified, verified_at, verification_expires, assigned_profile_id, assignment_revision, email_policy_revision, issuing_organization, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
             ON CONFLICT(principal_type, value) DO NOTHING
             RETURNING id",
        )
        .bind(principal.id.0)
        .bind(principal.principal_type.as_str())
        .bind(&principal.value)
        .bind(principal.verified)
        .bind(fmt_dt_opt(principal.verified_at))
        .bind(fmt_dt_opt(principal.verification_expires))
        .bind(profile.id)
        .bind(principal.email_policy_revision)
        .bind(principal.issuing_organization)
        .bind(fmt_dt(&principal.created_at))
        .bind(fmt_dt(&principal.updated_at))
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| super::principal_write_error("insert principal", e))?;
        if inserted.is_none() {
            return Err(SidError::Conflict("principal already registered".into()));
        }

        // The claim it consumed above completes the profile the installation
        // prepared, and makes it the first administrator, in the same
        // commit; an assigned account keeps its profile and its roles; any
        // other registration creates its profile.
        match target {
            RegistrationTarget::InstanceClaim(_) => {
                if !super::directory::update_profile(&mut tx, profile).await? {
                    return Err(SidError::InvalidState(
                        "the installation has no open administrator claim".into(),
                    ));
                }
                super::rbac::grant_installation_administrator(&mut tx, profile.id).await?;
            }
            RegistrationTarget::AssignedAccount => {}
            RegistrationTarget::NewProfile => {
                super::directory::insert_profile(&mut tx, profile).await?;
            }
        }
        // A received identity's record owns the subject its trusted issuer
        // named, in the same commit as its assignment: a local Profile or
        // another record already owning that subject refuses it.
        if !profile.profile_type.is_local() {
            super::directory::insert_issued_subject(
                &mut tx,
                registration.received_subject()?,
                profile.id,
            )
            .await?;
        }

        if let Some(email) = email {
            sqlx::query(
                "INSERT INTO profile_emails (id, profile_id, email, label, custom_label, is_primary, verified, verified_at, code_confirmed_at, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(email.id.0)
            .bind(email.profile_id)
            .bind(&email.email)
            .bind(email.label.as_str())
            .bind(&email.custom_label)
            .bind(email.is_primary)
            .bind(email.verified)
            .bind(fmt_dt_opt(email.verified_at))
            .bind(fmt_dt_opt(email.code_confirmed_at))
            .bind(fmt_dt(&email.created_at))
            .bind(fmt_dt(&email.updated_at))
            .execute(&mut *tx)
            .await
            .map_err(|e| insert_error("profile email", e))?;
        }

        if let Some(phone) = phone {
            sqlx::query(
                "INSERT INTO profile_phones (id, profile_id, e164, extension, label, custom_label, is_primary, can_receive_sms, can_receive_fax, can_receive_voice, verified, verified_at, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(phone.id.0)
            .bind(phone.profile_id)
            .bind(phone.e164 as i64)
            .bind(phone.extension.map(|e| e as i32))
            .bind(phone.label.as_str())
            .bind(&phone.custom_label)
            .bind(phone.is_primary)
            .bind(phone.can_receive_sms)
            .bind(phone.can_receive_fax)
            .bind(phone.can_receive_voice)
            .bind(phone.verified)
            .bind(fmt_dt_opt(phone.verified_at))
            .bind(fmt_dt(&phone.created_at))
            .bind(fmt_dt(&phone.updated_at))
            .execute(&mut *tx)
            .await
            .map_err(|e| insert_error("profile phone", e))?;
        }

        sqlx::query(
            "INSERT INTO principal_bindings (id, principal_id, profile_id, is_primary, source_field, source_email_id, source_phone_id, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(uuid::Uuid::now_v7())
        .bind(principal.id.0)
        .bind(principal.profile_id)
        .bind(principal.is_primary)
        .bind(&principal.source_field)
        .bind(principal.source_email_id.map(|id| id.0))
        .bind(principal.source_phone_id.map(|id| id.0))
        .bind(fmt_dt(&principal.created_at))
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("principal binding", e))?;

        if let Some(credential) = credential {
            insert_credential(&mut *tx, credential).await?;
        }
        if let Some(user_handle) = webauthn_user_handle {
            super::webauthn::insert_new_in_tx(&mut tx, profile.id, user_handle).await?;
        }
        // The invite this registration spent names the Profile it created and
        // the credential it installed.
        if let Some(invite) = spent_invite {
            sqlx::query(
                "INSERT INTO invite_redemptions (invite_id, profile_id, credential_id, redeemed_at)
                 VALUES (?, ?, ?, ?)",
            )
            .bind(invite)
            .bind(profile.id)
            .bind(credential.as_ref().map(|c| c.id.0))
            .bind(fmt_dt(&jiff::Timestamp::now()))
            .execute(&mut *tx)
            .await
            .map_err(|e| super::insert_error("invite redemption", e))?;
        }
        // A new owner has no history row: nothing can have moved it, so a
        // refusal here is a caller error, not a lost race.
        if let Some(history) = history
            && !super::password_history::apply_in_tx(&mut tx, history).await?
        {
            return Err(SidError::Conflict(
                "the new profile already has password history".into(),
            ));
        }
        if let Some(source) = source {
            super::enrollment::insert_registration_source(&mut tx, profile.id, source).await?;
        }
        Self::commit_mutation(tx, &format!("profile:{}", profile.id), audit).await
    }

    // === Profile Phone ===

    pub(crate) async fn get_profile_phone_impl(
        &self,
        id: ProfilePhoneId,
    ) -> SidResult<Option<ProfilePhone>> {
        let row = sqlx::query("SELECT * FROM profile_phones WHERE id = ?")
            .bind(id.0)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        row.as_ref().map(row_to_profile_phone).transpose()
    }

    pub(crate) async fn list_profile_phones_impl(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Vec<ProfilePhone>> {
        let rows = sqlx::query(
            "SELECT * FROM profile_phones WHERE profile_id = ? ORDER BY is_primary DESC, created_at",
        ).bind(profile_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?;
        rows.iter().map(row_to_profile_phone).collect()
    }

    pub(crate) async fn get_primary_profile_phone_impl(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Option<ProfilePhone>> {
        let row =
            sqlx::query("SELECT * FROM profile_phones WHERE profile_id = ? AND is_primary = 1")
                .bind(profile_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| SidError::Storage(e.to_string()))?;
        row.as_ref().map(row_to_profile_phone).transpose()
    }

    /// One query per bounded run of profiles, not one per profile.
    pub(crate) async fn primary_profile_phones_impl(
        &self,
        profile_ids: &[ProfileId],
    ) -> SidResult<Vec<ProfilePhone>> {
        let mut phones = Vec::new();
        for run in profile_ids.chunks(super::rbac::IN_LIST_CHUNK) {
            let ids = super::rbac::placeholders(run.len());
            let mut read = sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT * FROM profile_phones WHERE profile_id IN ({ids}) AND is_primary = 1"
            )));
            for id in run {
                read = read.bind(*id);
            }
            let rows = read
                .fetch_all(&self.pool)
                .await
                .map_err(|e| SidError::Storage(e.to_string()))?;
            for row in &rows {
                phones.push(row_to_profile_phone(row)?);
            }
        }
        Ok(phones)
    }

    pub(crate) async fn delete_profile_phone_impl(
        &self,
        id: ProfilePhoneId,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self.begin_write().await?;
        super::directory::delete_phone(&mut tx, id, None).await?;
        Self::commit_mutation(tx, &format!("profile_phone:{}", id.0), audit).await
    }

    // === Profile Email ===

    pub(crate) async fn get_profile_email_impl(
        &self,
        id: ProfileEmailId,
    ) -> SidResult<Option<ProfileEmail>> {
        let row = sqlx::query("SELECT * FROM profile_emails WHERE id = ?")
            .bind(id.0)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        row.as_ref().map(row_to_profile_email).transpose()
    }

    pub(crate) async fn list_profile_emails_impl(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Vec<ProfileEmail>> {
        let rows = sqlx::query(
            "SELECT * FROM profile_emails WHERE profile_id = ? ORDER BY is_primary DESC, created_at",
        ).bind(profile_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?;
        rows.iter().map(row_to_profile_email).collect()
    }

    pub(crate) async fn get_primary_profile_email_impl(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Option<ProfileEmail>> {
        let row =
            sqlx::query("SELECT * FROM profile_emails WHERE profile_id = ? AND is_primary = 1")
                .bind(profile_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| SidError::Storage(e.to_string()))?;
        row.as_ref().map(row_to_profile_email).transpose()
    }

    /// One query per bounded run of profiles, not one per profile.
    pub(crate) async fn primary_profile_emails_impl(
        &self,
        profile_ids: &[ProfileId],
    ) -> SidResult<Vec<ProfileEmail>> {
        let mut emails = Vec::new();
        for run in profile_ids.chunks(super::rbac::IN_LIST_CHUNK) {
            let ids = super::rbac::placeholders(run.len());
            let mut read = sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT * FROM profile_emails WHERE profile_id IN ({ids}) AND is_primary = 1"
            )));
            for id in run {
                read = read.bind(*id);
            }
            let rows = read
                .fetch_all(&self.pool)
                .await
                .map_err(|e| SidError::Storage(e.to_string()))?;
            for row in &rows {
                emails.push(row_to_profile_email(row)?);
            }
        }
        Ok(emails)
    }

    pub(crate) async fn delete_profile_email_impl(
        &self,
        id: ProfileEmailId,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self.begin_write().await?;
        super::directory::delete_email(&mut tx, id, None).await?;
        Self::commit_mutation(tx, &format!("profile_email:{}", id.0), audit).await
    }

    // === Principal ===

    pub(crate) async fn get_principal_impl(&self, id: PrincipalId) -> SidResult<Option<Principal>> {
        let row = sqlx::query(
            "SELECT pr.*,
                    pb.profile_id AS pb_profile_id,
                    pb.is_primary AS pb_is_primary, pb.source_field AS pb_source_field,
                    pb.source_email_id AS pb_source_email_id, pb.source_phone_id AS pb_source_phone_id
             FROM principals pr
             LEFT JOIN principal_bindings pb ON pr.id = pb.principal_id
             WHERE pr.id = ?"
        )
        .bind(id.0)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?;
        row.as_ref().map(row_to_principal).transpose()
    }

    pub(crate) async fn get_principals_by_profile_impl(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Vec<Principal>> {
        let rows = sqlx::query(
            "SELECT pr.*,
                    pb.profile_id AS pb_profile_id,
                    pb.is_primary AS pb_is_primary, pb.source_field AS pb_source_field,
                    pb.source_email_id AS pb_source_email_id, pb.source_phone_id AS pb_source_phone_id
             FROM principals pr
             INNER JOIN principal_bindings pb ON pr.id = pb.principal_id
             WHERE pb.profile_id = ?"
        ).bind(profile_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?;
        rows.iter().map(row_to_principal).collect()
    }

    /// One query per bounded run of profiles, not one per profile.
    pub(crate) async fn principals_of_profiles_impl(
        &self,
        profile_ids: &[ProfileId],
    ) -> SidResult<Vec<Principal>> {
        let mut principals = Vec::new();
        for run in profile_ids.chunks(super::rbac::IN_LIST_CHUNK) {
            let ids = super::rbac::placeholders(run.len());
            let mut read = sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT pr.*,
                        pb.profile_id AS pb_profile_id,
                        pb.is_primary AS pb_is_primary, pb.source_field AS pb_source_field,
                        pb.source_email_id AS pb_source_email_id, pb.source_phone_id AS pb_source_phone_id
                 FROM principals pr
                 INNER JOIN principal_bindings pb ON pr.id = pb.principal_id
                 WHERE pb.profile_id IN ({ids})"
            )));
            for id in run {
                read = read.bind(*id);
            }
            let rows = read
                .fetch_all(&self.pool)
                .await
                .map_err(|e| SidError::Storage(e.to_string()))?;
            for row in &rows {
                principals.push(row_to_principal(row)?);
            }
        }
        Ok(principals)
    }

    pub(crate) async fn get_profile_by_principal_impl(
        &self,
        principal_type: PrincipalType,
        value: &str,
    ) -> SidResult<Option<Profile>> {
        // The assigned profile, while it still holds its claim; a claim alone
        // resolves nobody.
        let row = sqlx::query(
            "SELECT p.* FROM principals pr
             INNER JOIN profiles p ON p.id = pr.assigned_profile_id
             INNER JOIN principal_bindings pb ON pb.principal_id = pr.id AND pb.profile_id = p.id
             WHERE pr.principal_type = ? AND pr.value = ?",
        )
        .bind(principal_type.as_str())
        .bind(value)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?;
        row.as_ref().map(row_to_profile).transpose()
    }

    pub(crate) async fn save_principal_impl(
        &self,
        p: &Principal,
        mut audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self.begin_write().await?;
        super::directory::bind_principal(&mut tx, p).await?;
        if audit.operation.is_some() {
            // The holder's claim as stored: its id is the principal's, which
            // an earlier holder may have created.
            let row = sqlx::query(
                "SELECT pr.*,
                        pb.profile_id AS pb_profile_id,
                        pb.is_primary AS pb_is_primary, pb.source_field AS pb_source_field,
                        pb.source_email_id AS pb_source_email_id, pb.source_phone_id AS pb_source_phone_id
                 FROM principals pr
                 INNER JOIN principal_bindings pb ON pr.id = pb.principal_id
                 WHERE pb.profile_id = ? AND pr.principal_type = ? AND pr.value = ?",
            )
            .bind(p.profile_id)
            .bind(p.principal_type.as_str())
            .bind(&p.value)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("read the stored principal: {e}")))?;
            audit.record_effect(&row_to_principal(&row)?)?;
        }
        Self::commit_mutation(tx, &format!("principal:{}", p.id.0), audit).await
    }

    /// The identifier entity of `principal_type` and `value`, without binding.
    pub(crate) async fn get_principal_by_value_impl(
        &self,
        principal_type: PrincipalType,
        value: &str,
    ) -> SidResult<Option<sid_core::models::PrincipalEntity>> {
        let row = sqlx::query(
            "SELECT id, value, verified, verified_at, verification_expires,
                    assigned_profile_id, assignment_revision, email_policy_revision,
                    issuing_organization, created_at, updated_at
             FROM principals WHERE principal_type = ? AND value = ?",
        )
        .bind(principal_type.as_str())
        .bind(value)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?;
        row.map(|row| {
            Ok(sid_core::models::PrincipalEntity {
                id: principal_id(&row)?,
                principal_type,
                value: row.get("value"),
                verified: row.get::<bool, _>("verified"),
                verified_at: dt_col_opt(&row, "verified_at")?,
                verification_expires: dt_col_opt(&row, "verification_expires")?,
                assigned_profile_id: col(&row, "assigned_profile_id")?,
                assignment_revision: col(&row, "assignment_revision")?,
                email_policy_revision: col(&row, "email_policy_revision")?,
                issuing_organization: col(&row, "issuing_organization")?,
                created_at: dt_col(&row, "created_at")?,
                updated_at: dt_col(&row, "updated_at")?,
            })
        })
        .transpose()
    }

    /// Bindings of the identifier held by active profiles.
    pub(crate) async fn count_active_principal_bindings_impl(
        &self,
        principal_id: PrincipalId,
    ) -> SidResult<i64> {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM principal_bindings pb
             JOIN profiles prof ON pb.profile_id = prof.id
             WHERE pb.principal_id = ? AND prof.status = 'active'",
        )
        .bind(principal_id.0)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))
    }

    pub(crate) async fn get_principal_bindings_impl(
        &self,
        principal_id: PrincipalId,
    ) -> SidResult<Vec<sid_core::models::PrincipalBinding>> {
        let rows = sqlx::query(
            "SELECT id, principal_id, profile_id, is_primary, source_field, source_email_id, source_phone_id, created_at
             FROM principal_bindings WHERE principal_id = ?"
        )
        .bind(principal_id.0)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?;

        let mut bindings = Vec::with_capacity(rows.len());
        for row in rows {
            bindings.push(sid_core::models::PrincipalBinding {
                id: sid_core::models::PrincipalBindingId(uuid_col(&row, "id")?),
                principal_id: sid_core::models::PrincipalId(uuid_col(&row, "principal_id")?),
                profile_id: col(&row, "profile_id")?,
                is_primary: row.get::<bool, _>("is_primary"),
                source_field: row.get("source_field"),
                source_email_id: col::<Option<uuid::Uuid>>(&row, "source_email_id")?
                    .map(ProfileEmailId),
                source_phone_id: col::<Option<uuid::Uuid>>(&row, "source_phone_id")?
                    .map(ProfilePhoneId),
                created_at: dt_col(&row, "created_at")?,
            });
        }
        Ok(bindings)
    }

    pub(crate) async fn reconcile_email_key_impl(
        &self,
        principal_id: PrincipalId,
        profile_id: ProfileId,
        contact: &ProfileEmail,
        reason: &str,
        mut audit: MutationContext,
    ) -> SidResult<bool> {
        if contact.profile_id != profile_id {
            return Err(SidError::Validation(
                "the evidence is a contact of another profile".into(),
            ));
        }
        let mut tx = self.begin_write().await?;
        // The key leaves quarantine only while it still is quarantined and
        // assigned to this profile; the write lock orders concurrent repairs.
        let moved = sqlx::query(
            "UPDATE principals SET email_policy_revision =
                 (SELECT revision FROM email_policy_activations WHERE scope = 'installation'),
                 updated_at = ?3
             WHERE id = ?1 AND principal_type = 'email' AND assigned_profile_id = ?2
               AND EXISTS (SELECT 1 FROM email_policy_dispositions d
                           WHERE d.principal_id = principals.id
                             AND d.disposition = 'quarantined')",
        )
        .bind(principal_id.0)
        .bind(profile_id)
        .bind(fmt_dt(&jiff::Timestamp::now()))
        .execute(&mut *tx)
        .await
        .map_err(|e| super::principal_write_error("reconcile email key", e))?
        .rows_affected();
        if moved == 0 {
            return Ok(false);
        }
        super::directory::upsert_email(&mut tx, contact).await?;
        sqlx::query(
            "UPDATE principal_bindings SET source_field = 'email', source_email_id = ?3
             WHERE principal_id = ?1 AND profile_id = ?2",
        )
        .bind(principal_id.0)
        .bind(profile_id)
        .bind(contact.id.0)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("link reconciled key: {e}")))?;
        sqlx::query(
            "UPDATE email_policy_dispositions SET
                 to_revision = (SELECT revision FROM email_policy_activations
                                WHERE scope = 'installation'),
                 disposition = 'migrated', reason = ?2,
                 recorded_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
             WHERE principal_id = ?1",
        )
        .bind(principal_id.0)
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("record reconciliation: {e}")))?;
        if audit.operation.is_some() {
            // The claim as the profile holds it after this commit.
            let row = sqlx::query(
                "SELECT pr.*,
                        pb.profile_id AS pb_profile_id,
                        pb.is_primary AS pb_is_primary, pb.source_field AS pb_source_field,
                        pb.source_email_id AS pb_source_email_id, pb.source_phone_id AS pb_source_phone_id
                 FROM principals pr
                 INNER JOIN principal_bindings pb ON pr.id = pb.principal_id
                 WHERE pr.id = ? AND pb.profile_id = ?",
            )
            .bind(principal_id.0)
            .bind(profile_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("read the reconciled principal: {e}")))?;
            audit.record_effect(&row_to_principal(&row)?)?;
        }
        Self::commit_mutation(tx, &format!("principal:{}", principal_id.0), audit).await?;
        Ok(true)
    }

    pub(crate) async fn unbind_principal_impl(
        &self,
        principal_id: PrincipalId,
        profile_id: ProfileId,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self.begin_write().await?;
        if !super::directory::unbind_principal(&mut tx, principal_id, profile_id).await? {
            return Ok(false);
        }
        Self::commit_mutation(
            tx,
            &format!("principal_binding:{}:{}", principal_id.0, profile_id),
            audit,
        )
        .await?;
        Ok(true)
    }

    // === Credential ===

    pub(crate) async fn get_credential_impl(
        &self,
        id: CredentialId,
    ) -> SidResult<Option<Credential>> {
        let row = sqlx::query("SELECT * FROM credentials WHERE id = ?")
            .bind(id.0)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        row.as_ref().map(row_to_credential).transpose()
    }

    pub(crate) async fn get_credentials_by_profile_impl(
        &self,
        profile_id: ProfileId,
        credential_type: Option<CredentialType>,
    ) -> SidResult<Vec<Credential>> {
        let rows = if let Some(ct) = credential_type {
            sqlx::query("SELECT * FROM credentials WHERE profile_id = ? AND credential_type = ?")
                .bind(profile_id)
                .bind(ct.as_str())
                .fetch_all(&self.pool)
                .await
        } else {
            sqlx::query("SELECT * FROM credentials WHERE profile_id = ?")
                .bind(profile_id)
                .fetch_all(&self.pool)
                .await
        }
        .map_err(|e| SidError::Storage(e.to_string()))?;
        rows.iter().map(row_to_credential).collect()
    }

    pub(crate) async fn list_credentials_by_type_impl(
        &self,
        credential_type: CredentialType,
        after: Option<sid_core::models::CredentialId>,
        limit: u32,
    ) -> SidResult<Vec<Credential>> {
        let rows = sqlx::query(
            "SELECT * FROM credentials
             WHERE credential_type = ? AND (? IS NULL OR id > ?)
             ORDER BY id LIMIT ?",
        )
        .bind(credential_type.as_str())
        .bind(after.map(|id| id.0))
        .bind(after.map(|id| id.0))
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?;
        rows.iter().map(row_to_credential).collect()
    }

    pub(crate) async fn list_key_versions_impl(
        &self,
    ) -> SidResult<Vec<sid_keys::KeyVersionParams>> {
        let rows = sqlx::query(
            "SELECT version, salt, algorithm, context FROM key_versions ORDER BY version",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?;
        rows.iter()
            .map(|row| {
                let version = u32::try_from(row.get::<i64, _>("version"))
                    .map_err(|_| SidError::Storage("negative key version".into()))?;
                crate::key_versions::key_version_params(
                    version,
                    row.get("salt"),
                    &row.get::<String, _>("algorithm"),
                    row.get("context"),
                )
            })
            .collect()
    }

    pub(crate) async fn insert_key_version_impl(
        &self,
        params: &sid_keys::KeyVersionParams,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self.begin_write().await?;
        let inserted = sqlx::query(
            "INSERT INTO key_versions (version, salt, algorithm, context)
             VALUES (?, ?, ?, ?) ON CONFLICT (version) DO NOTHING",
        )
        .bind(i64::from(params.version))
        .bind(&params.salt)
        .bind(crate::key_versions::key_derivation_name(params.algorithm))
        .bind(&params.context)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?
        .rows_affected()
            == 1;
        if inserted {
            Self::commit_mutation(tx, &format!("key_version:{}", params.version), audit).await?;
        }
        Ok(inserted)
    }

    pub(crate) async fn get_instance_secret_impl(
        &self,
        secret: sid_core::models::InstanceSecret,
    ) -> SidResult<Option<Vec<u8>>> {
        sqlx::query_scalar("SELECT sealed FROM instance_secrets WHERE name = ?")
            .bind(secret.as_str())
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))
    }

    pub(crate) async fn insert_instance_secret_impl(
        &self,
        secret: sid_core::models::InstanceSecret,
        sealed: &[u8],
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self.begin_write().await?;
        let inserted = sqlx::query(
            "INSERT INTO instance_secrets (name, sealed) VALUES (?, ?)
             ON CONFLICT (name) DO NOTHING",
        )
        .bind(secret.as_str())
        .bind(sealed)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?
        .rows_affected()
            == 1;
        if inserted {
            Self::commit_mutation(tx, &format!("instance_secret:{secret}"), audit).await?;
        }
        Ok(inserted)
    }

    pub(crate) async fn replace_instance_secret_impl(
        &self,
        secret: sid_core::models::InstanceSecret,
        expected: &[u8],
        sealed: &[u8],
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self.begin_write().await?;
        let replaced =
            sqlx::query("UPDATE instance_secrets SET sealed = ? WHERE name = ? AND sealed = ?")
                .bind(sealed)
                .bind(secret.as_str())
                .bind(expected)
                .execute(&mut *tx)
                .await
                .map_err(|e| SidError::Storage(e.to_string()))?
                .rows_affected()
                == 1;
        if replaced {
            Self::commit_mutation(tx, &format!("instance_secret:{secret}"), audit).await?;
        }
        Ok(replaced)
    }

    pub(crate) async fn instance_organization_impl(
        &self,
    ) -> SidResult<Option<sid_core::models::Organization>> {
        let row = sqlx::query(
            "SELECT id, org_type, status, canonical_domain, created_at
             FROM organizations WHERE is_instance",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?;
        row.map(|row| {
            Ok(sid_core::models::Organization {
                id: col(&row, "id")?,
                org_type: col::<Option<String>>(&row, "org_type")?
                    .map(|t| t.parse())
                    .transpose()
                    .map_err(|e: String| SidError::Storage(format!("column org_type: {e}")))?,
                status: parsed_col(&row, "status")?,
                canonical_domain: col(&row, "canonical_domain")?,
                created_at: dt_col(&row, "created_at")?,
            })
        })
        .transpose()
    }

    pub(crate) async fn insert_instance_organization_impl(
        &self,
        org: &sid_core::models::Organization,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self.begin_write().await?;
        let inserted = sqlx::query(
            "INSERT INTO organizations (id, org_type, status, canonical_domain, is_instance, created_at)
             VALUES (?, ?, ?, ?, 1, ?)
             ON CONFLICT (is_instance) WHERE is_instance DO NOTHING",
        )
        .bind(org.id)
        .bind(org.org_type.map(|t| t.as_str()))
        .bind(org.status.as_str())
        .bind(&org.canonical_domain)
        .bind(fmt_dt(&org.created_at))
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?
        .rows_affected()
            == 1;
        if inserted {
            Self::commit_mutation(tx, &format!("organization:{}", org.id), audit).await?;
        }
        Ok(inserted)
    }

    pub(crate) async fn insert_organization_reference_impl(
        &self,
        reference: &sid_core::models::OrganizationReference,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let org = reference.id;
        let mut tx = self.begin_write().await?;
        if !Self::hold_organization_reference_in(&mut tx, reference).await? {
            return Ok(false);
        }
        Self::commit_mutation(tx, &format!("organization:{org}"), audit).await?;
        Ok(true)
    }

    pub(crate) async fn organization_references_impl(
        &self,
    ) -> SidResult<Vec<sid_core::models::OrganizationReference>> {
        let rows = sqlx::query(
            "SELECT id, created_at FROM organizations WHERE NOT is_instance ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?;
        rows.iter()
            .map(|row| {
                Ok(sid_core::models::OrganizationReference {
                    id: col(row, "id")?,
                    created_at: dt_col(row, "created_at")?,
                })
            })
            .collect()
    }

    pub(crate) async fn assign_unowned_clients_impl(
        &self,
        org_id: sid_core::models::OrgId,
        audit: MutationContext,
    ) -> SidResult<u64> {
        let mut tx = self.begin_write().await?;
        let assigned = sqlx::query(
            "UPDATE oauth2_clients SET org_id = ?, revision = revision + 1
             WHERE org_id IS NULL",
        )
        .bind(org_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?
        .rows_affected();
        if assigned > 0 {
            Self::commit_mutation(tx, &format!("organization:{org_id}"), audit).await?;
        }
        Ok(assigned)
    }

    pub(crate) async fn admin_exists_impl(&self) -> SidResult<bool> {
        super::rbac::administrator_exists(&self.pool, None).await
    }

    pub(crate) async fn bootstrap_policy_impl(
        &self,
    ) -> SidResult<sid_core::models::BootstrapPolicy> {
        let central: bool = sqlx::query_scalar(CENTRALLY_MANAGED_SQL)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(if central {
            sid_core::models::BootstrapPolicy::CentrallyManaged
        } else {
            sid_core::models::BootstrapPolicy::SelfManaged
        })
    }

    /// The PostgreSQL backend states the contract; the write transaction
    /// holds the database lock, so a concurrent claim runs before or after.
    pub(crate) async fn adopt_central_management_impl(
        &self,
        audit: MutationContext,
    ) -> SidResult<sid_core::models::CentralAdoption> {
        use sid_core::models::CentralAdoption;
        let mut tx = self.begin_write().await?;
        sqlx::query("DELETE FROM instance_secrets WHERE name = ?")
            .bind(sid_core::models::InstanceSecret::AdminClaim.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let adopted = sqlx::query(
            "INSERT INTO bootstrap_policy (scope, policy) VALUES ('installation', 'centrally_managed')
             ON CONFLICT (scope) DO NOTHING",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?
        .rows_affected()
            == 1;
        if !adopted {
            // The removal of a stale claim stands either way.
            tx.commit()
                .await
                .map_err(|e| SidError::Storage(e.to_string()))?;
            return Ok(CentralAdoption::AlreadyCentral);
        }
        if super::rbac::administrator_exists(&mut *tx, None).await? {
            return Ok(CentralAdoption::LocalAdministrator);
        }
        Self::commit_mutation(tx, "installation:bootstrap_policy", audit).await?;
        Ok(CentralAdoption::Adopted)
    }

    pub(crate) async fn enrollment_policy_impl(
        &self,
    ) -> SidResult<Option<sid_core::models::EnrollmentPolicy>> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        stored_enrollment_policy(&mut conn).await
    }

    pub(crate) async fn enrollment_policy_revision_impl(&self) -> SidResult<u64> {
        let stored: Option<i64> = sqlx::query_scalar(crate::ENROLLMENT_POLICY_REVISION_SQL)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| SidError::Storage(format!("enrollment policy revision: {e}")))?;
        crate::enrollment_policy_revision(stored)
    }

    pub(crate) async fn set_enrollment_policy_impl(
        &self,
        policy: &sid_core::models::EnrollmentPolicy,
        audit: MutationContext,
    ) -> SidResult<()> {
        let domains = serde_json::to_string(&policy.allowed_domains)
            .map_err(|e| SidError::Storage(format!("enrollment policy domains: {e}")))?;
        let mut tx = self.begin_write().await?;
        sqlx::query(
            "INSERT INTO enrollment_policy (scope, mode, allowed_domains, track_source,
                 invite_default_max_uses, invite_default_expiry_hours, revision, updated_at)
             VALUES ('installation', ?, ?, ?, ?, ?, 1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
             ON CONFLICT (scope) DO UPDATE SET
                 mode = excluded.mode,
                 allowed_domains = excluded.allowed_domains,
                 track_source = excluded.track_source,
                 invite_default_max_uses = excluded.invite_default_max_uses,
                 invite_default_expiry_hours = excluded.invite_default_expiry_hours,
                 revision = enrollment_policy.revision + 1,
                 updated_at = excluded.updated_at",
        )
        .bind(policy.mode.as_str())
        .bind(domains)
        .bind(policy.track_source)
        .bind(i64::from(policy.invite.default_max_uses))
        .bind(i64::from(policy.invite.default_expiry_hours))
        .execute(&mut *tx)
        .await
        .map_err(crate::enrollment_policy_write_error)?;
        Self::commit_mutation(tx, "installation:enrollment_policy", audit).await
    }

    pub(crate) async fn administrative_work_impl(
        &self,
    ) -> SidResult<Option<sid_core::models::AdministrativeWork>> {
        administrative_work(&self.pool).await
    }

    /// The PostgreSQL backend states the contract.
    pub(crate) async fn prepare_administrative_work_impl(
        &self,
        candidate: &Profile,
        audit: MutationContext,
    ) -> SidResult<ProfileId> {
        let mut tx = self.begin_write().await?;
        if let Some(held) = administrative_work(&mut *tx).await? {
            return Ok(held.profile);
        }
        let central: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM bootstrap_policy)")
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("bootstrap policy: {e}")))?;
        if central {
            return Err(SidError::InvalidState(
                "a centrally managed installation prepares no administrative account".into(),
            ));
        }
        super::directory::insert_profile(&mut tx, candidate).await?;
        sqlx::query(
            "INSERT INTO installation_claim (scope, administrative_work) VALUES ('installation', ?)",
        )
        .bind(candidate.id)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("prepare the administrative account: {e}")))?;
        Self::commit_mutation(tx, "installation:claim", audit).await?;
        Ok(candidate.id)
    }

    /// The PostgreSQL backend states the contract.
    pub(crate) async fn create_installation_work_impl(
        &self,
        candidate: &Profile,
        holder: ProfileId,
        audit: MutationContext,
    ) -> SidResult<sid_core::models::AdministrativeWork> {
        let mut tx = self.begin_write().await?;
        let held = administrative_work(&mut *tx).await?;
        if let Some(held) = held
            && held.holder.is_some()
        {
            return Ok(held);
        }
        let central: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM bootstrap_policy)")
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("bootstrap policy: {e}")))?;
        match held {
            // A Work prepared for a claim that central management adopted
            // before anyone claimed it is taken by this step, keeping its
            // identifier.
            Some(prepared) if central && !prepared.claimed => {
                sqlx::query("UPDATE installation_claim SET holder = ?")
                    .bind(holder)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| SidError::Storage(format!("take the prepared Work: {e}")))?;
                super::rbac::grant_installation_administrator(&mut tx, prepared.profile).await?;
                Self::commit_mutation(tx, "installation:work", audit).await?;
                return Ok(sid_core::models::AdministrativeWork {
                    holder: Some(holder),
                    ..prepared
                });
            }
            Some(_) => {
                return Err(SidError::InvalidState(
                    "the installation's Work was prepared for its claim".into(),
                ));
            }
            None if !central => {
                return Err(SidError::InvalidState(
                    "a self-managed installation prepares its Work for its claim".into(),
                ));
            }
            None => {}
        }
        super::directory::insert_profile(&mut tx, candidate).await?;
        sqlx::query(
            "INSERT INTO installation_claim (scope, administrative_work, holder)
             VALUES ('installation', ?, ?)",
        )
        .bind(candidate.id)
        .bind(holder)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("create the installation Work: {e}")))?;
        super::rbac::grant_installation_administrator(&mut tx, candidate.id).await?;
        Self::commit_mutation(tx, "installation:work", audit).await?;
        Ok(sid_core::models::AdministrativeWork {
            profile: candidate.id,
            claimed: false,
            holder: Some(holder),
        })
    }

    /// The PostgreSQL backend states the contract.
    pub(crate) async fn import_administrative_work_impl(
        &self,
        work: sid_core::models::AdministrativeWork,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self.begin_write().await?;
        match administrative_work(&mut *tx).await? {
            Some(held) if held == work => return Ok(false),
            Some(held)
                if held.profile == work.profile && held.holder == work.holder && !held.claimed =>
            {
                complete_installation_claim(&mut tx, work.profile).await?;
            }
            Some(_) => {
                return Err(SidError::Conflict(
                    "the installation records another claim".into(),
                ));
            }
            None => {
                sqlx::query(
                    "INSERT INTO installation_claim (scope, administrative_work, claimed_at, holder)
                     VALUES ('installation', ?,
                             CASE WHEN ? THEN strftime('%Y-%m-%dT%H:%M:%fZ', 'now') END, ?)",
                )
                .bind(work.profile)
                .bind(work.claimed)
                .bind(work.holder)
                .execute(&mut *tx)
                .await
                .map_err(|e| SidError::Storage(format!("import the installation claim: {e}")))?;
            }
        }
        Self::commit_mutation(tx, "installation:claim", audit).await?;
        Ok(true)
    }

    pub(crate) async fn create_credential_impl(
        &self,
        credential: &Credential,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self.begin_write().await?;
        insert_credential(&mut *tx, credential).await?;
        Self::commit_mutation(tx, &format!("credential:{}", credential.id.0), audit).await
    }

    pub(crate) async fn set_credential_label_impl(
        &self,
        id: CredentialId,
        label: Option<&str>,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self.begin_write().await?;
        let profile_id: Option<ProfileId> = sqlx::query_scalar(
            "UPDATE credentials SET label = ?
             WHERE id = ? AND status = 'active' RETURNING profile_id",
        )
        .bind(label)
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?;
        let Some(profile_id) = profile_id else {
            return Ok(false);
        };
        Self::commit_mutation(tx, &format!("profile:{profile_id}"), audit).await?;
        Ok(true)
    }

    pub(crate) async fn change_password_impl(
        &self,
        id: CredentialId,
        expected: &[u8],
        new: &Credential,
        history: Option<&HistoryCommit>,
        audit: MutationContext,
    ) -> SidResult<bool> {
        self.change_password_and_sessions(id, expected, new, history, None, audit)
            .await
            .map(|applied| applied.is_some())
    }

    /// [`Self::change_password_impl`], which with `sessions` also ends every
    /// session of the credential's profile and stores the one that replaces
    /// them, in the same commit; returns the ended sessions when it applied.
    pub(crate) async fn change_password_and_sessions(
        &self,
        id: CredentialId,
        expected: &[u8],
        new: &Credential,
        history: Option<&HistoryCommit>,
        sessions: Option<(
            &sid_core::models::SessionEnd,
            Option<&sid_core::models::Session>,
        )>,
        mut audit: MutationContext,
    ) -> SidResult<Option<Vec<sid_core::models::Session>>> {
        let (verified, policy_version, artifact) =
            crate::policy_evidence::columns(&new.policy_evidence)?;
        let mut tx = self.begin_write().await?;
        let profile_id: Option<ProfileId> = sqlx::query_scalar(
            "UPDATE credentials SET data = ?,
                policy_version = ?, zkpp_verified = ?,
                opaque_credential_identifier = ?, zkpp_artifact = ?, last_used_at = ?
             WHERE id = ? AND status = 'active' AND data = ? RETURNING profile_id",
        )
        .bind(new.data.expose())
        .bind(policy_version)
        .bind(verified)
        .bind(new.opaque_credential_identifier.map(|id| id.to_vec()))
        .bind(artifact)
        .bind(fmt_dt(&jiff::Timestamp::now()))
        .bind(id.0)
        .bind(expected)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?;
        let Some(profile_id) = profile_id else {
            return Ok(None);
        };
        if let Some(history) = history {
            if history.owner != profile_id {
                return Err(SidError::Validation(
                    "password history belongs to the credential's profile".into(),
                ));
            }
            if !super::password_history::apply_in_tx(&mut tx, history).await? {
                return Ok(None);
            }
        }
        let mut ended = Vec::new();
        if let Some((end, replacement)) = sessions {
            if replacement.is_some_and(|session| session.profile_id != profile_id) {
                return Err(SidError::Validation(
                    "the replacement session belongs to the credential's profile".into(),
                ));
            }
            ended = super::directory::end_sessions(&mut tx, profile_id, end, &mut audit).await?;
            if let Some(replacement) = replacement {
                super::session::insert_session(&mut *tx, replacement).await?;
            }
        }
        Self::commit_mutation(tx, &format!("profile:{profile_id}"), audit).await?;
        Ok(Some(ended))
    }

    pub(crate) async fn reseal_credential_data_impl(
        &self,
        id: CredentialId,
        expected: &[u8],
        data: &[u8],
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self.begin_write().await?;
        let profile_id: Option<ProfileId> = sqlx::query_scalar(
            "UPDATE credentials SET data = ?
             WHERE id = ? AND data = ? RETURNING profile_id",
        )
        .bind(data)
        .bind(id.0)
        .bind(expected)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?;
        let Some(profile_id) = profile_id else {
            return Ok(false);
        };
        Self::commit_mutation(tx, &format!("profile:{profile_id}"), audit).await?;
        Ok(true)
    }

    pub(crate) async fn mark_credential_used_impl(
        &self,
        id: CredentialId,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self.begin_write().await?;
        let profile_id: Option<ProfileId> = sqlx::query_scalar(
            "UPDATE credentials SET last_used_at = ?
             WHERE id = ? AND status = 'active' RETURNING profile_id",
        )
        .bind(fmt_dt(&jiff::Timestamp::now()))
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?;
        let Some(profile_id) = profile_id else {
            return Ok(false);
        };
        Self::commit_mutation(tx, &format!("profile:{profile_id}"), audit).await?;
        Ok(true)
    }

    /// Spend `spend` inside a mutation's write transaction: the credential
    /// must still be active and hold the data as read, else the mutation
    /// commits nothing.
    pub(crate) async fn spend_in_tx(
        tx: &mut super::WriteTx,
        spend: &sid_core::models::CredentialSpend,
    ) -> SidResult<()> {
        let spent = sqlx::query(
            "UPDATE credentials SET data = ?, last_used_at = ?
             WHERE id = ? AND status = 'active' AND data = ?",
        )
        .bind(&spend.left)
        .bind(fmt_dt(&jiff::Timestamp::now()))
        .bind(spend.credential.0)
        .bind(&spend.read)
        .execute(&mut **tx)
        .await
        .map_err(|e| SidError::Storage(format!("spend credential state: {e}")))?
        .rows_affected()
            == 1;
        if spent {
            Ok(())
        } else {
            Err(SidError::Fenced(
                "the credential state it spends changed".into(),
            ))
        }
    }

    pub(crate) async fn replace_credential_data_impl(
        &self,
        id: CredentialId,
        expected: &[u8],
        data: &[u8],
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self.begin_write().await?;
        let profile_id: Option<ProfileId> = sqlx::query_scalar(
            "UPDATE credentials SET data = ?, last_used_at = ?
             WHERE id = ? AND status = 'active' AND data = ? RETURNING profile_id",
        )
        .bind(data)
        .bind(fmt_dt(&jiff::Timestamp::now()))
        .bind(id.0)
        .bind(expected)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?;
        let Some(profile_id) = profile_id else {
            return Ok(false);
        };
        Self::commit_mutation(tx, &format!("profile:{profile_id}"), audit).await?;
        Ok(true)
    }

    pub(crate) async fn replace_credential_impl(
        &self,
        credential: &Credential,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self.begin_write().await?;
        replace_credential_in_tx(&mut tx, credential).await?;
        Self::commit_mutation(tx, &format!("profile:{}", credential.profile_id), audit).await
    }

    pub(crate) async fn enroll_credential_impl(
        &self,
        credential: &Credential,
        recovery: Option<&Credential>,
        ctx: MutationContext,
    ) -> SidResult<()> {
        if let Some(set) = recovery
            && set.credential_type != CredentialType::Recovery
        {
            return Err(SidError::Validation(
                "only recovery codes are issued with an enrolled factor".into(),
            ));
        }
        let mut tx = self.begin_write().await?;
        insert_credential(&mut *tx, credential).await?;
        if let Some(set) = recovery {
            replace_credential_in_tx(&mut tx, set).await?;
        }
        Self::commit_mutation(tx, &format!("profile:{}", credential.profile_id), ctx).await
    }

    pub(crate) async fn delete_credential_impl(
        &self,
        id: CredentialId,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self.begin_write().await?;
        sqlx::query("DELETE FROM credentials WHERE id = ?")
            .bind(id.0)
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Self::commit_mutation(tx, &format!("credential:{}", id.0), audit).await
    }

    /// Revoke the credential unless it is its profile's last active primary
    /// one; `BEGIN IMMEDIATE` makes the count and the update one step.
    pub(crate) async fn revoke_credential_impl(
        &self,
        id: CredentialId,
        audit: MutationContext,
    ) -> SidResult<sid_core::models::CredentialRevocation> {
        use sid_core::models::CredentialRevocation;
        let storage = |e: sqlx::Error| SidError::Storage(e.to_string());
        let mut tx = self.begin_write().await?;
        let target: Option<(String, String)> =
            sqlx::query_as("SELECT credential_type, status FROM credentials WHERE id = ?")
                .bind(id.0)
                .fetch_optional(&mut *tx)
                .await
                .map_err(storage)?;
        let Some((credential_type, status)) = target else {
            return Ok(CredentialRevocation::AlreadyGone);
        };
        if status != "active" {
            return Ok(CredentialRevocation::AlreadyGone);
        }
        let primary_types = CredentialType::PRIMARY.map(|t| t.as_str());
        if primary_types.contains(&credential_type.as_str()) {
            let others: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM credentials
                 WHERE profile_id = (SELECT profile_id FROM credentials WHERE id = ?1)
                   AND id <> ?1 AND status = 'active'
                   AND credential_type IN (SELECT value FROM json_each(?2))",
            )
            .bind(id.0)
            .bind(serde_json::to_string(&primary_types).expect("names serialize"))
            .fetch_one(&mut *tx)
            .await
            .map_err(storage)?;
            if others == 0 {
                return Ok(CredentialRevocation::LastPrimary);
            }
        }
        sqlx::query("UPDATE credentials SET status = 'revoked' WHERE id = ?")
            .bind(id.0)
            .execute(&mut *tx)
            .await
            .map_err(storage)?;
        Self::commit_mutation(tx, &format!("credential:{}", id.0), audit).await?;
        Ok(CredentialRevocation::Revoked)
    }

    pub(crate) async fn delete_credentials_by_profile_impl(
        &self,
        profile_id: ProfileId,
        audit: MutationContext,
    ) -> SidResult<u64> {
        let mut tx = self.begin_write().await?;
        let result = sqlx::query("DELETE FROM credentials WHERE profile_id = ?")
            .bind(profile_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Self::commit_mutation(tx, &format!("profile:{profile_id}"), audit).await?;
        Ok(result.rows_affected())
    }

    // === Profile Metadata ===

    pub(crate) async fn get_profile_metadata_impl(
        &self,
        profile_id: ProfileId,
        key: &str,
    ) -> SidResult<Option<ProfileMetadata>> {
        let row = sqlx::query("SELECT * FROM profile_metadata WHERE profile_id = ? AND key = ?")
            .bind(profile_id)
            .bind(key)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        row.as_ref().map(row_to_profile_metadata).transpose()
    }

    pub(crate) async fn set_profile_metadata_impl(
        &self,
        metadata: &ProfileMetadata,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self.begin_write().await?;
        super::directory::set_metadata(&mut tx, metadata).await?;
        Self::commit_mutation(
            tx,
            &format!("profile:{}:metadata:{}", metadata.profile_id, metadata.key),
            audit,
        )
        .await
    }

    pub(crate) async fn delete_profile_metadata_impl(
        &self,
        profile_id: ProfileId,
        key: &str,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self.begin_write().await?;
        super::directory::delete_metadata(&mut tx, profile_id, key).await?;
        Self::commit_mutation(tx, &format!("profile:{profile_id}:metadata:{key}"), audit).await
    }

    pub(crate) async fn list_profile_metadata_impl(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Vec<ProfileMetadata>> {
        let rows = sqlx::query("SELECT * FROM profile_metadata WHERE profile_id = ?")
            .bind(profile_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        rows.iter().map(row_to_profile_metadata).collect()
    }

    // === Admin queries (profile-related) ===

    pub(crate) async fn list_profiles_impl(
        &self,
        offset: u64,
        limit: u64,
    ) -> SidResult<Vec<Profile>> {
        let rows = sqlx::query("SELECT * FROM profiles ORDER BY created_at, id LIMIT ? OFFSET ?")
            .bind(limit as i64)
            .bind(offset as i64)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        rows.iter().map(row_to_profile).collect()
    }

    pub(crate) async fn query_directory_impl(
        &self,
        query: &sid_core::models::DirectoryQuery,
    ) -> SidResult<sid_core::models::DirectoryPage> {
        use crate::directory_query::{Dialect, condition};
        let failed = |e: sqlx::Error| SidError::Storage(format!("directory query: {e}"));
        let condition = condition(Dialect::Sqlite, query)?;
        let offset = i64::try_from(query.offset)
            .map_err(|_| SidError::Validation("directory offset out of range".into()))?;
        let limit = i64::try_from(query.limit)
            .map_err(|_| SidError::Validation("directory limit out of range".into()))?;
        let next = condition.binds.len() + 1;
        // The total and the page read one snapshot.
        let mut tx = self.pool.begin().await.map_err(failed)?;

        let count_sql = format!("SELECT count(*) FROM profiles p WHERE {}", condition.sql);
        let mut count = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(count_sql));
        for value in &condition.binds {
            count = count.bind(value);
        }
        let total = count.fetch_one(&mut *tx).await.map_err(failed)?;

        let page_sql = format!(
            "SELECT p.* FROM profiles p WHERE {} ORDER BY p.created_at, p.id LIMIT ?{} OFFSET ?{}",
            condition.sql,
            next,
            next + 1
        );
        let mut page = sqlx::query(sqlx::AssertSqlSafe(page_sql));
        for value in &condition.binds {
            page = page.bind(value);
        }
        let profiles: Vec<Profile> = page
            .bind(limit)
            .bind(offset)
            .fetch_all(&mut *tx)
            .await
            .map_err(failed)?
            .iter()
            .map(row_to_profile)
            .collect::<SidResult<_>>()?;
        // The page's attributes, one query each per bounded run of profiles,
        // not one per profile.
        let mut principals = Vec::new();
        let mut emails = Vec::new();
        let mut phones = Vec::new();
        let mut metadata = Vec::new();
        let mut resources = Vec::new();
        let mut sources = Vec::new();
        for page in profiles.chunks(super::rbac::IN_LIST_CHUNK) {
            let ids = super::rbac::placeholders(page.len());
            let mut read = sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT {} FROM directory_users
                 WHERE deleted_at IS NULL AND profile_id IN ({ids})",
                super::directory::RESOURCE
            )));
            for profile in page {
                read = read.bind(profile.id);
            }
            let first = resources.len();
            for row in read.fetch_all(&mut *tx).await.map_err(failed)? {
                resources.push(super::directory::resource(&row)?);
            }
            // The asking source's own identifiers of these resources.
            if let Some(connector) = query.source {
                let found = &resources[first..];
                let mut read = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "SELECT {} FROM directory_user_sources
                     WHERE retired = 0 AND connector_id = ? AND resource_id IN ({})",
                    super::directory::SOURCE,
                    super::rbac::placeholders(found.len())
                )))
                .bind(connector);
                for resource in found {
                    read = read.bind(resource.id.0);
                }
                if !found.is_empty() {
                    for row in read.fetch_all(&mut *tx).await.map_err(failed)? {
                        sources.push(super::directory::source(&row)?);
                    }
                }
            }
            let mut read = sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT pr.*,
                        pb.profile_id AS pb_profile_id,
                        pb.is_primary AS pb_is_primary, pb.source_field AS pb_source_field,
                        pb.source_email_id AS pb_source_email_id,
                        pb.source_phone_id AS pb_source_phone_id
                 FROM principals pr
                 INNER JOIN principal_bindings pb ON pr.id = pb.principal_id
                 WHERE pb.profile_id IN ({ids})"
            )));
            for profile in page {
                read = read.bind(profile.id);
            }
            for row in read.fetch_all(&mut *tx).await.map_err(failed)? {
                principals.push(row_to_principal(&row)?);
            }
            let mut read = sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT * FROM profile_emails WHERE profile_id IN ({ids})
                 ORDER BY profile_id, is_primary DESC, created_at"
            )));
            for profile in page {
                read = read.bind(profile.id);
            }
            for row in read.fetch_all(&mut *tx).await.map_err(failed)? {
                emails.push(row_to_profile_email(&row)?);
            }
            let mut read = sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT * FROM profile_phones WHERE profile_id IN ({ids})
                 ORDER BY profile_id, is_primary DESC, created_at"
            )));
            for profile in page {
                read = read.bind(profile.id);
            }
            for row in read.fetch_all(&mut *tx).await.map_err(failed)? {
                phones.push(row_to_profile_phone(&row)?);
            }
            let mut read = sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT * FROM profile_metadata WHERE profile_id IN ({ids})"
            )));
            for profile in page {
                read = read.bind(profile.id);
            }
            for row in read.fetch_all(&mut *tx).await.map_err(failed)? {
                metadata.push(row_to_profile_metadata(&row)?);
            }
        }
        tx.commit().await.map_err(failed)?;

        Ok(sid_core::models::DirectoryPage {
            total: u64::try_from(total).expect("a count is not negative"),
            users: crate::directory_query::assemble(
                profiles, resources, sources, principals, emails, phones, metadata,
            )?,
        })
    }

    pub(crate) async fn count_profiles_impl(&self) -> SidResult<u64> {
        let row = sqlx::query("SELECT COUNT(*) as cnt FROM profiles")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(row.get::<i64, _>("cnt") as u64)
    }

    /// The PostgreSQL backend states the contract. Timestamps are stored in
    /// one fixed-width UTC text form, so the comparison is by text.
    pub(crate) async fn site_counts_impl(
        &self,
        now: jiff::Timestamp,
    ) -> SidResult<sid_core::models::SiteCounts> {
        let (profiles, external, sessions, applications): (i64, i64, i64, i64) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM profiles),
                    (SELECT COUNT(*) FROM profiles WHERE profile_type = ?),
                    (SELECT COUNT(*) FROM sessions WHERE expires_at > ?),
                    (SELECT COUNT(*) FROM applications)",
        )
        .bind(sid_core::models::ProfileType::Federated.as_str())
        .bind(fmt_dt(&now))
        .fetch_one(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("site counts: {e}")))?;
        let count = |n: i64| u64::try_from(n).expect("a count is not negative");
        Ok(sid_core::models::SiteCounts {
            profiles: count(profiles),
            external_profiles: count(external),
            sessions: count(sessions),
            applications: count(applications),
        })
    }

    pub(crate) async fn list_profiles_with_status_impl(
        &self,
        status: sid_core::models::ProfileStatus,
    ) -> SidResult<Vec<Profile>> {
        let rows = sqlx::query("SELECT * FROM profiles WHERE status = ? ORDER BY id")
            .bind(status.as_str())
            .fetch_all(&self.pool)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        rows.iter().map(row_to_profile).collect()
    }

    pub(crate) async fn list_profiles_with_pending_migration_impl(
        &self,
    ) -> SidResult<Vec<Profile>> {
        let rows = sqlx::query("SELECT * FROM profiles WHERE migration_pending = 1")
            .fetch_all(&self.pool)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        rows.iter().map(row_to_profile).collect()
    }

    pub(crate) async fn end_legacy_migration_impl(
        &self,
        profile: &Profile,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self.begin_write().await?;
        if !super::directory::update_profile(&mut tx, profile).await? {
            return Ok(false);
        }
        sqlx::query("DELETE FROM credentials WHERE profile_id = ? AND credential_type = ?")
            .bind(profile.id)
            .bind(CredentialType::LegacyHash.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Self::commit_mutation(tx, &format!("profile:{}", profile.id), ctx).await?;
        Ok(true)
    }
}
