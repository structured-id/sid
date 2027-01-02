// SPDX-License-Identifier: AGPL-3.0-only
//! PostgreSQL storage backend (sqlx)
//!
//! Fully async, non-blocking implementation for all StructuredID CRUD operations.

use async_trait::async_trait;
use secrecy::ExposeSecret;
use sid_core::{
    Error as SidError, Result as SidResult,
    models::{
        AccessRequest, AccessRequestId, AccessRequestStatus, AuthCodeRedemption, AuthorizationCode,
        CedarPolicy, CedarPolicyId, ClientKeySet, ClosureRequest, Credential, CredentialId,
        CredentialType, Device as CoreDevice, DeviceAuthCodeId,
        DeviceAuthorizationCode as CoreDeviceAuth, DeviceId as CoreDeviceId, EmailSettings,
        ExportJob, Group, GroupId, GroupMember, HistoryCommit, ImpersonationGrant,
        InitialAccessToken, InitialAccessTokenId, Invite, InviteFilter, InviteId, MachineUser,
        MachineUserCredential, MachineUserId, MagicLinkSession, MutationContext, NewRegistration,
        OAuth2Client, OutboundDlqEntry, OutboundEntityType, PatId, PersonalAccessToken,
        PhoneSettings, PolicyScope, Principal, PrincipalBinding, PrincipalEntity, PrincipalId,
        PrincipalType, Profile, ProfileEmail, ProfileEmailId, ProfileGrant, ProfileGrantId,
        ProfileId, ProfileMetadata, ProfilePhone, ProfilePhoneId, Project, ProjectChange,
        ProjectId, RefreshToken, RegistrationSource, RegistrationSourceType, RegistrationTarget,
        RevocationReason, Role, RoleAssignment, RoleAssignmentId, RoleAssignmentPrincipal, RoleId,
        ScimOutboundRecord, ScimOutboundTarget, ScimOutboundTargetId, Session,
        SessionAuthentication, SessionEnd, SessionId, UpstreamIdentity, UpstreamIdentityId,
        UpstreamLogin, UpstreamProvider, UpstreamProviderId,
    },
};
use sid_plugin::storage::StorageBackend;
use sid_plugin::{ClientResourceRegistry, GrantStore, IssuerStore};
use sqlx::PgPool;
use uuid::Uuid;

use crate::pg_time::{FromPg, PgTime, ToPg};
use jiff::Timestamp;

/// An export job's columns without its archive, which only a download reads.
macro_rules! export_job_columns {
    () => {
        "id, profile_id, format, status, size_bytes, checksum_sha256, created_at, ready_at, \
         expires_at"
    };
}

/// Map an insert failure: a unique-key violation means the row (account, identifier,
/// active password) already exists, anything else is a storage fault.
fn insert_error(what: &str, e: sqlx::Error) -> SidError {
    match &e {
        sqlx::Error::Database(db) if db.is_unique_violation() => {
            SidError::Conflict(format!("{what} already exists"))
        }
        _ => SidError::Storage(format!("Insert {what} failed: {e}")),
    }
}

/// The notification preferences of `profile_id` stored as `categories`.
fn stored_preferences(
    profile_id: ProfileId,
    (categories, updated_at): (serde_json::Value, PgTime),
) -> SidResult<sid_core::models::notification::NotificationPreferences> {
    Ok(sid_core::models::notification::NotificationPreferences {
        profile_id,
        categories: serde_json::from_value(categories)
            .map_err(|e| SidError::Storage(format!("notification preferences: {e}")))?,
        updated_at: updated_at.jiff(),
    })
}

/// Insert `entry` into the outbound DLQ within `tx`; an existing id is
/// `Conflict`.
async fn insert_dlq_entry(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    entry: &OutboundDlqEntry,
) -> SidResult<()> {
    sqlx::query(
        "INSERT INTO scim_outbound_dlq (id, target_id, event_type, payload, sid_entity_id,
            entity_type, error, attempts, first_attempt, last_attempt)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(entry.id)
    .bind(entry.target_id.0)
    .bind(&entry.event_type)
    .bind(&entry.payload)
    .bind(entry.sid_entity_id)
    .bind(entry.entity_type.as_str())
    .bind(&entry.error)
    .bind(
        i32::try_from(entry.attempts)
            .map_err(|e| SidError::Validation(format!("dlq attempts: {e}")))?,
    )
    .bind(entry.first_attempt.pg())
    .bind(entry.last_attempt.pg())
    .execute(&mut **tx)
    .await
    .map_err(|e| insert_error("outbound dlq entry", e))?;
    Ok(())
}

/// A write refused by a referential constraint. PostgreSQL 18 reports an
/// `ON DELETE/UPDATE RESTRICT` refusal as SQLSTATE 23001 `restrict_violation`
/// (PostgreSQL 18 docs, Appendix A), not as 23503 `foreign_key_violation`.
pub(crate) fn is_reference_violation(db: &dyn sqlx::error::DatabaseError) -> bool {
    db.is_foreign_key_violation() || db.code().as_deref() == Some("23001")
}

/// SQLSTATE the email policy fence raises (migration 053).
const EMAIL_POLICY_FENCE: &str = "SIDEP";

/// A failed principal write: `Fenced` when its email key was derived under a
/// policy revision that is not the installation's active one.
fn principal_write_error(what: &str, e: sqlx::Error) -> SidError {
    match &e {
        sqlx::Error::Database(db) if db.code().as_deref() == Some(EMAIL_POLICY_FENCE) => {
            SidError::Fenced(format!("{what}: {}", db.message()))
        }
        _ => SidError::Storage(format!("{what} failed: {e}")),
    }
}

/// An `oidc_issuers` row as selected: id, handle, canonical URL, authority,
/// recipient organization, creation time.
type IssuerRow = (
    sid_core::models::IssuerId,
    String,
    String,
    String,
    sid_core::models::OrgId,
    PgTime,
);

fn issuer_from_row(
    (id, handle, canonical_url, authority, recipient_org, created_at): IssuerRow,
) -> SidResult<sid_core::models::OidcIssuer> {
    let stored = |e: String| SidError::Storage(format!("oidc issuer {id}: {e}"));
    Ok(sid_core::models::OidcIssuer {
        id,
        handle: sid_core::models::IssuerHandle::parse(&handle).map_err(stored)?,
        canonical_url,
        authority: authority.parse().map_err(stored)?,
        recipient_org,
        created_at: created_at.jiff(),
    })
}

/// A signing-key generation as the `INTEGER` column holds it.
fn key_generation(generation: u32) -> SidResult<i32> {
    i32::try_from(generation)
        .map_err(|_| SidError::Validation(format!("key generation {generation} out of range")))
}

use crate::key_versions::{key_derivation_name, key_version_params};
use sid_core::models::machine_user::MachineUserStatus;

use crate::CENTRALLY_MANAGED_SQL;

/// Consumes the admin claim `$2` (sealed) stored as `$1`, only on a
/// self-managed installation: a centrally managed one consumes no local
/// claim token, even one stored before it became centrally managed.
const CONSUME_ADMIN_CLAIM_SQL: &str = "DELETE FROM instance_secrets
     WHERE name = $1 AND sealed = $2 AND NOT EXISTS (SELECT 1 FROM bootstrap_policy)";

/// The status of the administrator Profile `p` as the last-administrator
/// guard counts it: its stored status, except that the installation's Work
/// created by an administrator's step is `unenrolled` until it holds a
/// principal, since nobody can sign in to it before.
macro_rules! administrator_status {
    () => {
        "CASE WHEN p.id IN (
             SELECT administrative_work FROM installation_claim WHERE holder IS NOT NULL)
           AND NOT EXISTS (SELECT 1 FROM principals pr WHERE pr.assigned_profile_id = p.id)
         THEN 'unenrolled' ELSE p.status END"
    };
}

/// The stored enrollment policy, read on `conn`.
async fn stored_enrollment_policy(
    conn: &mut sqlx::PgConnection,
) -> SidResult<Option<sid_core::models::EnrollmentPolicy>> {
    let row: Option<(String, Vec<String>, bool, i64, i64)> =
        sqlx::query_as(crate::ENROLLMENT_POLICY_SQL)
            .fetch_optional(conn)
            .await
            .map_err(|e| SidError::Storage(format!("enrollment policy: {e}")))?;
    row.map(
        |(mode, allowed_domains, track_source, max_uses, expiry_hours)| {
            crate::enrollment_policy_from_row(
                &mode,
                allowed_domains,
                track_source,
                max_uses,
                expiry_hours,
            )
        },
    )
    .transpose()
}

/// Admit a self-registration in its own transaction `tx`: under the shared
/// policy lock, decide it by the policy stored now and spend its invite
/// when the mode asks for one, recording that use in the invite's audit
/// chain as `registration`'s actor; returns the source that same policy
/// records (`given`, when the registration names its own) and the invite
/// spent, whose redemption the registration writes once its Profile exists.
/// A refusal writes nothing.
async fn admit_registration(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    gate: &sid_core::models::EnrollmentGate,
    given: Option<&sid_core::models::RegistrationSource>,
    registration: &sid_core::models::AuditEntry,
) -> SidResult<(
    Option<sid_core::models::RegistrationSource>,
    Option<sid_core::models::InviteId>,
)> {
    use sid_core::enrollment::EnrollmentDenialReason;
    use sid_core::models::PresentedInvite;
    sqlx::query(crate::LOCK_ENROLLMENT_POLICY_FOR_REGISTRATION_SQL)
        .execute(&mut **tx)
        .await
        .map_err(|e| SidError::Storage(format!("lock enrollment policy: {e}")))?;
    let stored = stored_enrollment_policy(tx).await?;
    let admission = gate
        .admit(stored)
        .map_err(SidError::RegistrationRestricted)?;
    let Some(presented) = admission.invite else {
        return Ok((admission.source(given, None), None));
    };
    // One use, only of a live invite and only by the one it is addressed to:
    // the condition and the increment are one statement, so concurrent
    // registrations never overspend it.
    let spend = match presented {
        PresentedInvite::Code(code) => sqlx::query_as(
            "UPDATE invites SET use_count = use_count + 1
             WHERE UPPER(code) = $1 AND addressee IS NOT DISTINCT FROM $2 AND active = true
               AND (max_uses = 0 OR use_count < max_uses)
               AND (expires_at IS NULL OR expires_at > NOW())
             RETURNING id",
        )
        .bind(code.trim().to_uppercase()),
        PresentedInvite::ConfirmedMailbox(id) | PresentedInvite::ConfirmedHolder(id) => {
            sqlx::query_as(
                "UPDATE invites SET use_count = use_count + 1
                 WHERE id = $1 AND addressee IS NOT DISTINCT FROM $2 AND active = true
                   AND (max_uses = 0 OR use_count < max_uses)
                   AND (expires_at IS NULL OR expires_at > NOW())
                 RETURNING id",
            )
            .bind(*id)
        }
    };
    let spent: Option<(sid_core::models::InviteId,)> = spend
        .bind(presented.addressee_kind())
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| SidError::Storage(format!("spend invite: {e}")))?;
    let Some((invite,)) = spent else {
        return Err(SidError::RegistrationRestricted(
            EnrollmentDenialReason::InviteInvalid,
        ));
    };
    let chain = format!("invite:{invite}");
    crate::audit_log::PostgresAuditLog::log_in_conn(
        tx,
        &chain,
        crate::invite_use_entry(registration, invite),
    )
    .await
    .map_err(|e| SidError::Storage(format!("Audit log failed: {e}")))?;
    Ok((admission.source(given, Some(invite)), Some(invite)))
}

/// Whether the policy stored now tracks registration sources, read in `tx`
/// under the shared policy lock, so an update cannot slip between this
/// decision and the account's commit.
async fn policy_tracks_source(tx: &mut sqlx::PgConnection) -> SidResult<bool> {
    sqlx::query(crate::LOCK_ENROLLMENT_POLICY_FOR_REGISTRATION_SQL)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("lock enrollment policy: {e}")))?;
    Ok(stored_enrollment_policy(&mut *tx).await?.map_or(
        sid_core::models::security_policy::CE_ENROLLMENT_TRACK_SOURCE,
        |p| p.track_source,
    ))
}

/// Insert `invite` in `tx` with what its application attached, if anything;
/// an existing id or code is a `Conflict`.
async fn insert_invite(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    invite: &Invite,
    payload: Option<&sid_core::models::ApplicationPayload>,
) -> SidResult<()> {
    let count = |what: &str, n: u32| {
        i32::try_from(n).map_err(|e| SidError::Validation(format!("invite {what}: {e}")))
    };
    let metadata = serde_json::to_value(&invite.metadata)
        .map_err(|e| SidError::Validation(format!("invite metadata: {e}")))?;
    let (by_profile, by_machine) = match invite.created_by {
        sid_core::models::InviteCreator::Profile(id) => (Some(id), None),
        sid_core::models::InviteCreator::MachineUser(id) => (None, Some(id)),
    };
    sqlx::query(
        "INSERT INTO invites (id, code, created_by, created_by_machine, created_by_name, metadata, max_uses, use_count, expires_at, active, page_url, application_id, created_at, page_registration, receiver_organization, receiver_site, addressee, addressee_mailbox, display_inviter, display_destination, application_payload)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21)",
    )
    .bind(invite.id)
    .bind(&invite.code)
    .bind(by_profile)
    .bind(by_machine)
    .bind(&invite.created_by_name)
    .bind(metadata)
    .bind(count("max uses", invite.max_uses)?)
    .bind(count("use count", invite.use_count)?)
    .bind(invite.expires_at.pg())
    .bind(invite.active)
    .bind(invite.page.as_ref().map(|p| p.url.as_str()))
    .bind(invite.page.as_ref().and_then(|p| p.application()))
    .bind(invite.created_at.pg())
    .bind(invite.page.as_ref().and_then(|p| p.registration()))
    .bind(invite.receiver.map(|r| r.columns().0))
    .bind(invite.receiver.map(|r| r.columns().1))
    .bind(invite.addressee.as_ref().map(|a| a.kind()))
    .bind(invite.addressee.as_ref().and_then(|a| a.sealed_mailbox()))
    .bind(invite.display.as_ref().map(|d| &d.inviter_name))
    .bind(invite.display.as_ref().map(|d| &d.destination_name))
    .bind(payload.map(|p| p.as_bytes()))
    .execute(&mut **tx)
    .await
    .map_err(|e| insert_error("invite", e))?;
    Ok(())
}

/// Revoke the active consents of `profile_id` in `tx` and return how many.
/// A revoked consent shares nothing: its claim grants end with it.
async fn revoke_consents_in(tx: &mut sqlx::PgConnection, profile_id: ProfileId) -> SidResult<u64> {
    let revoked = sqlx::query(
        "UPDATE consents SET status = 'revoked', revoked_at = NOW(), updated_at = NOW() \
         WHERE profile_id = $1 AND status = 'active'",
    )
    .bind(profile_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| SidError::Storage(format!("revoke consents: {e}")))?
    .rows_affected();
    sqlx::query(
        "UPDATE claim_grants SET revoked_at = NOW() \
         WHERE revoked_at IS NULL AND consent_id IN \
           (SELECT id FROM consents WHERE profile_id = $1 AND status = 'revoked')",
    )
    .bind(profile_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| SidError::Storage(format!("revoke claim grants: {e}")))?;
    Ok(revoked)
}

/// An initial access token counter as the `INTEGER` column holds it.
fn iat_count(n: u32) -> SidResult<i32> {
    i32::try_from(n).map_err(|_| SidError::Validation(format!("client count {n} out of range")))
}

fn row_to_initial_access_token(row: &sqlx::postgres::PgRow) -> SidResult<InitialAccessToken> {
    use sqlx::Row;
    let count = |column: &str| -> SidResult<u32> {
        u32::try_from(row.get::<i32, _>(column))
            .map_err(|_| SidError::Storage(format!("negative {column} in initial_access_tokens")))
    };
    let words = |column: &str| -> Vec<String> {
        row.get::<String, _>(column)
            .split_whitespace()
            .map(String::from)
            .collect()
    };
    Ok(InitialAccessToken {
        id: row
            .try_get("id")
            .map_err(|e| SidError::Storage(format!("initial access token id: {e}")))?,
        token_hash: row.get("token_hash"),
        project_id: row
            .try_get("project_id")
            .map_err(|e| SidError::Storage(format!("initial access token project: {e}")))?,
        max_clients: count("max_clients")?,
        clients_registered: count("clients_registered")?,
        allowed_scopes: words("allowed_scopes"),
        allowed_grant_types: words("allowed_grant_types"),
        allowed_redirect_patterns: words("allowed_redirect_patterns"),
        expires_at: row.get::<PgTime, _>("expires_at").jiff(),
        created_at: row.get::<PgTime, _>("created_at").jiff(),
        created_by: row
            .try_get("created_by")
            .map_err(|e| SidError::Storage(format!("initial access token creator: {e}")))?,
        revoked: row.get("revoked"),
    })
}

/// PostgreSQL storage backend.
///
/// Provides async, non-blocking CRUD operations for profiles, credentials,
/// sessions, OAuth2 clients, refresh tokens, and authorization codes.
///
/// Uses sqlx for all StorageBackend queries.
/// Audit writes use `audit_in_tx()` (static, sqlx transaction).
/// `audit_log` field is kept for AuditLog trait queries (verify_chain, list_chain_ids).
///
/// Supports schema isolation for shared-database deployments:
/// when `schema` is set, all queries resolve names in that PostgreSQL schema
/// only, via `search_path`.
#[derive(Clone)]
pub struct PostgresBackend {
    /// sqlx connection pool (all queries + audit + migrations)
    pool: PgPool,
    #[allow(dead_code)]
    schema: Option<String>,
}

/// The columns an invite row is read with.
macro_rules! invite_columns {
    () => {
        "id, code, created_by, created_by_machine, created_by_name, metadata, max_uses, \
         use_count, expires_at, active, page_url, application_id, page_registration, \
         receiver_organization, receiver_site, addressee, addressee_mailbox, display_inviter, \
         display_destination, created_at"
    };
}

/// An invite row's status, computed in the order of `Invite::status`.
macro_rules! invite_status_sql {
    () => {
        "(CASE WHEN NOT active THEN 'revoked' \
               WHEN expires_at IS NOT NULL AND expires_at < NOW() THEN 'expired' \
               WHEN max_uses > 0 AND use_count >= max_uses THEN 'consumed' \
               ELSE 'active' END)"
    };
}

/// Insert of a new client; an existing `client_id` writes nothing.
const OAUTH2_CLIENT_CREATE: &str = "INSERT INTO oauth2_clients (client_id, project_id,
        application_type, client_secret_hash,
        redirect_uris, allowed_scopes, grant_types, client_name, logo_uri, active,
        required_acr, required_amr, enforcement_mode, min_device_assurance,
        require_verified_email, require_verified_phone,
        backchannel_logout_uri, backchannel_logout_session_required,
        claim_mappings,
        login_strategy, show_federation_button, federation_timeout_ms, unified_input,
        subject_type, sector_identifier_uri, token_endpoint_auth_method,
        response_types, contacts, registration_iat,
        registration_access_token_hash, org_id,
        client_id_issued_at, client_secret_expires_at,
        created_at, revision, application_id, default_resource, jwks,
        post_logout_redirect_uris, participant_admission, claim_requests,
        dpop_mode, dpop_proof_max_age, dpop_bound_access_tokens,
        backchannel_logout_retries, id_token_signed_response_alg)
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18,
        $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31, $32, $33, $34, $35,
        $36, $37, $38, $39, $40, $41, $42, $43, $44, $45, $46)
    ON CONFLICT DO NOTHING";

/// Update of a stored client at revision `$35`, with the parameters of
/// [`OAUTH2_CLIENT_CREATE`]. The client's origin (`$29` registration token,
/// `$32` issue time, `$34` creation time, `$36` application) never changes:
/// an update carrying another origin writes nothing.
const OAUTH2_CLIENT_UPDATE: &str = "UPDATE oauth2_clients SET
        project_id = $2, application_type = $3, client_secret_hash = $4,
        redirect_uris = $5, allowed_scopes = $6, grant_types = $7, client_name = $8,
        logo_uri = $9, active = $10, required_acr = $11, required_amr = $12,
        enforcement_mode = $13, min_device_assurance = $14,
        require_verified_email = $15, require_verified_phone = $16,
        backchannel_logout_uri = $17, backchannel_logout_session_required = $18,
        claim_mappings = $19,
        login_strategy = $20, show_federation_button = $21, federation_timeout_ms = $22,
        unified_input = $23, subject_type = $24, sector_identifier_uri = $25,
        token_endpoint_auth_method = $26, response_types = $27, contacts = $28,
        registration_access_token_hash = $30, org_id = $31,
        client_secret_expires_at = $33, default_resource = $37, jwks = $38,
        post_logout_redirect_uris = $39, participant_admission = $40,
        claim_requests = $41,
        dpop_mode = $42, dpop_proof_max_age = $43, dpop_bound_access_tokens = $44,
        backchannel_logout_retries = $45, id_token_signed_response_alg = $46,
        revision = revision + 1
    WHERE client_id = $1 AND revision = $35
      AND registration_iat IS NOT DISTINCT FROM $29
      AND client_id_issued_at = $32 AND created_at = $34 AND application_id = $36";

/// The open connections one process's pool holds unless its deployment sets
/// another number; a deployment tunes it to its replicas and its server's
/// connection limit.
pub const DEFAULT_MAX_CONNECTIONS: u32 = 20;

impl PostgresBackend {
    /// Create a new PostgreSQL backend
    ///
    /// # Arguments
    /// * `database_url` - PostgreSQL connection string (postgres://user:pass@host/db)
    /// * `schema` - Optional PostgreSQL schema for table isolation (e.g. "sid")
    ///
    /// # Example
    /// ```no_run
    /// use sid_storage::PostgresBackend;
    ///
    /// #[tokio::main]
    /// async fn main() -> Result<(), Box<dyn std::error::Error>> {
    ///     // Default: tables in public schema
    ///     let backend = PostgresBackend::new("postgres://sid:sid@localhost/sid", None).await?;
    ///
    ///     // Isolated: tables in "sid" schema
    ///     let isolated = PostgresBackend::new(
    ///         "postgres://sid:sid@localhost/app_db",
    ///         Some("sid".to_string()),
    ///     ).await?;
    ///     Ok(())
    /// }
    /// ```
    pub async fn new(database_url: &str, schema: Option<String>) -> SidResult<Self> {
        Self::connect(database_url, schema, None).await
    }

    /// The same, with at most `max_connections` open connections in this
    /// process's pool; `None` takes [`DEFAULT_MAX_CONNECTIONS`]. Every
    /// replica opens its own pool, so the database must admit replicas times
    /// this.
    pub async fn connect(
        database_url: &str,
        schema: Option<String>,
        max_connections: Option<u32>,
    ) -> SidResult<Self> {
        let max = max_connections.unwrap_or(DEFAULT_MAX_CONNECTIONS);
        if max == 0 {
            return Err(SidError::Validation(
                "a database pool needs at least one connection".into(),
            ));
        }
        let pool = sqlx::postgres::PgPoolOptions::new().max_connections(max);
        let pool_opts = if let Some(ref schema_name) = schema {
            // Every connection runs this, so the name is checked once here
            // rather than trusted from configuration.
            crate::migrator::validate_schema_name(schema_name)?;
            let opts: sqlx::postgres::PgConnectOptions = database_url
                .parse()
                .map_err(|e| SidError::Storage(format!("Invalid database URL: {}", e)))?;
            pool.after_connect({
                let schema_name = schema_name.clone();
                move |conn, _meta| {
                    let schema_name = schema_name.clone();
                    Box::pin(async move {
                        sqlx::Executor::execute(
                            conn,
                            // Validated above, and quoted so the name
                            // cannot extend the statement. The schema alone:
                            // a name missing from it is not taken from
                            // `public`, which another installation or the
                            // host owns (`pg_catalog` is still searched).
                            sqlx::query(sqlx::AssertSqlSafe(format!(
                                "SET search_path TO \"{}\"",
                                schema_name
                            ))),
                        )
                        .await?;
                        Ok(())
                    })
                }
            })
            .connect_with(opts)
            .await
        } else {
            pool.connect(database_url).await
        };
        let pool =
            pool_opts.map_err(|e| SidError::Storage(format!("Failed to connect (sqlx): {}", e)))?;

        Ok(Self { pool, schema })
    }

    /// Write the mutation's audit record and the work it owes inside its
    /// transaction: state, audit and work commit together or not at all.
    /// Owed work beyond its kind's capacity refuses the whole mutation.
    ///
    /// `chain_id` is derived from the operation context (e.g., "profile:{id}").
    /// A host whose own tables share this database finalizes its mutation of
    /// them with this, in the same transaction, before committing it.
    pub async fn audit_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        chain_id: &str,
        ctx: MutationContext,
    ) -> SidResult<()> {
        // The authority first: a write whose actor or policy changed
        // commits nothing.
        let mut session_until = None;
        match ctx.fence {
            Some(sid_core::models::ActorFence::Connector {
                connector,
                revision,
                credential,
            }) => Self::check_connector_fence(tx, connector, revision, credential).await?,
            Some(sid_core::models::ActorFence::LoginPolicy { epoch }) => {
                Self::check_login_policy_fence(tx, epoch).await?
            }
            Some(sid_core::models::ActorFence::Authority(basis)) => {
                Self::check_authority_in_tx(tx, &basis).await?
            }
            Some(sid_core::models::ActorFence::Session {
                session,
                profile,
                fresh_until,
                assignment,
            }) => {
                session_until =
                    Some(Self::check_session_fence(tx, session, profile, fresh_until).await?);
                if let Some(assignment) = assignment {
                    Self::check_assignment_fence(tx, &assignment).await?;
                }
            }
            Some(sid_core::models::ActorFence::Assignment(assignment)) => {
                Self::check_assignment_fence(tx, &assignment).await?
            }
            None => {}
        }
        // Then the completion: a keyed command another commit already
        // completed commits nothing, not even its audit or work.
        if let Some(operation) = &ctx.operation {
            operation::record_in_tx(tx, operation).await?;
        }
        // The ceremony it completes, once: a retry of a committed command
        // was answered above, and a ceremony gone or changed meanwhile
        // completes nothing.
        if let Some(ceremony) = &ctx.ceremony {
            ceremony_state::consume_in_tx(tx, ceremony).await?;
        }
        // The credential state it spends, exactly as read.
        if let Some(spend) = &ctx.spend {
            credentials::spend_in_tx(tx, spend).await?;
        }
        // The native session's first generation, beside the session it
        // renews.
        if let Some(generation) = &ctx.generation {
            native_session::insert_generation(tx, generation).await?;
        }
        crate::audit_log::PostgresAuditLog::log_in_conn(tx, chain_id, ctx.audit)
            .await
            .map_err(|e| SidError::Storage(format!("Audit log failed: {}", e)))?;
        work::insert_owed_work_in_tx(tx, &ctx.work).await?;
        // The last lock, so a transition waits only for commits that take no
        // further lock: a change under a maintenance level commits nothing.
        Self::check_maintenance_in_tx(tx, ctx.purpose).await?;
        // Every lock this finalization takes is held now, the barrier's
        // included: a sign-in that ended while one of them was awaited
        // authorizes nothing. A clock read, so no lock follows the barrier.
        if let Some(until) = session_until {
            Self::session_fence_holds(until)?;
        }
        Ok(())
    }

    /// Finish a mutation that changed nothing: a keyed command still commits
    /// its completion, so a retry after a later change does not apply it
    /// then; there is no audit or owed work for a change that did not happen.
    pub async fn unchanged_in_tx(
        mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
        ctx: &MutationContext,
    ) -> SidResult<()> {
        if ctx.operation.is_none() && ctx.ceremony.is_none() && ctx.spend.is_none() {
            return Ok(());
        }
        if let Some(operation) = &ctx.operation {
            operation::record_in_tx(&mut tx, operation).await?;
        }
        if let Some(ceremony) = &ctx.ceremony {
            ceremony_state::consume_in_tx(&mut tx, ceremony).await?;
        }
        if let Some(spend) = &ctx.spend {
            credentials::spend_in_tx(&mut tx, spend).await?;
        }
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(format!("commit a completion: {e}")))
    }

    /// Commit an allowlist change under `ctx`, recording for a keyed command
    /// the allowlist the transaction leaves.
    async fn commit_allowlist_change(
        mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
        mut ctx: MutationContext,
    ) -> SidResult<()> {
        if ctx.operation.is_some() {
            let left: Vec<(String, String, PgTime)> = sqlx::query_as(
                "SELECT cidr, description, created_at FROM ip_allowlist_entries \
                 ORDER BY created_at",
            )
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("read the allowlist: {e}")))?;
            let left: Vec<(String, String, Timestamp)> = left
                .into_iter()
                .map(|(cidr, description, at)| (cidr, description, at.jiff()))
                .collect();
            ctx.record_effect(&left)?;
        }
        Self::audit_in_tx(&mut tx, "ip_allowlist", ctx).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(format!("commit an allowlist change: {e}")))
    }

    /// Fail with `Fenced` unless `profile` can still sign in and `session` is
    /// still its live sign-in, fresh until `fresh_until` when given. Both rows
    /// are share-locked until the transaction ends, so a sign-out or a status
    /// change either waits for this commit or is seen by it. Returns when the
    /// sign-in stops authorizing (its expiry or freshness, the earlier): the
    /// caller checks it again once every later lock is held.
    async fn check_session_fence(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        session: sid_core::models::SessionId,
        profile: sid_core::models::ProfileId,
        fresh_until: Option<Timestamp>,
    ) -> SidResult<Timestamp> {
        let fenced = |what: &str| SidError::Fenced(format!("the sign-in {what}"));
        let storage = |e: sqlx::Error| SidError::Storage(format!("check sign-in fence: {e}"));
        let status: Option<String> =
            sqlx::query_scalar("SELECT status FROM profiles WHERE id = $1 FOR SHARE")
                .bind(profile)
                .fetch_optional(&mut **tx)
                .await
                .map_err(storage)?;
        if !status.is_some_and(|s| {
            s.parse::<sid_core::models::ProfileStatus>()
                .is_ok_and(|s| s.can_authenticate())
        }) {
            return Err(fenced("belongs to an account that can no longer sign in"));
        }
        // The expiry is compared with the clock once the row is locked: `NOW()`
        // is the transaction's start, before any lock wait.
        let expires_at: Option<PgTime> = sqlx::query_scalar(
            "SELECT expires_at FROM sessions WHERE id = $1 AND profile_id = $2 FOR SHARE",
        )
        .bind(session)
        .bind(profile)
        .fetch_optional(&mut **tx)
        .await
        .map_err(storage)?;
        let Some(expires_at) = expires_at.jiff() else {
            return Err(fenced("ended"));
        };
        let until = fresh_until.map_or(expires_at, |fresh| fresh.min(expires_at));
        Self::session_fence_holds(until)?;
        Ok(until)
    }

    /// Whether `fence` is still the principal's assignment. Its row is
    /// share-locked until the transaction ends, so a release or move either
    /// waits for this commit or is seen by it.
    async fn assignment_stands_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        fence: &sid_core::models::PrincipalAssignmentFence,
    ) -> SidResult<bool> {
        let current: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM principals
             WHERE id = $1 AND assigned_profile_id = $2 AND assignment_revision = $3
             FOR SHARE",
        )
        .bind(fence.principal.0)
        .bind(fence.profile)
        .bind(fence.revision)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| SidError::Storage(format!("check assignment: {e}")))?;
        Ok(current.is_some())
    }

    /// Fail with `Fenced` unless `fence` is still the principal's assignment,
    /// held for the commit (see [`Self::assignment_stands_in_tx`]).
    async fn check_assignment_fence(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        fence: &sid_core::models::PrincipalAssignmentFence,
    ) -> SidResult<()> {
        if Self::assignment_stands_in_tx(tx, fence).await? {
            return Ok(());
        }
        Err(SidError::Fenced(
            "the assignment the holder acted by changed".into(),
        ))
    }

    /// Fail with `Fenced` once the sign-in's authorization ended at `until`.
    fn session_fence_holds(until: Timestamp) -> SidResult<()> {
        if Timestamp::now() >= until {
            return Err(SidError::Fenced(
                "the sign-in ended or is no longer fresh".into(),
            ));
        }
        Ok(())
    }

    /// Lock device `id` for the commit and check that `owner` still holds it:
    /// a removed device is `NotFound`, another Profile's `Conflict`.
    async fn owned_device_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        id: CoreDeviceId,
        owner: sid_core::models::ProfileId,
    ) -> SidResult<()> {
        let held: Option<sid_core::models::ProfileId> =
            sqlx::query_scalar("SELECT profile_id FROM devices WHERE id = $1 FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| SidError::Storage(format!("lock device: {e}")))?;
        match held {
            None => Err(SidError::NotFound(format!("device {id}"))),
            Some(profile) if profile != owner => Err(SidError::Conflict(format!(
                "device {id} is another profile's"
            ))),
            Some(_) => Ok(()),
        }
    }

    /// The key binding of device `id`, locked for the commit: its id, status
    /// and key.
    async fn binding_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        id: CoreDeviceId,
    ) -> SidResult<Option<(sid_core::models::DeviceAttestationId, String, String)>> {
        sqlx::query_as(
            "SELECT id, status, public_jwk FROM device_attestations
             WHERE device_id = $1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| SidError::Storage(format!("lock device binding: {e}")))
    }

    /// Device `id` as the transaction leaves it.
    async fn device_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        id: CoreDeviceId,
    ) -> SidResult<CoreDevice> {
        sqlx::query_as::<_, crate::pg_row::DeviceRow>("SELECT * FROM devices WHERE id = $1")
            .bind(id)
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| SidError::Storage(format!("read device: {e}")))?
            .into_domain()
    }

    /// Phone `id` as the transaction leaves it.
    async fn phone_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        id: ProfilePhoneId,
    ) -> SidResult<ProfilePhone> {
        sqlx::query_as::<_, crate::pg_row::ProfilePhoneRow>(
            "SELECT * FROM profile_phones WHERE id = $1",
        )
        .bind(id.0)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| SidError::Storage(format!("read phone: {e}")))?
        .into_domain()
    }

    /// Email `id` as the transaction leaves it.
    async fn email_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        id: ProfileEmailId,
    ) -> SidResult<ProfileEmail> {
        sqlx::query_as::<_, crate::pg_row::ProfileEmailRow>(
            "SELECT * FROM profile_emails WHERE id = $1",
        )
        .bind(id.0)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| SidError::Storage(format!("read email: {e}")))?
        .into_domain()
    }

    /// Lock `profile_id`'s row for a session commit and refuse an owner that
    /// can no longer authenticate.
    ///
    /// The profile row lock serializes session creation per profile for
    /// every replica and version alike, until commit or rollback. It does
    /// not block other rows that merely reference the profile. Taken before
    /// the credential row, the order credential revocation takes them in, so
    /// the two never deadlock. A status change takes the same lock, so a
    /// profile that can no longer authenticate is read here and gets no
    /// session.
    async fn lock_session_owner(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        profile_id: ProfileId,
    ) -> SidResult<()> {
        let status: Option<String> =
            sqlx::query_scalar("SELECT status FROM profiles WHERE id = $1 FOR NO KEY UPDATE")
                .bind(profile_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| SidError::Storage(format!("lock profile: {e}")))?;
        if status.as_deref() != Some(sid_core::models::ProfileStatus::Active.as_str()) {
            return Err(SidError::Fenced(
                "the profile can no longer authenticate".into(),
            ));
        }
        Ok(())
    }

    /// Store `session` in `tx`, its owner locked: while the credential
    /// `proved_by` is current, evicting the oldest sessions beyond
    /// `max_sessions` (0: no limit) with what each owes added to `audit`.
    /// A sign-in's pending second-factor context is neither counted nor
    /// evicted. Returns the ids of the sessions ended.
    async fn store_session_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        session: &Session,
        max_sessions: u32,
        proved_by: Option<sid_core::models::SignInProof<'_>>,
        audit: &mut MutationContext,
    ) -> SidResult<Vec<SessionId>> {
        use sid_core::models::SignInProof;
        let assignment = proved_by.and_then(SignInProof::assignment);
        match (proved_by, assignment) {
            (Some(SignInProof::Credential(fence)), _) => {
                // FOR SHARE holds the credential row until this commit: a
                // reset's update waits for it, and one that committed first
                // is read here with its new data, so the session is refused.
                let current: Option<i32> = sqlx::query_scalar(
                    "SELECT 1 FROM credentials
                     WHERE id = $1 AND profile_id = $2 AND status = 'active' AND data = $3
                     FOR SHARE",
                )
                .bind(fence.id.0)
                .bind(session.profile_id)
                .bind(fence.data.expose())
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| SidError::Storage(format!("check session credential: {e}")))?;
                if current.is_none() {
                    return Err(SidError::Fenced(
                        "the credential the sign-in proved changed before its session".into(),
                    ));
                }
            }
            (Some(SignInProof::UpstreamLink(link)), _) => {
                // The same row lock orders the link's removal with this
                // commit.
                let current: Option<i32> = sqlx::query_scalar(
                    "SELECT 1 FROM upstream_identities
                     WHERE id = $1 AND profile_id = $2 AND provider_id = $3
                       AND upstream_subject = $4
                     FOR SHARE",
                )
                .bind(link.link.0)
                .bind(session.profile_id)
                .bind(link.provider)
                .bind(&link.subject)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| SidError::Storage(format!("check session upstream link: {e}")))?;
                if link.profile != session.profile_id || current.is_none() {
                    return Err(SidError::Fenced(
                        "the upstream link the sign-in resolved was removed before its session"
                            .into(),
                    ));
                }
            }
            (_, Some((fence, kept))) => {
                // The same row lock orders the assignment's release or move
                // with this commit.
                if fence.profile != session.profile_id
                    || !Self::assignment_stands_in_tx(tx, &fence).await?
                {
                    return Err(SidError::Fenced(
                        "the assignment the sign-in resolved changed before its session".into(),
                    ));
                }
                // The owner's row lock taken before this check orders a
                // write of the kept snapshot with this commit.
                if let Some(kept) = kept
                    && admitted_disclosure::kept(&mut **tx, session.profile_id)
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

        // Count the active (non-expired) sessions that take a place.
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sessions WHERE profile_id = $1 AND expires_at > NOW() \
             AND NOT (is_provisional AND scopes = $2)",
        )
        .bind(session.profile_id)
        .bind(sid_core::models::session::SECOND_FACTOR_SCOPE)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| SidError::Storage(format!("count sessions: {e}")))?;

        // Evict oldest sessions if at or over the limit (0 is no limit). A
        // pending second-factor context takes no place, so it evicts nothing.
        let mut evicted = Vec::new();
        if max_sessions > 0 && !session.awaits_second_factor() && count >= max_sessions as i64 {
            let to_evict = (count - max_sessions as i64 + 1) as i64; // +1 for the new session
            let rows: Vec<(SessionId, Option<String>)> = sqlx::query_as(
                "SELECT id, client_id FROM sessions \
                 WHERE profile_id = $1 AND expires_at > NOW() \
                 AND NOT (is_provisional AND scopes = $3) \
                 ORDER BY created_at ASC \
                 LIMIT $2",
            )
            .bind(session.profile_id)
            .bind(to_evict)
            .bind(sid_core::models::session::SECOND_FACTOR_SCOPE)
            .fetch_all(&mut **tx)
            .await
            .map_err(|e| SidError::Storage(format!("list evictable: {e}")))?;

            let end = SessionEnd::new(RevocationReason::SessionLimit, "system");
            let mut ended = Vec::new();
            for (sid, _) in &rows {
                // An evicted session ends like any other and owes the same,
                // and so do the sessions it authenticated.
                ended.extend(session::end_with_dependents(tx, *sid).await?);
            }
            session::owe_ends(tx, &end, &ended, &mut audit.work).await?;
            evicted.extend(ended.iter().map(|ended| ended.id));
        }

        // A native session whose application key is the live enrolled key of
        // exactly one of the owner's devices is that device's; the owner's
        // row lock orders this with an enrollment of the key.
        let bound;
        let session = match (&audit.generation, session.device) {
            (Some(generation), None) => {
                let devices: Vec<sid_core::models::DeviceId> = sqlx::query_scalar(
                    "SELECT a.device_id FROM device_attestations a
                     JOIN devices d ON d.id = a.device_id
                     WHERE a.profile_id = $1 AND a.key_thumbprint = $2 AND a.status <> 'revoked'
                     LIMIT 2",
                )
                .bind(session.profile_id)
                .bind(&generation.key_jkt)
                .fetch_all(&mut **tx)
                .await
                .map_err(|e| SidError::Storage(format!("find the key's device: {e}")))?;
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

        // Insert the new session within the same transaction.
        session::write(tx, session).await?;
        Ok(evicted)
    }

    /// Store `r`'s editable fields in `tx` while the stored role is still at
    /// `r.revision`, moving the revision on; false when it is not.
    async fn update_role_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        r: &Role,
    ) -> SidResult<bool> {
        let revision = i64::try_from(r.revision)
            .map_err(|e| SidError::Validation(format!("role revision: {e}")))?;
        Ok(sqlx::query(
            "UPDATE roles SET name = $3, description = $4, group_label = $5, permissions = $6,
                updated_at = $7, revision = revision + 1
             WHERE id = $1 AND revision = $2",
        )
        .bind(r.id)
        .bind(revision)
        .bind(&r.name)
        .bind(&r.description)
        .bind(&r.group)
        .bind(r.permissions_string())
        .bind(r.updated_at.pg())
        .execute(&mut **tx)
        .await
        .map_err(|e| insert_error("role", e))?
        .rows_affected()
            == 1)
    }

    /// Insert `assignment`, advancing its connector's revision when a
    /// provisioning connector holds it; an existing id is a `Conflict`, a
    /// missing role or principal an error.
    async fn insert_role_assignment_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        assignment: &RoleAssignment,
    ) -> SidResult<()> {
        Self::insert_role_assignment_row_in_tx(tx, assignment).await?;
        if let RoleAssignmentPrincipal::ProvisioningConnector(connector) = assignment.principal {
            Self::bump_connector_revision(tx, connector).await?;
        }
        Ok(())
    }

    /// Insert `assignment` as recorded, leaving its holder unchanged: a
    /// restored connector's revision already counts its assignments.
    async fn insert_role_assignment_row_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        assignment: &RoleAssignment,
    ) -> SidResult<()> {
        let (mut profile_id, mut group_id, mut machine_user_id, mut oauth_client_id) =
            (None, None, None, None);
        let mut connector_id = None;
        match &assignment.principal {
            RoleAssignmentPrincipal::Profile(pid) => profile_id = Some(*pid),
            RoleAssignmentPrincipal::Group(gid) => group_id = Some(*gid),
            RoleAssignmentPrincipal::MachineUser(mid) => machine_user_id = Some(*mid),
            RoleAssignmentPrincipal::OAuthClient(client) => oauth_client_id = Some(client),
            RoleAssignmentPrincipal::ProvisioningConnector(id) => connector_id = Some(*id),
        }
        let provenance = assignment.provenance.as_ref();
        sqlx::query(
            "INSERT INTO role_assignments (id, profile_id, group_id, machine_user_id, oauth_client_id,
                provisioning_connector_id, role_id, scope, expires_at, created_at,
                granted_by, basis_assignment_id, depends_on_assignment_id, withheld_from)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
        )
        .bind(assignment.id)
        .bind(profile_id)
        .bind(group_id)
        .bind(machine_user_id)
        .bind(oauth_client_id)
        .bind(connector_id).bind(assignment.role_id)
        .bind(&assignment.scope)
        .bind(assignment.expires_at.pg())
        .bind(assignment.created_at.pg())
        .bind(provenance.map(|p| p.granted_by.as_str()))
        .bind(provenance.and_then(|p| p.basis))
        .bind(provenance.and_then(|p| p.depends_on))
        .bind(assignment.withheld_from)
        .execute(&mut **tx)
        .await
        .map_err(|e| insert_error("role assignment", e))?;
        if let Some(envelope) = &assignment.admin {
            Self::insert_admin_envelope_in_tx(tx, assignment.id, envelope).await?;
        }
        if let Some(authority) = &assignment.policy_admin {
            Self::insert_policy_authority_in_tx(tx, assignment.id, authority).await?;
        }
        if let Some(ceiling) = provenance.and_then(|p| p.ceiling.as_ref()) {
            // An empty ceiling would read back as no ceiling at all.
            if ceiling.is_empty() {
                return Err(SidError::Validation(
                    "an approved ceiling names no permission".into(),
                ));
            }
            let permissions: Vec<&str> = ceiling.iter().map(String::as_str).collect();
            sqlx::query(
                "INSERT INTO role_assignment_ceilings (assignment_id, permission)
                 SELECT $1, UNNEST($2::text[])",
            )
            .bind(assignment.id)
            .bind(&permissions)
            .execute(&mut **tx)
            .await
            .map_err(|e| insert_error("approved ceiling", e))?;
        }
        Ok(())
    }

    /// Whether a live installation administrator assignment exists, held by
    /// `profile` when one is given.
    async fn administrator_exists_in<'e, E>(
        executor: E,
        profile: Option<ProfileId>,
    ) -> SidResult<bool>
    where
        E: sqlx::Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM role_assignments
                 WHERE role_id = $1 AND scope = $2
                   AND (expires_at IS NULL OR expires_at > NOW())
                   AND ($3::uuid IS NULL OR profile_id = $3))",
        )
        .bind(Role::installation_administrator().id)
        .bind(sid_core::models::INSTALLATION_SCOPE)
        .bind(profile)
        .fetch_one(executor)
        .await
        .map_err(|e| SidError::Storage(format!("administrator exists: {e}")))
    }

    /// The installation's prepared administrative account and whether its
    /// claim was completed, read on `executor`; `None` until one is
    /// prepared.
    async fn administrative_work_in<'e, E>(
        executor: E,
    ) -> SidResult<Option<sid_core::models::AdministrativeWork>>
    where
        E: sqlx::Executor<'e, Database = sqlx::Postgres>,
    {
        let stored: Option<(Uuid, bool, Option<Uuid>)> = sqlx::query_as(
            "SELECT administrative_work, claimed_at IS NOT NULL, holder FROM installation_claim",
        )
        .fetch_optional(executor)
        .await
        .map_err(|e| SidError::Storage(format!("installation claim: {e}")))?;
        let id = |id: Uuid| {
            ProfileId::from_uuid(id)
                .map_err(|e| SidError::Storage(format!("installation claim: {e}")))
        };
        stored
            .map(|(profile, claimed, holder)| {
                Ok(sid_core::models::AdministrativeWork {
                    profile: id(profile)?,
                    claimed,
                    holder: holder.map(id).transpose()?,
                })
            })
            .transpose()
    }

    /// Complete the claim of the prepared account `profile` in `tx`.
    /// `false`, with nothing written, unless `profile` is the prepared
    /// account and its claim is still open. The claim row its caller removed
    /// first serializes the claimers, so one completion is written.
    async fn complete_installation_claim_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        profile: ProfileId,
    ) -> SidResult<bool> {
        let completed = sqlx::query(
            "UPDATE installation_claim SET claimed_at = now()
             WHERE administrative_work = $1 AND claimed_at IS NULL",
        )
        .bind(profile)
        .execute(&mut **tx)
        .await
        .map_err(|e| SidError::Storage(format!("complete the installation claim: {e}")))?
        .rows_affected();
        Ok(completed == 1)
    }

    /// Make `profile` an installation administrator in `tx`: the built-in
    /// role is stored if it is not, then assigned across the installation.
    /// A host commits it in its own transaction with its state, as a
    /// first-administrator claim does.
    pub async fn grant_installation_administrator_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        profile: ProfileId,
    ) -> SidResult<()> {
        let role = Role::installation_administrator();
        sqlx::query(
            "INSERT INTO roles (id, project_id, key, name, description, group_label, permissions,
                 created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(role.id)
        .bind(role.project_id)
        .bind(&role.key)
        .bind(&role.name)
        .bind(&role.description)
        .bind(&role.group)
        .bind(role.permissions_string())
        .bind(role.created_at.pg())
        .bind(role.updated_at.pg())
        .execute(&mut **tx)
        .await
        .map_err(|e| insert_error("role", e))?;
        Self::insert_role_assignment_in_tx(
            tx,
            &RoleAssignment::new(RoleAssignmentPrincipal::Profile(profile), role.id)
                .on_installation(),
        )
        .await
    }

    /// Lock, in `tx`, every Profile holding a live installation administrator
    /// assignment, in one order, and read its status as an administrator
    /// (`administrator_status!`): closures and assignment removals are then
    /// decided one after the other.
    async fn lock_administrators_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> SidResult<Vec<(ProfileId, String)>> {
        sqlx::query_as(concat!(
            "SELECT id, ",
            administrator_status!(),
            " FROM profiles p WHERE id IN (
                 SELECT profile_id FROM role_assignments
                 WHERE role_id = $1 AND scope = $2
                   AND (expires_at IS NULL OR expires_at > NOW()))
             ORDER BY id FOR UPDATE"
        ))
        .bind(Role::installation_administrator().id)
        .bind(sid_core::models::INSTALLATION_SCOPE)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| SidError::Storage(format!("lock administrators: {e}")))
    }

    /// Refuse, in `tx`, removing the assignment `id` when it is the
    /// installation's last live administrator assignment held by an active
    /// or suspended Profile. The administrators are locked first, as a
    /// closure locks them, then every administrator assignment in one order,
    /// so concurrent removals and closures each count what the other left.
    async fn keep_last_administrator_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        id: RoleAssignmentId,
    ) -> SidResult<()> {
        let administrators = Self::administrator_assignments_in_tx(tx).await?;
        crate::check_other_administrator_assignment(id, &administrators)
    }

    /// Lock, in `tx`, the administrators and then every live installation
    /// administrator assignment in one order, answering each assignment's id
    /// and its holder's status.
    async fn administrator_assignments_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> SidResult<Vec<(Uuid, String)>> {
        Self::lock_administrators_in_tx(tx).await?;
        sqlx::query_as(concat!(
            "SELECT ra.id, ",
            administrator_status!(),
            " FROM role_assignments ra
             JOIN profiles p ON p.id = ra.profile_id
             WHERE ra.role_id = $1 AND ra.scope = $2
               AND (ra.expires_at IS NULL OR ra.expires_at > NOW())
             ORDER BY ra.id FOR UPDATE OF ra"
        ))
        .bind(Role::installation_administrator().id)
        .bind(sid_core::models::INSTALLATION_SCOPE)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| SidError::Storage(format!("lock administrator assignments: {e}")))
    }

    /// Store the envelope of the administrative assignment `id` in `tx`; an
    /// incomplete envelope is refused.
    async fn insert_admin_envelope_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        id: RoleAssignmentId,
        envelope: &sid_core::models::AdminEnvelope,
    ) -> SidResult<()> {
        envelope
            .validate()
            .map_err(|e| SidError::Validation(e.to_string()))?;
        sqlx::query(
            "INSERT INTO role_assignment_admin (assignment_id, recipient_group_id, max_validity_secs)
             VALUES ($1, $2, $3)",
        ).bind(id)
        .bind(envelope.recipient_group)
        .bind(envelope.max_validity_secs)
        .execute(&mut **tx)
        .await
        .map_err(|e| insert_error("administrative envelope", e))?;
        let (kinds, values): (Vec<&str>, Vec<&str>) = envelope
            .operations
            .iter()
            .map(|op| ("operation", op.as_str()))
            .chain(
                envelope
                    .recipient_kinds
                    .iter()
                    .map(|kind| ("recipient_kind", kind.as_str())),
            )
            .chain(
                envelope
                    .permission_ceiling
                    .iter()
                    .map(|p| ("permission", p.as_str())),
            )
            .unzip();
        sqlx::query(
            "INSERT INTO role_assignment_admin_entries (assignment_id, kind, value)
             SELECT $1, k, v FROM UNNEST($2::text[], $3::text[]) AS t(k, v)",
        )
        .bind(id)
        .bind(&kinds)
        .bind(&values)
        .execute(&mut **tx)
        .await
        .map_err(|e| insert_error("administrative envelope entry", e))?;
        let roles: Vec<RoleId> = envelope.roles.iter().copied().collect();
        sqlx::query(
            "INSERT INTO role_assignment_admin_roles (assignment_id, role_id)
             SELECT $1, r FROM UNNEST($2::uuid[]) AS t(r)",
        )
        .bind(id)
        .bind(&roles)
        .execute(&mut **tx)
        .await
        .map_err(|e| insert_error("administrative envelope role", e))?;
        Ok(())
    }

    /// Check in `tx` that `basis` still holds, locking the assignment and the
    /// membership it reached the actor through until the transaction ends.
    async fn check_authority_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        basis: &sid_core::models::AuthorityBasis,
    ) -> SidResult<()> {
        let read = |e: sqlx::Error| SidError::Storage(format!("check authority: {e}"));
        let checked = i64::try_from(basis.revision)
            .map_err(|e| SidError::Validation(format!("revision: {e}")))?;
        let held: Option<(i64,)> = sqlx::query_as(
            "SELECT revision FROM role_assignments
             WHERE id = $1 AND (expires_at IS NULL OR expires_at > now())
             FOR SHARE",
        )
        .bind(basis.assignment)
        .fetch_optional(&mut **tx)
        .await
        .map_err(read)?;
        if held.map(|(v,)| v) != Some(checked) {
            return Err(SidError::Fenced(
                "the authorizing assignment changed since it was checked".into(),
            ));
        }
        if let Some((group, member)) = basis.member {
            let held: Option<(i32,)> = sqlx::query_as(
                "SELECT 1 FROM group_members WHERE group_id = $1 AND profile_id = $2 FOR SHARE",
            )
            .bind(group)
            .bind(member)
            .fetch_optional(&mut **tx)
            .await
            .map_err(read)?;
            if held.is_none() {
                return Err(SidError::Fenced(
                    "the actor left the group holding its authority".into(),
                ));
            }
        }
        Ok(())
    }

    /// Store what assignment `id` may do with its resource's policies in `tx`.
    async fn insert_policy_authority_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        id: RoleAssignmentId,
        authority: &sid_core::models::PolicyAuthority,
    ) -> SidResult<()> {
        let operations: Vec<&str> = authority.operations.iter().map(|o| o.as_str()).collect();
        sqlx::query(
            "INSERT INTO role_assignment_policy_admin (assignment_id, operation)
             SELECT $1, o FROM UNNEST($2::text[]) AS t(o)",
        )
        .bind(id)
        .bind(&operations)
        .execute(&mut **tx)
        .await
        .map_err(|e| insert_error("policy authority", e))?;
        Ok(())
    }

    /// Check in `tx` that `fence` still holds, locking what it names until
    /// the transaction ends so no concurrent revoke, role edit or membership
    /// change can slip in before the commit.
    async fn check_assignment_fence_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        fence: &sid_core::models::AssignmentFence,
    ) -> SidResult<()> {
        let read = |e: sqlx::Error| SidError::Storage(format!("check assignment fence: {e}"));
        Self::check_authority_in_tx(tx, &fence.basis).await?;
        let (role, checked) = &fence.role;
        let held: Option<(String,)> =
            sqlx::query_as("SELECT permissions FROM roles WHERE id = $1 FOR SHARE")
                .bind(role)
                .fetch_optional(&mut **tx)
                .await
                .map_err(read)?;
        let same = held.is_some_and(|(permissions,)| {
            Role::parse_permissions(&permissions)
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>()
                == *checked
        });
        if !same {
            return Err(SidError::Fenced(
                "the role's permissions changed since it was checked".into(),
            ));
        }
        if let Some((group, member)) = fence.recipient_membership {
            let held: Option<(i32,)> = sqlx::query_as(
                "SELECT 1 FROM group_members WHERE group_id = $1 AND profile_id = $2 FOR SHARE",
            )
            .bind(group)
            .bind(member)
            .fetch_optional(&mut **tx)
            .await
            .map_err(read)?;
            if held.is_none() {
                return Err(SidError::Fenced(
                    "the recipient left the eligible group since it was checked".into(),
                ));
            }
        }
        Ok(())
    }

    /// `rows` as assignments, each administrative one with its envelope.
    async fn role_assignments(
        &self,
        rows: Vec<crate::pg_row::RoleAssignmentRow>,
    ) -> SidResult<Vec<RoleAssignment>> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| SidError::Storage(format!("read role assignments: {e}")))?;
        Self::role_assignments_in(&mut conn, rows).await
    }

    /// `rows` as assignments read on `conn`, so a transaction reads them in
    /// its own snapshot.
    async fn role_assignments_in(
        conn: &mut sqlx::PgConnection,
        rows: Vec<crate::pg_row::RoleAssignmentRow>,
    ) -> SidResult<Vec<RoleAssignment>> {
        use sid_core::models::{AdminEnvelope, AdminOperation, RecipientKind};
        let mut assignments = rows
            .into_iter()
            .map(|r| r.into_domain())
            .collect::<SidResult<Vec<_>>>()?;
        if assignments.is_empty() {
            return Ok(assignments);
        }
        let ids: Vec<RoleAssignmentId> = assignments.iter().map(|a| a.id).collect();
        let ceilings: Vec<(RoleAssignmentId, String)> = sqlx::query_as(
            "SELECT assignment_id, permission FROM role_assignment_ceilings
             WHERE assignment_id = ANY($1)",
        )
        .bind(&ids)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| SidError::Storage(format!("read approved ceilings: {e}")))?;
        let position: std::collections::HashMap<RoleAssignmentId, usize> =
            ids.iter().enumerate().map(|(i, id)| (*id, i)).collect();
        for (id, permission) in ceilings {
            let provenance = position
                .get(&id)
                .and_then(|i| assignments[*i].provenance.as_mut())
                .ok_or_else(|| {
                    SidError::Storage(format!("approved ceiling of {id} without provenance"))
                })?;
            provenance
                .ceiling
                .get_or_insert_with(Default::default)
                .insert(permission);
        }
        let held_operations: Vec<(RoleAssignmentId, String)> = sqlx::query_as(
            "SELECT assignment_id, operation FROM role_assignment_policy_admin
             WHERE assignment_id = ANY($1)",
        )
        .bind(&ids)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| SidError::Storage(format!("read policy authority: {e}")))?;
        for (id, operation) in held_operations {
            let operation = sid_core::models::PolicyOperation::parse(&operation)
                .ok_or_else(|| SidError::Storage(format!("policy authority {id} unreadable")))?;
            let Some(i) = position.get(&id) else {
                return Err(SidError::Storage(format!(
                    "policy authority {id} unreadable"
                )));
            };
            assignments[*i]
                .policy_admin
                .get_or_insert_with(|| sid_core::models::PolicyAuthority {
                    operations: Default::default(),
                })
                .operations
                .insert(operation);
        }
        let heads: Vec<(RoleAssignmentId, Option<GroupId>, Option<i64>)> = sqlx::query_as(
            "SELECT assignment_id, recipient_group_id, max_validity_secs
             FROM role_assignment_admin WHERE assignment_id = ANY($1)",
        )
        .bind(&ids)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| SidError::Storage(format!("read administrative envelopes: {e}")))?;
        if heads.is_empty() {
            return Ok(assignments);
        }
        let mut envelopes: std::collections::HashMap<RoleAssignmentId, AdminEnvelope> = heads
            .into_iter()
            .map(|(id, group, max)| {
                (
                    id,
                    AdminEnvelope {
                        operations: Default::default(),
                        roles: Default::default(),
                        permission_ceiling: Default::default(),
                        recipient_kinds: Default::default(),
                        recipient_group: group,
                        max_validity_secs: max,
                    },
                )
            })
            .collect();
        let held: Vec<RoleAssignmentId> = envelopes.keys().copied().collect();
        let entries: Vec<(RoleAssignmentId, String, String)> = sqlx::query_as(
            "SELECT assignment_id, kind, value FROM role_assignment_admin_entries
             WHERE assignment_id = ANY($1)",
        )
        .bind(&held)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| SidError::Storage(format!("read administrative envelopes: {e}")))?;
        let unreadable = |id: RoleAssignmentId| {
            SidError::Storage(format!("administrative envelope {id} unreadable"))
        };
        for (id, kind, value) in entries {
            let envelope = envelopes.get_mut(&id).ok_or_else(|| unreadable(id))?;
            match kind.as_str() {
                "operation" => {
                    envelope
                        .operations
                        .insert(AdminOperation::parse(&value).ok_or_else(|| unreadable(id))?);
                }
                "recipient_kind" => {
                    envelope
                        .recipient_kinds
                        .insert(RecipientKind::parse(&value).ok_or_else(|| unreadable(id))?);
                }
                "permission" => {
                    envelope.permission_ceiling.insert(value);
                }
                _ => return Err(unreadable(id)),
            }
        }
        let roles: Vec<(RoleAssignmentId, RoleId)> = sqlx::query_as(
            "SELECT assignment_id, role_id FROM role_assignment_admin_roles
             WHERE assignment_id = ANY($1)",
        )
        .bind(&held)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| SidError::Storage(format!("read administrative envelopes: {e}")))?;
        for (id, role) in roles {
            envelopes
                .get_mut(&id)
                .ok_or_else(|| unreadable(id))?
                .roles
                .insert(role);
        }
        for assignment in &mut assignments {
            assignment.admin = envelopes.remove(&assignment.id);
        }
        Ok(assignments)
    }

    /// Record the decision in `request` on a request still pending; false,
    /// writing nothing, when it was already decided.
    async fn decide_access_request_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        request: &sid_core::models::AccessRequest,
    ) -> SidResult<bool> {
        Ok(sqlx::query(
            "UPDATE access_requests SET status = $2, reviewed_by = $3, review_comment = $4, reviewed_at = $5
             WHERE id = $1 AND status = 'pending'",
        ).bind(request.id)
        .bind(request.status.as_str())
        .bind(request.reviewed_by)
        .bind(&request.review_comment)
        .bind(request.reviewed_at.pg())
        .execute(&mut **tx)
        .await
        .map_err(|e| SidError::Storage(format!("Decide access_request failed: {}", e)))?
        .rows_affected()
            == 1)
    }

    /// Run [`OAUTH2_CLIENT_CREATE`] or [`OAUTH2_CLIENT_UPDATE`] and, when a
    /// row was written, its audit in the same transaction; returns whether it was.
    async fn write_oauth2_client(
        &self,
        client: &OAuth2Client,
        audit: MutationContext,
        sql: &'static str,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        if !Self::write_oauth2_client_in_tx(&mut tx, client, sql).await? {
            return Ok(false);
        }
        Self::audit_in_tx(
            &mut tx,
            &format!("oauth2_client:{}", client.client_id),
            audit,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    /// Run one of the `oauth2_clients` writes inside `tx`; true when a row was written.
    async fn write_oauth2_client_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        client: &OAuth2Client,
        sql: &'static str,
    ) -> SidResult<bool> {
        let claim_mappings_json = if client.claim_mappings.is_empty() {
            None
        } else {
            Some(
                serde_json::to_string(&client.claim_mappings)
                    .map_err(|e| SidError::Internal(format!("claim mappings: {e}")))?,
            )
        };
        let claim_requests_json = if client.claim_requests.is_empty() {
            None
        } else {
            Some(
                serde_json::to_string(&client.claim_requests)
                    .map_err(|e| SidError::Internal(format!("claim requests: {e}")))?,
            )
        };
        let revision = i64::try_from(client.revision)
            .map_err(|e| SidError::Validation(format!("client revision: {e}")))?;
        // At most `LogoutRetries::MAX`, which an i32 holds.
        let logout_retries = i32::try_from(client.backchannel_logout_retries.get())
            .map_err(|e| SidError::Validation(format!("logout retries: {e}")))?;
        let written = sqlx::query(sql)
            .bind(&client.client_id)
            .bind(client.project_id)
            .bind(client.application_type.as_str())
            .bind(&client.client_secret_hash)
            .bind(&client.redirect_uris)
            .bind(client.allowed_scopes.join(" "))
            .bind(client.grant_types.join(" "))
            .bind(&client.client_name)
            .bind(&client.logo_uri)
            .bind(client.active)
            .bind(client.required_acr.map(|a| a.as_str().to_string()))
            .bind(client.required_amr.join(" "))
            .bind(client.enforcement_mode.as_str())
            .bind(client.min_device_assurance.map(|d| d.as_str().to_string()))
            .bind(client.require_verified_email)
            .bind(client.require_verified_phone)
            .bind(&client.backchannel_logout_uri)
            .bind(client.backchannel_logout_session_required)
            .bind(&claim_mappings_json)
            .bind(client.login_strategy.as_str())
            .bind(client.show_federation_button)
            .bind(client.federation_timeout_ms as i32)
            .bind(client.unified_input)
            .bind(client.subject_type.as_str())
            .bind(&client.sector_identifier_uri)
            .bind(client.token_endpoint_auth_method.as_str())
            .bind(client.response_types.join(" "))
            .bind(&client.contacts)
            .bind(client.registration_iat)
            .bind(&client.registration_access_token_hash)
            .bind(client.org_id)
            .bind(client.client_id_issued_at.pg())
            .bind(client.client_secret_expires_at.pg())
            .bind(client.created_at.pg())
            .bind(revision)
            .bind(client.application_id)
            .bind(client.default_resource)
            .bind(client.jwks.as_ref().map(ClientKeySet::to_json))
            .bind(&client.post_logout_redirect_uris)
            .bind(client.participant_admission.as_deref())
            .bind(&claim_requests_json)
            .bind(client.dpop.mode.as_str())
            // At most the issuer's window (60 s), so it fits a smallint.
            .bind(client.dpop.proof_max_age.map(|age| age.seconds() as i16))
            .bind(client.dpop.client_bound)
            .bind(logout_retries)
            .bind(client.id_token_signed_response_alg.as_str())
            .execute(&mut **tx)
            .await
            .map_err(|e| SidError::Storage(format!("write oauth2 client: {e}")))?
            .rows_affected();
        Ok(written == 1)
    }

    /// Insert a new client inside `tx`; an existing `client_id`, or a client
    /// role its application already has, is a `Conflict`.
    async fn insert_oauth2_client_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        client: &OAuth2Client,
    ) -> SidResult<()> {
        if !Self::write_oauth2_client_in_tx(tx, client, OAUTH2_CLIENT_CREATE).await? {
            return Err(SidError::Conflict(format!(
                "oauth2 client {} exists, or application {} already has a client role",
                client.client_id, client.application_id
            )));
        }
        Ok(())
    }

    /// Replace the profile's credentials of the types `credential` replaces
    /// (its one password, its recovery-code set) with it, inside `tx`.
    async fn replace_credential_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        credential: &Credential,
    ) -> SidResult<()> {
        let replaced: Vec<&str> = credential
            .credential_type
            .replaces()
            .iter()
            .map(CredentialType::as_str)
            .collect();
        if replaced.is_empty() {
            return Err(SidError::Validation(format!(
                "a {} credential is added, not replaced",
                credential.credential_type.as_str()
            )));
        }
        sqlx::query(
            "DELETE FROM credentials
             WHERE profile_id = $1 AND credential_type = ANY($2)",
        )
        .bind(credential.profile_id)
        .bind(&replaced)
        .execute(&mut **tx)
        .await
        .map_err(|e| SidError::Storage(format!("Delete replaced credentials failed: {}", e)))?;
        Self::insert_credential_in_tx(tx, credential).await
    }

    /// Insert a new credential inside `tx`; an existing id is a `Conflict`,
    /// never an update.
    async fn insert_credential_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        credential: &Credential,
    ) -> SidResult<()> {
        let (verified, policy_version, artifact) =
            crate::policy_evidence::columns(&credential.policy_evidence)?;
        // A federated reference authenticates at its issuer: it holds no
        // credential here, by whichever path one would be added. Decided in
        // the statement that writes, so nothing slips between a check and
        // the insert.
        let written = sqlx::query(
            "INSERT INTO credentials (
                id, profile_id, credential_type, status, data, label,
                created_at, last_used_at,
                policy_version, zkpp_verified, opaque_curve, legacy_algorithm,
                opaque_credential_identifier, zkpp_artifact
            ) SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14
              WHERE NOT EXISTS (
                SELECT 1 FROM profiles WHERE id = $2 AND profile_type = 'federated'
              )",
        )
        .bind(credential.id.0)
        .bind(credential.profile_id)
        .bind(credential.credential_type.as_str())
        .bind(credential.status.as_str())
        .bind(credential.data.expose())
        .bind(&credential.label)
        .bind(credential.created_at.pg())
        .bind(credential.last_used_at.pg())
        .bind(policy_version)
        .bind(verified)
        .bind(credential.opaque_curve.map(|c| c as i16))
        .bind(&credential.legacy_algorithm)
        .bind(
            credential
                .opaque_credential_identifier
                .map(|id| id.to_vec()),
        )
        .bind(artifact)
        .execute(&mut **tx)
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

    /// Get sqlx connection pool
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Get the configured schema name (if any)
    #[allow(dead_code)]
    pub(crate) fn schema(&self) -> Option<&str> {
        self.schema.as_deref()
    }

    /// Load claim grants for a consent record through `exec`, the pool or
    /// a transaction reading the consent whole.
    async fn load_claim_grants<'e>(
        exec: impl sqlx::PgExecutor<'e>,
        consent_id: uuid::Uuid,
    ) -> SidResult<Vec<sid_core::models::consent::ClaimGrant>> {
        let rows = sqlx::query_as::<_, ClaimGrantRow>(concat!(
            "SELECT ",
            claim_grant_columns!(),
            " FROM claim_grants WHERE consent_id = $1 ORDER BY granted_at"
        ))
        .bind(consent_id)
        .fetch_all(exec)
        .await
        .map_err(|e| sid_core::Error::Storage(e.to_string()))?;

        rows.into_iter()
            .map(ClaimGrantRow::into_claim_grant)
            .collect()
    }

    /// Load a consent's scope grants, one per resource, through `exec`.
    async fn load_scope_grants<'e>(
        exec: impl sqlx::PgExecutor<'e>,
        consent_id: uuid::Uuid,
    ) -> SidResult<Vec<sid_core::models::consent::ScopeGrant>> {
        let rows = sqlx::query_as::<_, (sid_core::models::ResourceId, String, PgTime)>(
            "SELECT resource_id, scopes, granted_at \
             FROM consent_scope_grants WHERE consent_id = $1 ORDER BY granted_at, resource_id",
        )
        .bind(consent_id)
        .fetch_all(exec)
        .await
        .map_err(|e| SidError::Storage(format!("load scope grants: {e}")))?;
        Ok(rows
            .into_iter()
            .map(
                |(resource_id, scopes, granted_at)| sid_core::models::consent::ScopeGrant {
                    resource_id,
                    scopes: scopes.split_whitespace().map(str::to_owned).collect(),
                    granted_at: granted_at.jiff(),
                },
            )
            .collect())
    }

    /// The consent `found` names, whole: its row with its claim and scope
    /// grants read again in one snapshot (PostgreSQL 13.2.2, Repeatable Read
    /// Isolation Level), never a row of one state beside grants of another.
    /// `None` when it was deleted since `found` was read.
    async fn consent_of(
        &self,
        found: ConsentRow,
    ) -> SidResult<Option<sid_core::models::consent::ConsentRecord>> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("load consent: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(storage)?;
        let consent = Self::consent_in(&mut tx, found.id).await?;
        tx.rollback().await.map_err(storage)?;
        Ok(consent)
    }

    /// The consent `id` read whole inside `tx`.
    async fn consent_in(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        id: uuid::Uuid,
    ) -> SidResult<Option<sid_core::models::consent::ConsentRecord>> {
        let Some(row) = sqlx::query_as::<_, ConsentRow>(
            "SELECT id, profile_id, client_id, status, consented_at, revoked_at, updated_at \
             FROM consents WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| SidError::Storage(format!("load consent: {e}")))?
        else {
            return Ok(None);
        };
        let grants = Self::load_claim_grants(&mut **tx, row.id).await?;
        let scope_grants = Self::load_scope_grants(&mut **tx, row.id).await?;
        row.into_consent_record(grants, scope_grants).map(Some)
    }

    /// Run one export job status change (`$1` id, `$2` time); `true` when it
    /// applied. Nothing is committed, the audit record included, otherwise.
    async fn transition_export_job(
        &self,
        id: Uuid,
        at: Timestamp,
        ctx: MutationContext,
        sql: &'static str,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let changed = sqlx::query(sql)
            .bind(id)
            .bind(at.pg())
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("export job status: {e}")))?
            .rows_affected()
            == 1;
        if !changed {
            return Ok(false);
        }
        Self::audit_in_tx(&mut tx, &format!("export_job:{id}"), ctx).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    /// Run one of the `upstream_providers` writes (`$1`..`$18`); returns rows
    /// written. Nothing is committed, the audit record included, when none was.
    async fn write_upstream_provider(
        &self,
        provider: &UpstreamProvider,
        audit: MutationContext,
        sql: &'static str,
    ) -> SidResult<u64> {
        let scopes_json = serde_json::to_value(&provider.scopes)
            .map_err(|e| SidError::Internal(format!("provider scopes: {e}")))?;
        let revision = i64::try_from(provider.revision)
            .map_err(|e| SidError::Validation(format!("provider revision: {e}")))?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let written = sqlx::query(sql)
            .bind(provider.id)
            .bind(&provider.name)
            .bind(provider.protocol.as_str())
            .bind(provider.trust_category.as_str())
            .bind(provider.enabled)
            .bind(&provider.client_id)
            .bind(provider.client_secret.to_bytes())
            .bind(&provider.discovery_url)
            .bind(&provider.authorization_endpoint)
            .bind(&provider.token_endpoint)
            .bind(&provider.userinfo_endpoint)
            .bind(&scopes_json)
            .bind(provider.show_on_login)
            .bind(provider.display_order)
            .bind(&provider.logo_url)
            .bind(provider.created_at.pg())
            .bind(provider.updated_at.pg())
            .bind(revision)
            .execute(&mut *tx)
            .await
            .map_err(|e| insert_error("upstream provider", e))?
            .rows_affected();
        if written == 0 {
            return Ok(0);
        }
        Self::audit_in_tx(
            &mut tx,
            &format!("upstream_provider:{}", provider.id),
            audit,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(written)
    }
}

/// A branding config: its content from `data`, its status, revision and last
/// change from their columns (the status inside `data` is not read).
#[derive(sqlx::FromRow)]
struct BrandingRow {
    status: String,
    revision: i64,
    updated_at: PgTime,
    data: serde_json::Value,
}

impl BrandingRow {
    fn into_domain(self) -> SidResult<sid_core::models::BrandingConfig> {
        let mut config: sid_core::models::BrandingConfig = serde_json::from_value(self.data)
            .map_err(|e| SidError::Storage(format!("column data: {e}")))?;
        config.status = self
            .status
            .parse()
            .map_err(|e: String| SidError::Storage(format!("column status: {e}")))?;
        config.revision = u64::try_from(self.revision)
            .map_err(|e| SidError::Storage(format!("column revision: {e}")))?;
        config.updated_at = self.updated_at.jiff();
        Ok(config)
    }
}

/// A flow action: its content from `data`, its revision from the column.
#[derive(sqlx::FromRow)]
struct FlowActionRow {
    data: serde_json::Value,
    revision: i64,
}

impl FlowActionRow {
    fn into_domain(self) -> SidResult<sid_core::models::FlowAction> {
        let mut action: sid_core::models::FlowAction = serde_json::from_value(self.data)
            .map_err(|e| SidError::Storage(format!("column data: {e}")))?;
        action.revision = u64::try_from(self.revision)
            .map_err(|e| SidError::Storage(format!("column revision: {e}")))?;
        Ok(action)
    }
}

/// Row type for reading consent records from PostgreSQL.
#[derive(sqlx::FromRow)]
struct ConsentRow {
    id: uuid::Uuid,
    profile_id: ProfileId,
    client_id: String,
    status: String,
    consented_at: PgTime,
    revoked_at: Option<PgTime>,
    updated_at: PgTime,
}

impl ConsentRow {
    fn into_consent_record(
        self,
        grants: Vec<sid_core::models::consent::ClaimGrant>,
        scope_grants: Vec<sid_core::models::consent::ScopeGrant>,
    ) -> SidResult<sid_core::models::consent::ConsentRecord> {
        Ok(sid_core::models::consent::ConsentRecord {
            id: sid_core::models::consent::ConsentId(self.id),
            profile_id: self.profile_id,
            client_id: self.client_id,
            status: self.status.parse().map_err(SidError::Storage)?,
            grants,
            scope_grants,
            consented_at: self.consented_at.jiff(),
            revoked_at: self.revoked_at.jiff(),
            updated_at: self.updated_at.jiff(),
        })
    }
}

/// Row type for reading claim grants from PostgreSQL.
#[derive(sqlx::FromRow)]
struct ClaimGrantRow {
    id: uuid::Uuid,
    consent_id: uuid::Uuid,
    claim_name: String,
    claim_type: String,
    mode: String,
    granted_at: PgTime,
    revoked_at: Option<PgTime>,
    disclosed_value: Option<String>,
    disclosed_verified: Option<bool>,
    requires_verification: bool,
}

/// The columns [`ClaimGrantRow`] reads, as a literal for `concat!`.
macro_rules! claim_grant_columns {
    () => {
        "id, consent_id, claim_name, claim_type, mode, granted_at, revoked_at, \
         disclosed_value, disclosed_verified, requires_verification"
    };
}
pub(crate) use claim_grant_columns;

impl ClaimGrantRow {
    fn into_claim_grant(self) -> SidResult<sid_core::models::consent::ClaimGrant> {
        Ok(sid_core::models::consent::ClaimGrant {
            id: sid_core::models::consent::ClaimGrantId(self.id),
            consent_id: sid_core::models::consent::ConsentId(self.consent_id),
            claim_name: self.claim_name,
            claim_type: self.claim_type.parse().map_err(SidError::Storage)?,
            mode: self.mode.parse().map_err(SidError::Storage)?,
            granted_at: self.granted_at.jiff(),
            revoked_at: self.revoked_at.jiff(),
            disclosed: self.disclosed_value.map(|value| {
                sid_core::models::consent::DisclosedValue {
                    value,
                    verified: self.disclosed_verified,
                }
            }),
            requires_verification: self.requires_verification,
        })
    }
}

/// Row type for anomaly_events table.
#[derive(sqlx::FromRow)]
struct AnomalyEventRow {
    id: sid_core::models::AnomalyEventId,
    rule_id: String,
    profile_id: ProfileId,
    ip_address: Option<std::net::IpAddr>,
    description: String,
    risk_score: i32,
    reaction: String,
    timestamp: PgTime,
}

impl AnomalyEventRow {
    fn into_record(self) -> sid_core::models::AnomalyEventRecord {
        sid_core::models::AnomalyEventRecord {
            id: self.id,
            rule_id: self.rule_id,
            profile_id: self.profile_id,
            ip_address: self.ip_address,
            description: self.description,
            risk_score: self.risk_score,
            reaction: self.reaction,
            timestamp: self.timestamp.jiff(),
        }
    }
}

/// An ip_reputation row without its score, which follows from the counts.
type IpReputationRow = (
    String,
    i32,
    i32,
    PgTime,
    Option<PgTime>,
    Option<PgTime>,
    PgTime,
);

fn reputation_of(row: IpReputationRow) -> sid_core::models::IpReputation {
    let (ip, failed, succeeded, first_seen_at, last_failed_at, last_success_at, updated_at) = row;
    sid_core::models::IpReputation {
        ip,
        failed_count: i64::from(failed),
        success_count: i64::from(succeeded),
        first_seen_at: first_seen_at.jiff(),
        last_failed_at: last_failed_at.jiff(),
        last_success_at: last_success_at.jiff(),
        updated_at: updated_at.jiff(),
    }
}

#[async_trait]
impl ClientResourceRegistry for PostgresBackend {
    async fn get_oauth2_client(&self, client_id: &str) -> SidResult<Option<OAuth2Client>> {
        let row = sqlx::query_as::<_, crate::pg_row::OAuth2ClientRow>(
            "SELECT * FROM oauth2_clients WHERE client_id = $1",
        )
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn get_protected_resource(
        &self,
        id: sid_core::models::ResourceId,
    ) -> SidResult<Option<sid_core::models::ProtectedResource>> {
        self.get_protected_resource_impl(id).await
    }

    async fn protected_resource_by_indicator(
        &self,
        issuer: sid_core::models::IssuerId,
        indicator: &sid_core::models::ResourceIndicator,
    ) -> SidResult<Option<sid_core::models::ProtectedResource>> {
        self.protected_resource_by_indicator_impl(issuer, indicator)
            .await
    }

    async fn resource_access(
        &self,
        client_id: &str,
        resource: sid_core::models::ResourceId,
    ) -> SidResult<Option<sid_core::models::ResourceAccess>> {
        self.resource_access_impl(client_id, resource).await
    }

    async fn get_application(
        &self,
        id: sid_core::models::ApplicationId,
    ) -> SidResult<Option<sid_core::models::Application>> {
        self.get_application_impl(id).await
    }

    async fn update_protected_resource(
        &self,
        resource: &sid_core::models::ProtectedResource,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.update_protected_resource_impl(resource, ctx).await
    }
}

#[async_trait]
impl IssuerStore for PostgresBackend {
    async fn oidc_issuer_for(
        &self,
        authority: sid_core::models::IssuerAuthority,
        recipient_org: sid_core::models::OrgId,
    ) -> SidResult<Option<sid_core::models::OidcIssuer>> {
        let row: Option<IssuerRow> = sqlx::query_as(
            "SELECT id, handle, canonical_url, authority, recipient_org, created_at
                 FROM oidc_issuers WHERE authority = $1 AND recipient_org = $2",
        )
        .bind(authority.as_str())
        .bind(recipient_org)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("oidc issuer: {e}")))?;
        row.map(issuer_from_row).transpose()
    }

    async fn oidc_issuer_by_handle(
        &self,
        handle: &sid_core::models::IssuerHandle,
    ) -> SidResult<Option<sid_core::models::OidcIssuer>> {
        let row: Option<IssuerRow> = sqlx::query_as(
            "SELECT id, handle, canonical_url, authority, recipient_org, created_at
                 FROM oidc_issuers WHERE handle = $1",
        )
        .bind(handle.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("oidc issuer by handle: {e}")))?;
        row.map(issuer_from_row).transpose()
    }

    async fn insert_oidc_issuer(
        &self,
        issuer: &sid_core::models::OidcIssuer,
        first_keys: &[sid_core::models::IssuerSigningKey],
        audit: MutationContext,
    ) -> SidResult<bool> {
        issuer.check_provisioned_keys(first_keys)?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let inserted = sqlx::query(
            "INSERT INTO oidc_issuers (id, handle, canonical_url, authority, recipient_org, created_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (authority, recipient_org) DO NOTHING",
        )
        .bind(issuer.id)
        .bind(issuer.handle.as_str())
        .bind(&issuer.canonical_url)
        .bind(issuer.authority.as_str())
        .bind(issuer.recipient_org)
        .bind(issuer.created_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("oidc issuer", e))?
        .rows_affected()
            == 1;
        if inserted {
            for key in first_keys {
                insert_signing_key(&mut tx, key).await?;
            }
            Self::audit_in_tx(&mut tx, &format!("oidc_issuer:{}", issuer.id), audit).await?;
        }
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(inserted)
    }

    async fn oidc_issuer_signing_keys(
        &self,
        issuer: sid_core::models::IssuerId,
    ) -> SidResult<Vec<sid_core::models::IssuerSigningKey>> {
        signing_keys_in(&self.pool, issuer).await
    }

    async fn list_oidc_issuers(&self) -> SidResult<Vec<sid_core::models::OidcIssuer>> {
        let rows: Vec<IssuerRow> = sqlx::query_as(
            "SELECT id, handle, canonical_url, authority, recipient_org, created_at
                 FROM oidc_issuers ORDER BY created_at, id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("oidc issuers: {e}")))?;
        rows.into_iter().map(issuer_from_row).collect()
    }

    async fn import_oidc_issuer(
        &self,
        issuer: &sid_core::models::OidcIssuer,
        keys: &[sid_core::models::IssuerSigningKey],
        audit: MutationContext,
    ) -> SidResult<bool> {
        issuer.check_keys(keys)?;
        let storage = |e: sqlx::Error| SidError::Storage(format!("import oidc issuer: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        let stored: Option<IssuerRow> = sqlx::query_as(
            "SELECT id, handle, canonical_url, authority, recipient_org, created_at
                 FROM oidc_issuers WHERE id = $1 FOR UPDATE",
        )
        .bind(issuer.id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage)?;
        if let Some(stored) = stored {
            // Rows are never deleted or changed but by a later generation, so
            // what is stored now is what the restore must match.
            let same = issuer_from_row(stored)? == *issuer
                && self.oidc_issuer_signing_keys(issuer.id).await? == keys;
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
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(issuer.id)
        .bind(issuer.handle.as_str())
        .bind(&issuer.canonical_url)
        .bind(issuer.authority.as_str())
        .bind(issuer.recipient_org)
        .bind(issuer.created_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("oidc issuer", e))?;
        for key in keys {
            insert_signing_key(&mut tx, key).await?;
        }
        Self::audit_in_tx(&mut tx, &format!("oidc_issuer:{}", issuer.id), audit).await?;
        tx.commit().await.map_err(storage)?;
        Ok(true)
    }

    async fn add_oidc_issuer_signing_key(
        &self,
        key: &sid_core::models::IssuerSigningKey,
        audit: MutationContext,
    ) -> SidResult<()> {
        if key.activated_at.is_some() || key.published_at.is_some() {
            return Err(SidError::Validation(
                "a created signing key starts as an unpublished Standby key".into(),
            ));
        }
        let storage = |e: sqlx::Error| SidError::Storage(format!("add issuer signing key: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        // The issuer row serializes key changes of one issuer.
        let locked: Option<(sid_core::models::IssuerId,)> =
            sqlx::query_as("SELECT id FROM oidc_issuers WHERE id = $1 FOR UPDATE")
                .bind(key.issuer_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(storage)?;
        if locked.is_none() {
            return Err(SidError::NotFound(format!("issuer {}", key.issuer_id)));
        }
        let (highest,): (Option<i32>,) = sqlx::query_as(
            "SELECT max(generation) FROM oidc_issuer_signing_keys WHERE issuer_id = $1",
        )
        .bind(key.issuer_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(storage)?;
        if Some(key_generation(key.generation)? - 1) != highest {
            return Err(SidError::Conflict(format!(
                "generation {} of issuer {} is not the next one",
                key.generation, key.issuer_id
            )));
        }
        insert_signing_key(&mut tx, key).await?;
        Self::audit_in_tx(&mut tx, &format!("oidc_issuer:{}", key.issuer_id), audit).await?;
        tx.commit().await.map_err(storage)?;
        Ok(())
    }

    async fn record_oidc_issuer_signing_key_published(
        &self,
        issuer: sid_core::models::IssuerId,
        key_id: &str,
        at: jiff::Timestamp,
        audit: MutationContext,
    ) -> SidResult<Option<jiff::Timestamp>> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("record key publication: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        // The first record stays: a later observation never moves it.
        let recorded: Option<(PgTime,)> = sqlx::query_as(
            "UPDATE oidc_issuer_signing_keys
                 SET published_at = COALESCE(published_at, $3)
                 WHERE issuer_id = $1 AND key_id = $2
                 RETURNING published_at",
        )
        .bind(issuer)
        .bind(key_id)
        .bind(at.pg())
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage)?;
        let Some((recorded,)) = recorded else {
            return Ok(None);
        };
        Self::audit_in_tx(&mut tx, &format!("oidc_issuer:{issuer}"), audit).await?;
        tx.commit().await.map_err(storage)?;
        Ok(Some(recorded.jiff()))
    }

    async fn activate_oidc_issuer_signing_key(
        &self,
        issuer: sid_core::models::IssuerId,
        key_id: &str,
        published_by: jiff::Timestamp,
        now: jiff::Timestamp,
        audit: MutationContext,
    ) -> SidResult<
        std::result::Result<
            sid_core::models::IssuerSigningKey,
            sid_core::models::KeyActivationRefusal,
        >,
    > {
        use sid_core::models::{IssuerSigningKey, KeyActivationRefusal};
        let storage =
            |e: sqlx::Error| SidError::Storage(format!("activate issuer signing key: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        let locked: Option<(sid_core::models::IssuerId,)> =
            sqlx::query_as("SELECT id FROM oidc_issuers WHERE id = $1 FOR UPDATE")
                .bind(issuer)
                .fetch_optional(&mut *tx)
                .await
                .map_err(storage)?;
        if locked.is_none() {
            return Ok(Err(KeyActivationRefusal::Unknown));
        }
        let keys = signing_keys_in(&mut *tx, issuer).await?;
        let Some(target) = keys.iter().find(|key| key.key_id == key_id) else {
            return Ok(Err(KeyActivationRefusal::Unknown));
        };
        if let Some(refusal) = target.activation_refusal(&keys, published_by) {
            return Ok(Err(refusal));
        }
        let at = IssuerSigningKey::activation_time(&keys, now);
        sqlx::query(
            "UPDATE oidc_issuer_signing_keys SET activated_at = $3
                 WHERE issuer_id = $1 AND generation = $2",
        )
        .bind(issuer)
        .bind(key_generation(target.generation)?)
        .bind(at.pg())
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
        Self::audit_in_tx(&mut tx, &format!("oidc_issuer:{issuer}"), audit).await?;
        tx.commit().await.map_err(storage)?;
        Ok(Ok(IssuerSigningKey {
            activated_at: Some(at),
            ..target.clone()
        }))
    }
}

/// Every signing key of `issuer` read through `exec`, ascending by generation.
async fn signing_keys_in<'e, E: sqlx::PgExecutor<'e>>(
    exec: E,
    issuer: sid_core::models::IssuerId,
) -> SidResult<Vec<sid_core::models::IssuerSigningKey>> {
    type Row = (
        sid_core::models::IssuerId,
        i32,
        String,
        String,
        Vec<u8>,
        Option<Vec<u8>>,
        Vec<u8>,
        PgTime,
        Option<PgTime>,
        Option<PgTime>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT issuer_id, generation, key_id, algorithm, public_key, public_exponent,
                sealed_private_key, created_at, published_at, activated_at
             FROM oidc_issuer_signing_keys WHERE issuer_id = $1 ORDER BY generation",
    )
    .bind(issuer)
    .fetch_all(exec)
    .await
    .map_err(|e| SidError::Storage(format!("oidc issuer signing keys: {e}")))?;
    rows.into_iter()
        .map(
            |(
                issuer_id,
                generation,
                key_id,
                algorithm,
                public_key,
                public_exponent,
                sealed_private_key,
                created_at,
                published_at,
                activated_at,
            )| {
                let stored = |what: &str| {
                    SidError::Storage(format!("signing key of issuer {issuer_id}: {what}"))
                };
                Ok(sid_core::models::IssuerSigningKey {
                    issuer_id,
                    generation: u32::try_from(generation)
                        .map_err(|_| stored("negative generation"))?,
                    key_id,
                    public_key: sid_core::models::IssuerPublicKey::from_stored(
                        algorithm.parse().map_err(|e: String| stored(&e))?,
                        public_key,
                        public_exponent,
                    )?,
                    sealed_private_key,
                    created_at: created_at.jiff(),
                    published_at: published_at.map(|at| at.jiff()),
                    activated_at: activated_at.map(|at| at.jiff()),
                })
            },
        )
        .collect()
}

/// Insert one issuer signing key row in `tx`.
async fn insert_signing_key(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    key: &sid_core::models::IssuerSigningKey,
) -> SidResult<()> {
    let (public_key, public_exponent) = key.public_key.stored();
    sqlx::query(
        "INSERT INTO oidc_issuer_signing_keys
             (issuer_id, generation, key_id, algorithm, public_key, public_exponent,
              sealed_private_key, created_at, published_at, activated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(key.issuer_id)
    .bind(key_generation(key.generation)?)
    .bind(&key.key_id)
    .bind(key.algorithm().as_str())
    .bind(public_key)
    .bind(public_exponent)
    .bind(&key.sealed_private_key)
    .bind(key.created_at.pg())
    .bind(key.published_at.map(|at| at.pg()))
    .bind(key.activated_at.map(|at| at.pg()))
    .execute(&mut **tx)
    .await
    .map_err(|e| insert_error("oidc issuer signing key", e))?;
    Ok(())
}

#[async_trait]
impl GrantStore for PostgresBackend {
    type Owner = ProfileId;

    async fn create_session_atomic(
        &self,
        session: &Session,
        max_sessions: u32,
        proved_by: Option<sid_core::models::SignInProof<'_>>,
        mut audit: MutationContext,
    ) -> SidResult<Vec<SessionId>> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(format!("begin tx: {e}")))?;
        Self::lock_session_owner(&mut tx, session.profile_id).await?;
        let evicted =
            Self::store_session_in_tx(&mut tx, session, max_sessions, proved_by, &mut audit)
                .await?;
        Self::audit_in_tx(&mut tx, &format!("profile:{}", session.profile_id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(format!("commit tx: {e}")))?;
        Ok(evicted)
    }

    async fn complete_pending_session(
        &self,
        pending: SessionId,
        end: &SessionEnd,
        session: &Session,
        max_sessions: u32,
        proved_by: Option<sid_core::models::SignInProof<'_>>,
        binds: Option<&Credential>,
        mut audit: MutationContext,
    ) -> SidResult<Vec<SessionId>> {
        if binds.is_some_and(|credential| credential.profile_id != session.profile_id) {
            return Err(SidError::Internal(
                "a completion binds a credential of another account".into(),
            ));
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(format!("begin tx: {e}")))?;
        Self::lock_session_owner(&mut tx, session.profile_id).await?;
        // The pending row's deletion is the claim: a concurrent completion or
        // an end of the owner's sessions waits on it, and one that committed
        // first left nothing to delete.
        let ended = session::end_with_dependents(&mut tx, pending).await?;
        // The claim holds only for the owner's context still within its
        // time: one that expired after its last read completes nothing.
        if !ended
            .iter()
            .any(|s| s.id == pending && s.profile_id == session.profile_id && !s.is_expired())
        {
            return Err(SidError::Fenced("the pending sign-in has ended".into()));
        }
        session::owe_ends(&mut tx, end, &ended, &mut audit.work).await?;
        // The credential the completion registers, only with its session.
        if let Some(credential) = binds {
            Self::insert_credential_in_tx(&mut tx, credential).await?;
        }
        let evicted =
            Self::store_session_in_tx(&mut tx, session, max_sessions, proved_by, &mut audit)
                .await?;
        Self::audit_in_tx(&mut tx, &format!("profile:{}", session.profile_id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(format!("commit tx: {e}")))?;
        Ok(evicted)
    }

    async fn get_session(&self, id: SessionId) -> SidResult<Option<Session>> {
        let row =
            sqlx::query_as::<_, crate::pg_row::SessionRow>("SELECT * FROM sessions WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn get_session_by_browser_secret(
        &self,
        hash: &sid_core::models::BrowserSecretHash,
    ) -> SidResult<Option<Session>> {
        let row = sqlx::query_as::<_, crate::pg_row::SessionRow>(
            "SELECT * FROM sessions WHERE browser_secret_hash = $1",
        )
        .bind(hash.as_bytes().as_slice())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("session by browser secret: {e}")))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn list_sessions(&self, owner: &ProfileId) -> SidResult<Vec<Session>> {
        let rows = sqlx::query_as::<_, crate::pg_row::SessionRow>(
            "SELECT * FROM sessions WHERE profile_id = $1 ORDER BY created_at DESC",
        )
        .bind(*owner)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("list sessions: {e}")))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn report_application_session(
        &self,
        report: &sid_core::models::ApplicationSessionReport,
        audit: MutationContext,
    ) -> SidResult<sid_core::models::ReportOutcome> {
        use sid_core::models::{IssuedSessionState, ReportOutcome, ReportWrite, StoredReport};
        let storage = |what: &str| {
            let what = what.to_owned();
            move |e: sqlx::Error| SidError::Storage(format!("{what}: {e}"))
        };
        let mut tx = self.pool.begin().await.map_err(storage("begin tx"))?;
        // The session row's lock orders this report with the session's end
        // (a deletion waits for it, a report after it sees the session gone)
        // and with other reports under the session, so two first reports of
        // one local session cannot both insert.
        let issued: Option<(Option<String>, ProfileId, crate::pg_time::PgTime)> = sqlx::query_as(
            "SELECT client_id, profile_id, expires_at FROM sessions WHERE id = $1 FOR UPDATE",
        )
        .bind(report.session_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage("read the reported session"))?;
        let stored: Option<(i16, crate::pg_time::PgTime)> = sqlx::query_as(
            "SELECT state, observed_at FROM reported_application_sessions
             WHERE session_id = $1 AND client_id = $2 AND application_session = $3
             FOR UPDATE",
        )
        .bind(report.session_id)
        .bind(&report.client_id)
        .bind(&report.application_session)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage("read the stored report"))?;
        let stored = stored
            .map(|(state, observed_at)| {
                crate::pg_row::reported_state(state).map(|state| StoredReport {
                    state,
                    observed_at: observed_at.jiff(),
                })
            })
            .transpose()?;
        let state = match &issued {
            Some((client_id, _, expires_at)) if expires_at.jiff() > report.received_at => {
                IssuedSessionState::Live {
                    client_id: client_id.as_deref(),
                }
            }
            Some((client_id, _, _)) => IssuedSessionState::Expired {
                client_id: client_id.as_deref(),
            },
            None => IssuedSessionState::Gone,
        };
        let code = crate::pg_row::reported_state_code(report.state);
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
                     WHERE profile_id = $1 AND session_expires_at < $2",
                )
                .bind(owner)
                .bind((report.received_at - sid_core::models::REPORT_KEPT_AFTER_EXPIRY).pg())
                .execute(&mut *tx)
                .await
                .map_err(storage("purge reports past retention"))?;
                sqlx::query(
                    "INSERT INTO reported_application_sessions
                     (session_id, client_id, application_session, profile_id, state,
                      observed_at, received_at, session_expires_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                )
                .bind(report.session_id)
                .bind(&report.client_id)
                .bind(&report.application_session)
                .bind(owner)
                .bind(code)
                .bind(report.observed_at.pg())
                .bind(report.received_at.pg())
                .bind(expires_at)
                .execute(&mut *tx)
                .await
                .map_err(storage("store the report"))?;
            }
            ReportWrite::Update => {
                sqlx::query(
                    "UPDATE reported_application_sessions
                     SET state = $4, observed_at = $5, received_at = $6
                     WHERE session_id = $1 AND client_id = $2 AND application_session = $3",
                )
                .bind(report.session_id)
                .bind(&report.client_id)
                .bind(&report.application_session)
                .bind(code)
                .bind(report.observed_at.pg())
                .bind(report.received_at.pg())
                .execute(&mut *tx)
                .await
                .map_err(storage("update the report"))?;
            }
        }
        Self::audit_in_tx(&mut tx, &format!("session:{}", report.session_id), audit).await?;
        tx.commit().await.map_err(storage("commit tx"))?;
        Ok(ReportOutcome::Recorded)
    }

    async fn list_application_sessions(
        &self,
        owner: &ProfileId,
    ) -> SidResult<Vec<sid_core::models::ReportedApplicationSession<ProfileId>>> {
        let kept_from = (Timestamp::now() - sid_core::models::REPORT_KEPT_AFTER_EXPIRY).pg();
        let rows = sqlx::query_as::<_, crate::pg_row::ReportedApplicationSessionRow>(
            "SELECT * FROM reported_application_sessions
             WHERE profile_id = $1 AND session_expires_at >= $2
             ORDER BY received_at DESC",
        )
        .bind(*owner)
        .bind(kept_from)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("list reported sessions: {e}")))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn import_application_session(
        &self,
        report: &sid_core::models::ReportedApplicationSession<ProfileId>,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let storage =
            |what: &'static str| move |e: sqlx::Error| SidError::Storage(format!("{what}: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage("begin tx"))?;
        let inserted = sqlx::query(
            "INSERT INTO reported_application_sessions
             (session_id, client_id, application_session, profile_id, state,
              observed_at, received_at, session_expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (session_id, client_id, application_session) DO NOTHING",
        )
        .bind(report.session_id)
        .bind(&report.client_id)
        .bind(&report.application_session)
        .bind(report.owner)
        .bind(crate::pg_row::reported_state_code(report.state))
        .bind(report.observed_at.pg())
        .bind(report.received_at.pg())
        .bind(report.session_expires_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(storage("import a reported session"))?
        .rows_affected()
            == 1;
        if !inserted {
            let stored = sqlx::query_as::<_, crate::pg_row::ReportedApplicationSessionRow>(
                "SELECT * FROM reported_application_sessions
                 WHERE session_id = $1 AND client_id = $2 AND application_session = $3",
            )
            .bind(report.session_id)
            .bind(&report.client_id)
            .bind(&report.application_session)
            .fetch_one(&mut *tx)
            .await
            .map_err(storage("read the stored report"))?
            .into_domain()?;
            if &stored != report {
                return Err(SidError::Conflict(
                    "a different report is stored for this local session".into(),
                ));
            }
            return Ok(false);
        }
        Self::audit_in_tx(&mut tx, &format!("session:{}", report.session_id), audit).await?;
        tx.commit().await.map_err(storage("commit tx"))?;
        Ok(true)
    }

    async fn touch_session(&self, id: SessionId, at: Timestamp) -> SidResult<()> {
        // GREATEST ignores a NULL argument, so a first touch sets the value.
        sqlx::query(
            "UPDATE sessions SET last_activity_at = GREATEST(last_activity_at, $2) WHERE id = $1",
        )
        .bind(id)
        .bind(at.pg())
        .execute(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("touch session: {e}")))?;
        Ok(())
    }

    async fn delete_session(
        &self,
        id: SessionId,
        end: &SessionEnd,
        mut audit: MutationContext,
    ) -> SidResult<Vec<SessionId>> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        // What each ended session owes commits in this transaction.
        let ended = session::end_with_dependents(&mut tx, id).await?;
        session::owe_ends(&mut tx, end, &ended, &mut audit.work).await?;
        Self::audit_in_tx(&mut tx, &format!("session:{id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(ended.into_iter().map(|session| session.id).collect())
    }

    async fn get_refresh_token_by_hash(
        &self,
        token_hash: &[u8],
    ) -> SidResult<Option<RefreshToken>> {
        let row = sqlx::query_as::<_, crate::pg_row::RefreshTokenRow>(
            "SELECT * FROM refresh_tokens WHERE token_hash = $1",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        Ok(row.map(|r| r.into_domain()))
    }

    async fn revoke_refresh_tokens_by_session(
        &self,
        session_id: SessionId,
        audit: MutationContext,
    ) -> SidResult<u64> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        // Tokens in a grace window are revoked too: the window ends with them.
        let result = sqlx::query(
            "UPDATE refresh_tokens SET revoked = true, grace_expires_at = NULL
             WHERE session_id = $1 AND (revoked = false OR grace_expires_at IS NOT NULL)",
        )
        .bind(session_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("Update failed: {}", e)))?;
        Self::audit_in_tx(&mut tx, &format!("session:{session_id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(result.rows_affected())
    }

    async fn revoke_refresh_tokens_by_family(
        &self,
        family_id: Uuid,
        audit: MutationContext,
    ) -> SidResult<u64> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let result = sqlx::query(
            "UPDATE refresh_tokens SET revoked = true, grace_expires_at = NULL
             WHERE family_id = $1 AND (revoked = false OR grace_expires_at IS NOT NULL)",
        )
        .bind(family_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("Update failed: {}", e)))?;
        Self::audit_in_tx(&mut tx, &format!("token_family:{}", family_id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(result.rows_affected())
    }

    async fn rotate_refresh_token(
        &self,
        old_id: Uuid,
        new: &RefreshToken,
        grace_expires_at: Timestamp,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let rotated = sqlx::query(
            "UPDATE refresh_tokens SET revoked = true, replaced_by = $2,
                grace_expires_at = COALESCE(grace_expires_at, $3)
             WHERE id = $1 AND expires_at > NOW()
               AND (revoked = false OR grace_expires_at > NOW())",
        )
        .bind(old_id)
        .bind(new.id)
        .bind(grace_expires_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("rotate refresh token: {e}")))?
        .rows_affected()
            == 1;
        if !rotated {
            return Ok(false);
        }
        refresh_token::insert(&mut tx, new).await?;
        Self::audit_in_tx(&mut tx, &format!("token_family:{}", new.family_id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn native_generation_by_credential(
        &self,
        hash: &[u8],
    ) -> SidResult<Option<sid_core::models::NativePresented>> {
        self.native_generation_by_credential_impl(hash).await
    }

    async fn rotate_native_generation(
        &self,
        rotation: sid_core::models::NativeRotation<'_>,
        ctx: MutationContext,
    ) -> SidResult<sid_core::models::NativeRotationOutcome> {
        self.rotate_native_generation_impl(rotation, ctx).await
    }

    async fn export_session_grants(
        &self,
        id: SessionId,
    ) -> SidResult<sid_core::models::SessionGrants> {
        self.export_session_grants_impl(id).await
    }

    async fn import_session_grants(
        &self,
        grants: &sid_core::models::SessionGrants,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.import_session_grants_impl(grants, ctx).await
    }

    async fn create_auth_code(
        &self,
        code: &AuthorizationCode,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        session_grants::insert_auth_code(&mut tx, code).await?;
        // On its authorizing session's chain: codes of other sessions, the
        // same client's included, do not wait for one another.
        let chain = format!("session:{}", code.authentication.session);
        Self::audit_in_tx(&mut tx, &chain, audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn get_auth_code_by_hash(
        &self,
        code_hash: &[u8],
    ) -> SidResult<Option<AuthorizationCode>> {
        let row = sqlx::query_as::<_, crate::pg_row::AuthCodeRow>(
            "SELECT * FROM authorization_codes WHERE code_hash = $1",
        )
        .bind(code_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn redeem_auth_code(
        &self,
        code_hash: &[u8],
        session: &Session,
        refresh_token: &RefreshToken,
        audit: MutationContext,
    ) -> SidResult<AuthCodeRedemption> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;

        // The conditional update decides a race: the row lock makes every other
        // redemption wait, then see `used = true` and update nothing.
        let redeemed = sqlx::query(
            "UPDATE authorization_codes SET used = true, session_id = $2
             WHERE code_hash = $1 AND used = false",
        )
        .bind(code_hash)
        .bind(session.id)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("redeem auth code: {e}")))?
        .rows_affected()
            == 1;
        if !redeemed {
            let session_id: Option<Option<SessionId>> = sqlx::query_scalar(
                "SELECT session_id FROM authorization_codes WHERE code_hash = $1",
            )
            .bind(code_hash)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("read auth code: {e}")))?;
            return Ok(AuthCodeRedemption::AlreadyRedeemed {
                session_id: session_id.flatten(),
            });
        }

        session::write(&mut tx, session).await?;
        refresh_token::insert(&mut tx, refresh_token).await?;
        if let Some(invite) = session.invitation {
            accepted_invitation::accept(&mut tx, session.profile_id, invite).await?;
        }

        Self::audit_in_tx(&mut tx, &format!("profile:{}", session.profile_id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(AuthCodeRedemption::Redeemed)
    }
}

#[async_trait]
impl StorageBackend for PostgresBackend {
    fn name(&self) -> &'static str {
        "postgres"
    }

    // === PROFILE OPERATIONS === (sqlx)

    async fn get_profile(&self, id: ProfileId) -> SidResult<Option<Profile>> {
        let row =
            sqlx::query_as::<_, crate::pg_row::ProfileRow>("SELECT * FROM profiles WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn profiles_by_ids(&self, ids: &[ProfileId]) -> SidResult<Vec<Profile>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<uuid::Uuid> = ids.iter().map(|p| p.into_uuid()).collect();
        let rows = sqlx::query_as::<_, crate::pg_row::ProfileRow>(
            "SELECT * FROM profiles WHERE id = ANY($1)",
        )
        .bind(&ids)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("read profiles by id: {e}")))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn get_profile_with_primary_contacts(
        &self,
        id: ProfileId,
    ) -> SidResult<Option<sid_plugin::storage::ProfileContacts>> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("profile with contacts: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        // One snapshot for every read below (PostgreSQL 13.2.2, Repeatable
        // Read Isolation Level).
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(storage)?;
        let Some(profile) =
            sqlx::query_as::<_, crate::pg_row::ProfileRow>("SELECT * FROM profiles WHERE id = $1")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(storage)?
        else {
            tx.rollback().await.map_err(storage)?;
            return Ok(None);
        };
        let email = sqlx::query_as::<_, crate::pg_row::ProfileEmailRow>(
            "SELECT * FROM profile_emails WHERE profile_id = $1 AND is_primary = true",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage)?;
        let phone = sqlx::query_as::<_, crate::pg_row::ProfilePhoneRow>(
            "SELECT * FROM profile_phones WHERE profile_id = $1 AND is_primary = true",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage)?;
        tx.rollback().await.map_err(storage)?;
        Ok(Some(sid_plugin::storage::ProfileContacts {
            profile: profile.into_domain()?,
            email: email.map(|r| r.into_domain()).transpose()?,
            phone: phone.map(|r| r.into_domain()).transpose()?,
        }))
    }

    async fn get_profile_by_username(&self, username: &str) -> SidResult<Option<Profile>> {
        let row = sqlx::query_as::<_, crate::pg_row::ProfileRow>(
            "SELECT * FROM profiles WHERE username = $1",
        )
        .bind(username)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn get_profile_by_email(&self, email: &str) -> SidResult<Option<Profile>> {
        let row = sqlx::query_as::<_, crate::pg_row::ProfileRow>(
            "SELECT p.* FROM profiles p
             INNER JOIN profile_emails pe ON pe.profile_id = p.id
             WHERE pe.email = $1",
        )
        .bind(email)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn create_profile(&self, profile: &Profile, audit: MutationContext) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        directory::insert_profile(&mut tx, profile).await?;
        Self::audit_in_tx(&mut tx, &format!("profile:{}", profile.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn update_profile(&self, profile: &Profile, audit: MutationContext) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        if !directory::update_profile(&mut tx, profile).await? {
            return Ok(false);
        }
        Self::audit_in_tx(&mut tx, &format!("profile:{}", profile.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn delete_profile(&self, id: ProfileId, audit: MutationContext) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query("DELETE FROM profiles WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("Delete failed: {}", e)))?;
        Self::audit_in_tx(&mut tx, &format!("profile:{id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn register_profile(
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
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;

        // The first factor of an assigned account locks that account first:
        // a concurrent commit for it waits here and is then refused.
        if *target == RegistrationTarget::AssignedAccount
            && !directory::lock_first_factor_target(&mut tx, profile.id).await?
        {
            return Err(SidError::InvalidState(
                "the account already has a sign-in factor".into(),
            ));
        }

        // A self-registration records the source its admitting policy
        // decides; one recorded while tracked asks the policy here.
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

        // The first administrator's registration consumes the claim first: the
        // removed row serializes two registrants holding the same claim, and a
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
            let closed = Self::administrator_exists_in(&mut *tx, None).await?;
            if !consumed
                || closed
                || !Self::complete_installation_claim_in_tx(&mut tx, profile.id).await?
            {
                return Err(SidError::InvalidState(
                    "the installation has no open administrator claim".into(),
                ));
            }
        }

        // The principal goes first: the (principal_type, value) key decides the race
        // between two registrations of the same identifier, and a taken identifier
        // leaves nothing behind (the transaction is dropped, not committed).
        // A new identifier is first used here: it is assigned to the registrant.
        let inserted: Option<(Uuid,)> = sqlx::query_as(
            "INSERT INTO principals (
                id, principal_type, value, verified, verified_at,
                verification_expires, assigned_profile_id, assignment_revision,
                email_policy_revision, issuing_organization, created_at, updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, 1, $8, $9, $10, $11)
            ON CONFLICT (principal_type, value) DO NOTHING
            RETURNING id",
        )
        .bind(principal.id.0)
        .bind(principal.principal_type.as_str())
        .bind(&principal.value)
        .bind(principal.verified)
        .bind(principal.verified_at.pg())
        .bind(principal.verification_expires.pg())
        .bind(profile.id)
        .bind(principal.email_policy_revision)
        .bind(principal.issuing_organization)
        .bind(principal.created_at.pg())
        .bind(principal.updated_at.pg())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| principal_write_error("insert principal", e))?;
        if inserted.is_none() {
            return Err(SidError::Conflict("principal already registered".into()));
        }

        // The claim it consumed above completes the profile the installation
        // prepared, and makes it the first administrator, in the same
        // commit; an assigned account keeps its profile and its roles; any
        // other registration creates its profile.
        match target {
            RegistrationTarget::InstanceClaim(_) => {
                if !directory::update_profile(&mut tx, profile).await? {
                    return Err(SidError::InvalidState(
                        "the installation has no open administrator claim".into(),
                    ));
                }
                Self::grant_installation_administrator_in_tx(&mut tx, profile.id).await?;
            }
            RegistrationTarget::AssignedAccount => {}
            RegistrationTarget::NewProfile => directory::insert_profile(&mut tx, profile).await?,
        }
        // A received identity's record owns the subject its trusted issuer
        // named, in the same commit as its assignment: a local Profile or
        // another record already owning that subject refuses it.
        if !profile.profile_type.is_local() {
            directory::insert_issued_subject(&mut tx, registration.received_subject()?, profile.id)
                .await?;
        }

        if let Some(email) = email {
            sqlx::query(
                "INSERT INTO profile_emails (
                    id, profile_id, email, label, custom_label,
                    is_primary, verified, verified_at, code_confirmed_at, created_at, updated_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
            )
            .bind(email.id.0)
            .bind(email.profile_id)
            .bind(&email.email)
            .bind(email.label.as_str())
            .bind(&email.custom_label)
            .bind(email.is_primary)
            .bind(email.verified)
            .bind(email.verified_at.pg())
            .bind(email.code_confirmed_at.pg())
            .bind(email.created_at.pg())
            .bind(email.updated_at.pg())
            .execute(&mut *tx)
            .await
            .map_err(|e| insert_error("profile email", e))?;
        }

        if let Some(phone) = phone {
            sqlx::query(
                "INSERT INTO profile_phones (
                    id, profile_id, e164, extension, label, custom_label,
                    is_primary, can_receive_sms, can_receive_fax, can_receive_voice,
                    verified, verified_at, created_at, updated_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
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
            .bind(phone.verified_at.pg())
            .bind(phone.created_at.pg())
            .bind(phone.updated_at.pg())
            .execute(&mut *tx)
            .await
            .map_err(|e| insert_error("profile phone", e))?;
        }

        sqlx::query(
            "INSERT INTO principal_bindings (
                id, principal_id, profile_id,
                is_primary, source_field, source_email_id, source_phone_id, created_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(Uuid::now_v7())
        .bind(principal.id.0)
        .bind(principal.profile_id)
        .bind(principal.is_primary)
        .bind(&principal.source_field)
        .bind(principal.source_email_id.map(|id| id.0))
        .bind(principal.source_phone_id.map(|id| id.0))
        .bind(principal.created_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("principal binding", e))?;

        if let Some(credential) = credential {
            Self::insert_credential_in_tx(&mut tx, credential).await?;
        }
        if let Some(user_handle) = webauthn_user_handle {
            sqlx::query(
                "INSERT INTO webauthn_user_handles (profile_id, rp_id, user_handle)
                 VALUES ($1, $2, $3)",
            )
            .bind(profile.id)
            .bind(&user_handle.rp_id)
            .bind(user_handle.handle.0.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(|e| insert_error("WebAuthn user handle", e))?;
        }
        // The invite this registration spent names the Profile it created and
        // the credential it installed.
        if let Some(invite) = spent_invite {
            sqlx::query(
                "INSERT INTO invite_redemptions (invite_id, profile_id, credential_id)
                 VALUES ($1, $2, $3)",
            )
            .bind(invite)
            .bind(profile.id)
            .bind(credential.as_ref().map(|c| c.id.0))
            .execute(&mut *tx)
            .await
            .map_err(|e| insert_error("invite redemption", e))?;
        }
        // A new owner has no history row: nothing can have moved it, so a
        // refusal here is a caller error, not a lost race.
        if let Some(history) = history
            && !password_history::apply_in_tx(&mut tx, history).await?
        {
            return Err(SidError::Conflict(
                "the new profile already has password history".into(),
            ));
        }

        if let Some(source) = source {
            sqlx::query(
                "INSERT INTO registration_sources (profile_id, source_type, source_id, referrer_id, utm_source, utm_medium, utm_campaign, utm_term, utm_content, client_id, created_at)
                 VALUES ($1, $2::registration_source_type, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
            )
            .bind(profile.id)
            .bind(source.source_type.as_str())
            .bind(&source.source_id)
            .bind(source.referrer_id)
            .bind(&source.utm.source)
            .bind(&source.utm.medium)
            .bind(&source.utm.campaign)
            .bind(&source.utm.term)
            .bind(&source.utm.content)
            .bind(&source.client_id)
            .bind(source.created_at.pg())
            .execute(&mut *tx)
            .await
            .map_err(|e| insert_error("registration source", e))?;
        }

        Self::audit_in_tx(&mut tx, &format!("profile:{}", profile.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    // === PROFILE PHONE OPERATIONS ===

    async fn get_profile_phone(&self, id: ProfilePhoneId) -> SidResult<Option<ProfilePhone>> {
        let row = sqlx::query_as::<_, crate::pg_row::ProfilePhoneRow>(
            "SELECT * FROM profile_phones WHERE id = $1",
        )
        .bind(id.0)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn list_profile_phones(&self, profile_id: ProfileId) -> SidResult<Vec<ProfilePhone>> {
        let rows = sqlx::query_as::<_, crate::pg_row::ProfilePhoneRow>(
            "SELECT * FROM profile_phones WHERE profile_id = $1 ORDER BY is_primary DESC, created_at",
        ).bind(profile_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn get_primary_profile_phone(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Option<ProfilePhone>> {
        let row = sqlx::query_as::<_, crate::pg_row::ProfilePhoneRow>(
            "SELECT * FROM profile_phones WHERE profile_id = $1 AND is_primary = true",
        )
        .bind(profile_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn primary_profile_phones(
        &self,
        profile_ids: &[ProfileId],
    ) -> SidResult<Vec<ProfilePhone>> {
        let ids: Vec<uuid::Uuid> = profile_ids.iter().map(|p| p.into_uuid()).collect();
        let rows = sqlx::query_as::<_, crate::pg_row::ProfilePhoneRow>(
            "SELECT * FROM profile_phones WHERE profile_id = ANY($1) AND is_primary = true",
        )
        .bind(&ids)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn create_profile_phone(
        &self,
        phone: &ProfilePhone,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        if phone.is_primary {
            contact::clear_primary(
                &mut tx,
                contact::Contacts::Phones,
                phone.profile_id,
                phone.updated_at,
            )
            .await?;
        }
        contact::insert_phone(&mut tx, phone).await?;
        Self::audit_in_tx(&mut tx, &format!("profile_phone:{}", phone.id.0), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn update_profile_phone_settings(
        &self,
        profile_id: ProfileId,
        id: ProfilePhoneId,
        settings: &PhoneSettings,
        at: Timestamp,
        mut audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let updated = sqlx::query(
            "UPDATE profile_phones SET label = COALESCE($3, label),
                custom_label = CASE WHEN $4 THEN $5 ELSE custom_label END,
                can_receive_sms = COALESCE($6, can_receive_sms),
                can_receive_fax = COALESCE($7, can_receive_fax),
                can_receive_voice = COALESCE($8, can_receive_voice),
                updated_at = $9
             WHERE id = $1 AND profile_id = $2",
        )
        .bind(id.0)
        .bind(profile_id)
        .bind(settings.label.as_ref().map(|l| l.as_str()))
        .bind(settings.custom_label.is_some())
        .bind(settings.custom_label.clone().flatten())
        .bind(settings.can_receive_sms)
        .bind(settings.can_receive_fax)
        .bind(settings.can_receive_voice)
        .bind(at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("update phone: {e}")))?
        .rows_affected()
            == 1;
        if !updated {
            return Ok(false);
        }
        audit.record_effect(&Self::phone_in_tx(&mut tx, id).await?)?;
        Self::audit_in_tx(&mut tx, &format!("profile_phone:{}", id.0), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn set_primary_profile_phone(
        &self,
        profile_id: ProfileId,
        id: ProfilePhoneId,
        at: Timestamp,
        mut audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        if !contact::make_primary(&mut tx, contact::Contacts::Phones, profile_id, id.0, at).await? {
            return Ok(false);
        }
        audit.record_effect(&Self::phone_in_tx(&mut tx, id).await?)?;
        Self::audit_in_tx(&mut tx, &format!("profile_phone:{}", id.0), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn delete_profile_phone(
        &self,
        id: ProfilePhoneId,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        directory::delete_phone(&mut tx, id, None).await?;
        Self::audit_in_tx(&mut tx, &format!("profile_phone:{}", id.0), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    // === PROFILE EMAIL OPERATIONS ===

    async fn get_profile_email(&self, id: ProfileEmailId) -> SidResult<Option<ProfileEmail>> {
        let row = sqlx::query_as::<_, crate::pg_row::ProfileEmailRow>(
            "SELECT * FROM profile_emails WHERE id = $1",
        )
        .bind(id.0)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn list_profile_emails(&self, profile_id: ProfileId) -> SidResult<Vec<ProfileEmail>> {
        let rows = sqlx::query_as::<_, crate::pg_row::ProfileEmailRow>(
            "SELECT * FROM profile_emails WHERE profile_id = $1 ORDER BY is_primary DESC, created_at",
        ).bind(profile_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn get_primary_profile_email(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Option<ProfileEmail>> {
        let row = sqlx::query_as::<_, crate::pg_row::ProfileEmailRow>(
            "SELECT * FROM profile_emails WHERE profile_id = $1 AND is_primary = true",
        )
        .bind(profile_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn primary_profile_emails(
        &self,
        profile_ids: &[ProfileId],
    ) -> SidResult<Vec<ProfileEmail>> {
        let ids: Vec<uuid::Uuid> = profile_ids.iter().map(|p| p.into_uuid()).collect();
        let rows = sqlx::query_as::<_, crate::pg_row::ProfileEmailRow>(
            "SELECT * FROM profile_emails WHERE profile_id = ANY($1) AND is_primary = true",
        )
        .bind(&ids)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn create_profile_email(
        &self,
        email: &ProfileEmail,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        if email.is_primary {
            contact::clear_primary(
                &mut tx,
                contact::Contacts::Emails,
                email.profile_id,
                email.updated_at,
            )
            .await?;
        }
        contact::insert_email(&mut tx, email).await?;
        Self::audit_in_tx(&mut tx, &format!("profile_email:{}", email.id.0), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn update_profile_email_settings(
        &self,
        profile_id: ProfileId,
        id: ProfileEmailId,
        settings: &EmailSettings,
        at: Timestamp,
        mut audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let updated = sqlx::query(
            "UPDATE profile_emails SET label = COALESCE($3, label),
                custom_label = CASE WHEN $4 THEN $5 ELSE custom_label END,
                updated_at = $6
             WHERE id = $1 AND profile_id = $2",
        )
        .bind(id.0)
        .bind(profile_id)
        .bind(settings.label.as_ref().map(|l| l.as_str()))
        .bind(settings.custom_label.is_some())
        .bind(settings.custom_label.clone().flatten())
        .bind(at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("update email: {e}")))?
        .rows_affected()
            == 1;
        if !updated {
            return Ok(false);
        }
        audit.record_effect(&Self::email_in_tx(&mut tx, id).await?)?;
        Self::audit_in_tx(&mut tx, &format!("profile_email:{}", id.0), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn confirm_profile_email_by_code(
        &self,
        profile_id: ProfileId,
        id: ProfileEmailId,
        address: &str,
        at: Timestamp,
        mut audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let updated = sqlx::query(
            "UPDATE profile_emails SET verified = true, verified_at = $4,
                code_confirmed_at = $4, updated_at = $4
             WHERE id = $1 AND profile_id = $2 AND email = $3",
        )
        .bind(id.0)
        .bind(profile_id)
        .bind(address)
        .bind(at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("confirm email: {e}")))?
        .rows_affected()
            == 1;
        if !updated {
            return Ok(false);
        }
        audit.record_effect(&Self::email_in_tx(&mut tx, id).await?)?;
        Self::audit_in_tx(&mut tx, &format!("profile_email:{}", id.0), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn set_primary_profile_email(
        &self,
        profile_id: ProfileId,
        id: ProfileEmailId,
        at: Timestamp,
        mut audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        if !contact::make_primary(&mut tx, contact::Contacts::Emails, profile_id, id.0, at).await? {
            return Ok(false);
        }
        audit.record_effect(&Self::email_in_tx(&mut tx, id).await?)?;
        Self::audit_in_tx(&mut tx, &format!("profile_email:{}", id.0), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn delete_profile_email(
        &self,
        id: ProfileEmailId,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        directory::delete_email(&mut tx, id, None).await?;
        Self::audit_in_tx(&mut tx, &format!("profile_email:{}", id.0), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    // === PRINCIPAL OPERATIONS ===
    //
    // principals is the entity table (one per type+value), principal_bindings
    // the M:N relationship to the Profiles claiming them. Queries JOIN both
    // tables to populate Principal with binding context.

    async fn get_principal(&self, id: PrincipalId) -> SidResult<Option<Principal>> {
        let row = sqlx::query_as::<_, crate::pg_row::PrincipalRow>(
            "SELECT p.id, p.principal_type, p.value, p.verified, p.verified_at,
                    p.verification_expires, p.assigned_profile_id, p.assignment_revision,
                    p.email_policy_revision, p.issuing_organization, p.created_at, p.updated_at,
                    pb.id AS binding_id, pb.profile_id,
                    pb.is_primary, pb.source_field, pb.source_email_id, pb.source_phone_id
             FROM principals p
             JOIN principal_bindings pb ON pb.principal_id = p.id
             WHERE p.id = $1 LIMIT 1",
        )
        .bind(id.0)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn get_principals_by_profile(&self, profile_id: ProfileId) -> SidResult<Vec<Principal>> {
        let rows = sqlx::query_as::<_, crate::pg_row::PrincipalRow>(
            "SELECT p.id, p.principal_type, p.value, p.verified, p.verified_at,
                    p.verification_expires, p.assigned_profile_id, p.assignment_revision,
                    p.email_policy_revision, p.issuing_organization, p.created_at, p.updated_at,
                    pb.id AS binding_id, pb.profile_id,
                    pb.is_primary, pb.source_field, pb.source_email_id, pb.source_phone_id
             FROM principals p
             JOIN principal_bindings pb ON pb.principal_id = p.id
             WHERE pb.profile_id = $1",
        )
        .bind(profile_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn principals_of_profiles(&self, profile_ids: &[ProfileId]) -> SidResult<Vec<Principal>> {
        let ids: Vec<uuid::Uuid> = profile_ids.iter().map(|p| p.into_uuid()).collect();
        let rows = sqlx::query_as::<_, crate::pg_row::PrincipalRow>(
            "SELECT p.id, p.principal_type, p.value, p.verified, p.verified_at,
                    p.verification_expires, p.assigned_profile_id, p.assignment_revision,
                    p.email_policy_revision, p.issuing_organization, p.created_at, p.updated_at,
                    pb.id AS binding_id, pb.profile_id,
                    pb.is_primary, pb.source_field, pb.source_email_id, pb.source_phone_id
             FROM principals p
             JOIN principal_bindings pb ON pb.principal_id = p.id
             WHERE pb.profile_id = ANY($1)",
        )
        .bind(&ids)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn get_profile_by_principal(
        &self,
        principal_type: PrincipalType,
        value: &str,
    ) -> SidResult<Option<Profile>> {
        // The assigned profile, while it still holds its claim; a claim alone
        // resolves nobody.
        let row = sqlx::query_as::<_, crate::pg_row::ProfileRow>(
            "SELECT prof.* FROM principals p
             JOIN profiles prof ON prof.id = p.assigned_profile_id
             JOIN principal_bindings pb ON pb.principal_id = p.id AND pb.profile_id = prof.id
             WHERE p.principal_type = $1 AND p.value = $2",
        )
        .bind(principal_type.as_str())
        .bind(value)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn save_principal(&self, p: &Principal, mut audit: MutationContext) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        directory::bind_principal(&mut tx, p).await?;
        if audit.operation.is_some() {
            // The holder's claim as stored: its id is the principal's, which
            // an earlier holder may have created.
            let stored = sqlx::query_as::<_, crate::pg_row::PrincipalRow>(
                "SELECT p.id, p.principal_type, p.value, p.verified, p.verified_at,
                        p.verification_expires, p.assigned_profile_id, p.assignment_revision,
                        p.email_policy_revision, p.issuing_organization,
                        p.created_at, p.updated_at,
                        pb.id AS binding_id, pb.profile_id,
                        pb.is_primary, pb.source_field, pb.source_email_id, pb.source_phone_id
                 FROM principals p
                 JOIN principal_bindings pb ON pb.principal_id = p.id
                 WHERE pb.profile_id = $1 AND p.principal_type = $2 AND p.value = $3",
            )
            .bind(p.profile_id)
            .bind(p.principal_type.as_str())
            .bind(&p.value)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("read the stored principal: {e}")))?
            .into_domain()?;
            audit.record_effect(&stored)?;
        }
        Self::audit_in_tx(
            &mut tx,
            &format!("principal:profile:{}", p.profile_id),
            audit,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn issued_subject_owner(&self, subject: Uuid) -> SidResult<Option<ProfileId>> {
        sqlx::query_scalar::<_, ProfileId>(
            "SELECT profile_id FROM issued_subjects WHERE subject = $1",
        )
        .bind(subject)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("issued subject owner: {e}")))
    }

    async fn unbind_principal(
        &self,
        principal_id: PrincipalId,
        profile_id: ProfileId,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        if !directory::unbind_principal(&mut tx, principal_id, profile_id).await? {
            return Ok(false);
        }
        Self::audit_in_tx(
            &mut tx,
            &format!("principal_binding:{}:{}", principal_id.0, profile_id),
            audit,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn count_active_principal_bindings(&self, principal_id: PrincipalId) -> SidResult<i64> {
        let count: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM principal_bindings pb
             JOIN profiles prof ON pb.profile_id = prof.id
             WHERE pb.principal_id = $1 AND prof.status = 'active'",
        )
        .bind(principal_id.0)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Count failed: {}", e)))?;
        Ok(count.0)
    }

    async fn get_principal_bindings(
        &self,
        principal_id: PrincipalId,
    ) -> SidResult<Vec<PrincipalBinding>> {
        let rows = sqlx::query_as::<_, crate::pg_row::PrincipalBindingRow>(
            "SELECT * FROM principal_bindings WHERE principal_id = $1",
        )
        .bind(principal_id.0)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn get_principal_by_value(
        &self,
        principal_type: PrincipalType,
        value: &str,
    ) -> SidResult<Option<PrincipalEntity>> {
        let row = sqlx::query_as::<_, crate::pg_row::PrincipalEntityRow>(
            "SELECT id, principal_type, value, verified, verified_at,
                    verification_expires, assigned_profile_id, assignment_revision,
                    email_policy_revision, issuing_organization, created_at, updated_at
             FROM principals
             WHERE principal_type = $1 AND value = $2",
        )
        .bind(principal_type.as_str())
        .bind(value)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn expire_principal_verifications(&self, ctx: MutationContext) -> SidResult<i64> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("Expire failed: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        // The proof lapses; the assignment and its revision stay.
        let expired = sqlx::query(
            "UPDATE principals SET verified = false, updated_at = NOW()
             WHERE verified = true
               AND verification_expires IS NOT NULL
               AND verification_expires < NOW()",
        )
        .execute(&mut *tx)
        .await
        .map_err(storage)?
        .rows_affected();
        if expired == 0 {
            return Ok(0);
        }
        Self::audit_in_tx(&mut tx, "principals:expiry", ctx).await?;
        tx.commit().await.map_err(storage)?;
        i64::try_from(expired).map_err(|e| SidError::Storage(e.to_string()))
    }

    async fn reconcile_email_key(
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
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        // The key leaves quarantine only while it still is quarantined and
        // assigned to this profile. The row lock orders concurrent repairs:
        // the revision test is on the row itself, so the loser sees the
        // winner's write when PostgreSQL rechecks it; the subquery alone
        // would read the statement's older snapshot.
        let moved = sqlx::query(
            "UPDATE principals SET email_policy_revision =
                 (SELECT revision FROM email_policy_activations WHERE scope = 'installation'),
                 updated_at = NOW()
             WHERE id = $1 AND principal_type = 'email' AND assigned_profile_id = $2
               AND email_policy_revision IS DISTINCT FROM
                   (SELECT revision FROM email_policy_activations WHERE scope = 'installation')
               AND EXISTS (SELECT 1 FROM email_policy_dispositions d
                           WHERE d.principal_id = principals.id
                             AND d.disposition = 'quarantined')",
        )
        .bind(principal_id.0)
        .bind(profile_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| principal_write_error("reconcile email key", e))?
        .rows_affected();
        if moved == 0 {
            return Ok(false);
        }
        directory::upsert_email(&mut tx, contact).await?;
        sqlx::query(
            "UPDATE principal_bindings SET source_field = 'email', source_email_id = $3
             WHERE principal_id = $1 AND profile_id = $2",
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
                 disposition = 'migrated', reason = $2, recorded_at = NOW()
             WHERE principal_id = $1",
        )
        .bind(principal_id.0)
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("record reconciliation: {e}")))?;
        if audit.operation.is_some() {
            // The claim as the profile holds it after this commit.
            let held = sqlx::query_as::<_, crate::pg_row::PrincipalRow>(
                "SELECT p.id, p.principal_type, p.value, p.verified, p.verified_at,
                        p.verification_expires, p.assigned_profile_id, p.assignment_revision,
                        p.email_policy_revision, p.issuing_organization,
                        p.created_at, p.updated_at,
                        pb.id AS binding_id, pb.profile_id,
                        pb.is_primary, pb.source_field, pb.source_email_id, pb.source_phone_id
                 FROM principals p
                 JOIN principal_bindings pb ON pb.principal_id = p.id
                 WHERE p.id = $1 AND pb.profile_id = $2",
            )
            .bind(principal_id.0)
            .bind(profile_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("read the reconciled principal: {e}")))?
            .into_domain()?;
            audit.record_effect(&held)?;
        }
        Self::audit_in_tx(&mut tx, &format!("principal:profile:{profile_id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn write_directory_user(
        &self,
        write: &sid_core::models::DirectoryUserWrite,
        ctx: MutationContext,
    ) -> SidResult<Vec<Session>> {
        self.write_directory_user_impl(write, ctx).await
    }

    async fn find_directory_user(
        &self,
        id: sid_core::models::DirectoryUserId,
    ) -> SidResult<Option<sid_core::models::DirectoryResource>> {
        self.find_directory_user_impl(id).await
    }

    async fn directory_users_of(
        &self,
        profiles: &[ProfileId],
    ) -> SidResult<Vec<sid_core::models::DirectoryResource>> {
        self.directory_users_of_impl(profiles).await
    }

    async fn export_directory_users(&self) -> SidResult<Vec<sid_core::models::DirectoryResource>> {
        self.export_directory_users_impl().await
    }

    async fn import_directory_users(
        &self,
        profile_id: ProfileId,
        resources: &[sid_core::models::DirectoryResource],
        sources: &[sid_core::models::DirectorySource],
        ctx: MutationContext,
    ) -> SidResult<()> {
        self.import_directory_users_impl(profile_id, resources, sources, ctx)
            .await
    }

    async fn directory_sources(
        &self,
        connector: Option<sid_core::models::ProvisioningConnectorId>,
        resources: &[sid_core::models::DirectoryUserId],
    ) -> SidResult<Vec<sid_core::models::DirectorySource>> {
        self.directory_sources_impl(connector, resources).await
    }

    async fn find_directory_source(
        &self,
        connector: sid_core::models::ProvisioningConnectorId,
        external_id: &str,
    ) -> SidResult<Option<sid_core::models::DirectorySource>> {
        self.find_directory_source_impl(connector, external_id)
            .await
    }

    async fn export_directory_sources(&self) -> SidResult<Vec<sid_core::models::DirectorySource>> {
        self.export_directory_sources_impl().await
    }

    async fn set_directory_rights(
        &self,
        connector: sid_core::models::ProvisioningConnectorId,
        revision: i64,
        rights: sid_core::models::DirectoryRights,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.set_directory_rights_impl(connector, revision, rights, ctx)
            .await
    }

    async fn manage_directory_user(
        &self,
        connector: sid_core::models::ProvisioningConnectorId,
        revision: i64,
        resource: sid_core::models::DirectoryUserId,
        rights: sid_core::models::DirectoryRights,
        ctx: MutationContext,
    ) -> SidResult<sid_core::models::ManagementOutcome> {
        self.manage_directory_user_impl(connector, revision, resource, rights, ctx)
            .await
    }

    async fn write_directory_group(
        &self,
        write: &sid_core::models::DirectoryGroupWrite,
        ctx: MutationContext,
    ) -> SidResult<()> {
        self.write_directory_group_impl(write, ctx).await
    }

    async fn export_password_history(
        &self,
        owner: ProfileId,
    ) -> SidResult<Option<sid_core::models::HistoryArchive>> {
        password_history::export_archive(&self.pool, owner).await
    }

    async fn import_password_history(
        &self,
        archive: &sid_core::models::HistoryArchive,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let inserted = password_history::import_archive(&mut tx, archive).await?;
        if inserted {
            Self::audit_in_tx(&mut tx, &format!("profile:{}", archive.owner), ctx).await?;
        }
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(inserted)
    }

    // === SESSION OPERATIONS === (sqlx)

    async fn create_session(&self, session: &Session, audit: MutationContext) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        session::write(&mut tx, session).await?;
        Self::audit_in_tx(&mut tx, &format!("profile:{}", session.profile_id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn record_session_authentication(
        &self,
        id: SessionId,
        expected: &SessionAuthentication,
        new: &SessionAuthentication,
        browser: Option<&sid_core::models::BrowserRotation>,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        if !session::record_authentication(&mut tx, id, expected, new, browser).await? {
            return Ok(false);
        }
        Self::audit_in_tx(&mut tx, &format!("session:{id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn delete_sessions_by_profile(
        &self,
        profile_id: ProfileId,
        end: &SessionEnd,
        mut ctx: MutationContext,
    ) -> SidResult<Vec<Session>> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let sessions = directory::end_sessions(&mut tx, profile_id, end, &mut ctx).await?;
        ctx.record_effect(&sessions.len())?;
        Self::audit_in_tx(&mut tx, &format!("profile:{profile_id}:sessions"), ctx).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(sessions)
    }

    async fn list_active_sessions(
        &self,
        filter: &sid_core::models::SessionFilter,
        now: Timestamp,
    ) -> SidResult<Vec<Session>> {
        let profiles: Option<Vec<uuid::Uuid>> = filter
            .profiles
            .as_ref()
            .map(|ids| ids.iter().map(|id| *id.as_uuid()).collect());
        sqlx::query_as::<_, crate::pg_row::SessionRow>(
            "SELECT * FROM sessions
             WHERE expires_at > $1
               AND ($2::text IS NULL OR client_id = $2)
               AND ($3::uuid[] IS NULL OR profile_id = ANY($3))
               AND ($4::inet IS NULL OR ip_address = $4)
               AND ($5::timestamptz IS NULL OR created_at >= $5)
               AND ($6::timestamptz IS NULL OR created_at < $6)
             ORDER BY created_at DESC, id DESC",
        )
        .bind(now.pg())
        .bind(filter.client_id.as_deref())
        .bind(profiles)
        .bind(filter.ip)
        .bind(filter.started_after.map(|t| t.pg()))
        .bind(filter.started_before.map(|t| t.pg()))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("list active sessions: {e}")))?
        .into_iter()
        .map(|r| r.into_domain())
        .collect()
    }

    async fn session_activity(
        &self,
        since: Timestamp,
        now: Timestamp,
    ) -> SidResult<Vec<(Timestamp, Timestamp)>> {
        let rows: Vec<(jiff_sqlx::Timestamp, jiff_sqlx::Timestamp)> = sqlx::query_as(
            "SELECT created_at, LEAST(expires_at, $2) FROM sessions
              WHERE expires_at > $1 AND created_at <= $2
             UNION ALL
             SELECT started_at, ended_at FROM session_intervals
              WHERE ended_at > $1 AND started_at <= $2",
        )
        .bind(since.pg())
        .bind(now.pg())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("session activity: {e}")))?;
        Ok(rows
            .into_iter()
            .map(|(start, end)| (start.to_jiff(), end.to_jiff()))
            .collect())
    }

    async fn export_session_intervals(&self) -> SidResult<Vec<sid_core::models::SessionInterval>> {
        let rows: Vec<(jiff_sqlx::Timestamp, jiff_sqlx::Timestamp)> = sqlx::query_as(
            "SELECT started_at, ended_at FROM session_intervals ORDER BY ended_at, started_at",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("export session intervals: {e}")))?;
        Ok(rows
            .into_iter()
            .map(|(s, e)| sid_core::models::SessionInterval {
                started_at: s.to_jiff(),
                ended_at: e.to_jiff(),
            })
            .collect())
    }

    async fn import_session_intervals(
        &self,
        intervals: &[sid_core::models::SessionInterval],
        audit: MutationContext,
    ) -> SidResult<()> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("import session intervals: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        sqlx::query("DELETE FROM session_intervals")
            .execute(&mut *tx)
            .await
            .map_err(storage)?;
        for interval in intervals {
            sqlx::query("INSERT INTO session_intervals (started_at, ended_at) VALUES ($1, $2)")
                .bind(interval.started_at.pg())
                .bind(interval.ended_at.pg())
                .execute(&mut *tx)
                .await
                .map_err(storage)?;
        }
        Self::audit_in_tx(&mut tx, "sessions:intervals", audit).await?;
        tx.commit().await.map_err(storage)?;
        Ok(())
    }

    async fn prune_session_intervals(
        &self,
        before: Timestamp,
        audit: MutationContext,
    ) -> SidResult<u64> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let pruned = sqlx::query("DELETE FROM session_intervals WHERE ended_at < $1")
            .bind(before.pg())
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("prune session intervals: {e}")))?
            .rows_affected();
        Self::audit_in_tx(&mut tx, "sessions:intervals", audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(pruned)
    }

    async fn delete_sessions_by_client(
        &self,
        client_id: &str,
        end: &SessionEnd,
        mut ctx: MutationContext,
    ) -> SidResult<Vec<Session>> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("end client sessions: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        let sessions: Vec<Session> = sqlx::query_as::<_, crate::pg_row::SessionRow>(
            "DELETE FROM sessions WHERE client_id = $1 RETURNING *",
        )
        .bind(client_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(storage)?
        .into_iter()
        .map(|row| row.into_domain())
        .collect::<SidResult<_>>()?;
        session::owe_ends(&mut tx, end, &sessions, &mut ctx.work).await?;
        ctx.record_effect(&sessions.len())?;
        Self::audit_in_tx(&mut tx, &format!("client:{client_id}:sessions"), ctx).await?;
        tx.commit().await.map_err(storage)?;
        Ok(sessions)
    }

    async fn delete_all_sessions(
        &self,
        end: &SessionEnd,
        mut ctx: MutationContext,
    ) -> SidResult<Vec<Session>> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("end all sessions: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        let sessions: Vec<Session> =
            sqlx::query_as::<_, crate::pg_row::SessionRow>("DELETE FROM sessions RETURNING *")
                .fetch_all(&mut *tx)
                .await
                .map_err(storage)?
                .into_iter()
                .map(|row| row.into_domain())
                .collect::<SidResult<_>>()?;
        session::owe_ends(&mut tx, end, &sessions, &mut ctx.work).await?;
        ctx.record_effect(&sessions.len())?;
        Self::audit_in_tx(&mut tx, "sessions:all", ctx).await?;
        tx.commit().await.map_err(storage)?;
        Ok(sessions)
    }

    async fn revoke_profile(
        &self,
        profile: &Profile,
        end: &SessionEnd,
        revoked_by: &str,
        mut ctx: MutationContext,
    ) -> SidResult<Option<sid_core::models::ProfileRevocation>> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("revoke profile: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        // The row write holds the profile's lock to the commit: a sign-in or
        // enrollment committing against this profile waits and then sees it
        // revoked, with the credential it proved no longer current.
        if !directory::update_profile(&mut tx, profile).await? {
            return Ok(None);
        }
        let revocation =
            directory::revoke_access(&mut tx, profile.id, end, revoked_by, &mut ctx).await?;
        revocation.record(profile.id, end, &mut ctx)?;
        Self::audit_in_tx(&mut tx, &format!("profile:{}:revocation", profile.id), ctx).await?;
        tx.commit().await.map_err(storage)?;
        Ok(Some(revocation))
    }

    // === PROJECT OPERATIONS ===

    async fn get_project(&self, id: ProjectId) -> SidResult<Option<Project>> {
        let row =
            sqlx::query_as::<_, crate::pg_row::ProjectRow>("SELECT * FROM projects WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        Ok(row.map(|r| r.into_domain()))
    }

    async fn create_project(&self, proj: &Project, audit: MutationContext) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query(
            "INSERT INTO projects (id, name, description, owner_id, is_system, created_at, updated_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7)",
        ).bind(proj.id)
        .bind(&proj.name)
        .bind(&proj.description)
        .bind(proj.owner_id)
        .bind(proj.is_system)
        .bind(proj.created_at.pg())
        .bind(proj.updated_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("project", e))?;
        Self::audit_in_tx(&mut tx, &format!("project:{}", proj.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn update_project(
        &self,
        id: ProjectId,
        change: &ProjectChange,
        audit: MutationContext,
    ) -> SidResult<Option<Project>> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let row = sqlx::query_as::<_, crate::pg_row::ProjectRow>(
            "UPDATE projects SET name = COALESCE($2, name),
                description = COALESCE($3, description), updated_at = $4
             WHERE id = $1 AND NOT is_system
             RETURNING *",
        )
        .bind(id)
        .bind(&change.name)
        .bind(&change.description)
        .bind(change.updated_at.pg())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| insert_error("project", e))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let project = row.into_domain();
        let mut audit = audit;
        audit.record_effect(&project)?;
        Self::audit_in_tx(&mut tx, &format!("project:{id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(Some(project))
    }

    async fn delete_project(&self, id: ProjectId, audit: MutationContext) -> SidResult<()> {
        if id.is_system() {
            return Err(SidError::Validation(
                "Cannot delete the system project".to_string(),
            ));
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        // A system project is never deleted, whatever its id.
        sqlx::query("DELETE FROM projects WHERE id = $1 AND NOT is_system")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|e| match &e {
                // An application or SCIM target still belongs to the project.
                sqlx::Error::Database(db) if db.is_foreign_key_violation() => {
                    SidError::InvalidState(format!("project {id} is in use"))
                }
                _ => SidError::Storage(format!("Delete failed: {}", e)),
            })?;
        Self::audit_in_tx(&mut tx, &format!("project:{id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn list_projects(&self, offset: u64, limit: u64) -> SidResult<Vec<Project>> {
        let rows = sqlx::query_as::<_, crate::pg_row::ProjectRow>(
            "SELECT * FROM projects ORDER BY created_at DESC, id OFFSET $1 LIMIT $2",
        )
        .bind(offset as i64)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.into_domain()).collect())
    }

    async fn count_projects(&self) -> SidResult<u64> {
        let row: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM projects")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        Ok(row.0 as u64)
    }

    async fn list_oauth2_clients_by_project(
        &self,
        project_id: ProjectId,
        offset: u64,
        limit: u64,
    ) -> SidResult<Vec<OAuth2Client>> {
        let rows = sqlx::query_as::<_, crate::pg_row::OAuth2ClientRow>(
            "SELECT * FROM oauth2_clients WHERE project_id = $1
             ORDER BY created_at DESC, client_id OFFSET $2 LIMIT $3",
        )
        .bind(project_id)
        .bind(offset as i64)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn ensure_system_project(&self, audit: MutationContext) -> SidResult<()> {
        if self.get_project(ProjectId::SYSTEM).await?.is_some() {
            return Ok(());
        }
        // Replicas starting together race here; the one that loses finds it created.
        match self.create_project(&Project::system(), audit).await {
            Ok(()) | Err(SidError::Conflict(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    // === OAUTH2 CLIENT OPERATIONS ===

    async fn delete_oauth2_client(&self, client_id: &str, audit: MutationContext) -> SidResult<()> {
        self.delete_oauth2_client_impl(client_id, audit).await
    }

    async fn oauth2_client_of_application(
        &self,
        id: sid_core::models::ApplicationId,
    ) -> SidResult<Option<OAuth2Client>> {
        self.oauth2_client_of_application_impl(id).await
    }

    // === APPLICATIONS ===

    async fn create_application(
        &self,
        app: &sid_core::models::Application,
        client: Option<&OAuth2Client>,
        resource: Option<&sid_core::models::ProtectedResource>,
        ctx: MutationContext,
    ) -> SidResult<()> {
        self.create_application_impl(app, client, resource, ctx)
            .await
    }

    async fn system_application(
        &self,
        kind: sid_core::models::SystemIntegration,
    ) -> SidResult<Option<sid_core::models::Application>> {
        self.system_application_impl(kind).await
    }

    async fn active_application_pages(&self) -> SidResult<Vec<sid_core::models::ApplicationPages>> {
        self.active_application_pages_impl().await
    }

    async fn list_applications_by_project(
        &self,
        project_id: ProjectId,
        offset: u64,
        limit: u64,
    ) -> SidResult<Vec<sid_core::models::Application>> {
        self.list_applications_by_project_impl(project_id, offset, limit)
            .await
    }

    async fn update_application(
        &self,
        app: &sid_core::models::Application,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.update_application_impl(app, ctx).await
    }

    async fn delete_application(
        &self,
        id: sid_core::models::ApplicationId,
        end: &SessionEnd,
        ctx: MutationContext,
    ) -> SidResult<Option<Vec<Session>>> {
        self.delete_application_impl(id, end, ctx).await
    }

    // === PROTECTED RESOURCES ===

    async fn create_protected_resource(
        &self,
        resource: &sid_core::models::ProtectedResource,
        ctx: MutationContext,
    ) -> SidResult<()> {
        self.create_protected_resource_impl(resource, ctx).await
    }

    async fn protected_resource_of_application(
        &self,
        id: sid_core::models::ApplicationId,
    ) -> SidResult<Option<sid_core::models::ProtectedResource>> {
        self.protected_resource_of_application_impl(id).await
    }

    async fn list_protected_resources(
        &self,
        offset: u64,
        limit: u64,
    ) -> SidResult<Vec<sid_core::models::ProtectedResource>> {
        self.list_protected_resources_impl(offset, limit).await
    }

    async fn import_protected_resource(
        &self,
        resource: &sid_core::models::ProtectedResource,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.import_protected_resource_impl(resource, ctx).await
    }

    // === RESOURCE ACCESS ===

    async fn set_resource_access(
        &self,
        access: &sid_core::models::ResourceAccess,
        ctx: MutationContext,
    ) -> SidResult<()> {
        self.set_resource_access_impl(access, ctx).await
    }

    async fn replace_resource_access_scopes(
        &self,
        client_id: &str,
        resource: sid_core::models::ResourceId,
        expected: &[String],
        scopes: &[String],
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.replace_resource_access_scopes_impl(client_id, resource, expected, scopes, ctx)
            .await
    }

    async fn remove_resource_access(
        &self,
        client_id: &str,
        resource: sid_core::models::ResourceId,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.remove_resource_access_impl(client_id, resource, ctx)
            .await
    }

    async fn list_resource_access_by_client(
        &self,
        client_id: &str,
    ) -> SidResult<Vec<sid_core::models::ResourceAccess>> {
        self.list_resource_access_by_client_impl(client_id).await
    }

    async fn list_resource_access_by_resource(
        &self,
        resource: sid_core::models::ResourceId,
    ) -> SidResult<Vec<sid_core::models::ResourceAccess>> {
        self.list_resource_access_by_resource_impl(resource).await
    }

    async fn list_oauth2_clients(&self, offset: u64, limit: u64) -> SidResult<Vec<OAuth2Client>> {
        let rows = sqlx::query_as::<_, crate::pg_row::OAuth2ClientRow>(
            "SELECT * FROM oauth2_clients ORDER BY created_at DESC, client_id OFFSET $1 LIMIT $2",
        )
        .bind(offset as i64)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn oauth2_client_names_of(
        &self,
        orgs: &[sid_core::models::OrgId],
    ) -> SidResult<Vec<(sid_core::models::OrgId, String)>> {
        if orgs.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<uuid::Uuid> = orgs.iter().map(|org| org.into_uuid()).collect();
        sqlx::query_as(
            "SELECT org_id, client_name FROM oauth2_clients WHERE org_id = ANY($1)
             ORDER BY org_id, client_name",
        )
        .bind(ids)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("client names: {e}")))
    }

    // === ADMIN QUERY OPERATIONS ===

    async fn list_profiles(&self, offset: u64, limit: u64) -> SidResult<Vec<Profile>> {
        let rows = sqlx::query_as::<_, crate::pg_row::ProfileRow>(
            "SELECT * FROM profiles ORDER BY created_at, id OFFSET $1 LIMIT $2",
        )
        .bind(offset as i64)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn list_profiles_with_status(
        &self,
        status: sid_core::models::ProfileStatus,
    ) -> SidResult<Vec<Profile>> {
        let rows = sqlx::query_as::<_, crate::pg_row::ProfileRow>(
            "SELECT * FROM profiles WHERE status = $1 ORDER BY id",
        )
        .bind(status.as_str())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn list_profiles_with_pending_migration(&self) -> SidResult<Vec<Profile>> {
        let rows = sqlx::query_as::<_, crate::pg_row::ProfileRow>(
            "SELECT * FROM profiles WHERE migration_pending = true",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn end_legacy_migration(
        &self,
        profile: &Profile,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        if !directory::update_profile(&mut tx, profile).await? {
            return Ok(false);
        }
        sqlx::query("DELETE FROM credentials WHERE profile_id = $1 AND credential_type = $2")
            .bind(profile.id)
            .bind(CredentialType::LegacyHash.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("Delete legacy credentials failed: {e}")))?;
        Self::audit_in_tx(&mut tx, &format!("profile:{}", profile.id), ctx).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn count_profiles(&self) -> SidResult<u64> {
        let row: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM profiles")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        Ok(row.0 as u64)
    }

    async fn site_counts(&self, now: Timestamp) -> SidResult<sid_core::models::SiteCounts> {
        let (profiles, external, sessions, applications): (i64, i64, i64, i64) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM profiles),
                    (SELECT COUNT(*) FROM profiles WHERE profile_type = $1),
                    (SELECT COUNT(*) FROM sessions WHERE expires_at > $2),
                    (SELECT COUNT(*) FROM applications)",
        )
        .bind(sid_core::models::ProfileType::Federated.as_str())
        .bind(now.pg())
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

    async fn query_directory(
        &self,
        query: &sid_core::models::DirectoryQuery,
    ) -> SidResult<sid_core::models::DirectoryPage> {
        use crate::directory_query::{Dialect, condition};
        let failed = |e: sqlx::Error| SidError::Storage(format!("directory query: {e}"));
        let condition = condition(Dialect::Postgres, query)?;
        let offset = i64::try_from(query.offset)
            .map_err(|_| SidError::Validation("directory offset out of range".into()))?;
        let limit = i64::try_from(query.limit)
            .map_err(|_| SidError::Validation("directory limit out of range".into()))?;
        let next = condition.binds.len() + 1;
        // The total and the page read one snapshot.
        let mut tx = self.pool.begin().await.map_err(failed)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(failed)?;

        let count_sql = format!("SELECT count(*) FROM profiles p WHERE {}", condition.sql);
        let mut count = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(count_sql));
        for value in &condition.binds {
            count = count.bind(value);
        }
        let total = count.fetch_one(&mut *tx).await.map_err(failed)?;

        let page_sql = format!(
            "SELECT p.* FROM profiles p WHERE {} ORDER BY p.created_at, p.id LIMIT ${} OFFSET ${}",
            condition.sql,
            next,
            next + 1
        );
        let mut page =
            sqlx::query_as::<_, crate::pg_row::ProfileRow>(sqlx::AssertSqlSafe(page_sql));
        for value in &condition.binds {
            page = page.bind(value);
        }
        let profiles: Vec<Profile> = page
            .bind(limit)
            .bind(offset)
            .fetch_all(&mut *tx)
            .await
            .map_err(failed)?
            .into_iter()
            .map(|r| r.into_domain())
            .collect::<SidResult<_>>()?;

        // The page's attributes, one query each, not one per profile.
        let ids: Vec<uuid::Uuid> = profiles.iter().map(|p| p.id.into_uuid()).collect();
        let principals = sqlx::query_as::<_, crate::pg_row::PrincipalRow>(
            "SELECT p.id, p.principal_type, p.value, p.verified, p.verified_at,
                    p.verification_expires, p.assigned_profile_id, p.assignment_revision,
                    p.email_policy_revision, p.issuing_organization, p.created_at, p.updated_at,
                    pb.id AS binding_id, pb.profile_id,
                    pb.is_primary, pb.source_field, pb.source_email_id, pb.source_phone_id
             FROM principals p
             JOIN principal_bindings pb ON pb.principal_id = p.id
             WHERE pb.profile_id = ANY($1)",
        )
        .bind(&ids)
        .fetch_all(&mut *tx)
        .await
        .map_err(failed)?
        .into_iter()
        .map(|r| r.into_domain())
        .collect::<SidResult<Vec<Principal>>>()?;
        let emails: Vec<ProfileEmail> = sqlx::query_as::<_, crate::pg_row::ProfileEmailRow>(
            "SELECT * FROM profile_emails WHERE profile_id = ANY($1)
             ORDER BY profile_id, is_primary DESC, created_at",
        )
        .bind(&ids)
        .fetch_all(&mut *tx)
        .await
        .map_err(failed)?
        .into_iter()
        .map(|r| r.into_domain())
        .collect::<SidResult<_>>()?;
        let phones: Vec<ProfilePhone> = sqlx::query_as::<_, crate::pg_row::ProfilePhoneRow>(
            "SELECT * FROM profile_phones WHERE profile_id = ANY($1)
             ORDER BY profile_id, is_primary DESC, created_at",
        )
        .bind(&ids)
        .fetch_all(&mut *tx)
        .await
        .map_err(failed)?
        .into_iter()
        .map(|r| r.into_domain())
        .collect::<SidResult<_>>()?;
        let metadata: Vec<ProfileMetadata> =
            sqlx::query_as::<_, crate::pg_row::ProfileMetadataRow>(
                "SELECT * FROM profile_metadata WHERE profile_id = ANY($1)",
            )
            .bind(&ids)
            .fetch_all(&mut *tx)
            .await
            .map_err(failed)?
            .into_iter()
            .map(|r| r.into_domain())
            .collect();
        let resources = sqlx::query(
            "SELECT id, profile_id, revision, deleted_at, active FROM directory_users
             WHERE profile_id = ANY($1) AND deleted_at IS NULL",
        )
        .bind(&ids)
        .fetch_all(&mut *tx)
        .await
        .map_err(failed)?
        .iter()
        .map(directory::resource)
        .collect::<SidResult<Vec<_>>>()?;
        // The asking source's own identifiers of the page's resources.
        let sources = match query.source {
            Some(connector) => sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT {} FROM directory_user_sources
                 WHERE connector_id = $1 AND NOT retired AND resource_id = ANY($2)",
                directory::SOURCE
            )))
            .bind(connector)
            .bind(resources.iter().map(|r| r.id.0).collect::<Vec<_>>())
            .fetch_all(&mut *tx)
            .await
            .map_err(failed)?
            .iter()
            .map(directory::source)
            .collect::<SidResult<Vec<_>>>()?,
            None => Vec::new(),
        };
        tx.commit().await.map_err(failed)?;

        Ok(sid_core::models::DirectoryPage {
            total: u64::try_from(total).expect("a count is not negative"),
            users: crate::directory_query::assemble(
                profiles, resources, sources, principals, emails, phones, metadata,
            )?,
        })
    }

    async fn update_oauth2_client(
        &self,
        client: &OAuth2Client,
        audit: MutationContext,
    ) -> SidResult<bool> {
        self.write_oauth2_client(client, audit, OAUTH2_CLIENT_UPDATE)
            .await
    }

    async fn update_client_ending_own_operation(
        &self,
        client: &OAuth2Client,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.update_client_ending_own_operation_impl(client, ctx)
            .await
    }

    async fn create_oauth2_client(
        &self,
        client: &OAuth2Client,
        audit: MutationContext,
    ) -> SidResult<()> {
        if !self
            .write_oauth2_client(client, audit, OAUTH2_CLIENT_CREATE)
            .await?
        {
            return Err(SidError::Conflict(format!(
                "oauth2 client {} exists, or application {} already has a client role",
                client.client_id, client.application_id
            )));
        }
        Ok(())
    }

    // === REFRESH TOKEN OPERATIONS ===

    async fn create_refresh_token(
        &self,
        token: &RefreshToken,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        refresh_token::insert(&mut tx, token).await?;
        Self::audit_in_tx(&mut tx, &format!("refresh_token:{}", token.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    // === INITIAL ACCESS TOKEN OPERATIONS (DCR) ===

    async fn create_initial_access_token(
        &self,
        token: &InitialAccessToken,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query(
            "INSERT INTO initial_access_tokens (id, project_id, token_hash, max_clients,
                clients_registered, allowed_scopes, allowed_grant_types,
                allowed_redirect_patterns, created_by, revoked, expires_at, created_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(token.id)
        .bind(token.project_id)
        .bind(&token.token_hash)
        .bind(iat_count(token.max_clients)?)
        .bind(iat_count(token.clients_registered)?)
        .bind(token.allowed_scopes.join(" "))
        .bind(token.allowed_grant_types.join(" "))
        .bind(token.allowed_redirect_patterns.join(" "))
        .bind(token.created_by)
        .bind(token.revoked)
        .bind(token.expires_at.pg())
        .bind(token.created_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("initial access token", e))?;
        Self::audit_in_tx(&mut tx, &format!("iat:{}", token.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn register_dynamic_client(
        &self,
        app: &sid_core::models::Application,
        client: &OAuth2Client,
        iat: InitialAccessTokenId,
        audit: MutationContext,
    ) -> SidResult<()> {
        if client.application_id != app.id || client.project_id != app.project_id {
            return Err(SidError::Validation(format!(
                "registered client {} names another application or project",
                client.client_id
            )));
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        // The row lock orders concurrent registrations and revocations of one
        // token: each sees the count and state the previous one committed.
        let row = sqlx::query(
            "SELECT revoked, expires_at, max_clients, clients_registered
             FROM initial_access_tokens WHERE id = $1 FOR UPDATE",
        )
        .bind(iat)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("lock initial access token: {e}")))?
        .ok_or_else(|| SidError::NotFound(format!("initial access token {iat}")))?;
        use sqlx::Row;
        let revoked: bool = row.get("revoked");
        let expires_at = row.get::<PgTime, _>("expires_at").jiff();
        let max_clients: i32 = row.get("max_clients");
        let registered: i32 = row.get("clients_registered");
        if revoked {
            return Err(SidError::Revoked(format!("initial access token {iat}")));
        }
        if expires_at <= Timestamp::now() {
            return Err(SidError::Expired(format!("initial access token {iat}")));
        }
        if max_clients > 0 && registered >= max_clients {
            return Err(SidError::InvalidState(format!(
                "initial access token {iat} reached its client limit"
            )));
        }
        sqlx::query(
            "UPDATE initial_access_tokens SET clients_registered = clients_registered + 1
             WHERE id = $1",
        )
        .bind(iat)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("count initial access token use: {e}")))?;
        Self::insert_application_in_tx(&mut tx, app).await?;
        Self::insert_oauth2_client_in_tx(&mut tx, client).await?;
        Self::audit_in_tx(
            &mut tx,
            &format!("oauth2_client:{}", client.client_id),
            audit,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn get_initial_access_token(
        &self,
        id: InitialAccessTokenId,
    ) -> SidResult<Option<InitialAccessToken>> {
        let row = sqlx::query("SELECT * FROM initial_access_tokens WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| SidError::Storage(format!("get initial access token: {e}")))?;
        row.as_ref().map(row_to_initial_access_token).transpose()
    }

    async fn get_initial_access_token_by_hash(
        &self,
        token_hash: &[u8],
    ) -> SidResult<Option<InitialAccessToken>> {
        let row = sqlx::query("SELECT * FROM initial_access_tokens WHERE token_hash = $1")
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| SidError::Storage(format!("get initial access token: {e}")))?;
        row.as_ref().map(row_to_initial_access_token).transpose()
    }

    async fn list_initial_access_tokens_by_project(
        &self,
        project_id: ProjectId,
    ) -> SidResult<Vec<InitialAccessToken>> {
        let rows = sqlx::query(
            "SELECT * FROM initial_access_tokens WHERE project_id = $1 ORDER BY created_at",
        )
        .bind(project_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("list initial access tokens: {e}")))?;
        rows.iter().map(row_to_initial_access_token).collect()
    }

    async fn revoke_initial_access_token(
        &self,
        id: InitialAccessTokenId,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let revoked = sqlx::query("UPDATE initial_access_tokens SET revoked = TRUE WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("revoke initial access token: {e}")))?
            .rows_affected();
        if revoked == 0 {
            return Err(SidError::NotFound(format!("initial access token {id}")));
        }
        Self::audit_in_tx(&mut tx, &format!("iat:{id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }
    async fn instance_organization(&self) -> SidResult<Option<sid_core::models::Organization>> {
        let row: Option<(
            sid_core::models::OrgId,
            Option<String>,
            String,
            Option<String>,
            PgTime,
        )> = sqlx::query_as(
            "SELECT id, org_type, status, canonical_domain, created_at
                 FROM organizations WHERE is_instance",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("instance organization: {e}")))?;
        row.map(|(id, org_type, status, canonical_domain, created_at)| {
            let stored = |e: String| SidError::Storage(format!("organization {id}: {e}"));
            Ok(sid_core::models::Organization {
                id,
                org_type: org_type.map(|t| t.parse()).transpose().map_err(stored)?,
                status: status.parse().map_err(stored)?,
                canonical_domain,
                created_at: created_at.jiff(),
            })
        })
        .transpose()
    }

    async fn insert_instance_organization(
        &self,
        org: &sid_core::models::Organization,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let inserted = sqlx::query(
            "INSERT INTO organizations (id, org_type, status, canonical_domain, is_instance, created_at)
             VALUES ($1, $2, $3, $4, TRUE, $5)
             -- On either key: starters of one organization meet on its id.
             ON CONFLICT DO NOTHING",
        )
        .bind(org.id)
        .bind(org.org_type.map(|t| t.as_str()))
        .bind(org.status.as_str())
        .bind(&org.canonical_domain)
        .bind(org.created_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("organization", e))?
        .rows_affected()
            == 1;
        if inserted {
            Self::audit_in_tx(&mut tx, &format!("organization:{}", org.id), audit).await?;
        } else {
            let stands: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM organizations WHERE is_instance)")
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|e| SidError::Storage(format!("instance organization: {e}")))?;
            if !stands {
                // Its id is held by a reference to another organization.
                return Err(SidError::Conflict("organization already exists".into()));
            }
        }
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(inserted)
    }

    async fn insert_organization_reference(
        &self,
        reference: &sid_core::models::OrganizationReference,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let org = reference.id;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        if !Self::hold_organization_reference_in(&mut tx, reference).await? {
            return Ok(false);
        }
        Self::audit_in_tx(&mut tx, &format!("organization:{org}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn organization_references(
        &self,
    ) -> SidResult<Vec<sid_core::models::OrganizationReference>> {
        let rows: Vec<(sid_core::models::OrgId, PgTime)> = sqlx::query_as(
            "SELECT id, created_at FROM organizations WHERE NOT is_instance ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("organization references: {e}")))?;
        Ok(rows
            .into_iter()
            .map(|(id, created_at)| sid_core::models::OrganizationReference {
                id,
                created_at: created_at.jiff(),
            })
            .collect())
    }

    async fn assign_unowned_clients(
        &self,
        org_id: sid_core::models::OrgId,
        audit: MutationContext,
    ) -> SidResult<u64> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let assigned = sqlx::query(
            "UPDATE oauth2_clients SET org_id = $1, revision = revision + 1
             WHERE org_id IS NULL",
        )
        .bind(org_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("assign clients to organization: {e}")))?
        .rows_affected();
        if assigned > 0 {
            Self::audit_in_tx(&mut tx, &format!("organization:{org_id}"), audit).await?;
        }
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(assigned)
    }

    async fn admin_exists(&self) -> SidResult<bool> {
        Self::administrator_exists_in(&self.pool, None).await
    }

    async fn bootstrap_policy(&self) -> SidResult<sid_core::models::BootstrapPolicy> {
        let central: bool = sqlx::query_scalar(CENTRALLY_MANAGED_SQL)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| SidError::Storage(format!("bootstrap policy: {e}")))?;
        Ok(if central {
            sid_core::models::BootstrapPolicy::CentrallyManaged
        } else {
            sid_core::models::BootstrapPolicy::SelfManaged
        })
    }

    async fn adopt_central_management(
        &self,
        audit: MutationContext,
    ) -> SidResult<sid_core::models::CentralAdoption> {
        use sid_core::models::CentralAdoption;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        // The table lock waits for every write in progress (an insertion of
        // the first claim included, which a row lock cannot cover while the
        // row does not exist yet) and holds off new ones until the policy is
        // committed: a claim inserted before is removed here, and one inserted
        // after is refused by the policy trigger. Reads go on.
        sqlx::query("LOCK TABLE instance_secrets IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("lock instance secrets: {e}")))?;
        sqlx::query("DELETE FROM instance_secrets WHERE name = $1")
            .bind(sid_core::models::InstanceSecret::AdminClaim.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("remove admin claim: {e}")))?;
        let adopted = sqlx::query(
            "INSERT INTO bootstrap_policy (scope, policy) VALUES ('installation', 'centrally_managed')
             ON CONFLICT (scope) DO NOTHING",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("adopt central management: {e}")))?
        .rows_affected()
            == 1;
        if !adopted {
            // The removal of a stale claim stands either way.
            tx.commit()
                .await
                .map_err(|e| SidError::Storage(e.to_string()))?;
            return Ok(CentralAdoption::AlreadyCentral);
        }
        if Self::administrator_exists_in(&mut *tx, None).await? {
            return Ok(CentralAdoption::LocalAdministrator);
        }
        Self::audit_in_tx(&mut tx, "installation:bootstrap_policy", audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(CentralAdoption::Adopted)
    }

    async fn enrollment_policy(&self) -> SidResult<Option<sid_core::models::EnrollmentPolicy>> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        stored_enrollment_policy(&mut conn).await
    }

    async fn enrollment_policy_revision(&self) -> SidResult<u64> {
        let stored: Option<i64> = sqlx::query_scalar(crate::ENROLLMENT_POLICY_REVISION_SQL)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| SidError::Storage(format!("enrollment policy revision: {e}")))?;
        crate::enrollment_policy_revision(stored)
    }

    async fn set_enrollment_policy(
        &self,
        policy: &sid_core::models::EnrollmentPolicy,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        // Waits for registrations deciding under the current policy.
        sqlx::query(crate::LOCK_ENROLLMENT_POLICY_FOR_CHANGE_SQL)
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("lock enrollment policy: {e}")))?;
        sqlx::query(
            "INSERT INTO enrollment_policy (scope, mode, allowed_domains, track_source,
                 invite_default_max_uses, invite_default_expiry_hours, revision, updated_at)
             VALUES ('installation', $1, $2, $3, $4, $5, 1, NOW())
             ON CONFLICT (scope) DO UPDATE SET
                 mode = EXCLUDED.mode,
                 allowed_domains = EXCLUDED.allowed_domains,
                 track_source = EXCLUDED.track_source,
                 invite_default_max_uses = EXCLUDED.invite_default_max_uses,
                 invite_default_expiry_hours = EXCLUDED.invite_default_expiry_hours,
                 revision = enrollment_policy.revision + 1,
                 updated_at = NOW()",
        )
        .bind(policy.mode.as_str())
        .bind(&policy.allowed_domains)
        .bind(policy.track_source)
        .bind(i64::from(policy.invite.default_max_uses))
        .bind(i64::from(policy.invite.default_expiry_hours))
        .execute(&mut *tx)
        .await
        .map_err(crate::enrollment_policy_write_error)?;
        Self::audit_in_tx(&mut tx, "installation:enrollment_policy", audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))
    }

    async fn web_settings(&self) -> SidResult<Option<sid_core::models::WebSettings>> {
        self.web_settings_impl().await
    }

    async fn set_web_settings(
        &self,
        settings: &sid_core::models::WebSettings,
        expected: Option<&sid_core::models::WebSettings>,
        end_browser: Option<&sid_core::models::SessionEnd>,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.set_web_settings_impl(settings, expected, end_browser, ctx)
            .await
    }

    async fn maintenance_state(&self) -> SidResult<sid_core::models::MaintenanceState> {
        self.maintenance_state_impl().await
    }

    async fn maintenance_holding(&self) -> SidResult<sid_core::models::MaintenanceHolding> {
        self.maintenance_holding_impl().await
    }

    async fn set_maintenance_state(
        &self,
        level: sid_core::models::MaintenanceLevel,
        expected_revision: u64,
        holder: Option<&str>,
        ctx: MutationContext,
    ) -> SidResult<sid_core::models::MaintenanceTransition> {
        self.set_maintenance_state_impl(level, expected_revision, holder, ctx)
            .await
    }

    async fn login_settings(&self) -> SidResult<Option<sid_core::models::LoginSettings>> {
        self.login_settings_impl().await
    }

    async fn set_login_settings(
        &self,
        settings: &sid_core::models::LoginSettings,
        expected: Option<&sid_core::models::LoginSettings>,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.set_login_settings_impl(settings, expected, ctx).await
    }

    async fn import_login_settings(
        &self,
        settings: &sid_core::models::LoginSettings,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.import_login_settings_impl(settings, ctx).await
    }

    async fn site_enrollment(&self) -> SidResult<Option<sid_core::models::SiteEnrollment>> {
        self.site_enrollment_impl().await
    }

    async fn set_site_enrollment(
        &self,
        enrollment: &sid_core::models::SiteEnrollment,
        expected: Option<&sid_core::models::SiteEnrollment>,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.set_site_enrollment_impl(enrollment, expected, ctx)
            .await
    }

    async fn admitted_disclosure(
        &self,
        profile: sid_core::models::ProfileId,
    ) -> SidResult<Option<sid_core::models::admitted_disclosure::AdmittedDisclosure>> {
        self.admitted_disclosure_impl(profile).await
    }

    async fn set_admitted_disclosure(
        &self,
        disclosure: &sid_core::models::admitted_disclosure::AdmittedDisclosure,
        expected: Option<&sid_core::models::admitted_disclosure::AdmittedDisclosure>,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.set_admitted_disclosure_impl(disclosure, expected, ctx)
            .await
    }

    async fn export_login_policy_epoch(&self) -> SidResult<Option<i64>> {
        Self::login_policy_epoch(&self.pool).await
    }

    async fn import_login_policy_epoch(&self, epoch: i64, ctx: MutationContext) -> SidResult<bool> {
        self.import_login_policy_epoch_impl(epoch, ctx).await
    }

    async fn administrative_work(&self) -> SidResult<Option<sid_core::models::AdministrativeWork>> {
        Self::administrative_work_in(&self.pool).await
    }

    async fn prepare_administrative_work(
        &self,
        candidate: &Profile,
        audit: MutationContext,
    ) -> SidResult<ProfileId> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        // The bootstrap policy row, when there is one, is read in the same
        // statement: an installation adopted centrally prepares nothing.
        let prepared = sqlx::query(
            "INSERT INTO installation_claim (scope, administrative_work)
             SELECT 'installation', $1
             WHERE NOT EXISTS (SELECT 1 FROM bootstrap_policy)
             ON CONFLICT (scope) DO NOTHING",
        )
        .bind(candidate.id)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("prepare the administrative account: {e}")))?
        .rows_affected()
            == 1;
        if !prepared {
            return match Self::administrative_work_in(&mut *tx).await? {
                Some(held) => Ok(held.profile),
                None => Err(SidError::InvalidState(
                    "a centrally managed installation prepares no administrative account".into(),
                )),
            };
        }
        // The record's row serializes the preparations: the one that wrote
        // it stores its empty profile with it.
        directory::insert_profile(&mut tx, candidate).await?;
        Self::audit_in_tx(&mut tx, "installation:claim", audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(candidate.id)
    }

    async fn create_installation_work(
        &self,
        candidate: &Profile,
        holder: ProfileId,
        audit: MutationContext,
    ) -> SidResult<sid_core::models::AdministrativeWork> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        // Only a centrally managed installation creates its Work this way,
        // read in the same statement: a self-managed one prepares it for its
        // claim.
        let created = sqlx::query(
            "INSERT INTO installation_claim (scope, administrative_work, holder)
             SELECT 'installation', $1, $2
             WHERE EXISTS (SELECT 1 FROM bootstrap_policy)
             ON CONFLICT (scope) DO NOTHING",
        )
        .bind(candidate.id)
        .bind(holder)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("create the installation Work: {e}")))?
        .rows_affected()
            == 1;
        if !created {
            // A Work prepared for a claim that central management adopted
            // before anyone claimed it is taken by this step, keeping its
            // identifier; the record's row serializes the steps.
            let taken: Option<Uuid> = sqlx::query_scalar(
                "UPDATE installation_claim SET holder = $1
                 WHERE holder IS NULL AND claimed_at IS NULL
                   AND EXISTS (SELECT 1 FROM bootstrap_policy)
                 RETURNING administrative_work",
            )
            .bind(holder)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("take the prepared Work: {e}")))?;
            let Some(taken) = taken else {
                return match Self::administrative_work_in(&mut *tx).await? {
                    Some(held) if held.holder.is_some() => Ok(held),
                    Some(_) => Err(SidError::InvalidState(
                        "the installation's Work was prepared for its claim".into(),
                    )),
                    None => Err(SidError::InvalidState(
                        "a self-managed installation prepares its Work for its claim".into(),
                    )),
                };
            };
            let taken = ProfileId::from_uuid(taken)
                .map_err(|e| SidError::Storage(format!("installation claim: {e}")))?;
            Self::grant_installation_administrator_in_tx(&mut tx, taken).await?;
            Self::audit_in_tx(&mut tx, "installation:work", audit).await?;
            tx.commit()
                .await
                .map_err(|e| SidError::Storage(e.to_string()))?;
            return Ok(sid_core::models::AdministrativeWork {
                profile: taken,
                claimed: false,
                holder: Some(holder),
            });
        }
        // The record's row serializes the steps: the one that wrote it
        // stores its empty profile and its administration with it.
        directory::insert_profile(&mut tx, candidate).await?;
        Self::grant_installation_administrator_in_tx(&mut tx, candidate.id).await?;
        Self::audit_in_tx(&mut tx, "installation:work", audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(sid_core::models::AdministrativeWork {
            profile: candidate.id,
            claimed: false,
            holder: Some(holder),
        })
    }

    async fn import_administrative_work(
        &self,
        work: sid_core::models::AdministrativeWork,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let stored = sqlx::query(
            "INSERT INTO installation_claim (scope, administrative_work, claimed_at, holder)
             VALUES ('installation', $1, CASE WHEN $2 THEN now() END, $3)
             ON CONFLICT (scope) DO NOTHING",
        )
        .bind(work.profile)
        .bind(work.claimed)
        .bind(work.holder)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("import the installation claim: {e}")))?
        .rows_affected()
            == 1;
        if !stored {
            match Self::administrative_work_in(&mut *tx).await? {
                Some(held) if held == work => return Ok(false),
                // Prepared here, claimed in the snapshot: the claim is
                // completed.
                Some(held)
                    if held.profile == work.profile
                        && held.holder == work.holder
                        && !held.claimed =>
                {
                    Self::complete_installation_claim_in_tx(&mut tx, work.profile).await?;
                }
                _ => {
                    return Err(SidError::Conflict(
                        "the installation records another claim".into(),
                    ));
                }
            }
        }
        Self::audit_in_tx(&mut tx, "installation:claim", audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn service_binding(
        &self,
        profile_id: ProfileId,
        scope: &sid_core::models::BindingScope,
        ctx: MutationContext,
    ) -> SidResult<sid_core::models::ServiceBinding> {
        binding::get_or_allocate(&self.pool, profile_id, scope, ctx).await
    }

    async fn find_service_binding(
        &self,
        profile_id: ProfileId,
        scope: &sid_core::models::BindingScope,
    ) -> SidResult<Option<sid_core::models::ServiceBinding>> {
        binding::find(&self.pool, profile_id, scope).await
    }

    async fn service_binding_by_id(
        &self,
        id: sid_core::models::BindingId,
    ) -> SidResult<Option<sid_core::models::ServiceBinding>> {
        binding::by_id(&self.pool, id).await
    }

    async fn list_service_bindings(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Vec<sid_core::models::ServiceBinding>> {
        binding::list(&self.pool, profile_id).await
    }

    async fn import_service_binding(
        &self,
        imported: &sid_core::models::ServiceBinding,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        binding::import(&self.pool, imported, ctx).await
    }

    // === FIELD-ENCRYPTION KEY VERSIONS ===

    async fn list_key_versions(&self) -> SidResult<Vec<sid_keys::KeyVersionParams>> {
        use sqlx::Row;
        let rows = sqlx::query(
            "SELECT version, salt, algorithm, context FROM key_versions ORDER BY version",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("list key versions: {e}")))?;
        rows.iter()
            .map(|row| {
                let version = u32::try_from(row.get::<i32, _>("version"))
                    .map_err(|_| SidError::Storage("negative key version".into()))?;
                key_version_params(
                    version,
                    row.get("salt"),
                    &row.get::<String, _>("algorithm"),
                    row.get("context"),
                )
            })
            .collect()
    }

    async fn insert_key_version(
        &self,
        params: &sid_keys::KeyVersionParams,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let version = i32::try_from(params.version).map_err(|_| {
            SidError::Validation(format!("key version {} out of range", params.version))
        })?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let inserted = sqlx::query(
            "INSERT INTO key_versions (version, salt, algorithm, context)
             VALUES ($1, $2, $3, $4) ON CONFLICT (version) DO NOTHING",
        )
        .bind(version)
        .bind(&params.salt)
        .bind(key_derivation_name(params.algorithm))
        .bind(&params.context)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("insert key version: {e}")))?
        .rows_affected()
            == 1;
        if inserted {
            Self::audit_in_tx(&mut tx, &format!("key_version:{}", params.version), audit).await?;
        }
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(inserted)
    }

    async fn list_credentials_by_type(
        &self,
        credential_type: CredentialType,
        after: Option<CredentialId>,
        limit: u32,
    ) -> SidResult<Vec<Credential>> {
        let rows = sqlx::query_as::<_, crate::pg_row::CredentialRow>(
            "SELECT * FROM credentials
             WHERE credential_type = $1 AND ($2::uuid IS NULL OR id > $2)
             ORDER BY id LIMIT $3",
        )
        .bind(credential_type.as_str())
        .bind(after.map(|id| id.0))
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("list credentials by type: {e}")))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    // === ROLE OPERATIONS (RBAC) ===

    async fn get_role(&self, id: RoleId) -> SidResult<Option<Role>> {
        let row = sqlx::query_as::<_, crate::pg_row::RoleRow>("SELECT * FROM roles WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn get_roles(&self, ids: &[RoleId]) -> SidResult<Vec<Role>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows =
            sqlx::query_as::<_, crate::pg_row::RoleRow>("SELECT * FROM roles WHERE id = ANY($1)")
                .bind(ids)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| SidError::Storage(format!("read roles: {e}")))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn get_role_by_name(&self, project_id: ProjectId, name: &str) -> SidResult<Option<Role>> {
        let row = sqlx::query_as::<_, crate::pg_row::RoleRow>(
            "SELECT * FROM roles WHERE project_id = $1 AND name = $2",
        )
        .bind(project_id)
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn create_role(&self, r: &Role, audit: MutationContext) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query(
            "INSERT INTO roles (id, project_id, key, name, description, group_label, permissions, created_at, updated_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(r.id)
        .bind(r.project_id)
        .bind(&r.key)
        .bind(&r.name)
        .bind(&r.description)
        .bind(&r.group)
        .bind(r.permissions_string())
        .bind(r.created_at.pg())
        .bind(r.updated_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("role", e))?;
        Self::audit_in_tx(&mut tx, &format!("role:{}", r.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn update_role(&self, r: &Role, audit: MutationContext) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        if !Self::update_role_in_tx(&mut tx, r).await? {
            return Ok(false);
        }
        Self::audit_in_tx(&mut tx, &format!("role:{}", r.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn update_role_fenced(
        &self,
        r: &Role,
        fence: &sid_core::models::RoleEditFence,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let revision =
            |v: u64| i64::try_from(v).map_err(|e| SidError::Validation(format!("revision: {e}")));
        let read = |e: sqlx::Error| SidError::Storage(format!("check role edit fence: {e}"));
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        // Locked first: a fenced assignment of the role takes it FOR SHARE,
        // so none can commit unseen between this check and the update.
        let held: Option<(i64,)> =
            sqlx::query_as("SELECT revision FROM roles WHERE id = $1 FOR UPDATE")
                .bind(r.id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(read)?;
        if held.map(|(v,)| v) != Some(revision(r.revision)?) {
            return Ok(false);
        }
        Self::check_authority_in_tx(&mut tx, &fence.authority).await?;
        if let Some(bounded) = &fence.bounded {
            let present: Vec<(RoleAssignmentId,)> = sqlx::query_as(
                "SELECT DISTINCT a.id FROM role_assignments a
                 JOIN role_assignment_ceilings c ON c.assignment_id = a.id
                 WHERE a.role_id = $1",
            )
            .bind(r.id)
            .fetch_all(&mut *tx)
            .await
            .map_err(read)?;
            if present.iter().any(|(id,)| !bounded.contains(id)) {
                return Err(SidError::Fenced(
                    "an assignment under an approved ceiling appeared since the check".into(),
                ));
            }
        }
        if !Self::update_role_in_tx(&mut tx, r).await? {
            return Ok(false);
        }
        Self::audit_in_tx(&mut tx, &format!("role:{}", r.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn delete_role(&self, id: RoleId, audit: MutationContext) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        if id == Role::installation_administrator().id {
            // The role row is locked first: an assignment of it, which takes
            // a key-share lock on the row, cannot slip in before the delete.
            sqlx::query("SELECT id FROM roles WHERE id = $1 FOR UPDATE")
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(|e| SidError::Storage(format!("lock administrator role: {e}")))?;
            if Self::administrator_exists_in(&mut *tx, None).await? {
                return Err(crate::administrator_role_assigned());
            }
        }
        sqlx::query("DELETE FROM roles WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("Delete failed: {}", e)))?;
        Self::audit_in_tx(&mut tx, &format!("role:{id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn list_roles(&self, project_id: ProjectId) -> SidResult<Vec<Role>> {
        let rows = sqlx::query_as::<_, crate::pg_row::RoleRow>(
            "SELECT * FROM roles WHERE project_id = $1",
        )
        .bind(project_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    // === GROUP OPERATIONS ===

    async fn get_group(&self, id: GroupId) -> SidResult<Option<Group>> {
        let row =
            sqlx::query_as::<_, crate::pg_row::GroupRow>("SELECT * FROM groups WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        Ok(row.map(|r| r.into_domain()))
    }

    async fn create_group(&self, g: &Group, audit: MutationContext) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        directory::insert_group(&mut tx, g).await?;
        Self::audit_in_tx(&mut tx, &format!("group:{}", g.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn set_group_description(
        &self,
        id: GroupId,
        description: Option<&str>,
        mut audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let updated =
            sqlx::query("UPDATE groups SET description = $2, updated_at = NOW() WHERE id = $1")
                .bind(id)
                .bind(description)
                .execute(&mut *tx)
                .await
                .map_err(|e| SidError::Storage(format!("update group: {e}")))?
                .rows_affected()
                == 1;
        if !updated {
            return Ok(false);
        }
        // The group as this write leaves it, read under the row lock it holds.
        let group =
            sqlx::query_as::<_, crate::pg_row::GroupRow>("SELECT * FROM groups WHERE id = $1")
                .bind(id)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| SidError::Storage(format!("read updated group: {e}")))?
                .into_domain();
        audit.record_effect(&group)?;
        Self::audit_in_tx(&mut tx, &format!("group:{id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn delete_group(&self, id: GroupId, audit: MutationContext) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query("DELETE FROM groups WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|e| match &e {
                // An administrative envelope restricts recipients to it:
                // deleting it would widen the envelope.
                sqlx::Error::Database(db) if is_reference_violation(db.as_ref()) => {
                    SidError::Conflict(
                        "the group restricts the recipients of an administrative assignment".into(),
                    )
                }
                _ => SidError::Storage(format!("Delete failed: {e}")),
            })?;
        Self::audit_in_tx(&mut tx, &format!("group:{id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn list_groups(&self, project_id: ProjectId) -> SidResult<Vec<Group>> {
        let rows = sqlx::query_as::<_, crate::pg_row::GroupRow>(
            "SELECT * FROM groups WHERE project_id = $1",
        )
        .bind(project_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.into_domain()).collect())
    }

    async fn add_to_group(&self, member: &GroupMember, audit: MutationContext) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        directory::add_member(&mut tx, member, None).await?;
        Self::audit_in_tx(
            &mut tx,
            &format!("group:{}:member:{}", member.group_id, member.profile_id),
            audit,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn remove_from_group(
        &self,
        group_id: GroupId,
        profile_id: ProfileId,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        directory::remove_member(&mut tx, group_id, profile_id, None).await?;
        Self::audit_in_tx(
            &mut tx,
            &format!("group:{group_id}:member:{profile_id}"),
            audit,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn list_group_members(&self, group_id: GroupId) -> SidResult<Vec<GroupMember>> {
        let rows = sqlx::query_as::<_, crate::pg_row::GroupMemberRow>(
            "SELECT * FROM group_members WHERE group_id = $1",
        )
        .bind(group_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.into_domain()).collect())
    }

    async fn list_groups_for_profile(&self, profile_id: ProfileId) -> SidResult<Vec<Group>> {
        // Single JOIN query instead of two separate queries
        let rows = sqlx::query_as::<_, crate::pg_row::GroupRow>(
            "SELECT g.* FROM groups g
            JOIN group_members gm ON gm.group_id = g.id
            WHERE gm.profile_id = $1",
        )
        .bind(profile_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.into_domain()).collect())
    }

    async fn list_group_assignments(
        &self,
        of: sid_core::models::AssignmentsOf,
    ) -> SidResult<Vec<sid_core::models::GroupAssignment>> {
        use sid_core::models::AssignmentsOf;
        use sqlx::{FromRow as _, Row as _};
        let (sql, key) = match of {
            AssignmentsOf::Group(group) => (
                "SELECT group_id, profile_id, added_at, connector_id FROM group_member_origins
                 WHERE group_id = $1 ORDER BY profile_id, connector_id",
                Uuid::from(group),
            ),
            AssignmentsOf::Profile(profile) => (
                "SELECT group_id, profile_id, added_at, connector_id FROM group_member_origins
                 WHERE profile_id = $1 ORDER BY group_id, connector_id",
                Uuid::from(profile),
            ),
        };
        let read = |e: sqlx::Error| SidError::Storage(format!("group assignments: {e}"));
        sqlx::query(sql)
            .bind(key)
            .fetch_all(&self.pool)
            .await
            .map_err(read)?
            .iter()
            .map(|row| {
                let connector: Uuid = row.try_get("connector_id").map_err(read)?;
                Ok(sid_core::models::GroupAssignment {
                    member: crate::pg_row::GroupMemberRow::from_row(row)
                        .map_err(read)?
                        .into_domain(),
                    source: crate::directory_query::assignment_source(connector)?,
                })
            })
            .collect()
    }

    // === ROLE ASSIGNMENT OPERATIONS ===

    async fn create_role_assignment(
        &self,
        assignment: &RoleAssignment,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Self::insert_role_assignment_in_tx(&mut tx, assignment).await?;
        Self::audit_in_tx(
            &mut tx,
            &format!("role_assignment:{}", assignment.id),
            audit,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn import_role_assignment(
        &self,
        assignment: &RoleAssignment,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        match Self::insert_role_assignment_row_in_tx(&mut tx, assignment).await {
            Ok(()) => {}
            // The id is taken: the same assignment imported before, or another.
            Err(SidError::Conflict(_)) => {
                drop(tx);
                return match self.get_role_assignment(assignment.id).await? {
                    Some(held) => crate::transfer_repeat(&held, assignment, "role assignment"),
                    None => Err(SidError::Conflict(
                        "the role assignment conflicts with a stored record".into(),
                    )),
                };
            }
            Err(e) => return Err(e),
        }
        Self::audit_in_tx(
            &mut tx,
            &format!("role_assignment:{}", assignment.id),
            audit,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn delete_role_assignment(
        &self,
        id: RoleAssignmentId,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Self::keep_last_administrator_in_tx(&mut tx, id).await?;
        let removed: Option<(Option<sid_core::models::ProvisioningConnectorId>,)> = sqlx::query_as(
            "DELETE FROM role_assignments WHERE id = $1 RETURNING provisioning_connector_id",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("Delete failed: {}", e)))?;
        if let Some((Some(connector),)) = removed {
            Self::bump_connector_revision(&mut tx, connector).await?;
        }
        Self::audit_in_tx(&mut tx, &format!("role_assignment:{id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn get_role_assignment(&self, id: RoleAssignmentId) -> SidResult<Option<RoleAssignment>> {
        let rows = sqlx::query_as::<_, crate::pg_row::RoleAssignmentRow>(
            "SELECT * FROM role_assignments WHERE id = $1",
        )
        .bind(id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("read role assignment: {e}")))?;
        Ok(self.role_assignments(rows).await?.pop())
    }

    async fn create_role_assignment_fenced(
        &self,
        assignment: &RoleAssignment,
        fence: &sid_core::models::AssignmentFence,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Self::check_assignment_fence_in_tx(&mut tx, fence).await?;
        Self::insert_role_assignment_in_tx(&mut tx, assignment).await?;
        Self::audit_in_tx(
            &mut tx,
            &format!("role_assignment:{}", assignment.id),
            audit,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn delete_role_assignment_fenced(
        &self,
        id: RoleAssignmentId,
        fence: &sid_core::models::AssignmentFence,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let administrators = Self::lock_removal_in_tx(&mut tx, &[id], &[fence.role.0]).await?;
        crate::check_other_administrator_assignment(id, &administrators)?;
        Self::check_assignment_fence_in_tx(&mut tx, fence).await?;
        let removed: Option<(Option<sid_core::models::ProvisioningConnectorId>,)> = sqlx::query_as(
            "DELETE FROM role_assignments WHERE id = $1 RETURNING provisioning_connector_id",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("Delete failed: {e}")))?;
        let Some((connector,)) = removed else {
            return Ok(false);
        };
        if let Some(connector) = connector {
            Self::bump_connector_revision(&mut tx, connector).await?;
        }
        Self::audit_in_tx(&mut tx, &format!("role_assignment:{id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn role_assignment_set(
        &self,
        set: &sid_core::models::AssignmentSet,
    ) -> SidResult<(u64, Vec<RoleAssignment>)> {
        self.read_role_assignment_set(set).await
    }

    async fn replace_role_assignments(
        &self,
        change: &sid_core::models::AssignmentSetChange,
        ctx: MutationContext,
    ) -> SidResult<u64> {
        self.replace_role_assignment_set(change, ctx).await
    }

    async fn list_role_assignments_for_profile(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Vec<RoleAssignment>> {
        let rows = sqlx::query_as::<_, crate::pg_row::RoleAssignmentRow>(
            "SELECT * FROM role_assignments WHERE profile_id = $1",
        )
        .bind(profile_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        self.role_assignments(rows).await
    }

    async fn list_role_assignments_for_group(
        &self,
        group_id: GroupId,
    ) -> SidResult<Vec<RoleAssignment>> {
        let rows = sqlx::query_as::<_, crate::pg_row::RoleAssignmentRow>(
            "SELECT * FROM role_assignments WHERE group_id = $1",
        )
        .bind(group_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        self.role_assignments(rows).await
    }

    async fn list_role_assignments_held_by_profile(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Vec<RoleAssignment>> {
        // Both branches use an index: role_assignments(profile_id), and
        // group_members(profile_id) joined to role_assignments(group_id). A
        // group's assignment withheld from this member is not held by it.
        let rows = sqlx::query_as::<_, crate::pg_row::RoleAssignmentRow>(
            "SELECT * FROM role_assignments WHERE profile_id = $1
             UNION ALL
             SELECT ra.* FROM role_assignments ra
             JOIN group_members gm ON gm.group_id = ra.group_id
             WHERE gm.profile_id = $1 AND ra.withheld_from IS DISTINCT FROM $1",
        )
        .bind(profile_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("read held role assignments: {e}")))?;
        self.role_assignments(rows).await
    }

    async fn list_role_assignments_for_machine_user(
        &self,
        machine_user_id: MachineUserId,
    ) -> SidResult<Vec<RoleAssignment>> {
        let rows = sqlx::query_as::<_, crate::pg_row::RoleAssignmentRow>(
            "SELECT * FROM role_assignments WHERE machine_user_id = $1",
        )
        .bind(machine_user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        self.role_assignments(rows).await
    }

    async fn list_role_assignments_for_oauth_client(
        &self,
        client_id: &str,
    ) -> SidResult<Vec<RoleAssignment>> {
        let rows = sqlx::query_as::<_, crate::pg_row::RoleAssignmentRow>(
            "SELECT * FROM role_assignments WHERE oauth_client_id = $1",
        )
        .bind(client_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        self.role_assignments(rows).await
    }

    async fn list_role_assignments_for_provisioning_connector(
        &self,
        connector_id: sid_core::models::ProvisioningConnectorId,
    ) -> SidResult<Vec<RoleAssignment>> {
        let rows = sqlx::query_as::<_, crate::pg_row::RoleAssignmentRow>(
            "SELECT * FROM role_assignments WHERE provisioning_connector_id = $1",
        )
        .bind(connector_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("list connector role assignments: {e}")))?;
        self.role_assignments(rows).await
    }

    async fn list_role_assignments_for_role(
        &self,
        role_id: RoleId,
    ) -> SidResult<Vec<RoleAssignment>> {
        let rows = sqlx::query_as::<_, crate::pg_row::RoleAssignmentRow>(
            "SELECT * FROM role_assignments WHERE role_id = $1",
        )
        .bind(role_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        self.role_assignments(rows).await
    }

    async fn role_assignments_of_profiles(
        &self,
        role_id: RoleId,
        profile_ids: &[ProfileId],
    ) -> SidResult<Vec<RoleAssignment>> {
        if profile_ids.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<uuid::Uuid> = profile_ids.iter().map(|p| p.into_uuid()).collect();
        let rows = sqlx::query_as::<_, crate::pg_row::RoleAssignmentRow>(
            "SELECT * FROM role_assignments WHERE profile_id = ANY($1) AND role_id = $2",
        )
        .bind(&ids)
        .bind(role_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("read profiles' role assignments: {e}")))?;
        self.role_assignments(rows).await
    }

    async fn list_expiring_role_assignments(
        &self,
        within_hours: i64,
    ) -> SidResult<Vec<RoleAssignment>> {
        let deadline = crate::hours_from_now(within_hours)?;
        let rows = sqlx::query_as::<_, crate::pg_row::RoleAssignmentRow>(
            "SELECT * FROM role_assignments WHERE expires_at IS NOT NULL AND expires_at <= $1",
        )
        .bind(deadline.pg())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        self.role_assignments(rows).await
    }

    async fn cleanup_expired_role_assignments(
        &self,
        mut audit: MutationContext,
    ) -> SidResult<Vec<RoleAssignment>> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let now = Timestamp::now();
        // The rows in id order before their sets, as a set replacement locks
        // them.
        let expired = sqlx::query_as::<_, crate::pg_row::RoleAssignmentRow>(
            "DELETE FROM role_assignments WHERE id IN (
                 SELECT id FROM role_assignments
                 WHERE expires_at IS NOT NULL AND expires_at <= $1
                 ORDER BY id FOR UPDATE)
             RETURNING *",
        )
        .bind(now.pg())
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("Cleanup failed: {}", e)))?
        .into_iter()
        .map(|row| row.into_domain())
        .collect::<SidResult<Vec<RoleAssignment>>>()?;
        if expired.is_empty() && audit.work.is_empty() {
            // Nothing expired and nothing owed: nothing to record.
            return Ok(expired);
        }
        audit
            .work
            .extend(expired.iter().map(|a| a.expired_event().relay()));
        Self::audit_in_tx(&mut tx, "role_assignment:cleanup_expired", audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(expired)
    }

    // === CEDAR POLICY OPERATIONS ===

    async fn get_cedar_policy(&self, id: CedarPolicyId) -> SidResult<Option<CedarPolicy>> {
        let row = sqlx::query_as::<_, crate::pg_row::CedarPolicyRow>(
            "SELECT * FROM cedar_policies WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn update_cedar_policy(
        &self,
        policy: &CedarPolicy,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let revision = i64::try_from(policy.revision)
            .map_err(|e| SidError::Validation(format!("policy revision: {e}")))?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let updated = sqlx::query(
            "UPDATE cedar_policies SET description = $3, policy_text = $4, effect = $5,
                enabled = $6, updated_at = $7, revision = revision + 1
             WHERE id = $1 AND revision = $2",
        )
        .bind(policy.id)
        .bind(revision)
        .bind(&policy.description)
        .bind(&policy.policy_text)
        .bind(policy.effect.as_str())
        .bind(policy.enabled)
        .bind(policy.updated_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("update policy: {e}")))?
        .rows_affected()
            == 1;
        if !updated {
            return Ok(false);
        }
        Self::audit_in_tx(&mut tx, &format!("cedar_policy:{}", policy.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn create_cedar_policy(
        &self,
        policy: &CedarPolicy,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query(
            "INSERT INTO cedar_policies (id, project_id, resource_id, name, description, policy_text, effect, enabled, created_at, updated_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        ).bind(policy.id)
        .bind(policy.scope.project())
        .bind(policy.scope.resource())
        .bind(&policy.name)
        .bind(&policy.description)
        .bind(&policy.policy_text)
        .bind(policy.effect.as_str())
        .bind(policy.enabled)
        .bind(policy.created_at.pg())
        .bind(policy.updated_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("policy", e))?;
        Self::audit_in_tx(&mut tx, &format!("cedar_policy:{}", policy.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn delete_cedar_policy(
        &self,
        id: CedarPolicyId,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query("DELETE FROM cedar_policies WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("Delete failed: {}", e)))?;
        Self::audit_in_tx(&mut tx, &format!("cedar_policy:{id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn list_cedar_policies(&self, scope: PolicyScope) -> SidResult<Vec<CedarPolicy>> {
        let rows = sqlx::query_as::<_, crate::pg_row::CedarPolicyRow>(
            "SELECT * FROM cedar_policies
             WHERE project_id IS NOT DISTINCT FROM $1 AND resource_id IS NOT DISTINCT FROM $2",
        )
        .bind(scope.project())
        .bind(scope.resource())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    // === PROFILE METADATA OPERATIONS === (sqlx)

    async fn get_profile_metadata(
        &self,
        profile_id: ProfileId,
        key: &str,
    ) -> SidResult<Option<ProfileMetadata>> {
        let row = sqlx::query_as::<_, crate::pg_row::ProfileMetadataRow>(
            "SELECT * FROM profile_metadata WHERE profile_id = $1 AND key = $2",
        )
        .bind(profile_id)
        .bind(key)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        Ok(row.map(|r| r.into_domain()))
    }

    async fn set_profile_metadata(
        &self,
        metadata: &ProfileMetadata,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        directory::set_metadata(&mut tx, metadata).await?;
        Self::audit_in_tx(
            &mut tx,
            &format!("profile:{}:metadata:{}", metadata.profile_id, metadata.key),
            audit,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn delete_profile_metadata(
        &self,
        profile_id: ProfileId,
        key: &str,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        directory::delete_metadata(&mut tx, profile_id, key).await?;
        Self::audit_in_tx(
            &mut tx,
            &format!("profile:{profile_id}:metadata:{key}"),
            audit,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn list_profile_metadata(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Vec<ProfileMetadata>> {
        let rows = sqlx::query_as::<_, crate::pg_row::ProfileMetadataRow>(
            "SELECT * FROM profile_metadata WHERE profile_id = $1",
        )
        .bind(profile_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.into_domain()).collect())
    }

    // === PROFILE GRANT OPERATIONS ===

    async fn get_profile_grant(&self, id: ProfileGrantId) -> SidResult<Option<ProfileGrant>> {
        let row = sqlx::query_as::<_, crate::pg_row::ProfileGrantRow>(
            "SELECT * FROM profile_grants WHERE id = $1",
        )
        .bind(id.0)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        Ok(row.map(|r| r.into_domain()))
    }

    async fn create_profile_grant(
        &self,
        grant: &ProfileGrant,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query(
            "INSERT INTO profile_grants (id, profile_id, project_id, role_keys, granted_by, expires_at, created_at, updated_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(grant.id.0)
        .bind(grant.profile_id).bind(grant.project_id)
        .bind(grant.role_keys.join(" "))
        .bind(&grant.granted_by)
        .bind(grant.expires_at.pg())
        .bind(grant.created_at.pg())
        .bind(grant.updated_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("profile grant", e))?;
        Self::audit_in_tx(&mut tx, &format!("profile_grant:{}", grant.id.0), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn delete_profile_grant(
        &self,
        id: ProfileGrantId,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query("DELETE FROM profile_grants WHERE id = $1")
            .bind(id.0)
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("Delete failed: {}", e)))?;
        Self::audit_in_tx(&mut tx, &format!("profile_grant:{}", id.0), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn list_profile_grants_for_profile(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Vec<ProfileGrant>> {
        let rows = sqlx::query_as::<_, crate::pg_row::ProfileGrantRow>(
            "SELECT * FROM profile_grants WHERE profile_id = $1",
        )
        .bind(profile_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.into_domain()).collect())
    }

    async fn list_profile_grants_for_project(
        &self,
        project_id: ProjectId,
    ) -> SidResult<Vec<ProfileGrant>> {
        let rows = sqlx::query_as::<_, crate::pg_row::ProfileGrantRow>(
            "SELECT * FROM profile_grants WHERE project_id = $1",
        )
        .bind(project_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.into_domain()).collect())
    }

    // === DEVICE MANAGEMENT OPERATIONS ===

    async fn create_device(&self, device: &CoreDevice, audit: MutationContext) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query(
            "INSERT INTO devices (id, profile_id, display_name, device_type, os_info,
                assurance, trusted, hardware_attested, fingerprint_hash, last_ip_geo,
                first_seen_at, last_seen_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(device.id)
        .bind(device.profile_id)
        .bind(&device.display_name)
        .bind(device.device_type.as_str())
        .bind(&device.os_info)
        .bind(device.assurance.as_str())
        .bind(device.trusted)
        .bind(device.hardware_attested)
        .bind(&device.fingerprint_hash)
        .bind(&device.last_ip_geo)
        .bind(device.first_seen_at.pg())
        .bind(device.last_seen_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("device", e))?;
        Self::audit_in_tx(&mut tx, &format!("device:{}", device.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn rename_device(
        &self,
        id: CoreDeviceId,
        display_name: Option<&str>,
        mut audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let renamed = sqlx::query_as::<_, crate::pg_row::DeviceRow>(
            "UPDATE devices SET display_name = $2 WHERE id = $1 RETURNING *",
        )
        .bind(id)
        .bind(display_name)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("rename device: {e}")))?;
        let Some(renamed) = renamed else {
            return Ok(false);
        };
        audit.record_effect(&renamed.into_domain()?)?;
        Self::audit_in_tx(&mut tx, &format!("device:{id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn set_device_trust(
        &self,
        id: CoreDeviceId,
        trusted: bool,
        max_trusted: usize,
        mut audit: MutationContext,
    ) -> SidResult<sid_core::models::DeviceTrustChange> {
        use sid_core::models::DeviceTrustChange;
        let storage = |e: sqlx::Error| SidError::Storage(format!("set device trust: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        let owner: Option<ProfileId> =
            sqlx::query_scalar("SELECT profile_id FROM devices WHERE id = $1")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(storage)?;
        let Some(profile_id) = owner else {
            return Ok(DeviceTrustChange::NotFound);
        };
        // The profile row lock orders every trust change of one profile (so the
        // count below holds until commit) and is taken before the device row,
        // in the same order as a profile deletion cascading to its devices.
        sqlx::query("SELECT id FROM profiles WHERE id = $1 FOR UPDATE")
            .bind(profile_id)
            .execute(&mut *tx)
            .await
            .map_err(storage)?;
        let current: Option<bool> = sqlx::query_scalar(
            "SELECT trusted FROM devices WHERE id = $1 AND profile_id = $2 FOR UPDATE",
        )
        .bind(id)
        .bind(profile_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage)?;
        let Some(was_trusted) = current else {
            return Ok(DeviceTrustChange::NotFound);
        };
        if was_trusted == trusted {
            audit.record_effect(&Self::device_in_tx(&mut tx, id).await?)?;
            Self::unchanged_in_tx(tx, &audit).await?;
            return Ok(DeviceTrustChange::Unchanged);
        }
        if trusted {
            let count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM devices WHERE profile_id = $1 AND trusted",
            )
            .bind(profile_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(storage)?;
            if usize::try_from(count).map_err(|e| SidError::Storage(e.to_string()))? >= max_trusted
            {
                return Ok(DeviceTrustChange::LimitReached);
            }
            sqlx::query(
                "UPDATE devices SET trusted = TRUE, last_seen_at = NOW(),
                    assurance = CASE WHEN assurance IN ('unknown', 'recognized')
                        THEN 'trusted' ELSE assurance END
                 WHERE id = $1",
            )
        } else {
            sqlx::query(
                "UPDATE devices SET trusted = FALSE, last_seen_at = NOW(),
                    assurance = CASE WHEN assurance = 'trusted'
                        THEN 'recognized' ELSE assurance END
                 WHERE id = $1",
            )
        }
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
        audit.record_effect(&Self::device_in_tx(&mut tx, id).await?)?;
        Self::audit_in_tx(&mut tx, &format!("device:{id}"), audit).await?;
        tx.commit().await.map_err(storage)?;
        Ok(DeviceTrustChange::Changed)
    }

    async fn get_device(&self, id: CoreDeviceId) -> SidResult<Option<CoreDevice>> {
        let row =
            sqlx::query_as::<_, crate::pg_row::DeviceRow>("SELECT * FROM devices WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| SidError::Storage(format!("Failed to get device: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn list_devices_by_profile(&self, profile_id: ProfileId) -> SidResult<Vec<CoreDevice>> {
        let rows = sqlx::query_as::<_, crate::pg_row::DeviceRow>(
            "SELECT * FROM devices WHERE profile_id = $1 ORDER BY last_seen_at DESC",
        )
        .bind(profile_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Failed to list devices: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn delete_device(
        &self,
        id: CoreDeviceId,
        end: &SessionEnd,
        mut audit: MutationContext,
    ) -> SidResult<Vec<Session>> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        // The device is held to the commit: a sign-in binding a session to
        // it waits, then finds it gone and is refused by the foreign key.
        sqlx::query("SELECT 1 FROM devices WHERE id = $1 FOR UPDATE")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("hold the device: {e}")))?;
        // The sessions bound to the device end with it, and the sessions
        // they authenticated with them.
        let sessions: Vec<Session> = sqlx::query_as::<_, crate::pg_row::SessionRow>(
            "DELETE FROM sessions
             WHERE device_id = $1
                OR authenticated_by IN (SELECT id FROM sessions WHERE device_id = $1)
             RETURNING *",
        )
        .bind(id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("end the device's sessions: {e}")))?
        .into_iter()
        .map(|row| row.into_domain())
        .collect::<SidResult<_>>()?;
        session::owe_ends(&mut tx, end, &sessions, &mut audit.work).await?;
        // The device's key is revoked with it: it no longer counts as an
        // enrolled key, and the binding stays as its record.
        sqlx::query(
            "UPDATE device_attestations SET status = 'revoked', revoked_at = NOW(), updated_at = NOW()
             WHERE device_id = $1 AND status <> 'revoked'",
        )
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("revoke the device's key: {e}")))?;
        sqlx::query("DELETE FROM devices WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("Failed to delete device: {}", e)))?;
        Self::audit_in_tx(&mut tx, &format!("device:{id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(sessions)
    }

    async fn get_device_by_fingerprint(
        &self,
        profile_id: ProfileId,
        fingerprint_hash: &str,
    ) -> SidResult<Option<CoreDevice>> {
        let row = sqlx::query_as::<_, crate::pg_row::DeviceRow>(
            "SELECT * FROM devices WHERE profile_id = $1 AND fingerprint_hash = $2",
        )
        .bind(profile_id)
        .bind(fingerprint_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Failed to get device by fingerprint: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    // === DEVICE ATTESTATION OPERATIONS ===

    async fn commit_device_enrollment(
        &self,
        enrollment: &sid_core::models::DeviceEnrollment,
        ctx: MutationContext,
    ) -> SidResult<()> {
        use sid_core::models::EnrollmentTarget;
        let storage = |e: sqlx::Error| SidError::Storage(format!("commit device enrollment: {e}"));
        let att = &enrollment.attestation;
        let device_id = enrollment.target.device();
        let mut ctx = ctx;
        let mut tx = self.pool.begin().await.map_err(storage)?;
        // The owner's row, as a sign-in storing a session holds it first: an
        // enrollment and a session of the same key are ordered, so whichever
        // commits second sees the other and the key's sessions are bound.
        sqlx::query("SELECT 1 FROM profiles WHERE id = $1 FOR NO KEY UPDATE")
            .bind(enrollment.profile_id)
            .execute(&mut *tx)
            .await
            .map_err(storage)?;

        // A retry of a finish that committed is answered by its outcome
        // before anything it changed is judged again.
        if let Some(operation) = ctx.operation.take() {
            operation::record_in_tx(&mut tx, &operation).await?;
        }

        // The acting sign-in (`ctx.fence`) is rechecked with the audit below,
        // in this transaction. The target as the ceremony found it, held for
        // the commit.
        match &enrollment.target {
            EnrollmentTarget::NewDevice(device) => {
                if device.profile_id != enrollment.profile_id {
                    return Err(SidError::Validation("device of another profile".into()));
                }
                sqlx::query(
                    "INSERT INTO devices (id, profile_id, display_name, device_type, os_info,
                        assurance, trusted, hardware_attested, fingerprint_hash, last_ip_geo,
                        first_seen_at, last_seen_at)
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
                )
                .bind(device.id)
                .bind(device.profile_id)
                .bind(&device.display_name)
                .bind(device.device_type.as_str())
                .bind(&device.os_info)
                .bind(device.assurance.as_str())
                .bind(device.trusted)
                .bind(device.hardware_attested)
                .bind(&device.fingerprint_hash)
                .bind(&device.last_ip_geo)
                .bind(device.first_seen_at.pg())
                .bind(device.last_seen_at.pg())
                .execute(&mut *tx)
                .await
                .map_err(|e| insert_error("device", e))?;
            }
            EnrollmentTarget::ExistingDevice { revoked, .. } => {
                Self::owned_device_in_tx(&mut tx, device_id, enrollment.profile_id).await?;
                let binding = Self::binding_in_tx(&mut tx, device_id).await?;
                let unchanged = match (&binding, revoked) {
                    (None, None) => true,
                    (Some((id, status, _)), Some(expected)) => {
                        id == expected && status == "revoked"
                    }
                    _ => false,
                };
                if !unchanged {
                    return Err(SidError::Conflict(
                        "the device's key changed since the ceremony started".into(),
                    ));
                }
            }
            EnrollmentTarget::Rotation {
                current,
                current_key,
                ..
            } => {
                Self::owned_device_in_tx(&mut tx, device_id, enrollment.profile_id).await?;
                let binding = Self::binding_in_tx(&mut tx, device_id).await?;
                let unchanged = binding.as_ref().is_some_and(|(id, status, key)| {
                    id == current && status != "revoked" && key == current_key
                });
                if !unchanged {
                    return Err(SidError::Conflict(
                        "the device's key changed since the ceremony started".into(),
                    ));
                }
            }
        }

        // The new binding over the old one (a revoked binding, or the live
        // one a rotation retires); the device is hardware-attested only by
        // verified hardware evidence.
        sqlx::query(
            "INSERT INTO device_attestations (id, device_id, profile_id, format, key_storage,
                status, public_jwk, attestation_object, attestation_certificate,
                aaguid, created_at, updated_at, revoked_at, key_thumbprint)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
            ON CONFLICT (device_id) DO UPDATE SET
                id = EXCLUDED.id,
                profile_id = EXCLUDED.profile_id,
                format = EXCLUDED.format,
                key_storage = EXCLUDED.key_storage,
                status = EXCLUDED.status,
                public_jwk = EXCLUDED.public_jwk,
                key_thumbprint = EXCLUDED.key_thumbprint,
                attestation_object = EXCLUDED.attestation_object,
                attestation_certificate = EXCLUDED.attestation_certificate,
                aaguid = EXCLUDED.aaguid,
                created_at = EXCLUDED.created_at,
                updated_at = EXCLUDED.updated_at,
                revoked_at = EXCLUDED.revoked_at",
        )
        .bind(att.id)
        .bind(device_id)
        .bind(enrollment.profile_id)
        .bind(att.format.as_str())
        .bind(att.key_storage.as_str())
        .bind(att.status.as_str())
        .bind(&att.public_jwk)
        .bind(&att.attestation_object)
        .bind(&att.attestation_certificate)
        .bind(&att.aaguid)
        .bind(att.created_at.pg())
        .bind(att.updated_at.pg())
        .bind(att.revoked_at.pg())
        .bind(&enrollment.key_thumbprint)
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("device attestation", e))?;
        sqlx::query("UPDATE devices SET hardware_attested = $2 WHERE id = $1")
            .bind(device_id)
            .bind(
                att.status == sid_core::models::AttestationStatus::Verified
                    && att.is_hardware_backed(),
            )
            .execute(&mut *tx)
            .await
            .map_err(storage)?;
        // The owner's sessions whose live application key is the proven key,
        // and that no device holds, are this device's from now on: unless
        // another live binding of the owner holds the same key, when the key
        // does not tell which device signed in and none is bound.
        sqlx::query(
            "UPDATE sessions SET device_id = $1
             WHERE profile_id = $2 AND device_id IS NULL
               AND id IN (SELECT session_id FROM native_generations
                          WHERE key_jkt = $3 AND successor_id IS NULL AND expires_at > NOW())
               AND (SELECT COUNT(*) FROM device_attestations
                    WHERE profile_id = $2 AND key_thumbprint = $3 AND status <> 'revoked') = 1",
        )
        .bind(device_id)
        .bind(enrollment.profile_id)
        .bind(&enrollment.key_thumbprint)
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
        Self::audit_in_tx(&mut tx, &format!("device_attestation:{device_id}"), ctx).await?;
        tx.commit().await.map_err(storage)
    }

    async fn import_device_attestation(
        &self,
        att: &sid_core::models::DeviceAttestation,
        key_thumbprint: &str,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("import device binding: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        // The device row first, then its binding: the order every binding
        // change takes them in.
        Self::owned_device_in_tx(&mut tx, att.device_id, att.profile_id).await?;
        let stored = sqlx::query_as::<_, crate::pg_row::DeviceAttestationRow>(
            "SELECT * FROM device_attestations WHERE device_id = $1 FOR UPDATE",
        )
        .bind(att.device_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage)?;
        if let Some(stored) = stored {
            return if stored.into_domain()? == *att {
                Ok(false)
            } else {
                Err(SidError::Conflict(format!(
                    "device {} has another key binding",
                    att.device_id
                )))
            };
        }
        sqlx::query(
            "INSERT INTO device_attestations (id, device_id, profile_id, format, key_storage,
                status, public_jwk, attestation_object, attestation_certificate,
                aaguid, created_at, updated_at, revoked_at, key_thumbprint)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
        )
        .bind(att.id)
        .bind(att.device_id)
        .bind(att.profile_id)
        .bind(att.format.as_str())
        .bind(att.key_storage.as_str())
        .bind(att.status.as_str())
        .bind(&att.public_jwk)
        .bind(&att.attestation_object)
        .bind(&att.attestation_certificate)
        .bind(&att.aaguid)
        .bind(att.created_at.pg())
        .bind(att.updated_at.pg())
        .bind(att.revoked_at.pg())
        .bind(key_thumbprint)
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("device attestation", e))?;
        Self::audit_in_tx(
            &mut tx,
            &format!("device_attestation:{}", att.device_id),
            ctx,
        )
        .await?;
        tx.commit().await.map_err(storage)?;
        Ok(true)
    }

    async fn revoke_device_attestation(
        &self,
        device_id: CoreDeviceId,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("revoke device attestation: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        // The device row first, then its binding: the order an enrollment
        // commit takes them in, so the two never wait on each other.
        sqlx::query("SELECT 1 FROM devices WHERE id = $1 FOR UPDATE")
            .bind(device_id)
            .execute(&mut *tx)
            .await
            .map_err(storage)?;
        let revoked = sqlx::query(
            "UPDATE device_attestations SET status = 'revoked', revoked_at = NOW(),
                updated_at = NOW()
             WHERE device_id = $1 AND status <> 'revoked'",
        )
        .bind(device_id)
        .execute(&mut *tx)
        .await
        .map_err(storage)?
        .rows_affected()
            == 1;
        if !revoked {
            return Ok(false);
        }
        // A revoked key no longer attests anything about the device.
        sqlx::query("UPDATE devices SET hardware_attested = FALSE WHERE id = $1")
            .bind(device_id)
            .execute(&mut *tx)
            .await
            .map_err(storage)?;
        Self::audit_in_tx(&mut tx, &format!("device_attestation:{device_id}"), audit).await?;
        tx.commit().await.map_err(storage)?;
        Ok(true)
    }

    async fn get_device_attestation(
        &self,
        id: sid_core::models::DeviceAttestationId,
    ) -> SidResult<Option<sid_core::models::DeviceAttestation>> {
        let row = sqlx::query_as::<_, crate::pg_row::DeviceAttestationRow>(
            "SELECT * FROM device_attestations WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Failed to get device attestation: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn get_device_attestation_by_device_id(
        &self,
        device_id: CoreDeviceId,
    ) -> SidResult<Option<sid_core::models::DeviceAttestation>> {
        let row = sqlx::query_as::<_, crate::pg_row::DeviceAttestationRow>(
            "SELECT * FROM device_attestations WHERE device_id = $1",
        )
        .bind(device_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Failed to get attestation by device: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn list_device_attestations_by_profile(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Vec<sid_core::models::DeviceAttestation>> {
        let rows = sqlx::query_as::<_, crate::pg_row::DeviceAttestationRow>(
            "SELECT * FROM device_attestations WHERE profile_id = $1 ORDER BY created_at DESC",
        )
        .bind(profile_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Failed to list attestations: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn delete_device_attestation(
        &self,
        device_id: CoreDeviceId,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query("DELETE FROM device_attestations WHERE device_id = $1")
            .bind(device_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("Failed to delete attestation: {}", e)))?;
        Self::audit_in_tx(&mut tx, &format!("device_attestation:{device_id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    // === DEVICE AUTHORIZATION OPERATIONS (RFC 8628) ===

    async fn create_device_auth_code(
        &self,
        code: &CoreDeviceAuth,
        audit: MutationContext,
    ) -> SidResult<()> {
        self.create_device_auth_code_impl(code, audit).await
    }

    async fn get_device_auth_by_device_code_hash(
        &self,
        device_code_hash: &[u8],
    ) -> SidResult<Option<CoreDeviceAuth>> {
        let row = sqlx::query_as::<_, crate::pg_row::DeviceAuthRow>(
            "SELECT * FROM device_authorization_codes WHERE device_code_hash = $1",
        )
        .bind(device_code_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn get_device_auth_by_user_code(
        &self,
        user_code: &str,
    ) -> SidResult<Option<CoreDeviceAuth>> {
        let row = sqlx::query_as::<_, crate::pg_row::DeviceAuthRow>(
            "SELECT * FROM device_authorization_codes WHERE user_code = $1",
        )
        .bind(user_code)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn export_device_auth_codes(&self) -> SidResult<Vec<CoreDeviceAuth>> {
        sqlx::query_as::<_, crate::pg_row::DeviceAuthRow>(
            "SELECT * FROM device_authorization_codes ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {e}")))?
        .into_iter()
        .map(|r| r.into_domain())
        .collect()
    }

    async fn decide_device_auth(
        &self,
        id: DeviceAuthCodeId,
        decision: sid_core::models::DeviceAuthDecision,
        audit: MutationContext,
    ) -> SidResult<bool> {
        self.decide_device_auth_impl(id, decision, audit).await
    }

    async fn record_device_poll(
        &self,
        id: DeviceAuthCodeId,
        audit: MutationContext,
    ) -> SidResult<sid_core::models::DevicePoll> {
        self.record_device_poll_impl(id, audit).await
    }

    async fn redeem_device_code(
        &self,
        device_code_hash: &[u8],
        session: &Session,
        refresh_token: &RefreshToken,
        audit: MutationContext,
    ) -> SidResult<sid_core::models::DeviceCodeRedemption> {
        self.redeem_device_code_impl(device_code_hash, session, refresh_token, audit)
            .await
    }

    async fn cleanup_expired_device_auth_codes(&self, audit: MutationContext) -> SidResult<u64> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let result = sqlx::query(
            "DELETE FROM device_authorization_codes WHERE expires_at < NOW() AND status = 'pending'",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("Cleanup failed: {}", e)))?;
        Self::audit_in_tx(&mut tx, "device_auth:cleanup_expired", audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(result.rows_affected())
    }

    // === UPSTREAM PROVIDER OPERATIONS ===

    async fn get_upstream_provider(
        &self,
        id: UpstreamProviderId,
    ) -> SidResult<Option<UpstreamProvider>> {
        let row = sqlx::query_as::<_, crate::pg_row::UpstreamProviderRow>(
            "SELECT * FROM upstream_providers WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn create_upstream_provider(
        &self,
        provider: &UpstreamProvider,
        audit: MutationContext,
    ) -> SidResult<()> {
        let written = self
            .write_upstream_provider(
                provider,
                audit,
                "INSERT INTO upstream_providers (id, name, protocol, trust_category,
                    enabled, client_id, client_secret, discovery_url,
                    authorization_endpoint, token_endpoint, userinfo_endpoint,
                    scopes, show_on_login, display_order, logo_url, created_at, updated_at,
                    revision)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16,
                    $17, $18)",
            )
            .await?;
        debug_assert_eq!(written, 1, "an insert writes one row or fails");
        Ok(())
    }

    async fn update_upstream_provider(
        &self,
        provider: &UpstreamProvider,
        audit: MutationContext,
    ) -> SidResult<bool> {
        // `$16` (creation time) is bound but never written: the origin stays.
        Ok(self
            .write_upstream_provider(
                provider,
                audit,
                "UPDATE upstream_providers SET name = $2, protocol = $3, trust_category = $4,
                    enabled = $5, client_id = $6, client_secret = $7, discovery_url = $8,
                    authorization_endpoint = $9, token_endpoint = $10, userinfo_endpoint = $11,
                    scopes = $12, show_on_login = $13, display_order = $14, logo_url = $15,
                    updated_at = $17, revision = revision + 1
                 WHERE id = $1 AND revision = $18 AND created_at = $16",
            )
            .await?
            == 1)
    }

    async fn delete_upstream_provider(
        &self,
        id: UpstreamProviderId,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query("DELETE FROM upstream_providers WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("Delete failed: {}", e)))?;
        Self::audit_in_tx(&mut tx, &format!("upstream_provider:{id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn list_enabled_upstream_providers(&self) -> SidResult<Vec<UpstreamProvider>> {
        let rows = sqlx::query_as::<_, crate::pg_row::UpstreamProviderRow>(
            "SELECT * FROM upstream_providers WHERE enabled = true ORDER BY display_order ASC, id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn list_upstream_providers(&self) -> SidResult<Vec<UpstreamProvider>> {
        let rows = sqlx::query_as::<_, crate::pg_row::UpstreamProviderRow>(
            "SELECT * FROM upstream_providers ORDER BY display_order ASC, id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    // === UPSTREAM IDENTITY OPERATIONS ===

    async fn get_upstream_identity_by_provider_subject(
        &self,
        provider_id: UpstreamProviderId,
        upstream_subject: &str,
    ) -> SidResult<Option<UpstreamIdentity>> {
        let row = sqlx::query_as::<_, crate::pg_row::UpstreamIdentityRow>(
            "SELECT * FROM upstream_identities WHERE provider_id = $1 AND upstream_subject = $2",
        )
        .bind(provider_id)
        .bind(upstream_subject)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn create_upstream_identity(
        &self,
        identity: &UpstreamIdentity,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query(
            "INSERT INTO upstream_identities (id, provider_id, profile_id, upstream_subject,
                upstream_issuer, upstream_email, upstream_name, upstream_picture,
                last_login_at, login_count, linked_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(identity.id.0)
        .bind(identity.provider_id)
        .bind(identity.profile_id)
        .bind(&identity.upstream_subject)
        .bind(&identity.upstream_issuer)
        .bind(&identity.upstream_email)
        .bind(&identity.upstream_name)
        .bind(&identity.upstream_picture)
        .bind(identity.last_login_at.pg())
        .bind(
            i64::try_from(identity.login_count)
                .map_err(|e| SidError::Validation(format!("login count: {e}")))?,
        )
        .bind(identity.linked_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("upstream identity", e))?;
        Self::audit_in_tx(
            &mut tx,
            &format!("upstream_identity:{}", identity.id.0),
            audit,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn record_upstream_login(
        &self,
        id: UpstreamIdentityId,
        login: &UpstreamLogin,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let recorded = sqlx::query(
            "UPDATE upstream_identities SET upstream_email = $2, upstream_name = $3,
                upstream_picture = $4, last_login_at = $5, login_count = login_count + 1
             WHERE id = $1",
        )
        .bind(id.0)
        .bind(&login.email)
        .bind(&login.name)
        .bind(&login.picture)
        .bind(login.at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("record upstream login: {e}")))?
        .rows_affected()
            == 1;
        if !recorded {
            return Ok(false);
        }
        Self::audit_in_tx(&mut tx, &format!("upstream_identity:{}", id.0), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn list_upstream_identities_by_profile(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Vec<UpstreamIdentity>> {
        let rows = sqlx::query_as::<_, crate::pg_row::UpstreamIdentityRow>(
            "SELECT * FROM upstream_identities WHERE profile_id = $1",
        )
        .bind(profile_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn delete_upstream_identity(
        &self,
        id: UpstreamIdentityId,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query("DELETE FROM upstream_identities WHERE id = $1")
            .bind(id.0)
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("Delete failed: {}", e)))?;
        Self::audit_in_tx(&mut tx, &format!("upstream_identity:{}", id.0), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    // === PERSONAL ACCESS TOKEN OPERATIONS ===

    async fn get_pat(&self, id: PatId) -> SidResult<Option<PersonalAccessToken>> {
        let row = sqlx::query_as::<_, crate::pg_row::PatRow>(
            "SELECT * FROM personal_access_tokens WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn get_pat_by_token_hash(
        &self,
        token_hash: &str,
    ) -> SidResult<Option<PersonalAccessToken>> {
        let row = sqlx::query_as::<_, crate::pg_row::PatRow>(
            "SELECT * FROM personal_access_tokens WHERE token_hash = $1",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn create_pat(
        &self,
        pat: &PersonalAccessToken,
        active_limit: Option<u64>,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        if let Some(limit) = active_limit {
            // Concurrent creates of one profile count one after another.
            sqlx::query("SELECT 1 FROM profiles WHERE id = $1 FOR NO KEY UPDATE")
                .bind(pat.profile_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| SidError::Storage(format!("lock profile: {e}")))?;
            let (active,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM personal_access_tokens WHERE profile_id = $1 AND status = 'active'",
            )
            .bind(pat.profile_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("count PATs: {e}")))?;
            // COUNT(*) is never negative.
            if active as u64 >= limit {
                return Err(SidError::ResourceExhausted(format!(
                    "profile already holds {limit} active PATs"
                )));
            }
        }
        sqlx::query(
            "INSERT INTO personal_access_tokens (id, profile_id, name, description, token_hash, token_prefix,
                scopes, ip_allowlist, status, expires_at, last_used_at, last_used_ip,
                use_count, revoked_at, revoked_by, created_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
        ).bind(pat.id).bind(pat.profile_id)
        .bind(&pat.name)
        .bind(&pat.description)
        .bind(&pat.token_hash)
        .bind(&pat.token_prefix)
        .bind(pat.scopes.join(" "))
        .bind(pat.ip_allowlist.join(" "))
        .bind(pat.status.as_str())
        .bind(pat.expires_at.pg())
        .bind(pat.last_used_at.pg())
        .bind(&pat.last_used_ip)
        .bind(pat.use_count as i64)
        .bind(pat.revoked_at.pg())
        .bind(&pat.revoked_by)
        .bind(pat.created_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("PAT", e))?;
        Self::audit_in_tx(&mut tx, &format!("pat:{}", pat.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn record_pat_use(
        &self,
        id: PatId,
        ip: Option<&str>,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let used = sqlx::query(
            "UPDATE personal_access_tokens
             SET last_used_at = NOW(), last_used_ip = $2, use_count = use_count + 1
             WHERE id = $1 AND status = 'active' AND (expires_at IS NULL OR expires_at > NOW())",
        )
        .bind(id)
        .bind(ip)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("record PAT use: {e}")))?
        .rows_affected()
            == 1;
        if !used {
            return Ok(false);
        }
        Self::audit_in_tx(&mut tx, &format!("pat:{id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn revoke_pat(
        &self,
        id: PatId,
        revoked_by: &str,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let revoked = sqlx::query(
            "UPDATE personal_access_tokens SET status = 'revoked', revoked_at = NOW(), revoked_by = $1
             WHERE id = $2 AND status <> 'revoked'",
        )
        .bind(revoked_by)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("Update failed: {}", e)))?
        .rows_affected()
            == 1;
        if !revoked {
            return Ok(false);
        }
        Self::audit_in_tx(&mut tx, &format!("pat:{id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn list_pats_by_profile(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Vec<PersonalAccessToken>> {
        let rows = sqlx::query_as::<_, crate::pg_row::PatRow>(
            "SELECT * FROM personal_access_tokens WHERE profile_id = $1 ORDER BY created_at DESC",
        )
        .bind(profile_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn list_all_pats(&self) -> SidResult<Vec<PersonalAccessToken>> {
        let rows = sqlx::query_as::<_, crate::pg_row::PatRow>(
            "SELECT * FROM personal_access_tokens ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn count_active_pats_by_profile(&self, profile_id: ProfileId) -> SidResult<u64> {
        let row: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM personal_access_tokens WHERE profile_id = $1 AND status = 'active'",
        ).bind(profile_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        Ok(row.0 as u64)
    }

    async fn revoke_active_pats_by_profile(
        &self,
        profile_id: ProfileId,
        revoked_by: &str,
        audit: MutationContext,
    ) -> SidResult<u64> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let revoked = directory::revoke_pats(&mut tx, profile_id, revoked_by).await?;
        Self::audit_in_tx(&mut tx, &format!("profile:{profile_id}:pats"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(revoked)
    }

    async fn revoke_unused_pats(&self, days: u32, audit: MutationContext) -> SidResult<u64> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let cutoff = Timestamp::now() - jiff::SignedDuration::from_hours(i64::from(days) * 24);
        // Single UPDATE instead of SELECT + loop: atomically revoke all unused PATs
        let result = sqlx::query(
            "UPDATE personal_access_tokens SET status = 'revoked', revoked_at = NOW(), revoked_by = 'system:auto_revoke_unused'
            WHERE status = 'active'
              AND ((last_used_at IS NULL AND created_at < $1) OR (last_used_at < $1))",
        )
        .bind(cutoff.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("Bulk revoke unused failed: {}", e)))?;
        Self::audit_in_tx(&mut tx, "pat:revoke_unused", audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(result.rows_affected())
    }

    // === MACHINE USER OPERATIONS ===

    async fn get_machine_user(&self, id: MachineUserId) -> SidResult<Option<MachineUser>> {
        let row = sqlx::query_as::<_, crate::pg_row::MachineUserRow>(
            "SELECT * FROM machine_users WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn get_machine_user_by_client_id(
        &self,
        client_id: &str,
    ) -> SidResult<Option<MachineUser>> {
        let row = sqlx::query_as::<_, crate::pg_row::MachineUserRow>(
            "SELECT * FROM machine_users WHERE client_id = $1",
        )
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn update_machine_user(
        &self,
        mu: &MachineUser,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let updated = sqlx::query(
            "UPDATE machine_users SET display_name = $2, description = $3, scopes = $4,
                ip_allowlist = $5, rate_limit_rpm = $6, max_token_lifetime = $7,
                expires_at = $8, updated_at = NOW()
             WHERE id = $1 AND status <> 'deleted'",
        )
        .bind(mu.id)
        .bind(&mu.display_name)
        .bind(&mu.description)
        .bind(mu.scopes.join(" "))
        .bind(mu.restrictions.ip_allowlist.join(" "))
        .bind(mu.restrictions.rate_limit_rpm as i32)
        .bind(mu.max_token_lifetime.map(|v| v as i32))
        .bind(mu.expires_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("update machine user: {e}")))?
        .rows_affected()
            == 1;
        if !updated {
            return Ok(false);
        }
        Self::audit_in_tx(&mut tx, &format!("machine_user:{}", mu.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn transition_machine_user(
        &self,
        id: MachineUserId,
        from: MachineUserStatus,
        to: MachineUserStatus,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let moved = sqlx::query(
            "UPDATE machine_users SET status = $3, updated_at = NOW()
             WHERE id = $1 AND status = $2",
        )
        .bind(id)
        .bind(from.as_str())
        .bind(to.as_str())
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("machine user status: {e}")))?
        .rows_affected()
            == 1;
        if !moved {
            return Ok(false);
        }
        Self::audit_in_tx(&mut tx, &format!("machine_user:{id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn create_machine_user(&self, mu: &MachineUser, audit: MutationContext) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query(
            "INSERT INTO machine_users (id, project_id, machine_type, owner_type, owner_id,
                client_id, display_name, description, status, scopes,
                ip_allowlist, rate_limit_rpm, max_token_lifetime, last_used_at,
                expires_at, created_at, updated_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)",
        )
        .bind(mu.id)
        .bind(mu.project_id)
        .bind(mu.machine_type.as_str())
        .bind(mu.owner.kind().as_str())
        .bind(mu.owner.id())
        .bind(&mu.client_id)
        .bind(&mu.display_name)
        .bind(&mu.description)
        .bind(mu.status.as_str())
        .bind(mu.scopes.join(" "))
        .bind(mu.restrictions.ip_allowlist.join(" "))
        .bind(mu.restrictions.rate_limit_rpm as i32)
        .bind(mu.max_token_lifetime.map(|v| v as i32))
        .bind(None::<PgTime>)
        .bind(mu.expires_at.pg())
        .bind(mu.created_at.pg())
        .bind(mu.updated_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("machine user", e))?;
        Self::audit_in_tx(&mut tx, &format!("machine_user:{}", mu.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn delete_machine_user(
        &self,
        id: MachineUserId,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query(
            "UPDATE machine_users SET status = 'deleted', updated_at = NOW() WHERE id = $1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("Update failed: {}", e)))?;
        // A deleted machine user keeps its row but no access to any resource.
        sqlx::query(
            "DELETE FROM resource_access WHERE machine_client_id =
                 (SELECT client_id FROM machine_users WHERE id = $1)",
        )
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("remove resource access: {e}")))?;
        Self::audit_in_tx(&mut tx, &format!("machine_user:{id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn list_machine_users_by_project(
        &self,
        project_id: ProjectId,
    ) -> SidResult<Vec<MachineUser>> {
        let rows = sqlx::query_as::<_, crate::pg_row::MachineUserRow>(
            "SELECT * FROM machine_users WHERE project_id = $1 ORDER BY created_at DESC",
        )
        .bind(project_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    // === MACHINE USER CREDENTIAL OPERATIONS ===

    async fn get_machine_credential_by_kid(
        &self,
        kid: &str,
    ) -> SidResult<Option<MachineUserCredential>> {
        let row = sqlx::query_as::<_, crate::pg_row::MachineCredentialRow>(
            "SELECT * FROM machine_user_credentials WHERE kid = $1",
        )
        .bind(kid)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn add_machine_credential(
        &self,
        cred: &MachineUserCredential,
        active_limit: Option<u64>,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        if let Some(limit) = active_limit {
            // Concurrent adds for one machine user count one after another.
            sqlx::query("SELECT 1 FROM machine_users WHERE id = $1 FOR NO KEY UPDATE")
                .bind(cred.machine_user_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| SidError::Storage(format!("lock machine user: {e}")))?;
            let (usable,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM machine_user_credentials
                 WHERE machine_user_id = $1 AND status IN ('active', 'grace_period')
                   AND (expires_at IS NULL OR expires_at > $2)",
            )
            .bind(cred.machine_user_id)
            .bind(Timestamp::now().pg())
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("count machine credentials: {e}")))?;
            // COUNT(*) is never negative.
            if usable as u64 >= limit {
                return Err(SidError::ResourceExhausted(format!(
                    "machine user already holds {limit} usable credentials"
                )));
            }
        }
        machine_credential::insert(&mut tx, cred).await?;
        Self::audit_in_tx(&mut tx, &format!("machine_credential:{}", cred.kid), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn rotate_machine_credential(
        &self,
        machine_user_id: MachineUserId,
        old_kid: &str,
        new: &MachineUserCredential,
        grace_until: Timestamp,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let moved = sqlx::query(
            "UPDATE machine_user_credentials
             SET status = 'grace_period', expires_at = LEAST(COALESCE(expires_at, $3), $3)
             WHERE kid = $1 AND machine_user_id = $2 AND status IN ('active', 'expired')",
        )
        .bind(old_kid)
        .bind(machine_user_id)
        .bind(grace_until.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("rotate machine credential: {e}")))?
        .rows_affected()
            == 1;
        if !moved {
            return Ok(false);
        }
        machine_credential::insert(&mut tx, new).await?;
        Self::audit_in_tx(&mut tx, &format!("machine_credential:{old_kid}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn revoke_machine_credential(
        &self,
        machine_user_id: MachineUserId,
        kid: &str,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let revoked = sqlx::query(
            "UPDATE machine_user_credentials SET status = 'revoked'
             WHERE kid = $1 AND machine_user_id = $2 AND status <> 'revoked'",
        )
        .bind(kid)
        .bind(machine_user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("revoke machine credential: {e}")))?
        .rows_affected()
            == 1;
        if !revoked {
            return Ok(false);
        }
        Self::audit_in_tx(&mut tx, &format!("machine_credential:{kid}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn expire_machine_credential(
        &self,
        kid: &str,
        now: Timestamp,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let expired = sqlx::query(
            "UPDATE machine_user_credentials SET status = 'expired'
             WHERE kid = $1 AND status = 'active' AND expires_at <= $2",
        )
        .bind(kid)
        .bind(now.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("expire machine credential: {e}")))?
        .rows_affected()
            == 1;
        if !expired {
            return Ok(false);
        }
        Self::audit_in_tx(&mut tx, &format!("machine_credential:{kid}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn get_provisioning_connector(
        &self,
        id: sid_core::models::ProvisioningConnectorId,
    ) -> SidResult<Option<sid_core::models::ProvisioningConnector>> {
        self.connector_get(id).await
    }

    async fn get_provisioning_connector_by_client_id(
        &self,
        client_id: &str,
    ) -> SidResult<Option<sid_core::models::ProvisioningConnector>> {
        self.connector_by_client_id(client_id).await
    }

    async fn list_provisioning_connectors(
        &self,
        org_id: sid_core::models::OrgId,
    ) -> SidResult<Vec<sid_core::models::ProvisioningConnector>> {
        self.connector_list(org_id).await
    }

    async fn export_provisioning_connectors(
        &self,
    ) -> SidResult<Vec<sid_core::models::ProvisioningConnector>> {
        self.connector_export().await
    }

    async fn create_provisioning_connector(
        &self,
        connector: &sid_core::models::ProvisioningConnector,
        ctx: MutationContext,
    ) -> SidResult<()> {
        self.connector_create(connector, ctx).await
    }

    async fn rename_provisioning_connector(
        &self,
        id: sid_core::models::ProvisioningConnectorId,
        revision: i64,
        display_name: &str,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.connector_rename(id, revision, display_name, ctx).await
    }

    async fn transition_provisioning_connector(
        &self,
        id: sid_core::models::ProvisioningConnectorId,
        from: sid_core::models::ConnectorState,
        to: sid_core::models::ConnectorState,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.connector_transition(id, from, to, ctx).await
    }

    async fn add_provisioning_credential(
        &self,
        credential: &sid_core::models::ProvisioningCredential,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.connector_add_credential(credential, ctx).await
    }

    async fn rotate_provisioning_credential(
        &self,
        connector_id: sid_core::models::ProvisioningConnectorId,
        old: sid_core::models::ProvisioningCredentialId,
        new: &sid_core::models::ProvisioningCredential,
        grace_until: Timestamp,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.connector_rotate_credential(connector_id, old, new, grace_until, ctx)
            .await
    }

    async fn revoke_provisioning_credential(
        &self,
        connector_id: sid_core::models::ProvisioningConnectorId,
        id: sid_core::models::ProvisioningCredentialId,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.connector_revoke_credential(connector_id, id, ctx)
            .await
    }

    async fn list_provisioning_credentials(
        &self,
        connector_id: sid_core::models::ProvisioningConnectorId,
    ) -> SidResult<Vec<sid_core::models::ProvisioningCredential>> {
        self.connector_list_credentials(connector_id).await
    }

    async fn import_provisioning_credential(
        &self,
        credential: &sid_core::models::ProvisioningCredential,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.connector_import_credential(credential, ctx).await
    }

    async fn find_provisioning_credential(
        &self,
        verifier: &str,
    ) -> SidResult<
        Option<(
            sid_core::models::ProvisioningCredential,
            sid_core::models::ProvisioningConnector,
        )>,
    > {
        self.connector_find_credential(verifier).await
    }

    async fn list_machine_credentials_by_user(
        &self,
        id: MachineUserId,
    ) -> SidResult<Vec<MachineUserCredential>> {
        let rows = sqlx::query_as::<_, crate::pg_row::MachineCredentialRow>(
            "SELECT * FROM machine_user_credentials WHERE machine_user_id = $1 ORDER BY created_at DESC",
        ).bind(id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn revoke_consents_by_profile(
        &self,
        profile_id: ProfileId,
        audit: MutationContext,
    ) -> SidResult<u64> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let revoked = revoke_consents_in(&mut tx, profile_id).await?;
        Self::audit_in_tx(&mut tx, &format!("profile:{profile_id}:consents"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(revoked)
    }

    async fn create_consent(
        &self,
        consent: &sid_core::models::consent::ConsentRecord,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| sid_core::Error::Storage(e.to_string()))?;
        sqlx::query(
            "INSERT INTO consents (id, profile_id, client_id, status, consented_at, revoked_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        ).bind(consent.id.0)
        .bind(consent.profile_id)
        .bind(&consent.client_id)
        .bind(consent.status.as_str())
        .bind(consent.consented_at.pg())
        .bind(consent.revoked_at.pg())
        .bind(consent.updated_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("consent", e))?;
        for grant in &consent.grants {
            sqlx::query(
                "INSERT INTO claim_grants (id, consent_id, claim_name, claim_type, mode, granted_at, \
                 revoked_at, disclosed_value, disclosed_verified, requires_verification) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            )
            .bind(grant.id.0).bind(consent.id.0)
            .bind(&grant.claim_name)
            .bind(grant.claim_type.as_str())
            .bind(grant.mode.as_str())
            .bind(grant.granted_at.pg())
            .bind(grant.revoked_at.pg())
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
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(consent.id.0)
            .bind(grant.resource_id)
            .bind(grant.scopes.join(" "))
            .bind(grant.granted_at.pg())
            .execute(&mut *tx)
            .await
            .map_err(|e| insert_error("scope grant", e))?;
        }
        Self::audit_in_tx(&mut tx, &format!("consent:{}", consent.id.0), audit).await?;
        tx.commit()
            .await
            .map_err(|e| sid_core::Error::Storage(e.to_string()))?;
        Ok(())
    }

    async fn change_claim_grant(
        &self,
        id: sid_core::models::consent::ConsentId,
        claim_name: &str,
        decision: sid_core::models::consent::ClaimDecision,
        audit: MutationContext,
    ) -> SidResult<sid_core::models::consent::ClaimGrantChange> {
        use sid_core::models::consent::{ClaimDecision, ClaimGrantChange};
        let storage = |e: sqlx::Error| SidError::Storage(format!("change claim grant: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        // The consent row lock orders this decision with every other decision
        // and with the consent's revocation or deletion.
        let active =
            sqlx::query_scalar::<_, String>("SELECT status FROM consents WHERE id = $1 FOR UPDATE")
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
                 VALUES ($1, $2, $3, $4, NOW()) \
                 ON CONFLICT (consent_id, claim_name) DO UPDATE SET \
                   claim_type = EXCLUDED.claim_type, granted_at = NOW(), revoked_at = NULL, \
                   mode = 'static', disclosed_value = NULL, disclosed_verified = NULL \
                 WHERE claim_grants.revoked_at IS NOT NULL",
            )
            .bind(Uuid::now_v7())
            .bind(id.0)
            .bind(claim_name)
            .bind(claim_type.as_str()),
            ClaimDecision::Revoke => sqlx::query(
                "UPDATE claim_grants SET revoked_at = NOW() \
                 WHERE consent_id = $1 AND claim_name = $2 AND revoked_at IS NULL",
            )
            .bind(id.0)
            .bind(claim_name),
        }
        .execute(&mut *tx)
        .await
        .map_err(storage)?
        .rows_affected()
            == 1;
        if !changed {
            Self::unchanged_in_tx(tx, &audit).await?;
            return Ok(ClaimGrantChange::Unchanged);
        }
        sqlx::query("UPDATE consents SET updated_at = NOW() WHERE id = $1")
            .bind(id.0)
            .execute(&mut *tx)
            .await
            .map_err(storage)?;
        Self::audit_in_tx(&mut tx, &format!("consent:{}", id.0), audit).await?;
        tx.commit().await.map_err(storage)?;
        Ok(ClaimGrantChange::Changed)
    }

    async fn deliver_subscribed(
        &self,
        held: &sid_core::models::consent::ConsentRecord,
        updates: &[sid_core::models::consent::DisclosureUpdate],
        audit: MutationContext,
    ) -> SidResult<Option<sid_core::models::consent::ConsentRecord>> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("deliver subscribed: {e}"));
        let id = held.id;
        let mut tx = self.pool.begin().await.map_err(storage)?;
        // The consent row lock orders the delivery with every decision and
        // with the consent's revocation or deletion, which all take it; the
        // consent read whole under it is the committed state, and the
        // delivery applies only over exactly the state `held` was.
        sqlx::query("SELECT 1 FROM consents WHERE id = $1 FOR UPDATE")
            .bind(id.0)
            .execute(&mut *tx)
            .await
            .map_err(storage)?;
        let unchanged = Self::consent_in(&mut tx, id.0)
            .await?
            .is_some_and(|stored| stored.status.is_active() && stored.same_state(held));
        if !unchanged {
            tx.rollback().await.map_err(storage)?;
            return Ok(None);
        }
        let delivered = held.with_delivery(updates);
        for update in updates {
            let written = sqlx::query(
                "UPDATE claim_grants SET disclosed_value = $3, disclosed_verified = $4 \
                 WHERE consent_id = $1 AND claim_name = $2 AND revoked_at IS NULL",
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
        sqlx::query("UPDATE consents SET updated_at = $2 WHERE id = $1")
            .bind(id.0)
            .bind(delivered.updated_at.pg())
            .execute(&mut *tx)
            .await
            .map_err(storage)?;
        Self::audit_in_tx(&mut tx, &format!("consent:{}", id.0), audit).await?;
        tx.commit().await.map_err(storage)?;
        Ok(Some(delivered))
    }

    async fn get_consent(
        &self,
        id: sid_core::models::consent::ConsentId,
    ) -> SidResult<Option<sid_core::models::consent::ConsentRecord>> {
        let row = sqlx::query_as::<_, ConsentRow>(
            "SELECT id, profile_id, client_id, status, consented_at, revoked_at, updated_at \
             FROM consents WHERE id = $1",
        )
        .bind(id.0)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| sid_core::Error::Storage(e.to_string()))?;

        match row {
            Some(r) => self.consent_of(r).await,
            None => Ok(None),
        }
    }

    async fn get_consent_by_client(
        &self,
        profile_id: ProfileId,
        client_id: &str,
    ) -> SidResult<Option<sid_core::models::consent::ConsentRecord>> {
        let row = sqlx::query_as::<_, ConsentRow>(
            "SELECT id, profile_id, client_id, status, consented_at, revoked_at, updated_at \
             FROM consents WHERE profile_id = $1 AND client_id = $2",
        )
        .bind(profile_id)
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| sid_core::Error::Storage(e.to_string()))?;

        match row {
            Some(r) => self.consent_of(r).await,
            None => Ok(None),
        }
    }

    async fn list_consents_by_profile(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Vec<sid_core::models::consent::ConsentRecord>> {
        let rows = sqlx::query_as::<_, ConsentRow>(
            "SELECT id, profile_id, client_id, status, consented_at, revoked_at, updated_at \
             FROM consents WHERE profile_id = $1 ORDER BY consented_at DESC",
        )
        .bind(profile_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| sid_core::Error::Storage(e.to_string()))?;

        let mut results = Vec::with_capacity(rows.len());
        for r in rows {
            if let Some(consent) = self.consent_of(r).await? {
                results.push(consent);
            }
        }
        Ok(results)
    }

    async fn delete_consent(
        &self,
        id: sid_core::models::consent::ConsentId,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let Some((profile_id, client_id)) = sqlx::query_as::<_, (uuid::Uuid, String)>(
            "SELECT profile_id, client_id FROM consents WHERE id = $1",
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
        // a later change). Operations first, then the consent: the order a
        // decision locks them in.
        sqlx::query(
            "UPDATE authorization_operations SET status = $1
             WHERE profile_id = $2 AND client_id = $3 AND status = $4",
        )
        .bind(sid_core::models::AuthorizationStatus::Expired.as_str())
        .bind(profile_id)
        .bind(&client_id)
        .bind(sid_core::models::AuthorizationStatus::AwaitingConsent.as_str())
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("supersede awaiting authorizations: {e}")))?;
        // claim_grants cascade-deleted via FK.
        let deleted = sqlx::query("DELETE FROM consents WHERE id = $1")
            .bind(id.0)
            .execute(&mut *tx)
            .await
            .map_err(|e| sid_core::Error::Storage(e.to_string()))?
            .rows_affected()
            == 1;
        if !deleted {
            return Ok(false);
        }
        Self::audit_in_tx(&mut tx, &format!("consent:{}", id.0), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    // === ANOMALY EVENT OPERATIONS ===

    async fn save_anomaly_event(
        &self,
        event: &sid_core::models::AnomalyEventRecord,
    ) -> SidResult<()> {
        sqlx::query(
            "INSERT INTO anomaly_events (id, rule_id, profile_id, ip_address, description, risk_score, reaction, timestamp)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        ).bind(event.id)
        .bind(&event.rule_id)
        .bind(event.profile_id)
        .bind(event.ip_address)
        .bind(&event.description)
        .bind(event.risk_score)
        .bind(&event.reaction)
        .bind(event.timestamp.pg())
        .execute(&self.pool)
        .await
        .map_err(|e| sid_core::Error::Storage(format!("save_anomaly_event: {e}")))?;
        Ok(())
    }

    async fn list_anomaly_events(
        &self,
        rule_id: Option<&str>,
        limit: i32,
        offset: i32,
    ) -> SidResult<Vec<sid_core::models::AnomalyEventRecord>> {
        let rows = if let Some(rid) = rule_id {
            sqlx::query_as::<_, AnomalyEventRow>(
                "SELECT id, rule_id, profile_id, ip_address, description, risk_score, reaction, timestamp
                 FROM anomaly_events
                 WHERE rule_id = $1
                 ORDER BY timestamp DESC
                 LIMIT $2 OFFSET $3",
            )
            .bind(rid)
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.pool)
            .await
        } else {
            sqlx::query_as::<_, AnomalyEventRow>(
                "SELECT id, rule_id, profile_id, ip_address, description, risk_score, reaction, timestamp
                 FROM anomaly_events
                 ORDER BY timestamp DESC
                 LIMIT $1 OFFSET $2",
            )
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.pool)
            .await
        }
        .map_err(|e| sid_core::Error::Storage(format!("list_anomaly_events: {e}")))?;

        Ok(rows.into_iter().map(|r| r.into_record()).collect())
    }

    async fn import_anomaly_event(
        &self,
        event: &sid_core::models::AnomalyEventRecord,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("import_anomaly_event: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        let held = sqlx::query_as::<_, AnomalyEventRow>(
            "SELECT id, rule_id, profile_id, ip_address, description, risk_score, reaction, timestamp
             FROM anomaly_events WHERE id = $1",
        )
        .bind(event.id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage)?;
        if let Some(row) = held {
            return crate::transfer_repeat(&row.into_record(), event, "anomaly event");
        }
        sqlx::query(
            "INSERT INTO anomaly_events (id, rule_id, profile_id, ip_address, description, risk_score, reaction, timestamp)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(event.id)
        .bind(&event.rule_id)
        .bind(event.profile_id)
        .bind(event.ip_address)
        .bind(&event.description)
        .bind(event.risk_score)
        .bind(&event.reaction)
        .bind(event.timestamp.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("anomaly event", e))?;
        Self::audit_in_tx(&mut tx, &format!("anomaly_event:{}", event.id), ctx).await?;
        tx.commit().await.map_err(storage)?;
        Ok(true)
    }

    // === IP REPUTATION ===

    async fn record_ip_reputation_event(&self, ip: &str, success: bool) -> SidResult<()> {
        if success {
            sqlx::query(
                "INSERT INTO ip_reputation (ip, success_count, last_success_at, score, updated_at)
                 VALUES ($1, 1, NOW(), 0.0, NOW())
                 ON CONFLICT (ip) DO UPDATE SET
                     success_count = ip_reputation.success_count + 1,
                     last_success_at = NOW(),
                     score = ip_reputation.failed_count::real / (ip_reputation.failed_count + ip_reputation.success_count + 2)::real,
                     updated_at = NOW()",
            )
            .bind(ip)
            .execute(&self.pool)
            .await
            .map_err(|e| sid_core::Error::Storage(format!("record_ip_reputation_event: {e}")))?;
        } else {
            sqlx::query(
                "INSERT INTO ip_reputation (ip, failed_count, last_failed_at, score, updated_at)
                 VALUES ($1, 1, NOW(), 0.5, NOW())
                 ON CONFLICT (ip) DO UPDATE SET
                     failed_count = ip_reputation.failed_count + 1,
                     last_failed_at = NOW(),
                     score = (ip_reputation.failed_count + 1)::real / (ip_reputation.failed_count + ip_reputation.success_count + 2)::real,
                     updated_at = NOW()",
            )
            .bind(ip)
            .execute(&self.pool)
            .await
            .map_err(|e| sid_core::Error::Storage(format!("record_ip_reputation_event: {e}")))?;
        }
        Ok(())
    }

    async fn get_ip_reputation_score(&self, ip: &str) -> SidResult<Option<f32>> {
        let row: Option<(f32,)> = sqlx::query_as("SELECT score FROM ip_reputation WHERE ip = $1")
            .bind(ip)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| sid_core::Error::Storage(format!("get_ip_reputation_score: {e}")))?;
        Ok(row.map(|(score,)| score))
    }

    async fn list_suspicious_ips(
        &self,
        min_score: f32,
        limit: i64,
    ) -> SidResult<Vec<(String, f32)>> {
        let rows: Vec<(String, f32)> = sqlx::query_as(
            "SELECT ip, score FROM ip_reputation
             WHERE score >= $1
             ORDER BY score DESC
             LIMIT $2",
        )
        .bind(min_score)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| sid_core::Error::Storage(format!("list_suspicious_ips: {e}")))?;
        Ok(rows)
    }

    async fn decay_ip_reputation(&self, older_than: std::time::Duration) -> SidResult<u64> {
        let cutoff = crate::decay_cutoff(older_than)?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;

        // Halve counters for stale entries.
        sqlx::query(
            "UPDATE ip_reputation
             SET failed_count = failed_count / 2,
                 success_count = success_count / 2,
                 score = CASE
                     WHEN (failed_count / 2 + success_count / 2) = 0 THEN 0.0
                     ELSE (failed_count / 2)::real / (failed_count / 2 + success_count / 2 + 1)::real
                 END,
                 updated_at = NOW()
             WHERE updated_at < $1 AND (failed_count > 0 OR success_count > 0)",
        )
        .bind(cutoff.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| sid_core::Error::Storage(format!("decay_ip_reputation: {e}")))?;

        // Delete entries with both counters at zero, in the same transaction:
        // a decay is never left half applied.
        let result =
            sqlx::query("DELETE FROM ip_reputation WHERE failed_count = 0 AND success_count = 0")
                .execute(&mut *tx)
                .await
                .map_err(|e| {
                    sid_core::Error::Storage(format!("decay_ip_reputation cleanup: {e}"))
                })?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;

        Ok(result.rows_affected())
    }

    async fn export_ip_reputation(&self) -> SidResult<Vec<sid_core::models::IpReputation>> {
        let rows: Vec<IpReputationRow> = sqlx::query_as(
            "SELECT ip, failed_count, success_count, first_seen_at, last_failed_at,
                    last_success_at, updated_at
             FROM ip_reputation ORDER BY ip",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("export_ip_reputation: {e}")))?;
        Ok(rows.into_iter().map(reputation_of).collect())
    }

    async fn import_ip_reputation(
        &self,
        reputation: &sid_core::models::IpReputation,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("import_ip_reputation: {e}"));
        let counts = |n: i64| {
            i32::try_from(n)
                .map_err(|_| SidError::Validation(format!("reputation count {n} is out of range")))
        };
        let (failed, succeeded) = (
            counts(reputation.failed_count)?,
            counts(reputation.success_count)?,
        );
        let mut tx = self.pool.begin().await.map_err(storage)?;
        let held: Option<IpReputationRow> = sqlx::query_as(
            "SELECT ip, failed_count, success_count, first_seen_at, last_failed_at,
                    last_success_at, updated_at
             FROM ip_reputation WHERE ip = $1",
        )
        .bind(&reputation.ip)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage)?;
        if let Some(row) = held {
            return crate::transfer_repeat(&reputation_of(row), reputation, "IP reputation");
        }
        // The score as recording an event computes it from the counts.
        sqlx::query(
            "INSERT INTO ip_reputation (ip, failed_count, success_count, score, first_seen_at,
                 last_failed_at, last_success_at, updated_at)
             VALUES ($1, $2, $3, $2::real / ($2 + $3 + 1)::real, $4, $5, $6, $7)",
        )
        .bind(&reputation.ip)
        .bind(failed)
        .bind(succeeded)
        .bind(reputation.first_seen_at.pg())
        .bind(reputation.last_failed_at.pg())
        .bind(reputation.last_success_at.pg())
        .bind(reputation.updated_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("IP reputation", e))?;
        Self::audit_in_tx(&mut tx, "ip_reputation", ctx).await?;
        tx.commit().await.map_err(storage)?;
        Ok(true)
    }

    // === IP ALLOWLIST ===

    async fn add_ip_allowlist_entry(
        &self,
        cidr: &str,
        description: &str,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("add_ip_allowlist_entry: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        sqlx::query(
            "INSERT INTO ip_allowlist_entries (cidr, description)
             VALUES ($1, $2)
             ON CONFLICT (cidr) DO UPDATE SET description = $2",
        )
        .bind(cidr)
        .bind(description)
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
        Self::commit_allowlist_change(tx, ctx).await
    }

    async fn remove_ip_allowlist_entry(&self, cidr: &str, ctx: MutationContext) -> SidResult<()> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("remove_ip_allowlist_entry: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        sqlx::query("DELETE FROM ip_allowlist_entries WHERE cidr = $1")
            .bind(cidr)
            .execute(&mut *tx)
            .await
            .map_err(storage)?;
        Self::commit_allowlist_change(tx, ctx).await
    }

    async fn list_ip_allowlist_entries(&self) -> SidResult<Vec<(String, String, Timestamp)>> {
        let rows: Vec<(String, String, PgTime)> = sqlx::query_as(
            "SELECT cidr, description, created_at FROM ip_allowlist_entries ORDER BY created_at",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| sid_core::Error::Storage(format!("list_ip_allowlist_entries: {e}")))?;
        Ok(rows
            .into_iter()
            .map(|(cidr, description, at)| (cidr, description, at.jiff()))
            .collect())
    }

    async fn import_ip_allowlist_entry(
        &self,
        cidr: &str,
        description: &str,
        created_at: Timestamp,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("import_ip_allowlist_entry: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        let held: Option<(String, String, PgTime)> = sqlx::query_as(
            "SELECT cidr, description, created_at FROM ip_allowlist_entries WHERE cidr = $1",
        )
        .bind(cidr)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage)?;
        let held = held.map(|(cidr, description, at)| (cidr, description, at.jiff()));
        let wanted = (cidr.to_owned(), description.to_owned(), created_at);
        if let Some(held) = held {
            return crate::transfer_repeat(&held, &wanted, "IP allowlist entry");
        }
        sqlx::query(
            "INSERT INTO ip_allowlist_entries (cidr, description, created_at) VALUES ($1, $2, $3)",
        )
        .bind(cidr)
        .bind(description)
        .bind(created_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("IP allowlist entry", e))?;
        Self::commit_allowlist_change(tx, ctx).await?;
        Ok(true)
    }

    async fn list_expiring_machine_credentials(
        &self,
        within_days: u32,
    ) -> SidResult<Vec<MachineUserCredential>> {
        let cutoff =
            Timestamp::now() + jiff::SignedDuration::from_hours(i64::from(within_days) * 24);
        let rows = sqlx::query_as::<_, crate::pg_row::MachineCredentialRow>(
            "SELECT * FROM machine_user_credentials
            WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at < $1
            ORDER BY expires_at ASC",
        )
        .bind(cutoff.pg())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    // === IMPERSONATION GRANT OPERATIONS ===

    async fn save_impersonation_grant(
        &self,
        grant: &ImpersonationGrant,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query(
            "INSERT INTO impersonation_grants (id, machine_user_id, target_type, target,
                allowed_scopes, created_at)
            VALUES ($1, $2, $3, $4, $5, $6)
            ON CONFLICT (machine_user_id, target_type, target) DO UPDATE SET
                allowed_scopes = EXCLUDED.allowed_scopes",
        )
        .bind(Uuid::now_v7())
        .bind(grant.machine_user_id)
        .bind(grant.target_type.as_str())
        .bind(&grant.target)
        .bind(grant.allowed_scopes.join(" "))
        .bind(grant.created_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("Insert/update failed: {}", e)))?;
        Self::audit_in_tx(
            &mut tx,
            &format!(
                "impersonation_grant:{}:{}",
                grant.machine_user_id, grant.target
            ),
            audit,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn delete_impersonation_grant(
        &self,
        machine_user_id: MachineUserId,
        target_type: &str,
        target: &str,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query(
            "DELETE FROM impersonation_grants WHERE machine_user_id = $1 AND target_type = $2 AND target = $3",
        ).bind(machine_user_id)
        .bind(target_type)
        .bind(target)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("Delete failed: {}", e)))?;
        Self::audit_in_tx(
            &mut tx,
            &format!(
                "impersonation_grant:{}:{}:{}",
                machine_user_id, target_type, target
            ),
            audit,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn list_impersonation_grants(
        &self,
        machine_user_id: MachineUserId,
    ) -> SidResult<Vec<ImpersonationGrant>> {
        let rows = sqlx::query_as::<_, crate::pg_row::ImpersonationGrantRow>(
            "SELECT * FROM impersonation_grants WHERE machine_user_id = $1 ORDER BY created_at DESC",
        ).bind(machine_user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    // === PRINCIPAL QUARANTINE ===

    async fn quarantine_principal(
        &self,
        principal_hash: &str,
        principal_type: &str,
        quarantine_until: Timestamp,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query(
            "INSERT INTO principal_quarantine (principal_hash, principal_type, quarantine_until, created_at)
            VALUES ($1, $2, $3, NOW())
            ON CONFLICT (principal_hash) DO UPDATE SET
                quarantine_until = EXCLUDED.quarantine_until,
                principal_type = EXCLUDED.principal_type",
        )
        .bind(principal_hash)
        .bind(principal_type)
        .bind(quarantine_until.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("Insert/update quarantine failed: {}", e)))?;
        Self::audit_in_tx(
            &mut tx,
            &format!("principal_quarantine:{}", principal_hash),
            audit,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn is_principal_quarantined(&self, principal_hash: &str) -> SidResult<bool> {
        let row: (bool,) = sqlx::query_as(
            "SELECT EXISTS(SELECT 1 FROM principal_quarantine WHERE principal_hash = $1 AND quarantine_until > NOW())",
        )
        .bind(principal_hash)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        Ok(row.0)
    }

    async fn cleanup_expired_quarantine(&self, audit: MutationContext) -> SidResult<u64> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let result =
            sqlx::query("DELETE FROM principal_quarantine WHERE quarantine_until <= NOW()")
                .execute(&mut *tx)
                .await
                .map_err(|e| SidError::Storage(format!("Cleanup failed: {}", e)))?;
        Self::audit_in_tx(&mut tx, "principal_quarantine:cleanup_expired", audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(result.rows_affected())
    }

    async fn export_principal_quarantine(
        &self,
    ) -> SidResult<Vec<sid_core::models::QuarantinedPrincipal>> {
        self.export_principal_quarantine_impl().await
    }

    async fn import_principal_quarantine(
        &self,
        entry: &sid_core::models::QuarantinedPrincipal,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.import_principal_quarantine_impl(entry, ctx).await
    }

    async fn export_principals(
        &self,
        after: Option<PrincipalId>,
        limit: u32,
    ) -> SidResult<Vec<sid_core::models::StoredPrincipal>> {
        self.export_principals_impl(after, limit).await
    }

    async fn export_webauthn_user_handles(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Vec<sid_core::models::StoredUserHandle>> {
        self.export_webauthn_user_handles_impl(profile_id).await
    }

    async fn import_webauthn_user_handle(
        &self,
        handle: &sid_core::models::StoredUserHandle,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.import_webauthn_user_handle_impl(handle, ctx).await
    }

    async fn import_principal(
        &self,
        principal: &sid_core::models::StoredPrincipal,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.import_principal_impl(principal, ctx).await
    }

    async fn email_policy_activation(&self) -> SidResult<sid_core::models::EmailPolicyActivation> {
        self.email_policy_activation_impl().await
    }

    async fn import_email_policy_activation(
        &self,
        activation: &sid_core::models::EmailPolicyActivation,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.import_email_policy_activation_impl(activation, ctx)
            .await
    }

    // === CLOSURE REQUEST ===

    async fn create_closure_request(
        &self,
        req: &ClosureRequest,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        closure::insert(&mut tx, req, closure::OnExisting::Refuse).await?;
        Self::audit_in_tx(&mut tx, &format!("closure_request:{}", req.profile_id), ctx).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn request_profile_closure(
        &self,
        profile: &Profile,
        req: &ClosureRequest,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        if Self::administrator_exists_in(&mut *tx, Some(profile.id)).await? {
            // Every administrator row is locked in one order, so concurrent
            // requests are decided one after the other.
            let admins = Self::lock_administrators_in_tx(&mut tx).await?;
            crate::check_other_administrator(profile.id, &admins)?;
        }
        if !directory::update_profile(&mut tx, profile).await? {
            return Ok(false);
        }
        closure::insert(&mut tx, req, closure::OnExisting::Replace).await?;
        Self::audit_in_tx(&mut tx, &format!("closure_request:{}", req.profile_id), ctx).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn cancel_profile_closure(
        &self,
        profile: &Profile,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        if !directory::update_profile(&mut tx, profile).await? {
            return Ok(false);
        }
        let counted = sqlx::query(
            "UPDATE closure_requests SET cancel_count = cancel_count + 1, grace_period_end = NULL \
             WHERE profile_id = $1",
        )
        .bind(profile.id)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?;
        if counted.rows_affected() == 0 {
            return Err(SidError::NotFound("no closure request".into()));
        }
        Self::audit_in_tx(&mut tx, &format!("closure_request:{}", profile.id), ctx).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn get_closure_request(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Option<ClosureRequest>> {
        let row = sqlx::query_as::<_, crate::pg_row::ClosureRequestRow>(
            "SELECT * FROM closure_requests WHERE profile_id = $1",
        )
        .bind(profile_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    // === DATA EXPORT OPERATIONS ===

    async fn acknowledge_export_job(
        &self,
        id: Uuid,
        at: Timestamp,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.transition_export_job(
            id,
            at,
            ctx,
            "UPDATE export_jobs SET status = 'downloaded', archive = NULL
             WHERE id = $1 AND status = 'ready' AND expires_at > $2",
        )
        .await
    }

    async fn expire_export_job(
        &self,
        id: Uuid,
        at: Timestamp,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.transition_export_job(
            id,
            at,
            ctx,
            "UPDATE export_jobs SET status = 'expired', archive = NULL
             WHERE id = $1 AND status = 'ready' AND expires_at <= $2",
        )
        .await
    }

    async fn create_export_job(
        &self,
        job: &ExportJob,
        archive: Option<&[u8]>,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query(
            "INSERT INTO export_jobs (id, profile_id, format, status, archive, size_bytes,
                checksum_sha256, created_at, ready_at, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(job.id)
        .bind(job.profile_id)
        .bind(job.format.as_str())
        .bind(job.status.as_str())
        .bind(archive)
        .bind(job.size_bytes)
        .bind(&job.checksum_sha256)
        .bind(job.created_at.pg())
        .bind(job.ready_at.pg())
        .bind(job.expires_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("export job", e))?;
        Self::audit_in_tx(&mut tx, &format!("export_job:{}", job.id), ctx).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn get_export_archive(&self, job_id: Uuid) -> SidResult<Option<Vec<u8>>> {
        Ok(sqlx::query_scalar::<_, Option<Vec<u8>>>(
            "SELECT archive FROM export_jobs WHERE id = $1 AND status = 'ready'",
        )
        .bind(job_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?
        .flatten())
    }

    async fn get_export_job(&self, profile_id: ProfileId) -> SidResult<Option<ExportJob>> {
        // The job without its archive: a status read never carries the bytes.
        sqlx::query_as::<_, crate::pg_row::ExportJobRow>(concat!(
            "SELECT ",
            export_job_columns!(),
            " FROM export_jobs WHERE profile_id = $1 ORDER BY created_at DESC, id DESC LIMIT 1"
        ))
        .bind(profile_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?
        .map(|r| r.into_domain())
        .transpose()
    }

    async fn get_export_job_by_id(&self, job_id: uuid::Uuid) -> SidResult<Option<ExportJob>> {
        sqlx::query_as::<_, crate::pg_row::ExportJobRow>(concat!(
            "SELECT ",
            export_job_columns!(),
            " FROM export_jobs WHERE id = $1"
        ))
        .bind(job_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?
        .map(|r| r.into_domain())
        .transpose()
    }

    // === MAGIC LINK OPERATIONS ===

    async fn create_magic_link_session(
        &self,
        session: &MagicLinkSession,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query(
            "INSERT INTO magic_link_sessions
                 (id, email, destination, page_url, application_id, token_hash, sealed_token,
                  consumed, created_at, expires_at, page_registration)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(session.id)
        .bind(&session.email)
        .bind(&session.destination)
        .bind(session.page.url.as_str())
        .bind(session.page.application())
        .bind(&session.token_hash)
        .bind(&session.sealed_token)
        .bind(session.consumed)
        .bind(session.created_at.pg())
        .bind(session.expires_at.pg())
        .bind(session.page.registration())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("magic link", e))?;
        Self::audit_in_tx(&mut tx, &format!("magic_link:{}", session.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn get_magic_link_session(&self, id: uuid::Uuid) -> SidResult<Option<MagicLinkSession>> {
        let row = sqlx::query_as::<_, crate::pg_row::MagicLinkRow>(
            "SELECT * FROM magic_link_sessions WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn export_magic_link_sessions(&self) -> SidResult<Vec<MagicLinkSession>> {
        sqlx::query_as::<_, crate::pg_row::MagicLinkRow>(
            "SELECT * FROM magic_link_sessions ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {e}")))?
        .into_iter()
        .map(|r| r.into_domain())
        .collect()
    }

    async fn consume_magic_link_session(
        &self,
        id: uuid::Uuid,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query(
            "UPDATE magic_link_sessions SET consumed = true, sealed_token = ''::bytea WHERE id = $1",
        )
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("Update failed: {}", e)))?;
        Self::audit_in_tx(&mut tx, &format!("magic_link:{}", id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn try_consume_magic_link_session(
        &self,
        id: uuid::Uuid,
        audit: MutationContext,
    ) -> SidResult<Option<MagicLinkSession>> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let row = sqlx::query_as::<_, crate::pg_row::MagicLinkRow>(
            "UPDATE magic_link_sessions
             SET consumed = true, sealed_token = ''::bytea
             WHERE id = $1 AND consumed = false AND expires_at > NOW()
             RETURNING *",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("Update failed: {}", e)))?;
        Self::audit_in_tx(&mut tx, &format!("magic_link:{}", id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn delete_expired_magic_link_sessions(&self, audit: MutationContext) -> SidResult<u64> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let result = sqlx::query("DELETE FROM magic_link_sessions WHERE expires_at < NOW()")
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("Delete failed: {}", e)))?;
        Self::audit_in_tx(&mut tx, "magic_link:cleanup_expired", audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(result.rows_affected())
    }

    async fn count_active_magic_links_for_email(&self, email: &str) -> SidResult<u32> {
        let row: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM magic_link_sessions WHERE email = $1 AND consumed = false AND expires_at > NOW()",
        )
        .bind(email)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        Ok(row.0 as u32)
    }

    // === SCIM OUTBOUND PROVISIONING ===

    async fn create_scim_outbound_target(
        &self,
        target: &ScimOutboundTarget,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let auth_config_json = serde_json::to_value(&target.auth)
            .map_err(|e| SidError::Storage(format!("JSON serialize failed: {}", e)))?;
        let attr_mapping_json = serde_json::to_value(&target.attribute_mapping)
            .map_err(|e| SidError::Storage(format!("JSON serialize failed: {}", e)))?;
        let group_push_json = serde_json::to_value(&target.group_push)
            .map_err(|e| SidError::Storage(format!("JSON serialize failed: {}", e)))?;
        let sync_config_json = serde_json::to_value(&target.sync_config)
            .map_err(|e| SidError::Storage(format!("JSON serialize failed: {}", e)))?;
        sqlx::query(
            "INSERT INTO scim_outbound_targets (id, client_id, project_id, display_name, endpoint_url,
                auth_config, attribute_mapping, group_push, sync_config, enabled, created_at, updated_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(target.id.0)
        .bind(&target.client_id).bind(target.project_id)
        .bind(&target.display_name)
        .bind(&target.endpoint_url)
        .bind(&auth_config_json)
        .bind(&attr_mapping_json)
        .bind(&group_push_json)
        .bind(&sync_config_json)
        .bind(target.enabled)
        .bind(target.created_at.pg())
        .bind(target.updated_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("scim outbound target", e))?;
        Self::audit_in_tx(
            &mut tx,
            &format!("scim_outbound_target:{}", target.id.0),
            audit,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn get_scim_outbound_target(
        &self,
        id: ScimOutboundTargetId,
    ) -> SidResult<Option<ScimOutboundTarget>> {
        let row = sqlx::query_as::<_, crate::pg_row::ScimOutboundTargetRow>(
            "SELECT * FROM scim_outbound_targets WHERE id = $1",
        )
        .bind(id.0)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn list_scim_outbound_targets(
        &self,
        project_id: ProjectId,
    ) -> SidResult<Vec<ScimOutboundTarget>> {
        let rows = sqlx::query_as::<_, crate::pg_row::ScimOutboundTargetRow>(
            "SELECT * FROM scim_outbound_targets WHERE project_id = $1 AND enabled = true",
        )
        .bind(project_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn delete_scim_outbound_target(
        &self,
        id: ScimOutboundTargetId,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query("DELETE FROM scim_outbound_targets WHERE id = $1")
            .bind(id.0)
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("Delete failed: {}", e)))?;
        Self::audit_in_tx(&mut tx, &format!("scim_outbound_target:{}", id.0), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn create_scim_outbound_record(
        &self,
        record: &ScimOutboundRecord,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query(
            "INSERT INTO scim_outbound_records (target_id, sid_entity_id, entity_type,
                downstream_id, last_synced_at, last_error, failure_count, created_at, updated_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(record.target_id.0)
        .bind(record.sid_entity_id)
        .bind(record.entity_type.as_str())
        .bind(&record.downstream_id)
        .bind(record.last_synced_at.pg())
        .bind(&record.last_error)
        .bind(
            i32::try_from(record.failure_count)
                .map_err(|e| SidError::Validation(format!("failure count: {e}")))?,
        )
        .bind(record.created_at.pg())
        .bind(record.updated_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("scim outbound record", e))?;
        Self::audit_in_tx(
            &mut tx,
            &format!(
                "scim_outbound_record:{}:{}",
                record.target_id.0, record.sid_entity_id
            ),
            audit,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn record_scim_outbound_sync(
        &self,
        record: &ScimOutboundRecord,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query(
            "INSERT INTO scim_outbound_records (target_id, sid_entity_id, entity_type,
                downstream_id, last_synced_at, last_error, failure_count, created_at, updated_at)
            VALUES ($1, $2, $3, $4, $5, NULL, 0, $5, $5)
            ON CONFLICT (target_id, sid_entity_id, entity_type) DO UPDATE SET
                downstream_id = EXCLUDED.downstream_id,
                last_synced_at = EXCLUDED.last_synced_at,
                last_error = NULL,
                failure_count = 0,
                updated_at = EXCLUDED.updated_at",
        )
        .bind(record.target_id.0)
        .bind(record.sid_entity_id)
        .bind(record.entity_type.as_str())
        .bind(&record.downstream_id)
        .bind(record.last_synced_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("record scim sync: {e}")))?;
        Self::audit_in_tx(
            &mut tx,
            &format!(
                "scim_outbound_record:{}:{}",
                record.target_id.0, record.sid_entity_id
            ),
            audit,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn record_scim_outbound_dead_letter(
        &self,
        entry: &OutboundDlqEntry,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        insert_dlq_entry(&mut tx, entry).await?;
        // Counted in place: a concurrent success or failure is not undone.
        sqlx::query(
            "UPDATE scim_outbound_records SET last_error = $4,
                failure_count = failure_count + 1, updated_at = $5
             WHERE target_id = $1 AND sid_entity_id = $2 AND entity_type = $3",
        )
        .bind(entry.target_id.0)
        .bind(entry.sid_entity_id)
        .bind(entry.entity_type.as_str())
        .bind(&entry.error)
        .bind(entry.last_attempt.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("record scim failure: {e}")))?;
        Self::audit_in_tx(&mut tx, &format!("outbound_dlq:{}", entry.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn get_scim_outbound_record(
        &self,
        target_id: ScimOutboundTargetId,
        sid_entity_id: Uuid,
        entity_type: OutboundEntityType,
    ) -> SidResult<Option<ScimOutboundRecord>> {
        let row = sqlx::query_as::<_, crate::pg_row::ScimOutboundRecordRow>(
            "SELECT * FROM scim_outbound_records WHERE target_id = $1 AND sid_entity_id = $2 AND entity_type = $3",
        ).bind(target_id.0)
        .bind(sid_entity_id)
        .bind(entity_type.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn list_scim_outbound_records(
        &self,
        target_id: ScimOutboundTargetId,
    ) -> SidResult<Vec<ScimOutboundRecord>> {
        sqlx::query_as::<_, crate::pg_row::ScimOutboundRecordRow>(
            "SELECT * FROM scim_outbound_records WHERE target_id = $1
             ORDER BY sid_entity_id, entity_type",
        )
        .bind(target_id.0)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {e}")))?
        .into_iter()
        .map(|r| r.into_domain())
        .collect()
    }

    async fn create_outbound_dlq_entry(
        &self,
        entry: &OutboundDlqEntry,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        insert_dlq_entry(&mut tx, entry).await?;
        Self::audit_in_tx(&mut tx, &format!("outbound_dlq:{}", entry.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn list_outbound_dlq_entries(
        &self,
        target_id: ScimOutboundTargetId,
    ) -> SidResult<Vec<OutboundDlqEntry>> {
        let rows = sqlx::query_as::<_, crate::pg_row::ScimOutboundDlqRow>(
            "SELECT * FROM scim_outbound_dlq WHERE target_id = $1",
        )
        .bind(target_id.0)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn delete_outbound_dlq_entry(&self, id: Uuid, audit: MutationContext) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query("DELETE FROM scim_outbound_dlq WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("Delete failed: {}", e)))?;
        Self::audit_in_tx(&mut tx, &format!("outbound_dlq:{}", id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    // === AUTH FLOW CONFIGURATION ===

    async fn get_flow_config(
        &self,
        project_id: sid_core::models::ProjectId,
        flow_type: sid_core::models::FlowType,
    ) -> SidResult<Option<sid_core::models::FlowConfig>> {
        let row: Option<(serde_json::Value,)> = sqlx::query_as(
            "SELECT data FROM flow_configs WHERE project_id = $1 AND flow_type = $2",
        )
        .bind(project_id)
        .bind(flow_type.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {e}")))?;

        match row {
            Some((data,)) => {
                let config: sid_core::models::FlowConfig = serde_json::from_value(data)
                    .map_err(|e| SidError::Storage(format!("Deserialize failed: {e}")))?;
                Ok(Some(config))
            }
            None => Ok(None),
        }
    }

    async fn save_flow_config(
        &self,
        config: &sid_core::models::FlowConfig,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let data = serde_json::to_value(config)
            .map_err(|e| SidError::Storage(format!("Serialize failed: {e}")))?;
        sqlx::query(
            "INSERT INTO flow_configs (project_id, flow_type, data, updated_at)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (project_id, flow_type) DO UPDATE SET data = $3, updated_at = $4",
        )
        .bind(config.project_id)
        .bind(config.flow_type.as_str())
        .bind(&data)
        .bind(config.updated_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("Insert failed: {e}")))?;
        Self::audit_in_tx(
            &mut tx,
            &format!(
                "flow_config:{}:{}",
                config.project_id,
                config.flow_type.as_str()
            ),
            audit,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn list_flow_configs(
        &self,
        project_id: sid_core::models::ProjectId,
    ) -> SidResult<Vec<sid_core::models::FlowConfig>> {
        let rows: Vec<(serde_json::Value,)> = sqlx::query_as(
            "SELECT data FROM flow_configs WHERE project_id = $1 ORDER BY flow_type",
        )
        .bind(project_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {e}")))?;

        rows.into_iter()
            .map(|(data,)| {
                serde_json::from_value(data)
                    .map_err(|e| SidError::Storage(format!("Deserialize failed: {e}")))
            })
            .collect()
    }

    // === AUTH FLOW ACTIONS ===

    async fn create_flow_action(
        &self,
        action: &sid_core::models::FlowAction,
        audit: MutationContext,
    ) -> SidResult<()> {
        let data = serde_json::to_value(action)
            .map_err(|e| SidError::Internal(format!("flow action: {e}")))?;
        // A new action is at revision 0; an imported one keeps its own.
        let revision = i64::try_from(action.revision)
            .map_err(|e| SidError::Validation(format!("flow action revision: {e}")))?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query(
            "INSERT INTO flow_actions (id, project_id, flow_type, action_point, action_order,
                data, revision, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(action.id)
        .bind(action.project_id)
        .bind(action.flow_type.as_str())
        .bind(action.action_point.as_str())
        .bind(action.order)
        .bind(&data)
        .bind(revision)
        .bind(action.created_at.pg())
        .bind(action.updated_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("flow action", e))?;
        Self::audit_in_tx(&mut tx, &format!("flow_action:{}", action.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn update_flow_action(
        &self,
        action: &sid_core::models::FlowAction,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let data = serde_json::to_value(action)
            .map_err(|e| SidError::Internal(format!("flow action: {e}")))?;
        let revision = i64::try_from(action.revision)
            .map_err(|e| SidError::Validation(format!("flow action revision: {e}")))?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        // The hook point and order move with the content, so the listing
        // sees the action where it now runs.
        let updated = sqlx::query(
            "UPDATE flow_actions SET action_point = $2, action_order = $3, data = $4,
                updated_at = $5, revision = revision + 1
             WHERE id = $1 AND revision = $6",
        )
        .bind(action.id)
        .bind(action.action_point.as_str())
        .bind(action.order)
        .bind(&data)
        .bind(action.updated_at.pg())
        .bind(revision)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("update flow action: {e}")))?
        .rows_affected()
            == 1;
        if !updated {
            return Ok(false);
        }
        Self::audit_in_tx(&mut tx, &format!("flow_action:{}", action.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn get_flow_action(
        &self,
        id: sid_core::models::FlowActionId,
    ) -> SidResult<Option<sid_core::models::FlowAction>> {
        sqlx::query_as::<_, FlowActionRow>("SELECT data, revision FROM flow_actions WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| SidError::Storage(format!("Query failed: {e}")))?
            .map(FlowActionRow::into_domain)
            .transpose()
    }

    async fn list_flow_actions(
        &self,
        project_id: sid_core::models::ProjectId,
        flow_type: sid_core::models::FlowType,
        action_point: Option<sid_core::models::ActionPoint>,
    ) -> SidResult<Vec<sid_core::models::FlowAction>> {
        let rows = match action_point {
            Some(point) => {
                sqlx::query_as::<_, FlowActionRow>(
                    "SELECT data, revision FROM flow_actions
                     WHERE project_id = $1 AND flow_type = $2 AND action_point = $3
                     ORDER BY action_order, id",
                )
                .bind(project_id)
                .bind(flow_type.as_str())
                .bind(point.as_str())
                .fetch_all(&self.pool)
                .await
            }
            None => {
                sqlx::query_as::<_, FlowActionRow>(
                    "SELECT data, revision FROM flow_actions
                     WHERE project_id = $1 AND flow_type = $2
                     ORDER BY action_point, action_order, id",
                )
                .bind(project_id)
                .bind(flow_type.as_str())
                .fetch_all(&self.pool)
                .await
            }
        }
        .map_err(|e| SidError::Storage(format!("Query failed: {e}")))?;
        rows.into_iter().map(FlowActionRow::into_domain).collect()
    }

    async fn replay_dead_delivery(
        &self,
        id: sid_core::models::WorkId,
        kind: &sid_core::models::WorkKind,
        audit: MutationContext,
    ) -> SidResult<sid_core::models::WorkReplay> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let replay = work::replay_failed_in_tx(&mut tx, id, kind).await?;
        if replay != sid_core::models::WorkReplay::Owed {
            // Nothing changed: no audit and no recorded result.
            return Ok(replay);
        }
        Self::audit_in_tx(&mut tx, &format!("delivery:{id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(replay)
    }

    async fn delete_flow_action(
        &self,
        id: sid_core::models::FlowActionId,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query("DELETE FROM flow_actions WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("Delete failed: {e}")))?;
        Self::audit_in_tx(&mut tx, &format!("flow_action:{}", id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    // === BRANDING ===

    async fn create_branding_config(
        &self,
        config: &sid_core::models::BrandingConfig,
        audit: MutationContext,
    ) -> SidResult<()> {
        let data = serde_json::to_value(crate::stored_branding(config))
            .map_err(|e| SidError::Internal(format!("branding data: {e}")))?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query(
            "INSERT INTO branding_configs (id, project_id, status, data, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(config.id)
        .bind(config.project_id)
        .bind(config.status.as_str())
        .bind(&data)
        .bind(config.created_at.pg())
        .bind(config.updated_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("branding config", e))?;
        Self::audit_in_tx(&mut tx, &format!("branding:{}", config.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn update_branding_draft(
        &self,
        config: &sid_core::models::BrandingConfig,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let data = serde_json::to_value(crate::stored_branding(config))
            .map_err(|e| SidError::Internal(format!("branding data: {e}")))?;
        let revision = i64::try_from(config.revision)
            .map_err(|e| SidError::Validation(format!("branding revision: {e}")))?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let updated = sqlx::query(
            "UPDATE branding_configs SET data = $2, updated_at = $3, revision = revision + 1
             WHERE id = $1 AND status = 'draft' AND revision = $4",
        )
        .bind(config.id)
        .bind(&data)
        .bind(config.updated_at.pg())
        .bind(revision)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("update branding draft: {e}")))?
        .rows_affected()
            == 1;
        if !updated {
            return Ok(false);
        }
        Self::audit_in_tx(&mut tx, &format!("branding:{}", config.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn publish_branding_config(
        &self,
        id: sid_core::models::BrandingConfigId,
        project_id: ProjectId,
        at: Timestamp,
        mut audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        // Every config of the project is locked in one order, so concurrent
        // publishes in a project run one after the other and each archives
        // what the previous one published.
        sqlx::query("SELECT id FROM branding_configs WHERE project_id = $1 ORDER BY id FOR UPDATE")
            .bind(project_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("lock branding: {e}")))?;
        let draft: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM branding_configs
             WHERE id = $1 AND project_id = $2 AND status = 'draft'",
        )
        .bind(id)
        .bind(project_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("publish branding: {e}")))?;
        if draft.is_none() {
            return Ok(false);
        }
        sqlx::query(
            "UPDATE branding_configs SET status = 'archived', updated_at = $2,
                revision = revision + 1
             WHERE project_id = $1 AND status = 'published'",
        )
        .bind(project_id)
        .bind(at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("archive branding: {e}")))?;
        sqlx::query(
            "UPDATE branding_configs SET status = 'published', updated_at = $2,
                revision = revision + 1
             WHERE id = $1",
        )
        .bind(id)
        .bind(at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("published branding", e))?;
        let published = sqlx::query_as::<_, BrandingRow>(
            "SELECT status, revision, updated_at, data FROM branding_configs WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("read published branding: {e}")))?
        .into_domain()?;
        audit.record_effect(&published)?;
        Self::audit_in_tx(&mut tx, &format!("branding:{id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn get_published_branding(
        &self,
        project_id: sid_core::models::ProjectId,
    ) -> SidResult<Option<sid_core::models::BrandingConfig>> {
        sqlx::query_as::<_, BrandingRow>(
            "SELECT status, revision, updated_at, data FROM branding_configs
             WHERE project_id = $1 AND status = 'published'",
        )
        .bind(project_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {e}")))?
        .map(BrandingRow::into_domain)
        .transpose()
    }

    async fn get_branding_config(
        &self,
        id: sid_core::models::BrandingConfigId,
    ) -> SidResult<Option<sid_core::models::BrandingConfig>> {
        sqlx::query_as::<_, BrandingRow>(
            "SELECT status, revision, updated_at, data FROM branding_configs WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {e}")))?
        .map(BrandingRow::into_domain)
        .transpose()
    }

    async fn list_branding_configs(
        &self,
        project_id: sid_core::models::ProjectId,
    ) -> SidResult<Vec<sid_core::models::BrandingConfig>> {
        sqlx::query_as::<_, BrandingRow>(
            "SELECT status, revision, updated_at, data FROM branding_configs
             WHERE project_id = $1 ORDER BY updated_at DESC, id",
        )
        .bind(project_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {e}")))?
        .into_iter()
        .map(BrandingRow::into_domain)
        .collect()
    }

    async fn delete_branding_config(
        &self,
        id: sid_core::models::BrandingConfigId,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        // A published config is never deleted, even one published meanwhile.
        let deleted =
            sqlx::query("DELETE FROM branding_configs WHERE id = $1 AND status <> 'published'")
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(|e| SidError::Storage(format!("Delete failed: {e}")))?
                .rows_affected()
                == 1;
        if !deleted {
            return Ok(false);
        }
        Self::audit_in_tx(&mut tx, &format!("branding:{id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    // === INVITE OPERATIONS ===

    async fn create_invites(&self, invites: &[Invite], audit: MutationContext) -> SidResult<()> {
        let Some(first) = invites.first() else {
            return Ok(());
        };
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        for invite in invites {
            insert_invite(&mut tx, invite, None).await?;
        }
        Self::audit_in_tx(&mut tx, &format!("invite:{}", first.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn create_invite_with_payload(
        &self,
        invite: &Invite,
        payload: &sid_core::models::ApplicationPayload,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        insert_invite(&mut tx, invite, Some(payload)).await?;
        Self::audit_in_tx(&mut tx, &format!("invite:{}", invite.id), ctx).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))
    }

    async fn invitation_standing(
        &self,
        profile: ProfileId,
        id: InviteId,
    ) -> SidResult<sid_core::models::InvitationStanding> {
        self.standing_of_invitation(profile, id).await
    }

    async fn accepted_invitation(
        &self,
        profile: ProfileId,
        id: InviteId,
    ) -> SidResult<
        Option<(
            sid_core::models::AcceptedInvitation,
            Option<sid_core::models::ApplicationPayload>,
        )>,
    > {
        self.read_accepted_invitation(profile, id).await
    }

    async fn export_invitation_results(&self) -> SidResult<sid_core::models::InvitationResults> {
        self.all_invitation_results().await
    }

    async fn import_accepted_invitation(
        &self,
        accepted: &sid_core::models::AcceptedInvitation,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.store_accepted_invitation(accepted, ctx).await
    }

    async fn purge_invitation_results(&self, now: Timestamp) -> SidResult<u64> {
        self.drop_ended_invitation_results(now).await
    }

    async fn get_invite(&self, id: InviteId) -> SidResult<Option<Invite>> {
        let row = sqlx::query_as::<_, crate::pg_row::InviteRow>(concat!(
            "SELECT ",
            invite_columns!(),
            " FROM invites WHERE id = $1"
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Get invite failed: {e}")))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn get_invite_by_code(&self, code: &str) -> SidResult<Option<Invite>> {
        let normalized = code.trim().to_uppercase();
        let row = sqlx::query_as::<_, crate::pg_row::InviteRow>(concat!(
            "SELECT ",
            invite_columns!(),
            " FROM invites WHERE UPPER(code) = $1"
        ))
        .bind(&normalized)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Get invite by code failed: {e}")))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn list_invites(
        &self,
        filter: &InviteFilter,
        offset: u64,
        limit: u64,
    ) -> SidResult<Vec<Invite>> {
        // The filter applies before paging, so a page holds `limit`
        // matching invites rather than the matching part of `limit` rows.
        let rows = sqlx::query_as::<_, crate::pg_row::InviteRow>(concat!(
            "SELECT ",
            invite_columns!(),
            " FROM invites WHERE ($1::text IS NULL OR ",
            invite_status_sql!(),
            " = $1) AND ($4::text IS NULL OR code ILIKE $4 ESCAPE '\\' \
             OR created_by_name ILIKE $4 ESCAPE '\\') \
             ORDER BY created_at DESC, id DESC LIMIT $2 OFFSET $3"
        ))
        .bind(filter.status.map(|s| s.as_str()))
        .bind(i64::try_from(limit).map_err(|e| SidError::Storage(e.to_string()))?)
        .bind(i64::try_from(offset).map_err(|e| SidError::Storage(e.to_string()))?)
        .bind(filter.search_pattern())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("List invites failed: {e}")))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn count_invites(&self, filter: &InviteFilter) -> SidResult<u64> {
        let row: (i64,) = sqlx::query_as(concat!(
            "SELECT COUNT(*) FROM invites WHERE ($1::text IS NULL OR ",
            invite_status_sql!(),
            " = $1) AND ($2::text IS NULL OR code ILIKE $2 ESCAPE '\\' \
             OR created_by_name ILIKE $2 ESCAPE '\\')"
        ))
        .bind(filter.status.map(|s| s.as_str()))
        .bind(filter.search_pattern())
        .fetch_one(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Count invites failed: {e}")))?;
        u64::try_from(row.0).map_err(|e| SidError::Storage(e.to_string()))
    }

    async fn list_invite_redemptions(
        &self,
        id: InviteId,
        offset: u64,
        limit: u64,
    ) -> SidResult<Vec<sid_core::models::InviteRedemption>> {
        let rows: Vec<(ProfileId, Option<Uuid>, PgTime)> = sqlx::query_as(
            "SELECT profile_id, credential_id, redeemed_at FROM invite_redemptions
             WHERE invite_id = $1 ORDER BY redeemed_at, profile_id LIMIT $2 OFFSET $3",
        )
        .bind(id)
        .bind(i64::try_from(limit).map_err(|e| SidError::Storage(e.to_string()))?)
        .bind(i64::try_from(offset).map_err(|e| SidError::Storage(e.to_string()))?)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("list invite redemptions: {e}")))?;
        Ok(rows
            .into_iter()
            .map(
                |(profile_id, credential_id, redeemed_at)| sid_core::models::InviteRedemption {
                    profile_id,
                    credential_id: credential_id.map(sid_core::models::CredentialId),
                    redeemed_at: redeemed_at.jiff(),
                },
            )
            .collect())
    }

    async fn import_invite_redemption(
        &self,
        id: InviteId,
        redemption: &sid_core::models::InviteRedemption,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("import invite redemption: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        let held: Option<(ProfileId, Option<Uuid>, PgTime)> = sqlx::query_as(
            "SELECT profile_id, credential_id, redeemed_at FROM invite_redemptions
                 WHERE invite_id = $1 AND profile_id = $2",
        )
        .bind(id)
        .bind(redemption.profile_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage)?;
        if let Some((profile_id, credential_id, redeemed_at)) = held {
            let stored = sid_core::models::InviteRedemption {
                profile_id,
                credential_id: credential_id.map(sid_core::models::CredentialId),
                redeemed_at: redeemed_at.jiff(),
            };
            return crate::transfer_repeat(&stored, redemption, "invite redemption");
        }
        sqlx::query(
            "INSERT INTO invite_redemptions (invite_id, profile_id, credential_id, redeemed_at)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(id)
        .bind(redemption.profile_id)
        .bind(redemption.credential_id.map(|c| c.0))
        .bind(redemption.redeemed_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("invite redemption", e))?;
        Self::audit_in_tx(&mut tx, &format!("invite:{id}"), ctx).await?;
        tx.commit().await.map_err(storage)?;
        Ok(true)
    }

    async fn receive_invitation(
        &self,
        received: &sid_core::models::ReceivedInvitation,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("receive invitation: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        let stored = sqlx::query(
            "INSERT INTO received_invitations (profile_id, invite_id, received_at, dismissed)
             VALUES ($1, $2, $3, $4) ON CONFLICT (profile_id, invite_id) DO NOTHING",
        )
        .bind(received.profile_id)
        .bind(received.invite_id)
        .bind(received.received_at.pg())
        .bind(received.dismissed)
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("received invitation", e))?;
        if stored.rows_affected() == 0 {
            return Ok(false);
        }
        Self::audit_in_tx(&mut tx, &format!("invite:{}", received.invite_id), ctx).await?;
        tx.commit().await.map_err(storage)?;
        Ok(true)
    }

    async fn list_received_invitations(
        &self,
        profile: ProfileId,
        offset: u64,
        limit: u64,
    ) -> SidResult<Vec<(sid_core::models::ReceivedInvitation, Invite)>> {
        use sqlx::{FromRow as _, Row as _};
        let storage = |e: sqlx::Error| SidError::Storage(format!("list received invitations: {e}"));
        let rows = sqlx::query(concat!(
            "SELECT r.received_at, ",
            invite_columns!(),
            " FROM received_invitations r JOIN invites ON invites.id = r.invite_id
              WHERE r.profile_id = $1 AND NOT r.dismissed AND ",
            invite_status_sql!(),
            " = 'active' ORDER BY r.received_at DESC, r.invite_id DESC LIMIT $2 OFFSET $3"
        ))
        .bind(profile)
        .bind(i64::try_from(limit).map_err(|e| SidError::Storage(e.to_string()))?)
        .bind(i64::try_from(offset).map_err(|e| SidError::Storage(e.to_string()))?)
        .fetch_all(&self.pool)
        .await
        .map_err(storage)?;
        rows.iter()
            .map(|row| {
                let received_at: PgTime = row.try_get("received_at").map_err(storage)?;
                let invite = crate::pg_row::InviteRow::from_row(row)
                    .map_err(storage)?
                    .into_domain()?;
                let received = sid_core::models::ReceivedInvitation {
                    invite_id: invite.id,
                    profile_id: profile,
                    received_at: received_at.jiff(),
                    dismissed: false,
                };
                Ok((received, invite))
            })
            .collect()
    }

    async fn dismiss_received_invitation(
        &self,
        profile: ProfileId,
        id: InviteId,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let storage =
            |e: sqlx::Error| SidError::Storage(format!("dismiss received invitation: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        let changed = sqlx::query(
            "UPDATE received_invitations SET dismissed = true
             WHERE profile_id = $1 AND invite_id = $2 AND NOT dismissed",
        )
        .bind(profile)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
        if changed.rows_affected() == 0 {
            // Dismissed before, or never delivered.
            return sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM received_invitations
                                WHERE profile_id = $1 AND invite_id = $2)",
            )
            .bind(profile)
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .map_err(storage);
        }
        Self::audit_in_tx(&mut tx, &format!("profile:{profile}"), ctx).await?;
        tx.commit().await.map_err(storage)?;
        Ok(true)
    }

    async fn export_received_invitations(
        &self,
    ) -> SidResult<Vec<sid_core::models::ReceivedInvitation>> {
        let rows: Vec<(ProfileId, InviteId, PgTime, bool)> = sqlx::query_as(
            "SELECT profile_id, invite_id, received_at, dismissed FROM received_invitations
             ORDER BY profile_id, invite_id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("export received invitations: {e}")))?;
        Ok(rows
            .into_iter()
            .map(|(profile_id, invite_id, received_at, dismissed)| {
                sid_core::models::ReceivedInvitation {
                    invite_id,
                    profile_id,
                    received_at: received_at.jiff(),
                    dismissed,
                }
            })
            .collect())
    }

    async fn purge_ended_received_invitations(&self) -> SidResult<u64> {
        let purged = sqlx::query(concat!(
            "DELETE FROM received_invitations WHERE invite_id IN
             (SELECT id FROM invites WHERE ",
            invite_status_sql!(),
            " <> 'active')"
        ))
        .execute(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("purge received invitations: {e}")))?;
        Ok(purged.rows_affected())
    }

    async fn revoke_invite(&self, id: InviteId, audit: MutationContext) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query("UPDATE invites SET active = false WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|e| SidError::Storage(format!("Revoke invite failed: {e}")))?;
        Self::audit_in_tx(&mut tx, &format!("invite:{id}"), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn keep_invite_receiver(
        &self,
        id: InviteId,
        receiver: sid_core::models::InviteReceiver,
        ctx: MutationContext,
    ) -> SidResult<Option<sid_core::models::InviteReceiver>> {
        let storage = |e: sqlx::Error| SidError::Storage(format!("keep invite receiver: {e}"));
        let (organization, site) = receiver.columns();
        let mut tx = self.pool.begin().await.map_err(storage)?;
        let kept = sqlx::query(
            "UPDATE invites SET receiver_organization = $2, receiver_site = $3
             WHERE id = $1 AND receiver_site IS NULL",
        )
        .bind(id)
        .bind(organization)
        .bind(site)
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
        if kept.rows_affected() == 0 {
            // Kept before, or no such invite.
            drop(tx);
            return Ok(self.get_invite(id).await?.and_then(|i| i.receiver));
        }
        Self::audit_in_tx(&mut tx, &format!("invite:{id}"), ctx).await?;
        tx.commit().await.map_err(storage)?;
        Ok(Some(receiver))
    }

    // === REGISTRATION SOURCE OPERATIONS ===

    async fn get_registration_source(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Option<RegistrationSource>> {
        let row = sqlx::query_as::<_, crate::pg_row::RegistrationSourceRow>(
            "SELECT profile_id, source_type::text, source_id, referrer_id, utm_source, utm_medium, utm_campaign, utm_term, utm_content, client_id, created_at
             FROM registration_sources WHERE profile_id = $1"
        ).bind(profile_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Get registration source failed: {e}")))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn import_registration_source(
        &self,
        profile_id: ProfileId,
        source: &RegistrationSource,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let storage =
            |e: sqlx::Error| SidError::Storage(format!("import registration source: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        let held = sqlx::query_as::<_, crate::pg_row::RegistrationSourceRow>(
            "SELECT profile_id, source_type::text, source_id, referrer_id, utm_source, utm_medium, utm_campaign, utm_term, utm_content, client_id, created_at
             FROM registration_sources WHERE profile_id = $1",
        )
        .bind(profile_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage)?;
        if let Some(row) = held {
            return crate::transfer_repeat(&row.into_domain()?, source, "registration source");
        }
        sqlx::query(
            "INSERT INTO registration_sources (profile_id, source_type, source_id, referrer_id, utm_source, utm_medium, utm_campaign, utm_term, utm_content, client_id, created_at)
             VALUES ($1, $2::registration_source_type, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(profile_id)
        .bind(source.source_type.as_str())
        .bind(&source.source_id)
        .bind(source.referrer_id)
        .bind(&source.utm.source)
        .bind(&source.utm.medium)
        .bind(&source.utm.campaign)
        .bind(&source.utm.term)
        .bind(&source.utm.content)
        .bind(&source.client_id)
        .bind(source.created_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("registration source", e))?;
        Self::audit_in_tx(&mut tx, &format!("profile:{profile_id}"), ctx).await?;
        tx.commit().await.map_err(storage)?;
        Ok(true)
    }

    async fn count_registrations_by_source(
        &self,
        since: Timestamp,
    ) -> SidResult<Vec<(RegistrationSourceType, u64)>> {
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT source_type::text, COUNT(*) FROM registration_sources WHERE created_at >= $1 GROUP BY source_type"
        )
        .bind(since.pg())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Count registrations failed: {e}")))?;
        rows.into_iter()
            .map(|(t, c)| Ok((crate::pg_row::parse_source_type(&t)?, c as u64)))
            .collect()
    }

    async fn top_referrers(
        &self,
        since: Timestamp,
        limit: u64,
    ) -> SidResult<Vec<(ProfileId, u64)>> {
        let rows: Vec<(ProfileId, i64)> = sqlx::query_as(
            "SELECT referrer_id, COUNT(*) as cnt FROM registration_sources
             WHERE referrer_id IS NOT NULL AND created_at >= $1
             GROUP BY referrer_id ORDER BY cnt DESC LIMIT $2",
        )
        .bind(since.pg())
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Top referrers failed: {e}")))?;
        Ok(rows.into_iter().map(|(id, c)| (id, c as u64)).collect())
    }

    // === DISTRIBUTED LOCKING ===

    async fn try_job_lock(&self, job: i64) -> SidResult<Option<sid_plugin::storage::JobLock>> {
        job_lock::try_job_lock(&self.pool, job).await
    }

    async fn ensure_audit_partition(&self, month_start: jiff::civil::Date) -> SidResult<bool> {
        audit_retention::ensure_partition(&self.pool, month_start).await
    }

    async fn drop_expired_audit_records(
        &self,
        cut_before: Timestamp,
        ctx: MutationContext,
    ) -> SidResult<u64> {
        let boundary = audit_retention::month_start(cut_before)?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let (partitions, removed) = audit_retention::drop_expired(&mut tx, boundary).await?;
        if partitions == 0 {
            return Ok(0);
        }
        Self::audit_in_tx(&mut tx, "site:audit_retention", ctx).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(removed)
    }

    // === PUSH SUBSCRIPTIONS ===

    async fn set_push_subscription(
        &self,
        subscription: &sid_core::models::PushSubscription,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.set_push_subscription_impl(subscription, ctx).await
    }

    async fn list_push_subscriptions(
        &self,
        profile: ProfileId,
    ) -> SidResult<Vec<sid_core::models::PushSubscription>> {
        self.list_push_subscriptions_impl(profile).await
    }

    async fn remove_push_subscription(
        &self,
        profile: ProfileId,
        endpoint: sid_core::models::PushEndpointDigest,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.remove_push_subscription_impl(profile, endpoint, ctx)
            .await
    }

    // === NOTIFICATION PREFERENCES ===

    async fn get_notification_preferences(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Option<sid_core::models::notification::NotificationPreferences>> {
        sqlx::query_as(
            "SELECT preferences, updated_at FROM notification_preferences WHERE profile_id = $1",
        )
        .bind(profile_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Get notification preferences failed: {}", e)))?
        .map(|row| stored_preferences(profile_id, row))
        .transpose()
    }

    async fn save_notification_preferences(
        &self,
        preferences: &sid_core::models::notification::NotificationPreferences,
        replaced: Option<&sid_core::models::notification::NotificationPreferences>,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let prefs_json = serde_json::to_value(&preferences.categories).map_err(|e| {
            SidError::Storage(format!(
                "Failed to serialize notification preferences: {}",
                e
            ))
        })?;

        let held = sqlx::query_as(
            "SELECT preferences, updated_at FROM notification_preferences WHERE profile_id = $1 \
             FOR UPDATE",
        )
        .bind(preferences.profile_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("Read notification preferences failed: {}", e)))?
        .map(|row| stored_preferences(preferences.profile_id, row))
        .transpose()?;
        if held.as_ref() != replaced {
            return Ok(false);
        }
        // No row to lock: of two first saves the later finds the earlier's.
        let statement = if held.is_some() {
            "UPDATE notification_preferences SET preferences = $2, updated_at = $3 \
             WHERE profile_id = $1"
        } else {
            "INSERT INTO notification_preferences (profile_id, preferences, updated_at) \
             VALUES ($1, $2, $3) ON CONFLICT (profile_id) DO NOTHING"
        };
        let saved = sqlx::query(statement)
            .bind(preferences.profile_id)
            .bind(&prefs_json)
            .bind(preferences.updated_at.pg())
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                SidError::Storage(format!("Save notification preferences failed: {}", e))
            })?;
        if saved.rows_affected() == 0 {
            return Ok(false);
        }

        Self::audit_in_tx(
            &mut tx,
            &format!("profile:{}", preferences.profile_id),
            audit,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    // === INTEGRITY VERIFICATION ===

    async fn count_orphaned_sessions(&self) -> SidResult<u64> {
        let row: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM sessions s WHERE NOT EXISTS (SELECT 1 FROM profiles p WHERE p.id = s.profile_id)"
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Orphan session query failed: {}", e)))?;
        Ok(row.0 as u64)
    }

    async fn count_orphaned_credentials(&self) -> SidResult<u64> {
        let row: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM credentials c WHERE NOT EXISTS (SELECT 1 FROM profiles p WHERE p.id = c.profile_id)"
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Orphan credential query failed: {}", e)))?;
        Ok(row.0 as u64)
    }

    async fn count_orphaned_role_assignments(&self) -> SidResult<u64> {
        let row: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM role_assignments ra WHERE \
             (ra.profile_id IS NOT NULL \
              AND NOT EXISTS (SELECT 1 FROM profiles p WHERE p.id = ra.profile_id)) OR \
             NOT EXISTS (SELECT 1 FROM roles r WHERE r.id = ra.role_id)",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Orphan role assignment query failed: {}", e)))?;
        Ok(row.0 as u64)
    }

    // === ACCESS REQUEST OPERATIONS ===

    async fn create_access_request(
        &self,
        request: &AccessRequest,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let duration = request
            .requested_duration_hours
            .map(i32::try_from)
            .transpose()
            .map_err(|_| SidError::Validation("requested duration out of range".into()))?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query(
            "INSERT INTO access_requests (id, requester_id, project_id, role_key, justification,
             requested_duration_hours, status, reviewed_by, review_comment, created_at, reviewed_at, expires_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(request.id)
        .bind(request.requester_id).bind(request.project_id)
        .bind(&request.role_key)
        .bind(&request.justification)
        .bind(duration)
        .bind(request.status.as_str())
        .bind(request.reviewed_by)
        .bind(&request.review_comment)
        .bind(request.created_at.pg())
        .bind(request.reviewed_at.pg())
        .bind(request.expires_at.pg())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("access request", e))?;
        Self::audit_in_tx(&mut tx, &format!("access_request:{}", request.id), ctx).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn get_access_request(&self, id: AccessRequestId) -> SidResult<Option<AccessRequest>> {
        let row =
            sqlx::query_as::<_, AccessRequestRow>("SELECT * FROM access_requests WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn list_pending_access_requests(&self) -> SidResult<Vec<AccessRequest>> {
        let rows = sqlx::query_as::<_, AccessRequestRow>(
            "SELECT * FROM access_requests WHERE status = 'pending'
             AND (expires_at IS NULL OR expires_at > now())
             ORDER BY created_at ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Query failed: {}", e)))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn export_access_requests(&self) -> SidResult<Vec<AccessRequest>> {
        let rows = sqlx::query_as::<_, AccessRequestRow>(
            "SELECT * FROM access_requests ORDER BY created_at, id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("export access requests: {e}")))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn decide_access_request(
        &self,
        request: &AccessRequest,
        audit: MutationContext,
    ) -> SidResult<bool> {
        request.check_plain_decision()?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        // Already decided: nothing written, nothing audited.
        if !Self::decide_access_request_in_tx(&mut tx, request).await? {
            return Ok(false);
        }
        Self::audit_in_tx(&mut tx, &format!("access_request:{}", request.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn approve_access_request(
        &self,
        request: &AccessRequest,
        grant: &RoleAssignment,
        audit: MutationContext,
    ) -> SidResult<bool> {
        request.check_approval(grant)?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        if !Self::decide_access_request_in_tx(&mut tx, request).await? {
            return Ok(false);
        }
        // A grant that cannot be stored rolls the approval back.
        Self::insert_role_assignment_in_tx(&mut tx, grant).await?;
        Self::audit_in_tx(&mut tx, &format!("access_request:{}", request.id), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    // === PASSWORD RESET SESSION ===

    async fn create_reset_session(
        &self,
        session: &sid_core::models::PasswordResetSession,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query(
            "INSERT INTO password_reset_sessions
                (id, profile_id, email, destination, page_url, application_id, token_hash,
                 sealed_token, status, created_at, expires_at, verified_at, completed_at,
                 page_registration)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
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
        .bind(session.created_at.pg())
        .bind(session.expires_at.pg())
        .bind(session.verified_at.pg())
        .bind(session.completed_at.pg())
        .bind(session.page.registration())
        .execute(&mut *tx)
        .await
        .map_err(|e| insert_error("reset session", e))?;
        Self::audit_in_tx(&mut tx, &format!("reset_session:{}", session.id.0), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn get_reset_session(
        &self,
        id: sid_core::models::ResetSessionId,
    ) -> SidResult<Option<sid_core::models::PasswordResetSession>> {
        let row = sqlx::query_as::<_, crate::pg_row::PasswordResetSessionRow>(
            "SELECT * FROM password_reset_sessions WHERE id = $1",
        )
        .bind(id.0)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Get reset_session failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn export_reset_sessions(
        &self,
    ) -> SidResult<Vec<sid_core::models::PasswordResetSession>> {
        let rows = sqlx::query_as::<_, crate::pg_row::PasswordResetSessionRow>(
            "SELECT * FROM password_reset_sessions ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("export reset sessions: {e}")))?;
        rows.into_iter().map(|r| r.into_domain()).collect()
    }

    async fn verify_reset_session(
        &self,
        id: sid_core::models::ResetSessionId,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let verified = sqlx::query(
            "UPDATE password_reset_sessions
             SET status = 'verified', verified_at = NOW(), sealed_token = ''::bytea
             WHERE id = $1 AND status = 'pending' AND expires_at > NOW()",
        )
        .bind(id.0)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("Verify reset_session failed: {}", e)))?
        .rows_affected()
            == 1;
        // Not pending or expired: nothing written, nothing audited.
        if !verified {
            return Ok(false);
        }
        Self::audit_in_tx(&mut tx, &format!("reset_session:{}", id.0), audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(true)
    }

    async fn complete_password_reset(
        &self,
        id: sid_core::models::ResetSessionId,
        credential: &Credential,
        history: Option<&HistoryCommit>,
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
        let storage = |e: sqlx::Error| SidError::Storage(format!("complete password reset: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        // The profile's row before the reset's, the order a revocation takes
        // them in: the later of the two waits and then sees what the other did.
        let owner: Option<ProfileId> = sqlx::query_scalar(
            "SELECT p.id FROM profiles p
             JOIN password_reset_sessions r ON r.profile_id = p.id
             WHERE r.id = $1 FOR NO KEY UPDATE OF p",
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage)?;
        if owner.is_none() {
            return Ok(None);
        }
        let completed: Option<ProfileId> = sqlx::query_scalar(
            "UPDATE password_reset_sessions SET status = 'completed', completed_at = NOW()
             WHERE id = $1 AND status = 'verified' AND expires_at > NOW()
             RETURNING profile_id",
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage)?;
        // Not verified or expired: nothing written.
        let Some(profile_id) = completed else {
            return Ok(None);
        };
        if profile_id != credential.profile_id {
            return Err(SidError::Validation(
                "the new password belongs to another profile than the reset".into(),
            ));
        }
        sqlx::query(
            "DELETE FROM credentials WHERE profile_id = $1 AND credential_type IN ($2, $3)",
        )
        .bind(profile_id)
        .bind(CredentialType::Opaque.as_str())
        .bind(CredentialType::LegacyHash.as_str())
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
        Self::insert_credential_in_tx(&mut tx, credential).await?;
        if let Some(history) = history
            && !password_history::apply_in_tx(&mut tx, history).await?
        {
            return Ok(None);
        }
        let sessions = directory::end_sessions(&mut tx, profile_id, end, &mut ctx).await?;
        Self::audit_in_tx(&mut tx, &format!("profile:{profile_id}"), ctx).await?;
        tx.commit().await.map_err(storage)?;
        Ok(Some(sessions))
    }

    async fn change_password_replacing_sessions(
        &self,
        id: CredentialId,
        expected: &[u8],
        new: &Credential,
        history: Option<&HistoryCommit>,
        sessions: sid_plugin::storage::SessionReplacement<'_>,
        mut ctx: MutationContext,
    ) -> SidResult<Option<Vec<Session>>> {
        let (end, replacement) = (sessions.end, sessions.replacement);
        let storage = |e: sqlx::Error| SidError::Storage(format!("change password: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        let Some(owner) =
            credentials::replace_password(&mut tx, id, expected, new, history).await?
        else {
            return Ok(None);
        };
        let profile_id = ProfileId::from_uuid(owner)
            .map_err(|e| SidError::Storage(format!("credential owner: {e}")))?;
        if replacement.is_some_and(|session| session.profile_id != profile_id) {
            return Err(SidError::Validation(
                "the replacement session belongs to the credential's profile".into(),
            ));
        }
        let sessions = directory::end_sessions(&mut tx, profile_id, end, &mut ctx).await?;
        if let Some(replacement) = replacement {
            session::write(&mut tx, replacement).await?;
        }
        Self::audit_in_tx(&mut tx, &format!("profile:{profile_id}"), ctx).await?;
        tx.commit().await.map_err(storage)?;
        Ok(Some(sessions))
    }

    async fn count_active_reset_sessions(&self, profile_id: ProfileId) -> SidResult<u32> {
        let row: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM password_reset_sessions
             WHERE profile_id = $1 AND status IN ('pending', 'verified') AND expires_at > NOW()",
        )
        .bind(profile_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Count reset_sessions failed: {}", e)))?;
        Ok(row.0 as u32)
    }

    async fn delete_expired_reset_sessions(&self, audit: MutationContext) -> SidResult<u64> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        let result = sqlx::query(
            "DELETE FROM password_reset_sessions WHERE expires_at < NOW() AND status = 'pending'",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("Delete expired reset_sessions failed: {}", e)))?;
        let count = result.rows_affected();
        if count > 0 {
            Self::audit_in_tx(&mut tx, "reset_sessions:cleanup", audit).await?;
        }
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(count)
    }

    // ── Email provider config ────────────────────────────────────────────────

    async fn get_email_provider_config(
        &self,
    ) -> SidResult<Option<sid_core::models::EmailProviderConfig>> {
        let row = sqlx::query_as::<_, crate::pg_row::EmailProviderConfigRow>(
            "SELECT provider, smtp_host, smtp_port, encryption,
                    from_address, from_display_name, reply_to,
                    auth_type, username, password_enc,
                    oauth2_provider, oauth2_tenant_id, oauth2_client_id,
                    oauth2_client_secret, oauth2_service_account_key, oauth2_token_endpoint
             FROM email_provider_config LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("Get email_provider_config failed: {}", e)))?;
        row.map(|r| r.into_domain()).transpose()
    }

    async fn upsert_email_provider_config(
        &self,
        config: &sid_core::models::EmailProviderConfig,
        audit: MutationContext,
    ) -> SidResult<()> {
        // Fixed singleton UUID — only one row exists per CE instance.
        let singleton_id =
            uuid::Uuid::parse_str("00000000-0000-0000-0000-000000000001").expect("valid UUID");
        let (
            oauth2_provider,
            oauth2_tenant_id,
            oauth2_client_id,
            oauth2_client_secret,
            oauth2_service_account_key,
            oauth2_token_endpoint,
        ) = if let Some(ref x) = config.xoauth2 {
            (
                Some(x.provider.as_str().to_owned()),
                x.tenant_id.clone(),
                Some(x.client_id.clone()),
                Some(x.client_secret.expose_secret().to_owned()),
                x.service_account_key
                    .as_ref()
                    .map(|k| k.expose_secret().to_owned()),
                x.token_endpoint.clone(),
            )
        } else {
            (None, None, None, None, None, None)
        };
        // Only an administrator's own server is stored; a known provider's
        // is this release's.
        let (host, port, encryption) = match &config.server {
            sid_core::models::MailServer::Custom {
                host,
                port,
                encryption,
            } => (
                Some(host),
                Some(i32::from(*port)),
                Some(encryption.as_str()),
            ),
            _ => (None, None, None),
        };
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        sqlx::query(
            "INSERT INTO email_provider_config
                (id, smtp_host, smtp_port, from_address, from_display_name, reply_to,
                 encryption, auth_type, username, password_enc,
                 oauth2_provider, oauth2_tenant_id, oauth2_client_id,
                 oauth2_client_secret, oauth2_service_account_key, oauth2_token_endpoint,
                 provider, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
                     $11, $12, $13, $14, $15, $16, $17, NOW())
             ON CONFLICT (id) DO UPDATE SET
                provider                   = EXCLUDED.provider,
                smtp_host                 = EXCLUDED.smtp_host,
                smtp_port                  = EXCLUDED.smtp_port,
                from_address               = EXCLUDED.from_address,
                from_display_name          = EXCLUDED.from_display_name,
                reply_to                   = EXCLUDED.reply_to,
                encryption                 = EXCLUDED.encryption,
                auth_type                  = EXCLUDED.auth_type,
                username                   = EXCLUDED.username,
                password_enc               = EXCLUDED.password_enc,
                oauth2_provider            = EXCLUDED.oauth2_provider,
                oauth2_tenant_id           = EXCLUDED.oauth2_tenant_id,
                oauth2_client_id           = EXCLUDED.oauth2_client_id,
                oauth2_client_secret       = EXCLUDED.oauth2_client_secret,
                oauth2_service_account_key = EXCLUDED.oauth2_service_account_key,
                oauth2_token_endpoint      = EXCLUDED.oauth2_token_endpoint,
                updated_at                 = NOW()",
        )
        .bind(singleton_id)
        .bind(host)
        .bind(port)
        .bind(&config.from_address)
        .bind(&config.from_display_name)
        .bind(&config.reply_to)
        .bind(encryption)
        .bind(config.auth_type.as_str())
        .bind(&config.username)
        .bind(config.password.expose_secret())
        .bind(oauth2_provider)
        .bind(oauth2_tenant_id)
        .bind(oauth2_client_id)
        .bind(oauth2_client_secret)
        .bind(oauth2_service_account_key)
        .bind(oauth2_token_endpoint)
        .bind(config.server.provider())
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("Upsert email_provider_config failed: {}", e)))?;
        Self::audit_in_tx(&mut tx, "email_provider_config", audit).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))?;
        Ok(())
    }
}

/// Row type for access_requests table.
#[derive(sqlx::FromRow)]
struct AccessRequestRow {
    id: AccessRequestId,
    requester_id: ProfileId,
    project_id: ProjectId,
    role_key: String,
    justification: Option<String>,
    requested_duration_hours: Option<i32>,
    status: String,
    reviewed_by: Option<ProfileId>,
    review_comment: Option<String>,
    created_at: PgTime,
    reviewed_at: Option<PgTime>,
    expires_at: Option<PgTime>,
}

impl AccessRequestRow {
    fn into_domain(self) -> SidResult<AccessRequest> {
        Ok(AccessRequest {
            id: self.id,
            requester_id: self.requester_id,
            project_id: self.project_id,
            role_key: self.role_key,
            justification: self.justification,
            requested_duration_hours: self
                .requested_duration_hours
                .map(u32::try_from)
                .transpose()
                .map_err(|e| SidError::Storage(format!("requested_duration_hours: {e}")))?,
            status: AccessRequestStatus::from_str_loose(&self.status).ok_or_else(|| {
                SidError::Storage(format!("unknown access request status: {}", self.status))
            })?,
            reviewed_by: self.reviewed_by,
            review_comment: self.review_comment,
            created_at: self.created_at.jiff(),
            reviewed_at: self.reviewed_at.jiff(),
            expires_at: self.expires_at.jiff(),
        })
    }
}

mod accepted_invitation;
mod application;
mod assignment_set;
mod audit_retention;
mod audit_store;
pub use audit_store::PgAuditStore;
mod authorization_operation;
mod binding;
mod ceremony_state;
mod closure;
mod contact;
mod credentials;
mod device_auth;
mod directory;
mod history_keys;
pub use history_keys::PgHistoryKeyStore;
mod entry_connection;
mod instance_secret;
mod job_lock;
pub use job_lock::{JobLeaseTable, try_job_lease};
mod admitted_disclosure;
mod binding_disclosure;
mod login_policy;
mod machine_credential;
mod maintenance;
mod native_session;
mod operation;
mod platform_ca;
mod site_enrollment;
mod web_settings;
pub use operation::PgOperationStore;
mod password_history;
mod principal_store;
mod principal_transfer;
mod provisioning_connector;
mod push_subscription;
mod refresh_token;
mod session;
mod session_grants;
mod sign_in_history;
mod work;
pub use work::PgWorkStore;
