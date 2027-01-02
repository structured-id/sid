// SPDX-License-Identifier: AGPL-3.0-only
//! Storage backend plugin traits.

use async_trait::async_trait;
use jiff::Timestamp;
use sid_core::Result;
use sid_core::models::anomaly_event::AnomalyEventRecord;
use sid_core::models::consent::{ConsentId, ConsentRecord};
use sid_core::models::device_attestation::{
    DeviceAttestation, DeviceAttestationId, DeviceEnrollment,
};
use sid_core::models::machine_user::MachineUserStatus;
use sid_core::models::organization::OrgId;
use sid_core::models::provisioning_connector::{
    ConnectorState, ProvisioningConnector, ProvisioningConnectorId, ProvisioningCredential,
    ProvisioningCredentialId,
};
use sid_core::models::{
    AccessRequest, AccessRequestId, BrowserRotation, CedarPolicy, CedarPolicyId, ClosureRequest,
    Credential, CredentialId, CredentialType, Device, DeviceAuthCodeId, DeviceAuthorizationCode,
    DeviceId, DeviceTrustChange, DirectoryGroupWrite, DirectoryUserWrite, EmailSettings, ExportJob,
    Group, GroupId, GroupMember, HistoryCommit, ImpersonationGrant, InitialAccessToken,
    InitialAccessTokenId, Invite, InviteFilter, InviteId, MachineUser, MachineUserCredential,
    MachineUserId, MagicLinkSession, MutationContext, NewRegistration, OAuth2Client,
    OutboundDlqEntry, OutboundEntityType, PatId, PersonalAccessToken, PhoneSettings, PolicyScope,
    Principal, PrincipalBinding, PrincipalEntity, PrincipalId, PrincipalType, Profile,
    ProfileEmail, ProfileEmailId, ProfileGrant, ProfileGrantId, ProfileId, ProfileMetadata,
    ProfilePhone, ProfilePhoneId, Project, ProjectChange, ProjectId, RefreshToken,
    RegistrationSource, RegistrationSourceType, Role, RoleAssignment, RoleAssignmentId, RoleId,
    ScimOutboundRecord, ScimOutboundTarget, ScimOutboundTargetId, Session, SessionAuthentication,
    SessionEnd, SessionId, UpstreamIdentity, UpstreamIdentityId, UpstreamLogin, UpstreamProvider,
    UpstreamProviderId,
};
use uuid::Uuid;

use crate::{
    CeremonyStateStore, ClientResourceRegistry, CredentialStore, GrantStore, InstanceSecretStore,
    IssuerStore, OperationResultStore, PrincipalStore, SignInHistoryStore, WorkStore,
    authorization_operation::AuthorizationOperationStore, entry_connection::EntryConnectionStore,
    platform_ca::PlatformCaStore,
};

/// A profile with its primary email and phone, read together.
#[derive(Debug, Clone, PartialEq)]
pub struct ProfileContacts {
    pub profile: Profile,
    pub email: Option<ProfileEmail>,
    pub phone: Option<ProfilePhone>,
}

/// The right to run one background job, exclusive across every instance on
/// the same store until released.
pub struct JobLock(Box<dyn JobLockHolder>);

/// A backend's hold on a job lock. A holder dropped without `release` must
/// still free the lock on its own (closed connection, expired lease), so a
/// crashed job does not stop the job everywhere for good.
#[async_trait]
pub trait JobLockHolder: Send + Sync {
    /// Free the lock now.
    async fn release(self: Box<Self>) -> Result<()>;
}

impl JobLock {
    /// Wrap a backend's hold on a job lock.
    pub fn new(holder: impl JobLockHolder + 'static) -> Self {
        Self(Box::new(holder))
    }

    /// Free the lock so another instance can run the job.
    pub async fn release(self) -> Result<()> {
        self.0.release().await
    }
}

/// What becomes of a profile's sessions when its own password is changed:
/// every one of them ends under `end`, and `replacement` is the session the
/// changing browser continues in, when it continues.
#[derive(Debug, Clone, Copy)]
pub struct SessionReplacement<'a> {
    pub end: &'a SessionEnd,
    pub replacement: Option<&'a Session>,
}

/// Storage backend plugin trait.
///
/// Implement this trait to add new storage backends to StructuredID.
///
/// **Audit and owed work by construction:** every write method takes a
/// [`MutationContext`]: the audit entry of the action and the required work
/// the mutation creates. The storage layer persists the mutation, its audit
/// entry and its work in one transaction; a backend that cannot do that for
/// an operation refuses work there instead of storing it apart.
#[async_trait]
pub trait StorageBackend:
    WorkStore
    + ClientResourceRegistry
    + IssuerStore
    + GrantStore<Owner = ProfileId>
    + CredentialStore<Owner = ProfileId>
    + PrincipalStore<Owner = ProfileId>
    + SignInHistoryStore<Owner = ProfileId>
    + InstanceSecretStore
    + OperationResultStore
    + CeremonyStateStore
    + PlatformCaStore
    + EntryConnectionStore
    + AuthorizationOperationStore
    + Send
    + Sync
    + 'static
{
    /// Returns the unique name of this backend.
    fn name(&self) -> &'static str;

    // === PROFILE OPERATIONS ===

    /// Get a profile by ID.
    async fn get_profile(&self, id: ProfileId) -> Result<Option<Profile>>;

    /// The profiles of `ids`, read in one batch, not one read per profile. An
    /// unknown id is absent, a repeated one answered once. Order unspecified.
    async fn profiles_by_ids(&self, ids: &[ProfileId]) -> Result<Vec<Profile>>;

    /// Profile `id` with its primary email and phone, all read from one
    /// consistent state of the store: a concurrent edit of the names and a
    /// contact is seen whole or not at all, never as a mix of versions.
    async fn get_profile_with_primary_contacts(
        &self,
        id: ProfileId,
    ) -> Result<Option<ProfileContacts>>;

    /// Get a profile by username.
    async fn get_profile_by_username(&self, username: &str) -> Result<Option<Profile>>;

    /// Get a profile by email (via profile_emails join).
    async fn get_profile_by_email(&self, email: &str) -> Result<Option<Profile>>;

    /// Store a new profile; an existing id or user name is `Conflict`, never
    /// an update.
    async fn create_profile(&self, profile: &Profile, ctx: MutationContext) -> Result<()>;

    /// Write `profile` while the stored one is still at `profile.revision`,
    /// moving the revision on. False when it did not apply: the profile was
    /// deleted (it is never recreated) or changed since it was read, so a
    /// stale copy never writes back a status, role or name.
    async fn update_profile(&self, profile: &Profile, ctx: MutationContext) -> Result<bool>;

    /// Delete a profile by ID.
    async fn delete_profile(&self, id: ProfileId, ctx: MutationContext) -> Result<()>;

    /// Commit a self-registration in one transaction: profile, contact row,
    /// principal with its binding, and the first credential.
    ///
    /// The principal must not exist yet. If any profile already holds it (an
    /// earlier or concurrent registration), nothing is written and
    /// `Error::Conflict` is returned; a registration never attaches to an
    /// account that already holds a sign-in. The first factor of an assigned
    /// account ([`sid_core::models::RegistrationTarget::AssignedAccount`])
    /// writes into that stored local account only while it holds no principal
    /// and no credential, else `Error::InvalidState` with nothing written;
    /// concurrent attempts commit one.
    async fn register_profile(
        &self,
        registration: &NewRegistration,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Apply one directory write to a user account in one transaction, with
    /// its audit entry and owed work. On create, an existing account or a
    /// login handle already held refuses everything with `Error::Conflict`;
    /// on update, a missing account refuses with `Error::NotFound`. An
    /// update made through a directory resource (`write.resource`) applies
    /// only while that resource is live and stands for the account, and is
    /// `Error::NotFound` otherwise; with `write.delete_resource` the same
    /// commit deletes the resource. Every created account gets a resource of
    /// its own. With `write.source`, a create records that source's
    /// correlation with the new resource, and an update gives the
    /// correlation the source already has with `write.resource` the
    /// identifier it carries, never creating one; an identifier the source
    /// already gives another live resource is `Error::Conflict` and writes
    /// nothing. A deletion keeps the resource's correlations as provenance
    /// and frees their identifiers. Returns the sessions a deprovisioning
    /// ended, so their tokens can be revoked.
    async fn write_directory_user(
        &self,
        write: &DirectoryUserWrite,
        ctx: MutationContext,
    ) -> Result<Vec<Session>>;

    /// The directory user resource `id`, deleted or not; `None` for an
    /// identifier never assigned.
    async fn find_directory_user(
        &self,
        id: sid_core::models::DirectoryUserId,
    ) -> Result<Option<sid_core::models::DirectoryResource>>;

    /// The live directory resources of `profiles`, one at most each, in one
    /// read: an account whose resource was deleted has none.
    async fn directory_users_of(
        &self,
        profiles: &[ProfileId],
    ) -> Result<Vec<sid_core::models::DirectoryResource>>;

    /// Every directory user resource, deleted ones included, by account.
    async fn export_directory_users(&self) -> Result<Vec<sid_core::models::DirectoryResource>>;

    /// Give the account `profile_id` exactly `resources` (its own, one live
    /// at most), replacing the resource assigned when it was created, and
    /// give those resources exactly `sources` (each naming one of them and
    /// a stored connector): a restored account keeps the identifiers its
    /// clients know and where each resource came from. A repeat changes
    /// nothing; an identifier that stands for another account is
    /// `Error::Conflict`.
    async fn import_directory_users(
        &self,
        profile_id: ProfileId,
        resources: &[sid_core::models::DirectoryResource],
        sources: &[sid_core::models::DirectorySource],
        ctx: MutationContext,
    ) -> Result<()>;

    /// The correlations provisioning sources have with the live `resources`:
    /// of `connector` only when one is given. A resource no source knows has
    /// none.
    async fn directory_sources(
        &self,
        connector: Option<sid_core::models::ProvisioningConnectorId>,
        resources: &[sid_core::models::DirectoryUserId],
    ) -> Result<Vec<sid_core::models::DirectorySource>>;

    /// The live resource `connector` names by its own `external_id`, if any.
    async fn find_directory_source(
        &self,
        connector: sid_core::models::ProvisioningConnectorId,
        external_id: &str,
    ) -> Result<Option<sid_core::models::DirectorySource>>;

    /// Every source correlation, those of deleted resources included, by
    /// resource.
    async fn export_directory_sources(&self) -> Result<Vec<sid_core::models::DirectorySource>>;

    /// Set what `connector`, still at `revision`, may change of every user
    /// of the directory, the ones it creates later included (empty: nothing
    /// directory-wide). The connector's revision moves in the same commit,
    /// so a write it was authorized for before no longer commits. False,
    /// with nothing changed, when the connector is unknown or moved past
    /// `revision`.
    async fn set_directory_rights(
        &self,
        connector: sid_core::models::ProvisioningConnectorId,
        revision: i64,
        rights: sid_core::models::DirectoryRights,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Assign the live user `resource` to `connector`, still at `revision`,
    /// with `rights` over that one user, or withdraw it when `rights` is
    /// empty. An assignment replaces the rights assigned before, records the
    /// connector as a source of the user when it was none and keeps the
    /// identifier it already has; a withdrawal keeps the correlation. Either
    /// moves the connector's revision in the same commit, except a
    /// withdrawal that finds no assignment, which changes nothing.
    /// `Error::NotFound` for an unknown or deleted user.
    async fn manage_directory_user(
        &self,
        connector: sid_core::models::ProvisioningConnectorId,
        revision: i64,
        resource: sid_core::models::DirectoryUserId,
        rights: sid_core::models::DirectoryRights,
        ctx: MutationContext,
    ) -> Result<sid_core::models::ManagementOutcome>;

    /// Apply one directory write to a group in one transaction, with its
    /// audit entry and owed work (`Error::Conflict` on create over an
    /// existing group, `Error::NotFound` on update of a missing one).
    async fn write_directory_group(
        &self,
        write: &DirectoryGroupWrite,
        ctx: MutationContext,
    ) -> Result<()>;

    // === PROFILE PHONE OPERATIONS ===

    /// Get a profile phone by ID.
    async fn get_profile_phone(&self, id: ProfilePhoneId) -> Result<Option<ProfilePhone>>;

    /// List all phones for a profile.
    async fn list_profile_phones(&self, profile_id: ProfileId) -> Result<Vec<ProfilePhone>>;

    /// Get the primary phone for a profile.
    async fn get_primary_profile_phone(
        &self,
        profile_id: ProfileId,
    ) -> Result<Option<ProfilePhone>>;

    /// The primary phone of each of `profile_ids` that has one, read in one
    /// batch (a listing page), not one read per profile. Order unspecified.
    async fn primary_profile_phones(&self, profile_ids: &[ProfileId]) -> Result<Vec<ProfilePhone>>;

    /// Insert a new phone; an existing id is `Conflict`. A primary phone
    /// takes the flag from the profile's current primary in the same write.
    async fn create_profile_phone(&self, phone: &ProfilePhone, ctx: MutationContext) -> Result<()>;

    /// Apply the owner's settings to `profile_id`'s phone `id`, recording the
    /// phone as the write leaves it ([`MutationContext::record_effect`]);
    /// `false` when the profile has no such phone.
    async fn update_profile_phone_settings(
        &self,
        profile_id: ProfileId,
        id: ProfilePhoneId,
        settings: &PhoneSettings,
        at: jiff::Timestamp,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Make `profile_id`'s phone `id` its primary phone, taking the flag from
    /// the current one in the same write and recording the phone as it leaves
    /// it; `false` when there is no such phone.
    async fn set_primary_profile_phone(
        &self,
        profile_id: ProfileId,
        id: ProfilePhoneId,
        at: jiff::Timestamp,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Delete a profile phone by ID.
    async fn delete_profile_phone(&self, id: ProfilePhoneId, ctx: MutationContext) -> Result<()>;

    // === PROFILE EMAIL OPERATIONS ===

    /// Get a profile email by ID.
    async fn get_profile_email(&self, id: ProfileEmailId) -> Result<Option<ProfileEmail>>;

    /// List all emails for a profile.
    async fn list_profile_emails(&self, profile_id: ProfileId) -> Result<Vec<ProfileEmail>>;

    /// Get the primary email for a profile.
    async fn get_primary_profile_email(
        &self,
        profile_id: ProfileId,
    ) -> Result<Option<ProfileEmail>>;

    /// The primary email of each of `profile_ids` that has one, read in one
    /// batch (a listing page), not one read per profile. Order unspecified.
    async fn primary_profile_emails(&self, profile_ids: &[ProfileId]) -> Result<Vec<ProfileEmail>>;

    /// Insert a new email; an existing id is `Conflict`. A primary email
    /// takes the flag from the profile's current primary in the same write.
    async fn create_profile_email(&self, email: &ProfileEmail, ctx: MutationContext) -> Result<()>;

    /// Apply the owner's label to `profile_id`'s email `id`, recording the
    /// email as the write leaves it ([`MutationContext::record_effect`]);
    /// `false` when the profile has no such email.
    async fn update_profile_email_settings(
        &self,
        profile_id: ProfileId,
        id: ProfileEmailId,
        settings: &EmailSettings,
        at: jiff::Timestamp,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Record that `profile_id`'s email `id`, still holding exactly
    /// `address`, returned a code delivered to it at `at`: verified, and
    /// confirmed by that code at that time. The email as the write leaves it
    /// is recorded ([`MutationContext::record_effect`]). `false`, writing
    /// nothing, when the profile has no such email or its address is no
    /// longer `address`.
    async fn confirm_profile_email_by_code(
        &self,
        profile_id: ProfileId,
        id: ProfileEmailId,
        address: &str,
        at: jiff::Timestamp,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Make `profile_id`'s email `id` its primary email, taking the flag from
    /// the current one in the same write and recording the email as it leaves
    /// it; `false` when there is no such email.
    async fn set_primary_profile_email(
        &self,
        profile_id: ProfileId,
        id: ProfileEmailId,
        at: jiff::Timestamp,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Delete a profile email by ID.
    async fn delete_profile_email(&self, id: ProfileEmailId, ctx: MutationContext) -> Result<()>;

    // === PRINCIPAL OPERATIONS ===
    //
    // Principals are independent entities (one per type+value).
    // PrincipalBindings link them to the Profiles claiming them, M:N.

    /// Get a principal by ID (with first binding context).
    async fn get_principal(&self, id: PrincipalId) -> Result<Option<Principal>>;

    /// Get all principals bound to a profile.
    async fn get_principals_by_profile(&self, profile_id: ProfileId) -> Result<Vec<Principal>>;

    /// The principals bound to each of `profile_ids`, read in one batch (a
    /// listing page), not one read per profile: each with the profile of its
    /// binding in [`Principal::profile_id`]. Order unspecified.
    async fn principals_of_profiles(&self, profile_ids: &[ProfileId]) -> Result<Vec<Principal>>;

    /// The profile a principal is assigned to, while that profile still
    /// claims it. Other claimants are never returned.
    async fn get_profile_by_principal(
        &self,
        principal_type: PrincipalType,
        value: &str,
    ) -> Result<Option<Profile>>;

    /// Record `principal.profile_id`'s claim on the principal. A value never
    /// used before is created and assigned to that Profile with the proof
    /// `principal` carries; an existing one gains the claim and keeps its
    /// assignment and proof unchanged.
    async fn save_principal(&self, principal: &Principal, ctx: MutationContext) -> Result<()>;

    /// Remove `profile_id`'s claim on a principal; other claims stay. The
    /// assigned Profile releasing its claim clears the assignment and its
    /// proof and advances the revision without electing another claimant.
    /// The principal goes with its last claim, so a value nobody claims can
    /// be registered again. `false` when the Profile held no such claim.
    async fn unbind_principal(
        &self,
        principal_id: PrincipalId,
        profile_id: ProfileId,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Count claims on a principal held by active profiles.
    async fn count_active_principal_bindings(&self, principal_id: PrincipalId) -> Result<i64>;

    /// Get all bindings for a principal entity.
    async fn get_principal_bindings(
        &self,
        principal_id: PrincipalId,
    ) -> Result<Vec<PrincipalBinding>>;

    /// The one account the subject the installation's own issuer gives its
    /// own applications names: the local Profile whose ProfileId it is, or
    /// the received identity's record whose current assignment names it.
    /// `None` when no account owns it.
    async fn issued_subject_owner(&self, subject: uuid::Uuid) -> Result<Option<ProfileId>>;

    /// Get a principal entity by type+value (without binding context),
    /// carrying its assignment for login routing.
    async fn get_principal_by_value(
        &self,
        principal_type: PrincipalType,
        value: &str,
    ) -> Result<Option<PrincipalEntity>>;

    /// Clear every channel proof past its lifetime; assignments stay.
    /// Returns the number of principals whose proof lapsed. A run that
    /// lapses nothing records nothing.
    async fn expire_principal_verifications(&self, ctx: MutationContext) -> Result<i64>;

    /// Bring a quarantined email key (written under an earlier email policy
    /// revision, its address unknown) back into routing on the evidence of `contact`:
    /// an address of `profile_id` an authorized operation established, whose
    /// key under the active rules is the principal's value. In one
    /// transaction the contact is stored, the key moves to the active
    /// revision, `profile_id`'s claim links to the contact and the key's
    /// disposition becomes migrated for `reason`; a keyed command's `ctx`
    /// records the claim as `profile_id` holds it after that commit
    /// ([`MutationContext::record_effect`]). `false`, and nothing written,
    /// when the key is no longer quarantined or no longer assigned to
    /// `profile_id`.
    async fn reconcile_email_key(
        &self,
        principal_id: PrincipalId,
        profile_id: ProfileId,
        contact: &ProfileEmail,
        reason: &str,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Principals as stored, with every claim and disposition, ordered by id,
    /// at most `limit` of those after `after`.
    async fn export_principals(
        &self,
        after: Option<PrincipalId>,
        limit: u32,
    ) -> Result<Vec<sid_core::models::StoredPrincipal>>;

    /// Restore `principal` exactly as exported, its claims and disposition
    /// with it, in one transaction. Returns `false`, writing nothing, when it
    /// is already stored as given; a different principal or claim under the
    /// same key is `Conflict` and nothing is written.
    async fn import_principal(
        &self,
        principal: &sid_core::models::StoredPrincipal,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// The email policy revision active for the installation.
    async fn email_policy_activation(&self) -> Result<sid_core::models::EmailPolicyActivation>;

    /// Make `activation` the installation's active revision as exported,
    /// while no email key is stored. Returns `false`, writing nothing, when it
    /// already is; otherwise a store holding email keys is `Conflict`.
    async fn import_email_policy_activation(
        &self,
        activation: &sid_core::models::EmailPolicyActivation,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Every WebAuthn user handle `profile_id` holds, as stored, by relying
    /// party.
    async fn export_webauthn_user_handles(
        &self,
        profile_id: ProfileId,
    ) -> Result<Vec<sid_core::models::StoredUserHandle>>;

    /// Restore `handle` exactly as exported. Returns `false`, writing
    /// nothing, when it is already stored as given; another handle of the
    /// Profile at that relying party, or the handle held by another Profile,
    /// is `Conflict`.
    async fn import_webauthn_user_handle(
        &self,
        handle: &sid_core::models::StoredUserHandle,
        ctx: MutationContext,
    ) -> Result<bool>;

    // Credential reads, transitions, password history and WebAuthn user
    // handle allocation are `CredentialStore`'s.

    // === PASSWORD HISTORY TRANSFER ===

    /// Consistent complete durable history (every epoch descriptor and
    /// retained entry, no key) for offline same-authority transfer; None only
    /// if no history exists.
    async fn export_password_history(
        &self,
        _owner: ProfileId,
    ) -> Result<Option<sid_core::models::HistoryArchive>> {
        Err(sid_core::Error::Unavailable(
            "history transfer is unsupported by this backend".into(),
        ))
    }

    /// Atomically install a complete history only when absent. Exact existing
    /// content is an idempotent no-op; any difference is a conflict, never a
    /// rollback or merge. Callers must quiesce writers for instance migration.
    async fn import_password_history(
        &self,
        _archive: &sid_core::models::HistoryArchive,
        _ctx: MutationContext,
    ) -> Result<bool> {
        Err(sid_core::Error::Unavailable(
            "history transfer is unsupported by this backend".into(),
        ))
    }

    /// Revoke all active consents of a profile and their claim grants
    /// (cascade revocation / GDPR). Returns the number of consents revoked.
    async fn revoke_consents_by_profile(
        &self,
        profile_id: ProfileId,
        ctx: MutationContext,
    ) -> Result<u64>;

    /// Store a new consent with its grants. An existing consent (same id, or
    /// same profile and client) is never replaced (`Conflict`).
    async fn create_consent(&self, consent: &ConsentRecord, ctx: MutationContext) -> Result<()>;

    /// Apply `decision` to claim `claim_name` of the active consent `id`, in
    /// one step with any concurrent decision or ending of that consent: a
    /// granted claim has one active grant, and a consent that was revoked or
    /// deleted is left as it is. `ctx` commits only when a claim changed.
    async fn change_claim_grant(
        &self,
        id: ConsentId,
        claim_name: &str,
        decision: sid_core::models::consent::ClaimDecision,
        ctx: MutationContext,
    ) -> Result<sid_core::models::consent::ClaimGrantChange>;

    /// Deliver `updates`, a subscription's replacement of the disclosure of
    /// `held`, the consent as it was read: in one step, and only while the
    /// stored consent, read whole in that step, is still active and in
    /// exactly `held`'s state ([`ConsentRecord::same_state`]), so no
    /// decision or revocation committed since is overwritten. Returns the
    /// consent as committed, which is `held.with_delivery(updates)`; `None`,
    /// with nothing written and `ctx` dropped, when it changed or ended.
    async fn deliver_subscribed(
        &self,
        held: &ConsentRecord,
        updates: &[sid_core::models::consent::DisclosureUpdate],
        ctx: MutationContext,
    ) -> Result<Option<ConsentRecord>>;

    /// Get a consent record by ID.
    async fn get_consent(&self, id: ConsentId) -> Result<Option<ConsentRecord>>;

    /// Get a consent record by profile + client_id (unique pair).
    async fn get_consent_by_client(
        &self,
        profile_id: ProfileId,
        client_id: &str,
    ) -> Result<Option<ConsentRecord>>;

    /// List all consent records for a profile.
    async fn list_consents_by_profile(&self, profile_id: ProfileId) -> Result<Vec<ConsentRecord>>;

    /// Delete a consent and its grants (disconnect). True when it existed;
    /// `ctx` commits only then, so a repeated disconnect owes nothing. In
    /// the same commit the Profile's authorization operations for the client
    /// still awaiting a decision are superseded (`Expired`): an approval
    /// reviewed before the disconnect never restores access after it. A
    /// decided or completed operation keeps its outcome.
    async fn delete_consent(&self, id: ConsentId, ctx: MutationContext) -> Result<bool>;

    // === ANOMALY EVENT OPERATIONS ===

    /// Save an anomaly event record (append-only).
    async fn save_anomaly_event(&self, event: &AnomalyEventRecord) -> Result<()>;

    /// List anomaly events with optional rule_id filter and pagination.
    /// Returns events ordered by timestamp DESC (newest first).
    async fn list_anomaly_events(
        &self,
        rule_id: Option<&str>,
        limit: i32,
        offset: i32,
    ) -> Result<Vec<AnomalyEventRecord>>;

    /// Store an exported anomaly event as it was recorded. The same event
    /// stored before is `false` with nothing written; another one under its
    /// id is a `Conflict`.
    async fn import_anomaly_event(
        &self,
        event: &AnomalyEventRecord,
        ctx: MutationContext,
    ) -> Result<bool>;

    // === IP REPUTATION ===

    /// Record a login event for IP reputation tracking.
    ///
    /// UPSERT: increments failed_count or success_count and recomputes score.
    /// Score formula: `failed_count / (failed_count + success_count + 1.0)`.
    async fn record_ip_reputation_event(&self, ip: &str, success: bool) -> Result<()>;

    /// Get the reputation score for a specific IP address.
    ///
    /// Returns `Some(score)` if the IP has recorded events, `None` if unknown.
    /// Used by `SelfLearnedReputationProvider::classify()` for per-call DB lookup.
    async fn get_ip_reputation_score(&self, ip: &str) -> Result<Option<f32>>;

    /// List IPs with reputation score above the given threshold.
    ///
    /// Used by `SelfLearnedReputationProvider::refresh()` to populate
    /// in-memory classification cache.
    async fn list_suspicious_ips(&self, min_score: f32, limit: i64) -> Result<Vec<(String, f32)>>;

    /// Decay IP reputation scores for entries not updated within the given window.
    ///
    /// Called by background cleanup task. Halves counters for stale entries
    /// and deletes entries with both counters at zero.
    async fn decay_ip_reputation(&self, older_than: std::time::Duration) -> Result<u64>;

    /// Every address's learned reputation, for an instance transfer.
    async fn export_ip_reputation(&self) -> Result<Vec<sid_core::models::IpReputation>>;

    /// Store an exported reputation as it was learned. The same one stored
    /// before is `false` with nothing written; another for its address is a
    /// `Conflict`.
    async fn import_ip_reputation(
        &self,
        reputation: &sid_core::models::IpReputation,
        ctx: MutationContext,
    ) -> Result<bool>;

    // === IP ALLOWLIST ===

    /// Add a CIDR to the admin-configured IP allowlist, or relabel it, under
    /// `ctx`. A keyed command records the allowlist the change left
    /// ([`MutationContext::record_effect`]).
    async fn add_ip_allowlist_entry(
        &self,
        cidr: &str,
        description: &str,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Remove a CIDR from the IP allowlist under `ctx`; a keyed command
    /// records the allowlist the change left.
    async fn remove_ip_allowlist_entry(&self, cidr: &str, ctx: MutationContext) -> Result<()>;

    /// List all IP allowlist entries.
    async fn list_ip_allowlist_entries(&self) -> Result<Vec<(String, String, jiff::Timestamp)>>;

    /// Store an exported allowlist entry with the time it was added. The
    /// same entry stored before is `false` with nothing written; another for
    /// its CIDR is a `Conflict`.
    async fn import_ip_allowlist_entry(
        &self,
        cidr: &str,
        description: &str,
        created_at: jiff::Timestamp,
        ctx: MutationContext,
    ) -> Result<bool>;

    // === SESSION OPERATIONS ===

    /// Store a new session. An existing session with its id is never
    /// replaced (`Conflict`).
    async fn create_session(&self, session: &Session, ctx: MutationContext) -> Result<()>;

    /// Record an authentication completed on session `id`: its level,
    /// step-up, authentication time and methods become `new`, only while the
    /// stored ones still equal `expected` and the session has not expired.
    /// With `browser`, its browser credential is replaced in the same write,
    /// only while it still stores the replaced hash. False when it did not
    /// apply: the session was ended (it is never recreated), expired,
    /// authenticated again since `expected` was read, or its credential was
    /// already replaced.
    async fn record_session_authentication(
        &self,
        id: SessionId,
        expected: &SessionAuthentication,
        new: &SessionAuthentication,
        browser: Option<&BrowserRotation>,
        ctx: MutationContext,
    ) -> Result<bool>;

    // Session creation, lookup, activity and deletion are `GrantStore`'s.

    /// Delete all sessions of a profile and return them. Every deleted session
    /// owes what [`SessionEnd::owed`] names under `end` (its client's
    /// back-channel logout, the revoked event); that work commits in the same
    /// transaction as the deletion, so a session created concurrently is either
    /// kept or ended with what it owes, never ended without it. A keyed
    /// command records the number of sessions it ended as its result
    /// ([`MutationContext::record_effect`]).
    async fn delete_sessions_by_profile(
        &self,
        profile_id: ProfileId,
        end: &SessionEnd,
        ctx: MutationContext,
    ) -> Result<Vec<Session>>;

    /// The sessions still valid at `now` that `filter` selects, across every
    /// profile, newest first.
    async fn list_active_sessions(
        &self,
        filter: &sid_core::models::SessionFilter,
        now: jiff::Timestamp,
    ) -> Result<Vec<Session>>;

    /// When the installation's sessions were active within `[since, now]`:
    /// each stored session as its start and the earlier of its expiry and
    /// `now`, and each deleted session as the interval kept when its row
    /// went. Only intervals that overlap the window are read.
    async fn session_activity(
        &self,
        since: jiff::Timestamp,
        now: jiff::Timestamp,
    ) -> Result<Vec<(jiff::Timestamp, jiff::Timestamp)>>;

    /// Every kept interval of an ended session, for the installation's
    /// snapshot.
    async fn export_session_intervals(&self) -> Result<Vec<sid_core::models::SessionInterval>>;

    /// Replace the kept intervals with `intervals` in one transaction: a
    /// snapshot's import. Intervals carry no identity, so a retried import
    /// replaces rather than adds and counts each once.
    async fn import_session_intervals(
        &self,
        intervals: &[sid_core::models::SessionInterval],
        ctx: MutationContext,
    ) -> Result<()>;

    /// Forget the kept intervals of sessions that ended before `before`:
    /// they no longer count for any day's peak. Returns how many went.
    async fn prune_session_intervals(
        &self,
        before: jiff::Timestamp,
        ctx: MutationContext,
    ) -> Result<u64>;

    /// Delete every session issued to OAuth client `client_id` and return
    /// them, with what each owes under `end` committed in the same
    /// transaction, as [`Self::delete_sessions_by_profile`] does.
    async fn delete_sessions_by_client(
        &self,
        client_id: &str,
        end: &SessionEnd,
        ctx: MutationContext,
    ) -> Result<Vec<Session>>;

    /// Delete every session of the installation and return them, with what
    /// each owes under `end` committed in the same transaction.
    async fn delete_all_sessions(
        &self,
        end: &SessionEnd,
        ctx: MutationContext,
    ) -> Result<Vec<Session>>;

    /// Revoke a profile in one transition: write `profile` (carrying the
    /// status the revocation sets) over the stored row while it is still at
    /// `profile.revision`, end every session of it with what each owes under
    /// `end`, and revoke its active PATs (by `revoked_by`), its active
    /// credentials and its active consents with their claim grants. Its open
    /// password resets and the unused links mailed to its login addresses
    /// end too: none issued before signs in or sets a password after. The
    /// assignments of its login names stay, at their next revision: a code
    /// mailed, or a sign-in that resolved the profile, before it commits no
    /// session after. Revoked records are kept by status, never erased, and
    /// its links to upstream accounts stay. The audit and the work in `ctx`
    /// commit with it; nothing changes when any part fails. `None`,
    /// writing nothing, when the profile is gone or changed since it was read.
    async fn revoke_profile(
        &self,
        profile: &Profile,
        end: &SessionEnd,
        revoked_by: &str,
        ctx: MutationContext,
    ) -> Result<Option<sid_core::models::ProfileRevocation>>;

    // === PROJECT OPERATIONS ===

    /// Get a project by ID.
    async fn get_project(&self, id: ProjectId) -> Result<Option<Project>>;

    /// Insert a new project; an existing id is `Conflict`, never replaced.
    async fn create_project(&self, project: &Project, ctx: MutationContext) -> Result<()>;

    /// Apply `change` to a user project and return it as stored; `None` when
    /// it was deleted or is a system project. Never recreates a project.
    async fn update_project(
        &self,
        id: ProjectId,
        change: &ProjectChange,
        ctx: MutationContext,
    ) -> Result<Option<Project>>;

    /// Delete a project by ID. Fails if project is a system project.
    async fn delete_project(&self, id: ProjectId, ctx: MutationContext) -> Result<()>;

    /// List projects with pagination.
    async fn list_projects(&self, offset: u64, limit: u64) -> Result<Vec<Project>>;

    /// Count total projects.
    async fn count_projects(&self) -> Result<u64>;

    /// List OAuth2 clients in a specific project.
    async fn list_oauth2_clients_by_project(
        &self,
        project_id: ProjectId,
        offset: u64,
        limit: u64,
    ) -> Result<Vec<OAuth2Client>>;

    /// Ensure the default system project exists (idempotent).
    async fn ensure_system_project(&self, ctx: MutationContext) -> Result<()>;

    // === OAUTH2 CLIENT OPERATIONS ===
    // Reading a client is `ClientResourceRegistry::get_oauth2_client`.

    /// Store `client` over the stored client of its `client_id` while that is
    /// still at `client.revision`, moving the revision on; `client_id`,
    /// creation time and registration origin never change. False when it did
    /// not apply: the client was deleted (it is never recreated) or changed
    /// since it was read.
    async fn update_oauth2_client(
        &self,
        client: &OAuth2Client,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// `update_oauth2_client` for a change that hands the client's delivery
    /// to an address the organization never confirmed: in the same
    /// transaction the client's application stops being operated by the
    /// organization, moving the application's revision on when it was. One
    /// that was not operated is left as it is.
    async fn update_client_ending_own_operation(
        &self,
        client: &OAuth2Client,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Add `client` as the client role of its stored application. An
    /// existing `client_id`, or an application that already has a client
    /// role, is `Error::Conflict` and nothing is written, so a new
    /// registration cannot take over another client. An application that
    /// does not exist, or is in another project, is refused.
    async fn create_oauth2_client(&self, client: &OAuth2Client, ctx: MutationContext)
    -> Result<()>;

    /// Delete an OAuth2 client and its resource access. Its application goes
    /// with it unless the application also holds a resource role.
    async fn delete_oauth2_client(&self, client_id: &str, ctx: MutationContext) -> Result<()>;

    /// List OAuth2 clients with pagination.
    async fn list_oauth2_clients(&self, offset: u64, limit: u64) -> Result<Vec<OAuth2Client>>;

    /// The names of the clients registered for each of `orgs`, as pairs of
    /// organization and client name, by organization then name; an
    /// organization without clients has none.
    async fn oauth2_client_names_of(
        &self,
        orgs: &[sid_core::models::OrgId],
    ) -> Result<Vec<(sid_core::models::OrgId, String)>>;

    /// The client role of application `id`, if it has one.
    async fn oauth2_client_of_application(
        &self,
        id: sid_core::models::ApplicationId,
    ) -> Result<Option<OAuth2Client>>;

    // === APPLICATIONS ===

    /// Store a new application with the roles it starts with, in one
    /// transaction: all of them or nothing. A role must name `app`. An
    /// existing application id, client id or resource indicator of the
    /// issuer is `Error::Conflict`.
    async fn create_application(
        &self,
        app: &sid_core::models::Application,
        client: Option<&OAuth2Client>,
        resource: Option<&sid_core::models::ProtectedResource>,
        ctx: MutationContext,
    ) -> Result<()>;

    /// The installation's own integration `kind`, if it was provisioned. At
    /// most one exists: creating a second is `Error::Conflict`.
    async fn system_application(
        &self,
        kind: sid_core::models::SystemIntegration,
    ) -> Result<Option<sid_core::models::Application>>;

    /// The pages of every application that registers any, those of a disabled
    /// client left out. Each replica reads them about once a second.
    async fn active_application_pages(&self) -> Result<Vec<sid_core::models::ApplicationPages>>;

    /// Applications of a project, oldest first.
    async fn list_applications_by_project(
        &self,
        project_id: ProjectId,
        offset: u64,
        limit: u64,
    ) -> Result<Vec<sid_core::models::Application>>;

    /// Store `app`'s name and whether the organization operates it over the
    /// stored application while that is still at `app.revision`, moving the
    /// revision on. Project and creation time never change. False when it did
    /// not apply: deleted or changed since it was read.
    async fn update_application(
        &self,
        app: &sid_core::models::Application,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Remove application `id` in one transaction: every session issued to
    /// its client ends with what it owes under `end`, its client role and
    /// every access that client held are deleted, its resource role is
    /// retired (its indicator stays reserved) and every access to it is
    /// deleted. Returns the ended sessions; `None`, changing nothing, when
    /// there was no such application.
    async fn delete_application(
        &self,
        id: sid_core::models::ApplicationId,
        end: &SessionEnd,
        ctx: MutationContext,
    ) -> Result<Option<Vec<Session>>>;

    // === PROTECTED RESOURCES ===

    /// Add `resource` as the resource role of its stored application. An
    /// application that already has one, or an indicator already registered
    /// (or retired) under the issuer, is `Error::Conflict`.
    async fn create_protected_resource(
        &self,
        resource: &sid_core::models::ProtectedResource,
        ctx: MutationContext,
    ) -> Result<()>;

    /// The resource role of application `id`, if it has one.
    async fn protected_resource_of_application(
        &self,
        id: sid_core::models::ApplicationId,
    ) -> Result<Option<sid_core::models::ProtectedResource>>;

    /// Every protected resource, retired ones included, oldest first.
    async fn list_protected_resources(
        &self,
        offset: u64,
        limit: u64,
    ) -> Result<Vec<sid_core::models::ProtectedResource>>;

    /// Store `resource` exactly as given (snapshot import): id, application,
    /// state and revision are kept, a retired one stays retired. Returns
    /// `false`, writing nothing, when that resource is already stored; a
    /// different resource holding its indicator under the issuer, or an
    /// application that already has another resource role, is
    /// `Error::Conflict`.
    async fn import_protected_resource(
        &self,
        resource: &sid_core::models::ProtectedResource,
        ctx: MutationContext,
    ) -> Result<bool>;

    // === RESOURCE ACCESS ===

    /// Give `access.client_id` access to `access.resource_id` with exactly
    /// `access.scopes`, replacing the scopes of an existing access (its
    /// creation time is kept). A missing client or resource, or a retired
    /// resource, is refused.
    async fn set_resource_access(
        &self,
        access: &sid_core::models::ResourceAccess,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Replace the scopes of the access `client_id` holds at `resource` with
    /// `scopes`, only while it still allows exactly `expected` (in any
    /// order). The comparison is part of the write: a change or a removal
    /// committed since `expected` was read stands. False, writing nothing
    /// and recording no completion, when the access allows other scopes or
    /// does not exist; it is never created here.
    async fn replace_resource_access_scopes(
        &self,
        client_id: &str,
        resource: sid_core::models::ResourceId,
        expected: &[String],
        scopes: &[String],
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Remove a client's access to a resource; false when it had none.
    async fn remove_resource_access(
        &self,
        client_id: &str,
        resource: sid_core::models::ResourceId,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Every access `client_id` holds, oldest first.
    async fn list_resource_access_by_client(
        &self,
        client_id: &str,
    ) -> Result<Vec<sid_core::models::ResourceAccess>>;

    /// Every access to `resource`, oldest first.
    async fn list_resource_access_by_resource(
        &self,
        resource: sid_core::models::ResourceId,
    ) -> Result<Vec<sid_core::models::ResourceAccess>>;

    // === ADMIN QUERY OPERATIONS ===

    /// Profiles `offset..offset + limit` in one total order, oldest first
    /// (creation time, then id), so consecutive pages cover every profile
    /// once. `offset` and `limit` fit a SQL BIGINT.
    async fn list_profiles(&self, offset: u64, limit: u64) -> Result<Vec<Profile>>;

    /// Count total profiles.
    async fn count_profiles(&self) -> Result<u64>;

    /// What the installation holds at `now`, counted in the store for its
    /// site summary: every profile, the local records of admitted external
    /// identities among them, the sessions stored and not expired at `now`,
    /// and the applications. Aggregates of one read, never kept counters.
    async fn site_counts(&self, now: Timestamp) -> Result<sid_core::models::SiteCounts>;

    /// One page of the user directory: the users matching `query.filter`
    /// (all when none), in the order of [`list_profiles`](Self::list_profiles),
    /// with the total of the whole matching set. The filter is applied before
    /// the page, with its values bound as parameters; the page's principals,
    /// emails and metadata are read in batches, a fixed number of queries per
    /// page. Closed and purged profiles are not part of the directory.
    async fn query_directory(
        &self,
        query: &sid_core::models::DirectoryQuery,
    ) -> Result<sid_core::models::DirectoryPage>;

    /// Profiles in `status` (for lifecycle jobs: closures due, purges due).
    async fn list_profiles_with_status(
        &self,
        status: sid_core::models::ProfileStatus,
    ) -> Result<Vec<Profile>>;

    /// List profiles with pending password migration (legacy hash → OPAQUE).
    async fn list_profiles_with_pending_migration(&self) -> Result<Vec<Profile>>;

    /// End a profile's legacy password migration: store `profile` (its
    /// migration flag cleared) over the revision it was read at and delete
    /// its legacy password hashes, in one transaction. `false` when the
    /// profile changed meanwhile: nothing is stored or deleted.
    async fn end_legacy_migration(&self, profile: &Profile, ctx: MutationContext) -> Result<bool>;

    // === REFRESH TOKEN OPERATIONS ===

    /// Insert a refresh token; an existing id or token hash is `Conflict`,
    /// never replaced.
    async fn create_refresh_token(&self, token: &RefreshToken, ctx: MutationContext) -> Result<()>;

    // Refresh lookup, rotation and revocation, and authorization codes, are
    // `GrantStore`'s.

    // === INITIAL ACCESS TOKEN OPERATIONS (DCR) ===

    /// Store a new initial access token; an existing id or hash is
    /// `Conflict`, so a revoked token is never reactivated by a repeated
    /// create and its registration count is never reset.
    async fn create_initial_access_token(
        &self,
        token: &InitialAccessToken,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Register a dynamically registered client against initial access token
    /// `iat`, in one transaction: the token is locked, one use is counted and
    /// `app` is inserted with `client` as its client role, or nothing is stored.
    ///
    /// Errors: `NotFound` (no such token), `Revoked`, `Expired`, `InvalidState`
    /// (client limit reached), `Conflict` (the application or `client_id`
    /// exists; a registration never replaces a client).
    async fn register_dynamic_client(
        &self,
        app: &sid_core::models::Application,
        client: &OAuth2Client,
        iat: InitialAccessTokenId,
        ctx: MutationContext,
    ) -> Result<()>;

    // === FIELD-ENCRYPTION KEY VERSIONS ===

    /// Every stored key version's derivation parameters, ascending by version.
    async fn list_key_versions(&self) -> Result<Vec<sid_keys::KeyVersionParams>>;

    /// Store a new key version. Returns `false`, writing nothing, when that
    /// version already exists: concurrent starters agree on one salt per version.
    async fn insert_key_version(
        &self,
        params: &sid_keys::KeyVersionParams,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Whether any profile holds an unexpired installation administrator
    /// assignment.
    async fn admin_exists(&self) -> Result<bool>;

    /// The installation's bootstrap policy: centrally managed once adopted,
    /// else self-managed.
    async fn bootstrap_policy(&self) -> Result<sid_core::models::BootstrapPolicy>;

    /// Record the installation as centrally managed, removing any stored
    /// admin claim in the same transaction, so no claim token is consumed
    /// afterwards on any replica. Never undone. Refused, changing nothing,
    /// while a local administrator exists (`LocalAdministrator`), unless it
    /// already is centrally managed (`AlreadyCentral`). Serializes with a
    /// concurrent claim: of the two, exactly one takes effect.
    async fn adopt_central_management(
        &self,
        ctx: MutationContext,
    ) -> Result<sid_core::models::CentralAdoption>;

    /// The installation's stored enrollment policy; `None` until one is set.
    async fn enrollment_policy(&self) -> Result<Option<sid_core::models::EnrollmentPolicy>>;

    /// How many times the installation's enrollment policy was committed: 0
    /// until one is set, then one more with every
    /// [`Self::set_enrollment_policy`] that commits, in that same
    /// transaction. Two committed changes never share a revision, and a
    /// change that did not commit (a refused one, a replayed command) leaves
    /// it as it was, so a reader holding a revision knows whether the policy
    /// it projected is still the stored one.
    async fn enrollment_policy_revision(&self) -> Result<u64>;

    /// Store `policy` as the installation's enrollment policy, replacing the
    /// one stored, with its audit entry in the same transaction. A
    /// domain-restricted mode without an allowed domain is refused
    /// (`Error::Validation`).
    async fn set_enrollment_policy(
        &self,
        policy: &sid_core::models::EnrollmentPolicy,
        ctx: MutationContext,
    ) -> Result<()>;

    /// The installation's stored browser-facing settings (public URL
    /// override, console address, session cookie scope); `None` until an
    /// administrator sets them, which reads as the defaults.
    async fn web_settings(&self) -> Result<Option<sid_core::models::WebSettings>>;

    /// Store `settings` in place of `expected`, the ones the caller read
    /// (`None`: never set), with its audit entry in the same transaction.
    /// With `end_browser`, every session holding a browser secret ends in
    /// that transaction too and owes what [`SessionEnd::owed`] names: a
    /// narrowed cookie scope leaves no secret shared under the former one
    /// usable, also after a crash. `false`, with nothing written, when the
    /// stored settings are no longer `expected`: the caller reads again, so a
    /// change never overwrites a concurrent one.
    async fn set_web_settings(
        &self,
        settings: &sid_core::models::WebSettings,
        expected: Option<&sid_core::models::WebSettings>,
        end_browser: Option<&SessionEnd>,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// The installation's stored login settings; `None` until an
    /// administrator sets them, which reads as the defaults.
    async fn login_settings(&self) -> Result<Option<sid_core::models::LoginSettings>>;

    /// Store `settings` as the installation's login settings in place of
    /// `expected`, the ones the caller read (`None`: never set), with its
    /// audit entry. A write that changes the admission decision or the status
    /// policy also advances the login policy epoch and ends the sessions it no
    /// longer admits, in the same transaction: a sign-in decided under the
    /// earlier settings no longer commits. A write of the stored settings
    /// unchanged, or one changing only the sources' local names, keeps the
    /// epoch and every session.
    /// `false`, with nothing written, when the stored settings are
    /// no longer `expected`: the caller reads again, so a change of one
    /// setting never overwrites a concurrent change of another. `false` as
    /// well for a write ending a comparison whose kept platform record
    /// ([`sid_core::models::LoginSettings::confirmed_record`]) is not of the
    /// site certificate held, read in the same transaction: a renewal
    /// landing meanwhile makes the confirmation stale. The enrollment
    /// policy is a record of its own and is not touched.
    async fn set_login_settings(
        &self,
        settings: &sid_core::models::LoginSettings,
        expected: Option<&sid_core::models::LoginSettings>,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Store exported login settings into a store that has none, with its
    /// audit entry. The login policy epoch is not advanced: it moves as a
    /// record of its own. The same settings stored before are `false`; other
    /// ones are a `Conflict`.
    async fn import_login_settings(
        &self,
        settings: &sid_core::models::LoginSettings,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// The installation's maintenance setting:
    /// [`sid_core::models::MaintenanceState::INITIAL`] until a transition
    /// commits.
    async fn maintenance_state(&self) -> Result<sid_core::models::MaintenanceState>;

    /// The installation's maintenance setting with the holder its current
    /// revision was set for, read together.
    async fn maintenance_holding(&self) -> Result<sid_core::models::MaintenanceHolding>;

    /// Move the installation's maintenance setting to `level` when it is
    /// still at `expected_revision`, advancing the revision, with its audit
    /// entry in the same transaction. A stale revision writes nothing and
    /// answers the stored setting. The transition serializes with every
    /// mutation commit: a change that commits after it sees the new level and
    /// is refused, and a change committed before it is complete when it
    /// returns. Moving to the level already stored still advances the
    /// revision, so each holder releases only the revision it acquired.
    /// `holder` is recorded with the new revision in the same commit; a
    /// transition without one leaves the new revision without a holder.
    async fn set_maintenance_state(
        &self,
        level: sid_core::models::MaintenanceLevel,
        expected_revision: u64,
        holder: Option<&str>,
        ctx: MutationContext,
    ) -> Result<sid_core::models::MaintenanceTransition>;

    /// The installation's enrollment as a site of the federation; `None`
    /// until the certificate the platform issued for its site was held.
    async fn site_enrollment(&self) -> Result<Option<sid_core::models::SiteEnrollment>>;

    /// Hold `enrollment` as the installation's site enrollment in place of
    /// `expected`, the one the caller read (`None`: none held), with its
    /// audit entry in the same transaction. `false`, with nothing written,
    /// when the held enrollment is no longer `expected`: of two concurrent
    /// renewals one is held and the other reads again. An enrollment outside
    /// [`sid_core::models::SiteEnrollment::check`] is refused
    /// (`Error::Validation`). Login settings and their epoch are records of
    /// their own and are not touched: a renewed certificate is not a change
    /// of whom the installation admits.
    async fn set_site_enrollment(
        &self,
        enrollment: &sid_core::models::SiteEnrollment,
        expected: Option<&sid_core::models::SiteEnrollment>,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// The disclosure kept for the admitted outside identity whose local
    /// Federated reference record is `local_reference`; `None` before its
    /// first entry disclosing anything. The id is this installation's own
    /// and is never sent to a federation partner.
    async fn admitted_disclosure(
        &self,
        local_reference: ProfileId,
    ) -> Result<Option<sid_core::models::admitted_disclosure::AdmittedDisclosure>>;

    /// Keep `disclosure` for its local reference record in place of `expected`,
    /// the one the caller read (`None`: none kept), with its audit entry in
    /// the same transaction. `false`, with nothing written, when the kept
    /// disclosure is no longer `expected`: of two concurrent admissions one
    /// is kept and the other merges again. A disclosure outside
    /// [`sid_core::models::admitted_disclosure::AdmittedDisclosure::check`]
    /// is refused (`Error::Validation`); one for an account that is not a
    /// Federated reference is refused (`Error::Validation`) too.
    async fn set_admitted_disclosure(
        &self,
        disclosure: &sid_core::models::admitted_disclosure::AdmittedDisclosure,
        expected: Option<&sid_core::models::admitted_disclosure::AdmittedDisclosure>,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// The installation's login policy epoch, advanced by every change of a
    /// policy a login is admitted under; `None` until the first change.
    async fn export_login_policy_epoch(&self) -> Result<Option<i64>>;

    /// Store an exported login policy epoch into a store that has none. The
    /// same epoch stored before is `false`; another one is a `Conflict`.
    async fn import_login_policy_epoch(&self, epoch: i64, ctx: MutationContext) -> Result<bool>;

    /// The account the installation prepared for its first administrator,
    /// and whether its claim was completed; `None` until one is prepared.
    /// The identifier never changes once prepared. The prepared account is a
    /// stored profile with no login, credential or right. The claim is
    /// completed by the registration that consumes it
    /// ([`sid_core::models::RegistrationTarget::InstanceClaim`]): that commit
    /// completes this very profile with its sign-in and the administrator
    /// assignment, and creates no other. Nothing afterwards changes this
    /// record: not granting or revoking the administrator role, and not the
    /// account's removal. What anyone may do now is decided by the current
    /// assignments, never by this.
    async fn administrative_work(&self) -> Result<Option<sid_core::models::AdministrativeWork>>;

    /// Prepare the installation's administrative account when none is
    /// prepared: `candidate` is stored as its empty profile and recorded as
    /// the account, in one transaction. Answers the prepared identifier:
    /// concurrent first starts agree on the first one stored, and a losing
    /// candidate is not stored. Refused (`InvalidState`) on a centrally
    /// managed installation, which prepares none.
    async fn prepare_administrative_work(
        &self,
        candidate: &sid_core::models::Profile,
        ctx: MutationContext,
    ) -> Result<ProfileId>;

    /// Create a centrally managed installation's administrative Work for the
    /// administrator `holder` when none is recorded: `candidate` is stored as
    /// its empty profile, recorded as the Work with `holder` and made an
    /// installation administrator, with the audit, in one transaction.
    /// Answers the recorded Work: concurrent steps agree on
    /// the first one stored, a losing candidate is not stored, and a repeat
    /// writes nothing (an assignment revoked since is not granted again).
    /// Refused (`InvalidState`) on a self-managed installation, whose Work
    /// is prepared for its claim.
    async fn create_installation_work(
        &self,
        candidate: &sid_core::models::Profile,
        holder: ProfileId,
        ctx: MutationContext,
    ) -> Result<sid_core::models::AdministrativeWork>;

    /// Record `work` in a store restored from a snapshot. The same record
    /// held before is `false`; a prepared one whose claim the snapshot
    /// completed becomes claimed; another account, or a claimed record the
    /// snapshot holds unclaimed, is a `Conflict`.
    async fn import_administrative_work(
        &self,
        work: sid_core::models::AdministrativeWork,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// The installation's own organization, once created.
    async fn instance_organization(&self) -> Result<Option<sid_core::models::Organization>>;

    /// Store `org` as the installation's own organization. Returns `false`,
    /// writing nothing, when one already exists: concurrent first starts
    /// agree on the first one stored.
    async fn insert_instance_organization(
        &self,
        org: &sid_core::models::Organization,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Hold `org` as an organization this installation issues to: a
    /// reference holding its identity alone, never a lifecycle, a domain or
    /// local management. Returns whether it was written; one already held
    /// writes nothing. The installation's own organization is never a
    /// reference: naming it is a `Conflict`.
    async fn insert_organization_reference(
        &self,
        org: &sid_core::models::OrganizationReference,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// The organizations held as references, in identifier order.
    async fn organization_references(&self)
    -> Result<Vec<sid_core::models::OrganizationReference>>;

    /// Give every client that belongs to no organization `org_id`; returns
    /// how many were assigned. Clients already in an organization keep it.
    async fn assign_unowned_clients(
        &self,
        org_id: sid_core::models::OrgId,
        ctx: MutationContext,
    ) -> Result<u64>;

    /// The binding of `profile_id` to `scope`, allocated (with the profile's
    /// next binding index, recorded under `ctx`) when the profile has none
    /// there yet. Of concurrent first uses exactly one allocates and every
    /// caller gets that binding. Refreshes `last_used_at`.
    async fn service_binding(
        &self,
        profile_id: ProfileId,
        scope: &sid_core::models::BindingScope,
        ctx: MutationContext,
    ) -> Result<sid_core::models::ServiceBinding>;

    /// Every binding of `profile_id`, ordered by index (snapshot export).
    async fn list_service_bindings(
        &self,
        profile_id: ProfileId,
    ) -> Result<Vec<sid_core::models::ServiceBinding>>;

    /// Store a binding exported from another instance, keeping its id and
    /// index so every client keeps its `sub`. `false` when that exact binding
    /// is already stored; another binding holding its profile and scope or its
    /// profile and index is `Error::Conflict` and nothing is written.
    async fn import_service_binding(
        &self,
        binding: &sid_core::models::ServiceBinding,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// The binding of `profile_id` to `scope` if one was allocated; allocates nothing.
    async fn find_service_binding(
        &self,
        profile_id: ProfileId,
        scope: &sid_core::models::BindingScope,
    ) -> Result<Option<sid_core::models::ServiceBinding>>;

    /// The binding `id` names, when a recipient states the subject it knows.
    /// Whether that recipient is the binding's own is the caller's to check.
    async fn service_binding_by_id(
        &self,
        id: sid_core::models::BindingId,
    ) -> Result<Option<sid_core::models::ServiceBinding>>;

    /// Credentials of one type across all profiles, ordered by id, `limit`
    /// at a time after `after` (for maintenance passes such as sealing
    /// secrets stored before field encryption).
    async fn list_credentials_by_type(
        &self,
        credential_type: CredentialType,
        after: Option<CredentialId>,
        limit: u32,
    ) -> Result<Vec<Credential>>;

    /// Get an initial access token by ID.
    async fn get_initial_access_token(
        &self,
        id: InitialAccessTokenId,
    ) -> Result<Option<InitialAccessToken>>;

    /// Get an initial access token by its hash.
    async fn get_initial_access_token_by_hash(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<InitialAccessToken>>;

    /// List initial access tokens for a project.
    async fn list_initial_access_tokens_by_project(
        &self,
        project_id: ProjectId,
    ) -> Result<Vec<InitialAccessToken>>;

    /// Revoke an initial access token by ID.
    async fn revoke_initial_access_token(
        &self,
        id: InitialAccessTokenId,
        ctx: MutationContext,
    ) -> Result<()>;

    // === ROLE OPERATIONS (RBAC) ===

    /// Get a role by ID.
    async fn get_role(&self, id: RoleId) -> Result<Option<Role>>;

    /// The stored roles among `ids`, in one read and in no particular order;
    /// an id naming no role is left out.
    async fn get_roles(&self, ids: &[RoleId]) -> Result<Vec<Role>>;

    /// Get a role by name within a project.
    async fn get_role_by_name(&self, project_id: ProjectId, name: &str) -> Result<Option<Role>>;

    /// Store a new role. An existing role, or another role of the project
    /// with the same key or name, is never replaced (`Conflict`).
    async fn create_role(&self, role: &Role, ctx: MutationContext) -> Result<()>;

    /// Store `role`'s name, description, group, permissions and update time
    /// while the stored role is still at `role.revision`, moving the revision
    /// on. False when it did not apply: the role was deleted (it is never
    /// recreated) or changed since it was read. Its key and project never
    /// change.
    async fn update_role(&self, role: &Role, ctx: MutationContext) -> Result<bool>;

    /// [`update_role`](Self::update_role) only while `fence` still holds, in
    /// the same transaction, with the role locked against concurrent
    /// assignment: the editor's authority exists unexpired at the checked
    /// revision, and when the edit adds permissions, the role's assignments
    /// carrying an approved ceiling are exactly the checked ones. A broken
    /// fence is `Fenced`, nothing written.
    async fn update_role_fenced(
        &self,
        role: &Role,
        fence: &sid_core::models::RoleEditFence,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Delete a role by ID.
    async fn delete_role(&self, id: RoleId, ctx: MutationContext) -> Result<()>;

    /// List roles in a project.
    async fn list_roles(&self, project_id: ProjectId) -> Result<Vec<Role>>;

    // === GROUP OPERATIONS ===

    /// Get a group by ID.
    async fn get_group(&self, id: GroupId) -> Result<Option<Group>>;

    /// Store a new group. An existing group, or another group of the project
    /// with the same name, is never replaced (`Conflict`).
    async fn create_group(&self, group: &Group, ctx: MutationContext) -> Result<()>;

    /// Set a stored group's description, touching nothing else. False when
    /// the group does not exist (a deleted group is never recreated).
    async fn set_group_description(
        &self,
        id: GroupId,
        description: Option<&str>,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Delete a group by ID.
    async fn delete_group(&self, id: GroupId, ctx: MutationContext) -> Result<()>;

    /// List groups in a project.
    async fn list_groups(&self, project_id: ProjectId) -> Result<Vec<Group>>;

    /// Add a profile to a group.
    async fn add_to_group(&self, member: &GroupMember, ctx: MutationContext) -> Result<()>;

    /// Remove a profile from a group.
    async fn remove_from_group(
        &self,
        group_id: GroupId,
        profile_id: ProfileId,
        ctx: MutationContext,
    ) -> Result<()>;

    /// List members of a group.
    async fn list_group_members(&self, group_id: GroupId) -> Result<Vec<GroupMember>>;

    /// List groups a profile belongs to.
    async fn list_groups_for_profile(&self, profile_id: ProfileId) -> Result<Vec<Group>>;

    /// The assignments on record to a group or of an account, each with
    /// whose it is, whether or not it gives membership now (a connector's
    /// gives none while the directory resource it rests on is inactive or
    /// deleted). [`Self::list_group_members`] and
    /// [`Self::list_groups_for_profile`] are the memberships they give.
    async fn list_group_assignments(
        &self,
        of: sid_core::models::AssignmentsOf,
    ) -> Result<Vec<sid_core::models::GroupAssignment>>;

    // === ROLE ASSIGNMENT OPERATIONS ===

    /// Store a new role assignment; an existing one is never replaced
    /// (`Conflict`).
    async fn create_role_assignment(
        &self,
        assignment: &RoleAssignment,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Delete a role assignment. The last installation administrator
    /// assignment is kept (`InvalidState`), decided in the same transaction
    /// as concurrent removals.
    async fn delete_role_assignment(
        &self,
        id: RoleAssignmentId,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Store an exported role assignment as recorded, its holder unchanged (a
    /// restored connector's revision already counts it). The same one stored
    /// before is `false` with nothing written; another is a `Conflict`.
    async fn import_role_assignment(
        &self,
        assignment: &RoleAssignment,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// The role assignment `id`, with its envelope and provenance.
    async fn get_role_assignment(&self, id: RoleAssignmentId) -> Result<Option<RoleAssignment>>;

    /// Store a new administered assignment only while `fence` still holds,
    /// in the same transaction: its basis exists unexpired at the checked
    /// revision, the role is at the checked revision and the recipient's
    /// group membership holds. A broken fence is `Fenced`, an existing id
    /// `Conflict`; nothing is written either way.
    async fn create_role_assignment_fenced(
        &self,
        assignment: &RoleAssignment,
        fence: &sid_core::models::AssignmentFence,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Delete an administered assignment only while `fence` still holds;
    /// false, writing nothing, when no such assignment exists.
    async fn delete_role_assignment_fenced(
        &self,
        id: RoleAssignmentId,
        fence: &sid_core::models::AssignmentFence,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// The assignments of `set` with its revision, read together: the
    /// revision this exact content is at, 0 for a set never changed. Every
    /// write that stores or removes an assignment of the set moves it in the
    /// same transaction; an emptied set keeps its revision.
    async fn role_assignment_set(
        &self,
        set: &sid_core::models::AssignmentSet,
    ) -> Result<(u64, Vec<RoleAssignment>)>;

    /// Commit `change` in one transaction, answering the set's new revision:
    /// only while the set is at `change.expected_revision`
    /// (`AssignmentSetChanged` otherwise) and every fence holds (`Fenced`),
    /// each deletion still naming an assignment of the set
    /// (`AssignmentSetChanged` otherwise) and the last installation
    /// administrator assignment kept (`InvalidState`). The commit moves the
    /// set to exactly `expected_revision + 1`, even when nothing else
    /// changes, so a caller records the outcome before it commits. Nothing
    /// is written on any refusal.
    async fn replace_role_assignments(
        &self,
        change: &sid_core::models::AssignmentSetChange,
        ctx: MutationContext,
    ) -> Result<u64>;

    /// List role assignments for a profile.
    async fn list_role_assignments_for_profile(
        &self,
        profile_id: ProfileId,
    ) -> Result<Vec<RoleAssignment>>;

    /// List role assignments for a group.
    async fn list_role_assignments_for_group(
        &self,
        group_id: GroupId,
    ) -> Result<Vec<RoleAssignment>>;

    /// The role assignments a profile holds: its own and those of every group
    /// it is a member of, in one read whatever the number of groups.
    async fn list_role_assignments_held_by_profile(
        &self,
        profile_id: ProfileId,
    ) -> Result<Vec<RoleAssignment>>;

    /// List role assignments for a machine user.
    async fn list_role_assignments_for_machine_user(
        &self,
        machine_user_id: MachineUserId,
    ) -> Result<Vec<RoleAssignment>>;

    /// List role assignments held by the OAuth client `client_id` as its own
    /// principal. An assignment goes with its client.
    async fn list_role_assignments_for_oauth_client(
        &self,
        client_id: &str,
    ) -> Result<Vec<RoleAssignment>>;

    /// A provisioning connector's role assignments, expired ones included.
    async fn list_role_assignments_for_provisioning_connector(
        &self,
        connector_id: ProvisioningConnectorId,
    ) -> Result<Vec<RoleAssignment>>;

    /// List the assignments of the role `role_id`, whatever principal holds them.
    async fn list_role_assignments_for_role(&self, role_id: RoleId) -> Result<Vec<RoleAssignment>>;

    /// The assignments of `role_id` made to `profile_ids` themselves, expired
    /// ones included, read in one batch, not one read per profile. What a
    /// profile holds through a group is not among them. Order unspecified.
    async fn role_assignments_of_profiles(
        &self,
        role_id: RoleId,
        profile_ids: &[ProfileId],
    ) -> Result<Vec<RoleAssignment>>;

    /// List role assignments expiring within the given number of hours (or already expired).
    async fn list_expiring_role_assignments(
        &self,
        within_hours: i64,
    ) -> Result<Vec<RoleAssignment>>;

    /// Delete all expired role assignments and return them. Each deleted
    /// assignment owes its [`RoleAssignment::expired_event`], committed in the
    /// same transaction as the deletion.
    async fn cleanup_expired_role_assignments(
        &self,
        ctx: MutationContext,
    ) -> Result<Vec<RoleAssignment>>;

    // === CEDAR POLICY OPERATIONS ===

    /// Get a Cedar policy by ID.
    async fn get_cedar_policy(&self, id: CedarPolicyId) -> Result<Option<CedarPolicy>>;

    /// Store a new Cedar policy; an existing id is `Conflict`, never an update.
    async fn create_cedar_policy(&self, policy: &CedarPolicy, ctx: MutationContext) -> Result<()>;

    /// Store `policy`'s description, text, effect, enabled flag and update time
    /// while the stored policy is still at `policy.revision`, moving the
    /// revision on. False when it did not apply: the policy was deleted (it is
    /// never recreated) or changed since it was read, so a stale copy never
    /// re-enables a policy an administrator disabled.
    async fn update_cedar_policy(&self, policy: &CedarPolicy, ctx: MutationContext)
    -> Result<bool>;

    /// Delete a Cedar policy by ID.
    async fn delete_cedar_policy(&self, id: CedarPolicyId, ctx: MutationContext) -> Result<()>;

    /// The Cedar policies `scope` owns, not those of the scopes it is part of.
    async fn list_cedar_policies(&self, scope: PolicyScope) -> Result<Vec<CedarPolicy>>;

    // === PROFILE METADATA OPERATIONS ===

    /// Get a single metadata entry for a profile.
    async fn get_profile_metadata(
        &self,
        profile_id: ProfileId,
        key: &str,
    ) -> Result<Option<ProfileMetadata>>;

    /// Set a metadata entry for a profile (upsert).
    async fn set_profile_metadata(
        &self,
        metadata: &ProfileMetadata,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Delete a metadata entry for a profile.
    async fn delete_profile_metadata(
        &self,
        profile_id: ProfileId,
        key: &str,
        ctx: MutationContext,
    ) -> Result<()>;

    /// List all metadata entries for a profile.
    async fn list_profile_metadata(&self, profile_id: ProfileId) -> Result<Vec<ProfileMetadata>>;

    // === DEVICE MANAGEMENT OPERATIONS ===

    /// Store a new device; an existing id is `Conflict`, never an update.
    async fn create_device(&self, device: &Device, ctx: MutationContext) -> Result<()>;

    /// Set a stored device's display name, touching nothing else. False when
    /// the device does not exist (a removed device is never recreated).
    async fn rename_device(
        &self,
        id: DeviceId,
        display_name: Option<&str>,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Trust or distrust a stored device. Trusting it counts the profile's
    /// trusted devices in the same transaction as the change, so concurrent
    /// requests cannot exceed `max_trusted`; a trusted device is at least
    /// `trusted` assurance and a distrusted one drops back to `recognized`.
    async fn set_device_trust(
        &self,
        id: DeviceId,
        trusted: bool,
        max_trusted: usize,
        ctx: MutationContext,
    ) -> Result<DeviceTrustChange>;

    /// Get a device by ID.
    async fn get_device(&self, id: DeviceId) -> Result<Option<Device>>;

    /// List all devices for a profile.
    async fn list_devices_by_profile(&self, profile_id: ProfileId) -> Result<Vec<Device>>;

    /// Remove device `id` and end every session bound to it in the same
    /// transaction, each with what it owes under `end`; returns the ended
    /// sessions. A missing device changes nothing.
    async fn delete_device(
        &self,
        id: DeviceId,
        end: &SessionEnd,
        ctx: MutationContext,
    ) -> Result<Vec<Session>>;

    /// Get a device by fingerprint hash (for recognition).
    async fn get_device_by_fingerprint(
        &self,
        profile_id: ProfileId,
        fingerprint_hash: &str,
    ) -> Result<Option<Device>>;

    // === DEVICE ATTESTATION OPERATIONS ===

    /// Commit a finished device-key ceremony as one transaction: the target
    /// is as the ceremony found it (a new device is created, an existing one
    /// is still the owner's and has no live key and no binding other than
    /// the revoked one it had, a rotated one still holds exactly `current`
    /// of `current_key`); the binding is stored, a rotation retiring the old
    /// one; and `ctx` (its fence, normally the owner's sign-in, and the
    /// ceremony it consumes) commits with it. A target changed meanwhile is
    /// `Conflict`, a removed device `NotFound`, a fence that no longer holds
    /// `Fenced`; nothing commits then.
    async fn commit_device_enrollment(
        &self,
        enrollment: &DeviceEnrollment,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Restore the key binding `attestation` as the snapshot holds it, live
    /// or revoked, onto its device, which must exist and be its Profile's;
    /// `key_thumbprint` is the RFC 7638 thumbprint the caller derived from
    /// its key. Returns `false`, writing nothing, when exactly this binding
    /// is already stored; another binding of the device is a `Conflict`,
    /// never replaced.
    async fn import_device_attestation(
        &self,
        attestation: &DeviceAttestation,
        key_thumbprint: &str,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Revoke a device's live attestation and, in the same transaction, stop
    /// counting the device as hardware-attested. False when there is none.
    async fn revoke_device_attestation(
        &self,
        device_id: DeviceId,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Get a device attestation by ID.
    async fn get_device_attestation(
        &self,
        id: DeviceAttestationId,
    ) -> Result<Option<DeviceAttestation>>;

    /// The key binding of a device, live or revoked: a device holds at most
    /// one, read by its device.
    async fn get_device_attestation_by_device_id(
        &self,
        device_id: DeviceId,
    ) -> Result<Option<DeviceAttestation>>;

    /// List all attestations for a profile.
    async fn list_device_attestations_by_profile(
        &self,
        profile_id: ProfileId,
    ) -> Result<Vec<DeviceAttestation>>;

    /// Delete a device attestation by device ID (revoke key).
    async fn delete_device_attestation(
        &self,
        device_id: DeviceId,
        ctx: MutationContext,
    ) -> Result<()>;

    // === DEVICE AUTHORIZATION OPERATIONS (RFC 8628) ===

    /// Store a new device authorization request. An existing id, device code
    /// or user code is never replaced (`Conflict`).
    async fn create_device_auth_code(
        &self,
        code: &DeviceAuthorizationCode,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Get a device authorization code by device code hash.
    async fn get_device_auth_by_device_code_hash(
        &self,
        device_code_hash: &[u8],
    ) -> Result<Option<DeviceAuthorizationCode>>;

    /// Get a device authorization code by user code.
    async fn get_device_auth_by_user_code(
        &self,
        user_code: &str,
    ) -> Result<Option<DeviceAuthorizationCode>>;

    /// Record the user's decision on request `id` while it is pending and not
    /// expired. False when it was decided first, expired or unknown: of two
    /// concurrent decisions one applies.
    async fn decide_device_auth(
        &self,
        id: DeviceAuthCodeId,
        decision: sid_core::models::DeviceAuthDecision,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Record a poll of request `id`, in one step with concurrent polls: a
    /// poll sooner than the interval after the previous one is `SlowDown` and
    /// grows the interval by 5 seconds (RFC 8628 §3.5).
    async fn record_device_poll(
        &self,
        id: DeviceAuthCodeId,
        ctx: MutationContext,
    ) -> Result<sid_core::models::DevicePoll>;

    /// Redeem the authorized, unexpired request with `device_code_hash`
    /// exactly once: in one transaction mark it redeemed with `session`, and
    /// store `session` and `refresh_token`. Of concurrent or repeated
    /// redemptions one gets `Redeemed`; the others store nothing.
    async fn redeem_device_code(
        &self,
        device_code_hash: &[u8],
        session: &Session,
        refresh_token: &RefreshToken,
        ctx: MutationContext,
    ) -> Result<sid_core::models::DeviceCodeRedemption>;

    /// Delete expired device authorization codes. Returns count deleted.
    async fn cleanup_expired_device_auth_codes(&self, ctx: MutationContext) -> Result<u64>;

    /// Every device authorization code as stored, decided and redeemed ones
    /// included, ordered by id.
    async fn export_device_auth_codes(&self) -> Result<Vec<DeviceAuthorizationCode>>;

    // === PROFILE GRANT OPERATIONS ===

    /// Get a profile grant by ID.
    async fn get_profile_grant(&self, id: ProfileGrantId) -> Result<Option<ProfileGrant>>;

    /// Insert a new profile grant; an existing id is `Conflict`, never replaced.
    async fn create_profile_grant(&self, grant: &ProfileGrant, ctx: MutationContext) -> Result<()>;

    /// Delete a profile grant by ID.
    async fn delete_profile_grant(&self, id: ProfileGrantId, ctx: MutationContext) -> Result<()>;

    /// List all grants for a profile (across all projects).
    async fn list_profile_grants_for_profile(
        &self,
        profile_id: ProfileId,
    ) -> Result<Vec<ProfileGrant>>;

    /// List all grants in a project.
    async fn list_profile_grants_for_project(
        &self,
        project_id: ProjectId,
    ) -> Result<Vec<ProfileGrant>>;

    // === UPSTREAM PROVIDER OPERATIONS ===

    /// Get an upstream provider by ID.
    async fn get_upstream_provider(
        &self,
        id: UpstreamProviderId,
    ) -> Result<Option<UpstreamProvider>>;

    /// Insert a new upstream provider; an existing id is `Conflict`, never replaced.
    async fn create_upstream_provider(
        &self,
        provider: &UpstreamProvider,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Write `provider` over the revision it was read at and move the
    /// revision on; `false` when it was deleted or changed since.
    async fn update_upstream_provider(
        &self,
        provider: &UpstreamProvider,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Delete an upstream provider by ID.
    async fn delete_upstream_provider(
        &self,
        id: UpstreamProviderId,
        ctx: MutationContext,
    ) -> Result<()>;

    /// List enabled upstream providers (for login screen).
    async fn list_enabled_upstream_providers(&self) -> Result<Vec<UpstreamProvider>>;

    /// Every upstream provider, enabled or not, by display order then id
    /// (administration and export).
    async fn list_upstream_providers(&self) -> Result<Vec<UpstreamProvider>>;

    // === UPSTREAM IDENTITY OPERATIONS ===

    /// Find upstream identity by provider + upstream subject (for returning users).
    async fn get_upstream_identity_by_provider_subject(
        &self,
        provider_id: UpstreamProviderId,
        upstream_subject: &str,
    ) -> Result<Option<UpstreamIdentity>>;

    /// Link a new upstream identity; an existing id or provider subject is
    /// `Conflict`, never relinked to another profile.
    async fn create_upstream_identity(
        &self,
        identity: &UpstreamIdentity,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Record a login through a linked identity: cached claims replaced, the
    /// login counted in place. `false` when the link was removed.
    async fn record_upstream_login(
        &self,
        id: UpstreamIdentityId,
        login: &UpstreamLogin,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// List all upstream identities for a profile.
    async fn list_upstream_identities_by_profile(
        &self,
        profile_id: ProfileId,
    ) -> Result<Vec<UpstreamIdentity>>;

    /// Delete an upstream identity by ID.
    async fn delete_upstream_identity(
        &self,
        id: UpstreamIdentityId,
        ctx: MutationContext,
    ) -> Result<()>;

    // === PERSONAL ACCESS TOKEN ===

    /// Get a PAT by ID.
    async fn get_pat(&self, id: PatId) -> Result<Option<PersonalAccessToken>>;

    /// Get a PAT by its SHA-256 token hash.
    async fn get_pat_by_token_hash(&self, token_hash: &str) -> Result<Option<PersonalAccessToken>>;

    /// Store a new PAT. An existing id is refused with `Error::Conflict` (a
    /// create never replaces, so a revoked token cannot come back). With
    /// `active_limit`, a profile already holding that many active PATs is
    /// refused with `Error::ResourceExhausted`; the count and the insert are
    /// one step for concurrent creates of one profile.
    async fn create_pat(
        &self,
        pat: &PersonalAccessToken,
        active_limit: Option<u64>,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Record a use of a PAT that is active and not expired. Returns
    /// `false`, writing nothing, otherwise: a token revoked or expired since it
    /// was read neither counts a use nor becomes usable again.
    async fn record_pat_use(
        &self,
        id: PatId,
        ip: Option<&str>,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Revoke a PAT that is not revoked yet; `false` (nothing written, nothing
    /// audited) when it is already revoked or does not exist, so the first
    /// revocation's time and actor stay on record.
    async fn revoke_pat(&self, id: PatId, revoked_by: &str, ctx: MutationContext) -> Result<bool>;

    /// List all PATs for a profile.
    async fn list_pats_by_profile(&self, profile_id: ProfileId)
    -> Result<Vec<PersonalAccessToken>>;

    /// List all PATs (admin).
    async fn list_all_pats(&self) -> Result<Vec<PersonalAccessToken>>;

    /// Count active PATs for a profile (for limit enforcement).
    async fn count_active_pats_by_profile(&self, profile_id: ProfileId) -> Result<u64>;

    /// Atomically revoke all active PATs for a profile. Returns count of revoked tokens.
    ///
    /// Uses `UPDATE ... WHERE profile_id = ? AND status = 'active'` — no TOCTOU race.
    /// Used by cascade revocation (profile deletion/suspension).
    async fn revoke_active_pats_by_profile(
        &self,
        profile_id: ProfileId,
        revoked_by: &str,
        ctx: MutationContext,
    ) -> Result<u64>;

    /// Revoke PATs unused for more than `days` and return count of revoked tokens.
    ///
    /// A PAT is considered unused if `last_used_at` is `None` and `created_at`
    /// is older than `days`, or if `last_used_at` is older than `days` ago.
    /// Only revokes tokens in Active status.
    async fn revoke_unused_pats(&self, days: u32, ctx: MutationContext) -> Result<u64>;

    // === MACHINE USER OPERATIONS ===

    /// Get a machine user by ID.
    async fn get_machine_user(&self, id: MachineUserId) -> Result<Option<MachineUser>>;

    /// Get a machine user by client_id.
    async fn get_machine_user_by_client_id(&self, client_id: &str) -> Result<Option<MachineUser>>;

    /// Store a new machine user. An existing id is refused with
    /// `Error::Conflict`: a create never replaces, so it cannot revive a
    /// deleted or suspended one.
    async fn create_machine_user(&self, mu: &MachineUser, ctx: MutationContext) -> Result<()>;

    /// Update a machine user's settings (display name, description, scopes,
    /// roles, restrictions, token lifetime, expiry) from `mu`. Its status and
    /// last use stay as stored, so a concurrent suspension is not undone.
    /// Returns `false`, writing nothing, when it is missing or deleted.
    async fn update_machine_user(&self, mu: &MachineUser, ctx: MutationContext) -> Result<bool>;

    /// Move a machine user from `from` to `to`. Returns `false`, writing
    /// nothing, when its status is no longer `from`.
    async fn transition_machine_user(
        &self,
        id: MachineUserId,
        from: MachineUserStatus,
        to: MachineUserStatus,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Delete a machine user (soft delete — sets status=deleted).
    async fn delete_machine_user(&self, id: MachineUserId, ctx: MutationContext) -> Result<()>;

    /// List machine users in a project.
    async fn list_machine_users_by_project(
        &self,
        project_id: ProjectId,
    ) -> Result<Vec<MachineUser>>;

    // === MACHINE USER CREDENTIAL OPERATIONS ===

    /// Get a credential by kid.
    async fn get_machine_credential_by_kid(
        &self,
        kid: &str,
    ) -> Result<Option<MachineUserCredential>>;

    /// Store a new credential. An existing kid is refused with
    /// `Error::Conflict`. With `active_limit`, a machine user already holding
    /// that many credentials that still authenticate (active or in grace, and
    /// not past their end) is refused with `Error::ResourceExhausted`. The
    /// count and the insert are one step for concurrent adds.
    async fn add_machine_credential(
        &self,
        cred: &MachineUserCredential,
        active_limit: Option<u64>,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Rotate in one transaction: move `old_kid` of `machine_user_id`, active
    /// or expired, to its grace period ending at `grace_until` (or at its own
    /// earlier expiry) and store `new`. Returns `false`, writing nothing, when
    /// `old_kid` is not such a credential of that machine user (revoked,
    /// already rotated, someone else's).
    async fn rotate_machine_credential(
        &self,
        machine_user_id: MachineUserId,
        old_kid: &str,
        new: &MachineUserCredential,
        grace_until: Timestamp,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Revoke a credential of `machine_user_id`. Returns `false`, writing
    /// nothing, when it has no unrevoked credential with that kid.
    async fn revoke_machine_credential(
        &self,
        machine_user_id: MachineUserId,
        kid: &str,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Record that the active credential `kid` expired by `now`, with the work
    /// its announcement owes. Returns `false`, writing nothing, when `kid` is
    /// not active or has not expired, so one expiry is recorded, and
    /// announced, once.
    async fn expire_machine_credential(
        &self,
        kid: &str,
        now: Timestamp,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// List credentials for a machine user.
    async fn list_machine_credentials_by_user(
        &self,
        id: MachineUserId,
    ) -> Result<Vec<MachineUserCredential>>;

    /// List all active machine credentials expiring within `within_days` days,
    /// plus those past their expiry not yet recorded as expired.
    ///
    /// Used by the background credential expiry scanner.
    async fn list_expiring_machine_credentials(
        &self,
        within_days: u32,
    ) -> Result<Vec<MachineUserCredential>>;

    // === PROVISIONING CONNECTOR OPERATIONS ===

    /// Get a provisioning connector by id, whatever its state.
    async fn get_provisioning_connector(
        &self,
        id: ProvisioningConnectorId,
    ) -> Result<Option<ProvisioningConnector>>;

    /// The connector whose OAuth `client_id` this is, whatever its state.
    async fn get_provisioning_connector_by_client_id(
        &self,
        client_id: &str,
    ) -> Result<Option<ProvisioningConnector>>;

    /// An organization's provisioning connectors, retired ones included.
    async fn list_provisioning_connectors(
        &self,
        org_id: OrgId,
    ) -> Result<Vec<ProvisioningConnector>>;

    /// Every organization's provisioning connectors, retired ones included,
    /// for an instance transfer.
    async fn export_provisioning_connectors(&self) -> Result<Vec<ProvisioningConnector>>;

    /// Store a new connector. An existing id is refused with
    /// `Error::Conflict`: a create never replaces.
    async fn create_provisioning_connector(
        &self,
        connector: &ProvisioningConnector,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Rename a connector that is still at `revision`, advancing it. Returns
    /// `false`, writing nothing, when it is missing, retired or has changed
    /// since (another revision).
    async fn rename_provisioning_connector(
        &self,
        id: ProvisioningConnectorId,
        revision: i64,
        display_name: &str,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Move a connector from `from` to `to`, advancing its revision. Retiring
    /// revokes its usable credentials in the same transaction; disabling keeps
    /// them, so enabling again needs no new credential. Returns `false`,
    /// writing nothing, when its state is no longer `from` or the change is
    /// not a lifecycle step ([`ConnectorState::may_become`]).
    async fn transition_provisioning_connector(
        &self,
        id: ProvisioningConnectorId,
        from: ConnectorState,
        to: ConnectorState,
        ctx: MutationContext,
    ) -> Result<bool>;

    // === PROVISIONING CREDENTIAL OPERATIONS ===

    /// Store a new credential of an active connector. An existing id or
    /// verifier is refused with `Error::Conflict`; a connector already holding
    /// [`MAX_USABLE_CONNECTOR_CREDENTIALS`](sid_core::models::provisioning_connector::MAX_USABLE_CONNECTOR_CREDENTIALS)
    /// usable credentials with `Error::ResourceExhausted`. The state check,
    /// the count and the insert are one step for concurrent adds. Returns
    /// `false`, writing nothing, when the connector is missing or not active.
    async fn add_provisioning_credential(
        &self,
        credential: &ProvisioningCredential,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Rotate in one transaction: `old` of `connector_id` goes from active to
    /// its grace period ending at `grace_until`, and `new` is stored. Returns
    /// `false`, writing nothing, when `old` is not an active credential of
    /// that connector or the connector is not active.
    async fn rotate_provisioning_credential(
        &self,
        connector_id: ProvisioningConnectorId,
        old: ProvisioningCredentialId,
        new: &ProvisioningCredential,
        grace_until: Timestamp,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Revoke a usable credential of `connector_id` at once, with no grace.
    /// Returns `false`, writing nothing, when it has no usable credential
    /// with that id.
    async fn revoke_provisioning_credential(
        &self,
        connector_id: ProvisioningConnectorId,
        id: ProvisioningCredentialId,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// A connector's credentials, revoked ones included (verifiers only).
    async fn list_provisioning_credentials(
        &self,
        connector_id: ProvisioningConnectorId,
    ) -> Result<Vec<ProvisioningCredential>>;

    /// Store an exported credential as it was, whatever the state of it and
    /// its stored connector. The same credential stored before is `false`
    /// with nothing written; another under its id or verifier is a
    /// `Conflict`.
    async fn import_provisioning_credential(
        &self,
        credential: &ProvisioningCredential,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// The credential stored with `verifier` and its connector, whatever
    /// their states: the caller decides usability at the time of use.
    async fn find_provisioning_credential(
        &self,
        verifier: &str,
    ) -> Result<Option<(ProvisioningCredential, ProvisioningConnector)>>;

    // === IMPERSONATION GRANT OPERATIONS ===

    /// Save an impersonation grant (insert or update).
    async fn save_impersonation_grant(
        &self,
        grant: &ImpersonationGrant,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Delete an impersonation grant.
    async fn delete_impersonation_grant(
        &self,
        machine_user_id: MachineUserId,
        target_type: &str,
        target: &str,
        ctx: MutationContext,
    ) -> Result<()>;

    /// List impersonation grants for a machine user.
    async fn list_impersonation_grants(
        &self,
        machine_user_id: MachineUserId,
    ) -> Result<Vec<ImpersonationGrant>>;

    // === PRINCIPAL QUARANTINE OPERATIONS ===

    /// Quarantine a principal hash (prevent reuse after account closure).
    async fn quarantine_principal(
        &self,
        principal_hash: &str,
        principal_type: &str,
        quarantine_until: Timestamp,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Check if a principal hash is currently quarantined.
    async fn is_principal_quarantined(&self, principal_hash: &str) -> Result<bool>;

    /// Remove expired quarantine entries. Returns count removed.
    async fn cleanup_expired_quarantine(&self, ctx: MutationContext) -> Result<u64>;

    /// Every quarantine entry as stored, expired ones not yet removed
    /// included.
    async fn export_principal_quarantine(
        &self,
    ) -> Result<Vec<sid_core::models::QuarantinedPrincipal>>;

    /// Restore `entry` exactly as exported. Returns `false`, writing nothing,
    /// when it is already stored as given; another entry of the same hash is
    /// `Conflict`.
    async fn import_principal_quarantine(
        &self,
        entry: &sid_core::models::QuarantinedPrincipal,
        ctx: MutationContext,
    ) -> Result<bool>;

    // === CLOSURE REQUEST OPERATIONS ===

    /// Insert a closure request as it stands (import); an existing request of
    /// the profile is `Conflict`, never replaced.
    async fn create_closure_request(
        &self,
        req: &ClosureRequest,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Store `profile` (its closing status) over the revision it was read at
    /// and its closure request in one transaction. A previous request of the
    /// profile is replaced except for its cancel count and legal hold, which
    /// outlive it. `false` when the profile changed meanwhile: nothing stored.
    /// An administrator's request is `InvalidState` unless another
    /// administrator stays active or suspended, decided in the same write so
    /// concurrent requests cannot leave the instance without one.
    async fn request_profile_closure(
        &self,
        profile: &Profile,
        req: &ClosureRequest,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Store `profile` (restored from closing) over the revision it was read
    /// at and count the cancellation on its closure request in one
    /// transaction. `false` when the profile changed meanwhile; `NotFound`
    /// when it has no closure request. Nothing is stored in either case.
    async fn cancel_profile_closure(&self, profile: &Profile, ctx: MutationContext)
    -> Result<bool>;

    /// Get a closure request for a profile.
    async fn get_closure_request(&self, profile_id: ProfileId) -> Result<Option<ClosureRequest>>;

    // === DATA EXPORT OPERATIONS ===

    /// Insert a new export job with its prepared `archive` (a ready job's;
    /// none for a job that holds none); an existing id is `Conflict`, never
    /// replaced. The archive is kept with the job, so every process of the
    /// installation and its moved store serve the same bytes.
    async fn create_export_job(
        &self,
        job: &ExportJob,
        archive: Option<&[u8]>,
        ctx: MutationContext,
    ) -> Result<()>;

    /// The archive of export job `job_id` while the job is ready; none once it
    /// is downloaded, expired or never held one.
    async fn get_export_archive(&self, job_id: uuid::Uuid) -> Result<Option<Vec<u8>>>;

    /// Record the download of a ready, unexpired export; `false` when the
    /// export is not ready, has expired or was already acknowledged. The
    /// archive is released with it.
    async fn acknowledge_export_job(
        &self,
        id: uuid::Uuid,
        at: jiff::Timestamp,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Close the download window of a ready export whose window has passed;
    /// `false` when it is not ready or its window is still open. The archive
    /// is released with it.
    async fn expire_export_job(
        &self,
        id: uuid::Uuid,
        at: jiff::Timestamp,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Get the latest export job for a profile.
    async fn get_export_job(&self, profile_id: ProfileId) -> Result<Option<ExportJob>>;

    /// Get an export job by ID.
    async fn get_export_job_by_id(&self, job_id: uuid::Uuid) -> Result<Option<ExportJob>>;

    // === MAGIC LINK OPERATIONS ===

    /// Store a new magic link. An existing link is never replaced
    /// (`Conflict`): a consumed link stays consumed.
    async fn create_magic_link_session(
        &self,
        session: &MagicLinkSession,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Get a magic link session by ID.
    async fn get_magic_link_session(&self, id: Uuid) -> Result<Option<MagicLinkSession>>;

    /// Mark a magic link session as consumed.
    async fn consume_magic_link_session(&self, id: Uuid, ctx: MutationContext) -> Result<()>;

    /// Atomically consume a magic link session (single-use enforcement).
    /// Returns the session if it was successfully consumed (consumed was false → true).
    /// Returns None if already consumed or not found — prevents TOCTOU race.
    /// SQL: `UPDATE ... SET consumed = true WHERE id = ? AND consumed = false RETURNING *`
    async fn try_consume_magic_link_session(
        &self,
        id: Uuid,
        ctx: MutationContext,
    ) -> Result<Option<MagicLinkSession>>;

    /// Delete expired magic link sessions (cleanup).
    async fn delete_expired_magic_link_sessions(&self, ctx: MutationContext) -> Result<u64>;

    /// Count active (non-consumed, non-expired) magic link sessions for an email.
    async fn count_active_magic_links_for_email(&self, email: &str) -> Result<u32>;

    /// Every magic link session as stored, consumed ones included, ordered
    /// by id.
    async fn export_magic_link_sessions(&self) -> Result<Vec<MagicLinkSession>>;

    // === SCIM OUTBOUND PROVISIONING ===

    /// Insert a new SCIM outbound target; an existing id is `Conflict`, never replaced.
    async fn create_scim_outbound_target(
        &self,
        target: &ScimOutboundTarget,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Get a SCIM outbound target by ID.
    async fn get_scim_outbound_target(
        &self,
        id: ScimOutboundTargetId,
    ) -> Result<Option<ScimOutboundTarget>>;

    /// List all enabled SCIM outbound targets for a project.
    async fn list_scim_outbound_targets(
        &self,
        project_id: ProjectId,
    ) -> Result<Vec<ScimOutboundTarget>>;

    /// Delete a SCIM outbound target by ID.
    async fn delete_scim_outbound_target(
        &self,
        id: ScimOutboundTargetId,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Insert a mapping as it stands (snapshot import); an existing mapping
    /// for the same target, entity and type is `Conflict`, never replaced.
    async fn create_scim_outbound_record(
        &self,
        record: &ScimOutboundRecord,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Record a successful provisioning: the mapping points at
    /// `record.downstream_id`, its error and failure count are cleared, its
    /// creation time is kept when it already existed.
    async fn record_scim_outbound_sync(
        &self,
        record: &ScimOutboundRecord,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Record a failed delivery in one commit: store `entry` in the outbound
    /// DLQ and count it on the mapping of its entity, if there is one, in
    /// place (keeping the downstream id), so the dead letter and the count
    /// never part. An existing id is `Conflict`, never replaced.
    async fn record_scim_outbound_dead_letter(
        &self,
        entry: &OutboundDlqEntry,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Find downstream ID for a SID entity in a specific target.
    async fn get_scim_outbound_record(
        &self,
        target_id: ScimOutboundTargetId,
        sid_entity_id: Uuid,
        entity_type: OutboundEntityType,
    ) -> Result<Option<ScimOutboundRecord>>;

    /// Every mapping of SCIM target `target_id`, as stored, ordered by
    /// entity and type.
    async fn list_scim_outbound_records(
        &self,
        target_id: ScimOutboundTargetId,
    ) -> Result<Vec<ScimOutboundRecord>>;

    /// Store a dead letter as it stands (snapshot import), counting nothing;
    /// an existing id is `Conflict`, never replaced.
    async fn create_outbound_dlq_entry(
        &self,
        entry: &OutboundDlqEntry,
        ctx: MutationContext,
    ) -> Result<()>;

    /// List outbound DLQ entries for admin review.
    async fn list_outbound_dlq_entries(
        &self,
        target_id: ScimOutboundTargetId,
    ) -> Result<Vec<OutboundDlqEntry>>;

    /// Delete an outbound DLQ entry (after retry or dismissal).
    async fn delete_outbound_dlq_entry(&self, id: Uuid, ctx: MutationContext) -> Result<()>;

    // === AUTH FLOW CONFIGURATION ===

    /// Get flow configuration for a project and flow type.
    async fn get_flow_config(
        &self,
        project_id: sid_core::models::ProjectId,
        flow_type: sid_core::models::FlowType,
    ) -> Result<Option<sid_core::models::FlowConfig>>;

    /// Save flow configuration (insert or update).
    async fn save_flow_config(
        &self,
        config: &sid_core::models::FlowConfig,
        ctx: MutationContext,
    ) -> Result<()>;

    /// List all flow configs for a project.
    async fn list_flow_configs(
        &self,
        project_id: sid_core::models::ProjectId,
    ) -> Result<Vec<sid_core::models::FlowConfig>>;

    // === AUTH FLOW ACTIONS ===

    /// Insert a new flow action; an existing id is `Conflict`, never replaced.
    async fn create_flow_action(
        &self,
        action: &sid_core::models::FlowAction,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Write `action` over the revision it was read at and move the revision
    /// on; `false` when it was deleted or changed since.
    async fn update_flow_action(
        &self,
        action: &sid_core::models::FlowAction,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Get a flow action by ID.
    async fn get_flow_action(
        &self,
        id: sid_core::models::FlowActionId,
    ) -> Result<Option<sid_core::models::FlowAction>>;

    /// List flow actions for a project, flow type, and action point.
    async fn list_flow_actions(
        &self,
        project_id: sid_core::models::ProjectId,
        flow_type: sid_core::models::FlowType,
        action_point: Option<sid_core::models::ActionPoint>,
    ) -> Result<Vec<sid_core::models::FlowAction>>;

    // === DELIVERY ADMINISTRATION ===

    /// Owe failed work `id` of `kind` one more attempt, as
    /// [`crate::WorkStore::replay_failed_work`] does, by an administrator's
    /// command: the change, its audit and the command's recorded result in
    /// `ctx` commit together. Any answer but an owed attempt changed
    /// nothing and recorded nothing.
    async fn replay_dead_delivery(
        &self,
        id: sid_core::models::WorkId,
        kind: &sid_core::models::WorkKind,
        ctx: MutationContext,
    ) -> Result<sid_core::models::WorkReplay>;

    /// Delete a flow action by ID.
    async fn delete_flow_action(
        &self,
        id: sid_core::models::FlowActionId,
        ctx: MutationContext,
    ) -> Result<()>;

    // === BRANDING OPERATIONS ===

    /// Insert a new branding configuration; an existing id is `Conflict`, and
    /// a second published config for the project is `Conflict`.
    async fn create_branding_config(
        &self,
        config: &sid_core::models::BrandingConfig,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Replace a draft's content over the revision it was read at; `false`
    /// when it is no longer a draft, was deleted, or changed since. The
    /// status is never written here.
    async fn update_branding_draft(
        &self,
        config: &sid_core::models::BrandingConfig,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Publish a draft of `project_id` and archive the project's published
    /// config in one transaction, recording the config as it publishes it
    /// ([`MutationContext::record_effect`]); `false` when `id` is not a draft
    /// of that project.
    async fn publish_branding_config(
        &self,
        id: sid_core::models::BrandingConfigId,
        project_id: sid_core::models::ProjectId,
        at: jiff::Timestamp,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Get the published branding config for a project.
    async fn get_published_branding(
        &self,
        project_id: sid_core::models::ProjectId,
    ) -> Result<Option<sid_core::models::BrandingConfig>>;

    /// Get a branding config by ID.
    async fn get_branding_config(
        &self,
        id: sid_core::models::BrandingConfigId,
    ) -> Result<Option<sid_core::models::BrandingConfig>>;

    /// List branding configs for a project (all statuses).
    async fn list_branding_configs(
        &self,
        project_id: sid_core::models::ProjectId,
    ) -> Result<Vec<sid_core::models::BrandingConfig>>;

    /// Delete a branding config that is not published; `false` when it is
    /// published or gone.
    async fn delete_branding_config(
        &self,
        id: sid_core::models::BrandingConfigId,
        ctx: MutationContext,
    ) -> Result<bool>;

    // === INVITE OPERATIONS ===

    /// Store new invites, all in one commit under `ctx` or none; an existing
    /// id or code is `Conflict`, so a revoked or used-up invite is never
    /// reactivated by a repeated create.
    async fn create_invites(&self, invites: &[Invite], ctx: MutationContext) -> Result<()>;

    /// Store a new invite as [`Self::create_invites`] does, together with the
    /// data its application attached for itself, in one commit. No other
    /// method but [`Self::accepted_invitation`] and the transfer reads it.
    async fn create_invite_with_payload(
        &self,
        invite: &Invite,
        payload: &sid_core::models::ApplicationPayload,
        ctx: MutationContext,
    ) -> Result<()>;

    /// What is recorded of invite `id` for `profile`.
    async fn invitation_standing(
        &self,
        profile: ProfileId,
        id: InviteId,
    ) -> Result<sid_core::models::InvitationStanding>;

    /// The acceptance of invite `id` by `profile`, with the data attached to
    /// the invite, while [`Invite::admits_acceptance`] still gives it back
    /// under this store's retention of operation results.
    /// [`GrantStore::redeem_auth_code`] records it, under the same rule.
    async fn accepted_invitation(
        &self,
        profile: ProfileId,
        id: InviteId,
    ) -> Result<
        Option<(
            sid_core::models::AcceptedInvitation,
            Option<sid_core::models::ApplicationPayload>,
        )>,
    >;

    /// Every acceptance and all attached data, for a transfer.
    async fn export_invitation_results(&self) -> Result<sid_core::models::InvitationResults>;

    /// Store an exported acceptance as it was recorded; one stored before is
    /// `false` with nothing written.
    async fn import_accepted_invitation(
        &self,
        accepted: &sid_core::models::AcceptedInvitation,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Drop the acceptances and the attached data of ended invites that
    /// nothing gives back any more under this store's retention of operation
    /// results; returns how many invites were cleared of data.
    async fn purge_invitation_results(&self, now: jiff::Timestamp) -> Result<u64>;

    /// Get an invite by ID.
    async fn get_invite(&self, id: InviteId) -> Result<Option<Invite>>;

    /// Get an invite by code (case-insensitive).
    async fn get_invite_by_code(&self, code: &str) -> Result<Option<Invite>>;

    /// The invites `filter` selects, newest first in one total order (creation
    /// time, then id), a page of `limit` from `offset`.
    async fn list_invites(
        &self,
        filter: &InviteFilter,
        offset: u64,
        limit: u64,
    ) -> Result<Vec<Invite>>;

    /// How many invites `filter` selects.
    async fn count_invites(&self, filter: &InviteFilter) -> Result<u64>;

    /// The registrations that used invite `id`, oldest first in one total
    /// order (time, then Profile), a page of `limit` from `offset`; a
    /// registration that spends an invite records its Profile in its own
    /// transaction.
    async fn list_invite_redemptions(
        &self,
        id: InviteId,
        offset: u64,
        limit: u64,
    ) -> Result<Vec<sid_core::models::InviteRedemption>>;

    /// Store an exported redemption of invite `id` as it was recorded,
    /// leaving the invite's use count as stored. The same one stored before
    /// is `false` with nothing written; another for its Profile is a
    /// `Conflict`.
    async fn import_invite_redemption(
        &self,
        id: InviteId,
        redemption: &sid_core::models::InviteRedemption,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Revoke an invite (set active = false).
    async fn revoke_invite(&self, id: InviteId, ctx: MutationContext) -> Result<()>;

    /// Keep `receiver` as the only installation the notice of invite `id`
    /// is handed to, unless one is kept already: the first stays, with nothing
    /// written. Returns the one kept; `None` when there is no such invite.
    async fn keep_invite_receiver(
        &self,
        id: InviteId,
        receiver: sid_core::models::InviteReceiver,
        ctx: MutationContext,
    ) -> Result<Option<sid_core::models::InviteReceiver>>;

    /// Record an invite as delivered to a Profile. One recorded before,
    /// dismissed or not, is `false` with nothing written.
    async fn receive_invitation(
        &self,
        received: &sid_core::models::ReceivedInvitation,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// The invites delivered to `profile` that can still be used and were not
    /// dismissed, each with its invite, newest delivery first in one total
    /// order (time, then invite id), a page of `limit` from `offset`.
    async fn list_received_invitations(
        &self,
        profile: ProfileId,
        offset: u64,
        limit: u64,
    ) -> Result<Vec<(sid_core::models::ReceivedInvitation, Invite)>>;

    /// Take invite `id` off `profile`'s list; `false` when it was never
    /// delivered to it. One dismissed before is `true` with nothing written.
    async fn dismiss_received_invitation(
        &self,
        profile: ProfileId,
        id: InviteId,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Every delivery recorded, dismissed ones included, for a transfer;
    /// [`Self::receive_invitation`] stores each as it was.
    async fn export_received_invitations(
        &self,
    ) -> Result<Vec<sid_core::models::ReceivedInvitation>>;

    /// Drop the deliveries of invites that can no longer be used; returns
    /// how many.
    async fn purge_ended_received_invitations(&self) -> Result<u64>;

    // === REGISTRATION SOURCE OPERATIONS ===

    /// Get the registration source for a profile.
    async fn get_registration_source(
        &self,
        profile_id: ProfileId,
    ) -> Result<Option<RegistrationSource>>;

    /// Store the exported registration source of `profile_id`. The same one
    /// stored before is `false` with nothing written; another is a
    /// `Conflict`.
    async fn import_registration_source(
        &self,
        profile_id: ProfileId,
        source: &RegistrationSource,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Count registrations by source type in a time range.
    async fn count_registrations_by_source(
        &self,
        since: Timestamp,
    ) -> Result<Vec<(RegistrationSourceType, u64)>>;

    /// Get top referrers in a time range.
    async fn top_referrers(&self, since: Timestamp, limit: u64) -> Result<Vec<(ProfileId, u64)>>;

    // === DISTRIBUTED LOCKING ===

    /// Take the lock of background job `job` unless some instance on this
    /// store holds it (`None`: the job is skipped this round). The lock is
    /// held until [`JobLock::release`]; a dropped lock frees itself.
    async fn try_job_lock(&self, job: i64) -> Result<Option<JobLock>>;

    /// Prepare audit storage for the calendar month starting at `month_start`
    /// (the first day of a month), so that month's records have a place
    /// before it begins; `true` when something was created. A backend that
    /// keeps audit records in one store has nothing to prepare.
    async fn ensure_audit_partition(&self, month_start: jiff::civil::Date) -> Result<bool>;

    /// Remove the audit records of every calendar month that ended at or
    /// before `cut_before`, never a record of a month still running on it,
    /// and in the same transaction record for every chain touched the last
    /// removed record's sequence and hash, so the chain still verifies from
    /// there. Returns the number of records removed.
    async fn drop_expired_audit_records(
        &self,
        cut_before: Timestamp,
        ctx: MutationContext,
    ) -> Result<u64>;

    // === NOTIFICATION PREFERENCES ===

    /// Get notification preferences for a profile.
    /// Returns None if the profile hasn't customized preferences (use defaults).
    async fn get_notification_preferences(
        &self,
        profile_id: ProfileId,
    ) -> Result<Option<sid_core::models::notification::NotificationPreferences>>;

    /// Save the notification preferences of a profile in place of `replaced`,
    /// as they were read (`None`: none were stored). `false`, with nothing
    /// written, where others are stored by now: the caller reads them and
    /// makes its change to those.
    async fn save_notification_preferences(
        &self,
        preferences: &sid_core::models::notification::NotificationPreferences,
        replaced: Option<&sid_core::models::notification::NotificationPreferences>,
        ctx: MutationContext,
    ) -> Result<bool>;

    // === PUSH SUBSCRIPTIONS ===
    //
    // Ending a session for a reason that `ends_notifications` drops the
    // subscriptions it set, in the transaction that ends it; ending all of a
    // profile's sessions so drops every subscription of the profile.

    /// Keep `subscription`, replacing the one of its endpoint, whoever's it
    /// was, and dropping the profile's oldest beyond
    /// `MAX_PUSH_SUBSCRIPTIONS`. `false`, storing nothing, when the session
    /// it names is no longer a live one of its profile: a browser signed out
    /// meanwhile stays unsubscribed.
    async fn set_push_subscription(
        &self,
        subscription: &sid_core::models::PushSubscription,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// The subscriptions of `profile`, the one set last first.
    async fn list_push_subscriptions(
        &self,
        profile: ProfileId,
    ) -> Result<Vec<sid_core::models::PushSubscription>>;

    /// Drop the subscription of `endpoint` while it is `profile`'s; `false`,
    /// writing nothing, when it is not.
    async fn remove_push_subscription(
        &self,
        profile: ProfileId,
        endpoint: sid_core::models::PushEndpointDigest,
        ctx: MutationContext,
    ) -> Result<bool>;

    // === INTEGRITY VERIFICATION ===

    /// Count orphaned sessions (sessions referencing non-existent profiles).
    async fn count_orphaned_sessions(&self) -> Result<u64>;

    /// Count orphaned credentials (credentials referencing non-existent profiles).
    async fn count_orphaned_credentials(&self) -> Result<u64>;

    /// Count orphaned role assignments (assignments referencing non-existent profiles or roles).
    async fn count_orphaned_role_assignments(&self) -> Result<u64>;

    // === ACCESS REQUEST OPERATIONS ===

    /// Insert a new access request; an existing id is `Conflict`, never
    /// replaced (a decision goes through `decide_access_request`).
    async fn create_access_request(
        &self,
        request: &AccessRequest,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Get an access request by ID.
    async fn get_access_request(&self, id: AccessRequestId) -> Result<Option<AccessRequest>>;

    /// List pending access requests (status = Pending, not expired).
    async fn list_pending_access_requests(&self) -> Result<Vec<AccessRequest>>;

    /// Every access request, decided ones included, for an instance transfer.
    async fn export_access_requests(&self) -> Result<Vec<AccessRequest>>;

    /// Record the decision in `request` (status, reviewer, comment, review
    /// time) on a request that is still pending in storage. Returns `false`
    /// and writes nothing when it was already decided, so of concurrent
    /// reviewers exactly one decides. An approval is refused here
    /// (`Validation`): it goes through [`Self::approve_access_request`].
    async fn decide_access_request(
        &self,
        request: &AccessRequest,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Record the approval in `request` together with `grant`, the
    /// requester's assignment of the requested role, in one write. Returns
    /// `false` and writes nothing when the request was already decided; an
    /// assignment that cannot be stored fails the whole approval and leaves
    /// the request pending.
    async fn approve_access_request(
        &self,
        request: &AccessRequest,
        grant: &RoleAssignment,
        ctx: MutationContext,
    ) -> Result<bool>;

    // === PASSWORD RESET SESSION OPERATIONS ===

    /// Store a new password reset session. An existing one is never replaced
    /// (`Conflict`).
    async fn create_reset_session(
        &self,
        session: &sid_core::models::PasswordResetSession,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Get a password reset session by ID.
    async fn get_reset_session(
        &self,
        id: sid_core::models::ResetSessionId,
    ) -> Result<Option<sid_core::models::PasswordResetSession>>;

    /// Every password reset session in any state, for an instance transfer:
    /// a completed one still answers its token as used.
    async fn export_reset_sessions(&self) -> Result<Vec<sid_core::models::PasswordResetSession>>;

    /// Mark a pending, unexpired reset session verified (its emailed token
    /// was checked). Returns `false` and writes nothing otherwise, so a token
    /// is verified once across concurrent requests.
    async fn verify_reset_session(
        &self,
        id: sid_core::models::ResetSessionId,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Complete a verified, unexpired reset in one transaction: mark it
    /// completed, install `credential` (OPAQUE) as the profile's only
    /// password, apply `history` (the accepted password's entries) to its
    /// owner's history and end every session of the profile under `end`
    /// (each owes what `end` says). Returns the ended sessions, or `None`
    /// with nothing written when the reset is not verified, has expired or
    /// the history moved past `history.expected_revision`, so of concurrent
    /// completions exactly one sets a password.
    async fn complete_password_reset(
        &self,
        id: sid_core::models::ResetSessionId,
        credential: &Credential,
        history: Option<&HistoryCommit>,
        end: &SessionEnd,
        ctx: MutationContext,
    ) -> Result<Option<Vec<Session>>>;

    /// Change a profile's own password and replace its sessions in one
    /// transaction: replace the active password credential `id` as
    /// [`crate::credential_store::CredentialStore::change_password`] does
    /// (only while its data is still `expected`, with `history`), end every
    /// session of its profile under `sessions.end` (each owes what it says),
    /// the changing one included, and store `sessions.replacement`, the
    /// session the changing browser continues in, when there is one. It
    /// belongs to the credential's profile. Returns the ended sessions, or
    /// `None` with nothing written when another change came first, the
    /// credential is no longer active or the history moved past
    /// `history.expected_revision`.
    async fn change_password_replacing_sessions(
        &self,
        id: CredentialId,
        expected: &[u8],
        new: &Credential,
        history: Option<&HistoryCommit>,
        sessions: SessionReplacement<'_>,
        ctx: MutationContext,
    ) -> Result<Option<Vec<Session>>>;

    /// Count active (pending/verified, non-expired) reset sessions for a profile.
    async fn count_active_reset_sessions(&self, profile_id: ProfileId) -> Result<u32>;

    /// Delete expired reset sessions.
    async fn delete_expired_reset_sessions(&self, ctx: MutationContext) -> Result<u64>;

    // No blind vault: data is stored in plaintext, without a data_key.

    // ── Email provider config ────────────────────────────────────────────────

    /// Get the instance-level email provider configuration (singleton row).
    ///
    /// Returns `None` if the admin has not yet configured SMTP (sid-notify
    /// then falls back to env-var config).
    async fn get_email_provider_config(
        &self,
    ) -> Result<Option<sid_core::models::EmailProviderConfig>>;

    /// Insert or update the instance-level email provider configuration.
    ///
    /// Always writes the singleton row (id = `00000000-0000-0000-0000-000000000001`).
    /// The audit entry is written in the same transaction.
    async fn upsert_email_provider_config(
        &self,
        config: &sid_core::models::EmailProviderConfig,
        ctx: MutationContext,
    ) -> Result<()>;
}
