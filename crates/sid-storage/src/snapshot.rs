// SPDX-License-Identifier: AGPL-3.0-only
//! The portable snapshot of an installation's database: every persistent
//! entity of any supported backend in one backend-agnostic structure,
//! exported from a quiesced source, sealed into an encrypted archive
//! ([`archive`]), imported into a target and verified against its source.
//!
//! Sealed fields, sealed keys and key-version references travel as stored:
//! nothing is opened or exported from a key store. Import checks the archive,
//! its identity scope, schema and references before it changes the target,
//! takes only an uninitialized target or resumes the same archive's import
//! into the same target, and starts nothing: serving, issuance and restored
//! work begin only when the host activates the restored installation.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sid_core::models::consent::ConsentRecord;
use sid_core::models::notification::NotificationPreferences;
use sid_core::models::{
    AccessRequest, AnomalyEventRecord, BootstrapPolicy, EnrollmentPolicy, FlowAction, FlowConfig,
    InvitationResults, Invite, InviteId, InviteRedemption, IpReputation, LoginSettings,
    PasswordResetSession, ProfileId, ProvisioningConnector, ProvisioningCredential,
    ReceivedInvitation, RegistrationSource,
};
use sid_core::models::{
    Application, BrandingConfig, CedarPolicy, ClosureRequest, Credential, Device,
    DeviceAttestation, DeviceAuthorizationCode, EmailPolicyActivation, ExportJob, Group,
    ImpersonationGrant, InitialAccessToken, IssuerSigningKey, MachineUser, MachineUserCredential,
    MagicLinkSession, OAuth2Client, OidcIssuer, OperationPeriodState, OperationRecord,
    OperationResourceBinding, Organization, OutboundDlqEntry, PersonalAccessToken, Profile,
    ProfileEmail, ProfileGrant, ProfileMetadata, ProfilePhone, Project, ProtectedResource,
    QuarantinedPrincipal, ResourceAccess, Role, RoleAssignment, ScimOutboundRecord,
    ScimOutboundTarget, ServiceBinding, Session, SessionGrants, StoredPrincipal, StoredUserHandle,
    UpstreamIdentity, UpstreamProvider, WorkSnapshot,
};

pub mod archive;
mod export;
mod import;
mod verify;

pub use export::export;
pub use import::{ImportResult, import, validate};
pub use verify::{CountCheck, VerifyResult, verify};

/// Why a snapshot could not be exported, sealed, opened, imported or
/// verified.
#[derive(Debug, thiserror::Error)]
pub enum SnapshotError {
    /// A snapshot of another format: its contents are not this format's.
    #[error("unsupported snapshot format {0}: export a new snapshot with this build")]
    Format(u32),
    /// The snapshot contradicts itself or omits what its contents need.
    #[error("invalid snapshot: {0}")]
    Invalid(String),
    /// The target is not one this snapshot may be imported into, or holds
    /// state the snapshot conflicts with; nothing was written.
    #[error("the target refuses the snapshot: {0}")]
    Target(String),
    /// The archive is not a sealed snapshot, or does not open under the key.
    #[error("invalid archive: {0}")]
    Archive(String),
    /// The store failed or refused a write.
    #[error(transparent)]
    Store(#[from] sid_core::Error),
    /// The audit log failed, refused a chain or holds another one.
    #[error(transparent)]
    Audit(#[from] sid_core::models::audit::AuditError),
}

impl From<sid_plugin::platform_ca::PlatformCaError> for SnapshotError {
    fn from(e: sid_plugin::platform_ca::PlatformCaError) -> Self {
        use sid_plugin::platform_ca::PlatformCaError;
        match e {
            PlatformCaError::Storage(e) => Self::Store(e),
            // The target holds another platform CA set than the snapshot's.
            other => Self::Target(other.to_string()),
        }
    }
}

/// The result of snapshot operations.
pub type Result<T> = std::result::Result<T, SnapshotError>;

/// An installation's stores a snapshot is read from or written to: its
/// storage, the audit log over it and the password history evaluator's key
/// store.
#[derive(Clone, Copy)]
pub struct Store<'a> {
    pub storage: &'a dyn sid_plugin::storage::StorageBackend,
    pub audit: &'a dyn sid_plugin::audit::AuditLog,
    pub history_keys: &'a dyn sid_plugin::history_keys::HistoryKeyStore,
}

/// An OIDC issuer with every generation of its signing key, sealed as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerSnapshot {
    pub issuer: OidcIssuer,
    pub keys: Vec<IssuerSigningKey>,
}

/// A data export job with the archive it holds while ready: a ready export
/// moved with its installation still serves the same bytes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExportJobSnapshot {
    pub job: ExportJob,
    pub archive: Option<Vec<u8>>,
}

/// Data snapshot of a SID installation.
///
/// Contains all persistent entities needed to recreate the installation.
/// Ephemeral data (caches, locks, broker cursors) is excluded.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    /// Snapshot metadata.
    pub metadata: SnapshotMetadata,

    /// Every audit chain as stored: the importer restores them before
    /// anything it writes appends to them.
    pub audit_chains: Vec<sid_core::models::audit::AuditChain>,

    /// The installation's own organization, the authority its issuers,
    /// clients and history domains belong to. None for a source that was
    /// never initialized.
    pub organization: Option<Organization>,

    /// The OIDC issuer registry with each issuer's sealed signing keys:
    /// clients, protected resources and tokens name these issuers.
    pub oidc_issuers: Vec<IssuerSnapshot>,

    /// The organizations this installation issues to, held as references:
    /// their identity alone, in identifier order.
    pub organization_references: Vec<sid_core::models::OrganizationReference>,

    /// Public derivation parameters for sealed fields. No master key or
    /// unwrapped epoch secret is included.
    pub key_versions: Vec<sid_keys::KeyVersionParams>,

    /// The installation DEK, sealed by the key manager under one of
    /// `key_versions`. The key manager's own key is never included. A
    /// snapshot carrying the OPAQUE setup carries it too. Verification
    /// compares it byte for byte, as key material, never as a collection.
    pub installation_dek: Option<Vec<u8>>,

    /// OPAQUE server setup sealed under the installation DEK, on which
    /// imported password files depend. None means the source has not
    /// initialized OPAQUE; such a snapshot cannot contain OPAQUE files.
    pub opaque_server_setup: Option<Vec<u8>>,

    /// The sealed key of the installation's federation site, which its held
    /// site certificate certifies. None while it never made one; a snapshot
    /// holding a site enrollment always carries it.
    pub federation_site_key: Option<Vec<u8>>,

    /// Projects (including system project).
    pub projects: Vec<Project>,

    /// User profiles.
    pub profiles: Vec<Profile>,

    /// The profiles' email and phone contacts, which claims name as their
    /// source.
    pub profile_emails: Vec<ProfileEmail>,
    pub profile_phones: Vec<ProfilePhone>,

    /// The email policy revision email keys are written under.
    pub email_policy: Option<EmailPolicyActivation>,

    /// Principals as stored: assignment, proof, every Profile's claim and
    /// an email key's disposition.
    pub principals: Vec<StoredPrincipal>,

    /// Released principals kept from reuse.
    pub principal_quarantine: Vec<QuarantinedPrincipal>,

    /// The profiles' WebAuthn user handles, which their passkeys carry.
    pub webauthn_user_handles: Vec<StoredUserHandle>,

    /// Authentication credentials (OPAQUE, WebAuthn, TOTP, recovery).
    pub credentials: Vec<Credential>,

    /// Complete history for every profile, including an explicit None for an
    /// owner with no history. Missing owners are refused, never treated as empty.
    pub password_histories: Vec<(
        sid_core::models::ProfileId,
        Option<sid_core::models::HistoryArchive>,
    )>,

    /// The history evaluator's sealed keys, one archive per owner domain that
    /// holds any; no unsealed key is included. Every epoch a history names
    /// has its key here.
    pub history_keys: Vec<sid_core::models::KeyArchive>,

    /// Public derivation parameters of the evaluator's own key custody,
    /// which seals `history_keys`; apart from `key_versions`, which seal the
    /// credential service's fields. The evaluator's master key is never
    /// included.
    pub history_key_versions: Vec<sid_keys::KeyVersionParams>,

    /// The credential service's history write cutoff, when one was raised:
    /// no history entry is written under an epoch created before it.
    pub history_write_cutoff: Option<Timestamp>,

    /// The evaluator's history key write cutoff, when one was raised: no
    /// epoch created before it is selected or evaluated.
    pub history_key_write_cutoff: Option<Timestamp>,

    /// The evaluator's fences of aborted first enrollments and purged owners,
    /// and its own audit trail where it keeps one apart from the audit chains.
    pub history_key_records: sid_core::models::KeyStoreRecords,

    /// Sessions, expired ones included: the records that name them move too.
    pub sessions: Vec<Session>,

    /// Pairwise service bindings: their ids are the `sub` every pairwise
    /// client already holds, so they move unchanged.
    pub service_bindings: Vec<ServiceBinding>,

    /// Applications: the containers of client and resource roles.
    pub applications: Vec<Application>,

    /// Protected resources, retired ones included: a retired indicator stays
    /// reserved in the target too.
    pub protected_resources: Vec<ProtectedResource>,

    /// OAuth2 client registrations.
    pub oauth2_clients: Vec<OAuth2Client>,

    /// Explicit client-to-resource access.
    pub resource_access: Vec<ResourceAccess>,

    /// The grants of each exported session: refresh tokens, the
    /// authorization codes it authorized and native generations, revoked,
    /// used and rotated ones included, so a reused grant is still recognized.
    pub session_grants: Vec<SessionGrants>,

    /// Sites' reports of their local application sessions under the
    /// exported profiles' sessions, those of ended sessions included.
    pub reported_sessions: Vec<sid_core::models::ReportedApplicationSession<ProfileId>>,

    /// Initial access tokens (DCR).
    pub initial_access_tokens: Vec<InitialAccessToken>,

    /// RBAC roles.
    pub roles: Vec<Role>,

    /// RBAC groups.
    pub groups: Vec<Group>,

    /// Group assignments, each with whose it is (an inbound provisioning
    /// connector's, or one made locally): the memberships follow from them.
    pub group_members: Vec<sid_core::models::GroupAssignment>,

    /// Role assignments (profile→role and group→role).
    pub role_assignments: Vec<RoleAssignment>,

    /// Cedar policies (ABAC).
    pub cedar_policies: Vec<CedarPolicy>,

    /// Profile metadata key-value pairs.
    pub profile_metadata: Vec<ProfileMetadata>,

    /// The user resources of the directory, deleted ones included: a
    /// restored account keeps the identifiers its directory clients know.
    pub directory_users: Vec<sid_core::models::DirectoryResource>,

    /// Which provisioning source knows which user resource, and by what
    /// identifier of its own.
    pub directory_sources: Vec<sid_core::models::DirectorySource>,

    /// Registered devices.
    pub devices: Vec<Device>,

    /// The devices' key bindings, live and revoked: a revoked one keeps its
    /// device from being enrolled by a ceremony that did not find it.
    pub device_attestations: Vec<DeviceAttestation>,

    /// Device authorization codes (RFC 8628).
    pub device_auth_codes: Vec<DeviceAuthorizationCode>,

    /// Profile grants (consent records).
    pub profile_grants: Vec<ProfileGrant>,

    /// Upstream identity providers (Social/OIDC/SAML).
    pub upstream_providers: Vec<UpstreamProvider>,

    /// Upstream identity links (profile↔provider).
    pub upstream_identities: Vec<UpstreamIdentity>,

    /// The registered connections federated sign-ins arrive through, their
    /// client credentials sealed as stored.
    pub entry_connections: Vec<sid_core::models::EntryConnection>,

    /// Personal access tokens.
    pub personal_access_tokens: Vec<PersonalAccessToken>,

    /// Machine users (service accounts).
    pub machine_users: Vec<MachineUser>,

    /// Machine user credentials.
    pub machine_credentials: Vec<MachineUserCredential>,

    /// Impersonation grants.
    pub impersonation_grants: Vec<ImpersonationGrant>,

    /// Closure requests.
    pub closure_requests: Vec<ClosureRequest>,

    /// Data export jobs, each with the archive a ready one holds.
    pub export_jobs: Vec<ExportJobSnapshot>,

    /// Durable work in every state: owed deliveries still to run and the
    /// failed ones kept as dead letters.
    pub durable_work: Vec<WorkSnapshot>,

    /// The periods keyed commands are admitted under and the last issued: a
    /// period retired before the move is never admitted after it.
    pub operation_periods: OperationPeriodState,

    /// Completions of keyed commands with their results, so a retry after
    /// the move resolves to its recorded result.
    pub operation_results: Vec<OperationRecord>,

    /// The identifiers keyed creations bound, so a creation resumed after the
    /// move finds the identifier it began under.
    pub operation_resources: Vec<OperationResourceBinding>,

    /// Magic link sessions.
    pub magic_link_sessions: Vec<MagicLinkSession>,

    /// When ended sessions were active, so the day's peak of concurrent
    /// sessions survives the move.
    pub session_intervals: Vec<sid_core::models::SessionInterval>,

    /// SCIM outbound targets.
    pub scim_outbound_targets: Vec<ScimOutboundTarget>,

    /// SCIM outbound records (downstream ID mappings).
    pub scim_outbound_records: Vec<ScimOutboundRecord>,

    /// SCIM outbound DLQ entries.
    pub outbound_dlq_entries: Vec<OutboundDlqEntry>,

    /// Branding configurations (per-project theming).
    pub branding_configs: Vec<BrandingConfig>,

    /// Each profile's consents to clients with their claim grants, revoked
    /// ones included.
    pub consents: Vec<ConsentRecord>,

    /// The profiles' notification preferences.
    pub notification_preferences: Vec<NotificationPreferences>,

    /// The browsers the profiles' notifications reach, naming no session:
    /// sessions do not move.
    pub push_subscriptions: Vec<sid_core::models::PushSubscription>,

    /// The projects' flow configurations and the actions attached to them.
    pub flow_configs: Vec<FlowConfig>,
    pub flow_actions: Vec<FlowAction>,

    /// Invites in every state, and the registrations that spent them.
    pub invites: Vec<Invite>,
    pub invite_redemptions: Vec<(InviteId, InviteRedemption)>,

    /// The invites delivered to Profiles, dismissed ones included.
    pub received_invitations: Vec<ReceivedInvitation>,

    /// The invites' acceptances and the data applications attached to them.
    pub invitation_results: InvitationResults,

    /// Where each profile came from.
    pub registration_sources: Vec<(ProfileId, RegistrationSource)>,

    /// Access requests, decided ones included.
    pub access_requests: Vec<AccessRequest>,

    /// The installation's enrollment policy, when one was set.
    pub enrollment_policy: Option<EnrollmentPolicy>,

    /// Whether the installation was adopted for central management: a
    /// centrally managed one never takes a local administrator claim again.
    pub bootstrap_policy: BootstrapPolicy,

    /// The account the installation prepared for its first administrator
    /// and whether its claim was completed; `None` until one is prepared. A
    /// claimed installation offers no claim again, whoever administers it
    /// now, and a restored one keeps the prepared identifier.
    pub administrative_work: Option<sid_core::models::AdministrativeWork>,

    /// The installation's login settings (which incoming external
    /// identities it admits), when an administrator set them.
    pub login_settings: Option<LoginSettings>,

    /// The installation's browser-facing settings (public URL, console
    /// address, session cookie scope), when an administrator set them.
    #[serde(default)]
    pub web_settings: Option<sid_core::models::WebSettings>,

    /// The installation's email provider, when an administrator stored one,
    /// its credentials as the source sealed them.
    pub email_provider: Option<sid_core::models::SealedEmailProvider>,

    /// The installation's enrollment as a site of the federation, when it
    /// holds one: the moved installation is the same site.
    #[serde(default)]
    pub site_enrollment: Option<sid_core::models::SiteEnrollment>,

    /// What admitted outside identities disclosed, each under its local
    /// Federated reference record.
    pub admitted_disclosures: Vec<sid_core::models::admitted_disclosure::AdmittedDisclosure>,

    /// The disclosures the installation's Profiles approved for their
    /// recipients, sealed by their owners, and the revisions of those that
    /// ended.
    pub binding_disclosures: Vec<sid_core::models::binding_disclosure::BindingDisclosure>,

    /// The login policy epoch: a decision taken under an earlier policy
    /// never commits after the move.
    pub login_policy_epoch: Option<i64>,

    /// The admitted platform CA set with every narrowing the source had
    /// seen: a withdrawn generation or a revoked CA certificate is never
    /// relied on again after the move.
    pub platform_cas: sid_plugin::platform_ca::PlatformCaArchive,

    /// The IP allowlist, with when each entry was added.
    pub ip_allowlist: Vec<(String, String, Timestamp)>,

    /// Learned IP reputation and the anomaly events the sign-in rules fired.
    pub ip_reputation: Vec<IpReputation>,
    pub anomaly_events: Vec<AnomalyEventRecord>,

    /// The countries each profile signed in from.
    pub login_locations: Vec<(ProfileId, sid_plugin::LoginLocation)>,

    /// Password reset sessions in every state: a completed one still
    /// refuses its token.
    pub reset_sessions: Vec<PasswordResetSession>,

    /// Provisioning connectors of every organization and their credentials,
    /// retired and revoked ones included.
    pub provisioning_connectors: Vec<ProvisioningConnector>,
    pub provisioning_credentials: Vec<ProvisioningCredential>,

    /// Live ceremony state, single-use admissions and attempt counts: a
    /// challenge in flight, a replay record or a lockout count still holds
    /// after the move.
    pub ceremony: sid_plugin::CeremonyRecords,
}

/// Metadata about the snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotMetadata {
    /// Snapshot format version.
    pub version: u32,

    /// This snapshot's identity: an import of it, interrupted, is resumed only
    /// as the import of this same snapshot.
    pub snapshot_id: uuid::Uuid,

    /// Authority whose id forms the password-history domain; the id of
    /// [`Snapshot::organization`].
    pub installation_org: Option<sid_core::models::OrgId>,

    /// When the snapshot was created.
    pub created_at: Timestamp,

    /// Source backend type (its `StorageBackend::name`).
    pub source_backend: String,

    /// Total entity count across all collections.
    pub total_entities: u64,
}

/// The snapshot format this build writes and reads. A snapshot of another
/// format is refused, never converted: its contents are not this format's.
pub const FORMAT_VERSION: u32 = 31;

impl Snapshot {
    /// `json` as a snapshot of [`FORMAT_VERSION`]; another format is refused
    /// by its version before its contents are read.
    pub fn parse(json: &[u8]) -> Result<Self> {
        #[derive(Deserialize)]
        struct Head {
            metadata: HeadMetadata,
        }
        #[derive(Deserialize)]
        struct HeadMetadata {
            version: u32,
        }
        let head: Head = serde_json::from_slice(json)
            .map_err(|e| SnapshotError::Invalid(format!("snapshot JSON: {e}")))?;
        if head.metadata.version != FORMAT_VERSION {
            return Err(SnapshotError::Format(head.metadata.version));
        }
        serde_json::from_slice(json)
            .map_err(|e| SnapshotError::Invalid(format!("snapshot JSON: {e}")))
    }

    /// The snapshot as JSON, the payload an archive seals.
    pub fn to_json(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|e| SnapshotError::Invalid(format!("snapshot JSON: {e}")))
    }

    /// The snapshot as JSON with every object's keys in order: the same
    /// bytes for the same contents, however its maps happen to iterate.
    pub(crate) fn canonical_json(&self) -> Result<Vec<u8>> {
        fn sorted(value: serde_json::Value) -> serde_json::Value {
            match value {
                serde_json::Value::Object(map) => {
                    let mut fields: Vec<_> = map.into_iter().collect();
                    fields.sort_by(|a, b| a.0.cmp(&b.0));
                    serde_json::Value::Object(
                        fields.into_iter().map(|(k, v)| (k, sorted(v))).collect(),
                    )
                }
                serde_json::Value::Array(items) => {
                    serde_json::Value::Array(items.into_iter().map(sorted).collect())
                }
                other => other,
            }
        }
        let invalid = |e: serde_json::Error| SnapshotError::Invalid(format!("snapshot JSON: {e}"));
        let value = serde_json::to_value(self).map_err(invalid)?;
        serde_json::to_vec(&sorted(value)).map_err(invalid)
    }

    /// A new empty snapshot of a source of backend `source_backend`.
    pub fn new(source_backend: &str) -> Self {
        Self {
            metadata: SnapshotMetadata {
                version: FORMAT_VERSION,
                snapshot_id: uuid::Uuid::now_v7(),
                installation_org: None,
                created_at: Timestamp::now(),
                source_backend: source_backend.to_string(),
                total_entities: 0,
            },
            audit_chains: Vec::new(),
            organization: None,
            oidc_issuers: Vec::new(),
            organization_references: Vec::new(),
            projects: Vec::new(),
            key_versions: Vec::new(),
            installation_dek: None,
            opaque_server_setup: None,
            federation_site_key: None,
            profiles: Vec::new(),
            profile_emails: Vec::new(),
            profile_phones: Vec::new(),
            email_policy: None,
            principals: Vec::new(),
            principal_quarantine: Vec::new(),
            webauthn_user_handles: Vec::new(),
            credentials: Vec::new(),
            password_histories: Vec::new(),
            history_keys: Vec::new(),
            history_key_versions: Vec::new(),
            history_write_cutoff: None,
            history_key_write_cutoff: None,
            history_key_records: Default::default(),
            sessions: Vec::new(),
            service_bindings: Vec::new(),
            applications: Vec::new(),
            protected_resources: Vec::new(),
            oauth2_clients: Vec::new(),
            resource_access: Vec::new(),
            session_grants: Vec::new(),
            reported_sessions: Vec::new(),
            initial_access_tokens: Vec::new(),
            roles: Vec::new(),
            groups: Vec::new(),
            group_members: Vec::new(),
            role_assignments: Vec::new(),
            cedar_policies: Vec::new(),
            profile_metadata: Vec::new(),
            directory_users: Vec::new(),
            directory_sources: Vec::new(),
            devices: Vec::new(),
            device_attestations: Vec::new(),
            device_auth_codes: Vec::new(),
            profile_grants: Vec::new(),
            upstream_providers: Vec::new(),
            entry_connections: Vec::new(),
            upstream_identities: Vec::new(),
            personal_access_tokens: Vec::new(),
            machine_users: Vec::new(),
            machine_credentials: Vec::new(),
            impersonation_grants: Vec::new(),
            closure_requests: Vec::new(),
            export_jobs: Vec::new(),
            durable_work: Vec::new(),
            operation_periods: OperationPeriodState {
                issued_through: sid_core::models::OperationPeriod::new(0),
                active: Vec::new(),
            },
            operation_results: Vec::new(),
            operation_resources: Vec::new(),
            magic_link_sessions: Vec::new(),
            session_intervals: Vec::new(),
            scim_outbound_targets: Vec::new(),
            scim_outbound_records: Vec::new(),
            outbound_dlq_entries: Vec::new(),
            branding_configs: Vec::new(),
            consents: Vec::new(),
            notification_preferences: Vec::new(),
            push_subscriptions: Vec::new(),
            flow_configs: Vec::new(),
            flow_actions: Vec::new(),
            invites: Vec::new(),
            invite_redemptions: Vec::new(),
            received_invitations: Vec::new(),
            invitation_results: InvitationResults::default(),
            registration_sources: Vec::new(),
            access_requests: Vec::new(),
            enrollment_policy: None,
            bootstrap_policy: BootstrapPolicy::SelfManaged,
            administrative_work: None,
            login_settings: None,
            web_settings: None,
            email_provider: None,
            site_enrollment: None,
            admitted_disclosures: Vec::new(),
            binding_disclosures: Vec::new(),
            login_policy_epoch: None,
            platform_cas: Default::default(),
            ip_allowlist: Vec::new(),
            ip_reputation: Vec::new(),
            anomaly_events: Vec::new(),
            login_locations: Vec::new(),
            reset_sessions: Vec::new(),
            provisioning_connectors: Vec::new(),
            provisioning_credentials: Vec::new(),
            ceremony: Default::default(),
        }
    }

    /// Count total entities in the snapshot.
    pub fn count_entities(&self) -> u64 {
        let sizes = [
            self.audit_chains
                .iter()
                .map(|c| c.records.len() as u64)
                .sum(),
            u64::from(self.organization.is_some()),
            self.oidc_issuers.len() as u64,
            self.oidc_issuers.iter().map(|i| i.keys.len() as u64).sum(),
            self.organization_references.len() as u64,
            self.key_versions.len() as u64,
            u64::from(self.installation_dek.is_some()),
            u64::from(self.opaque_server_setup.is_some()),
            u64::from(self.federation_site_key.is_some()),
            self.projects.len() as u64,
            self.profiles.len() as u64,
            self.profile_emails.len() as u64,
            self.profile_phones.len() as u64,
            u64::from(self.email_policy.is_some()),
            self.principals.len() as u64,
            self.principal_quarantine.len() as u64,
            self.webauthn_user_handles.len() as u64,
            self.credentials.len() as u64,
            self.password_histories
                .iter()
                .filter(|(_, h)| h.is_some())
                .count() as u64,
            self.history_keys.len() as u64,
            self.history_key_versions.len() as u64,
            (self.history_key_records.abandoned.len()
                + self.history_key_records.purged.len()
                + self.history_key_records.audit.len()) as u64,
            self.sessions.len() as u64,
            self.service_bindings.len() as u64,
            self.applications.len() as u64,
            self.protected_resources.len() as u64,
            self.oauth2_clients.len() as u64,
            self.resource_access.len() as u64,
            self.session_grants
                .iter()
                .map(|g| {
                    (g.refresh_tokens.len()
                        + g.authorization_codes.len()
                        + g.native_generations.len()) as u64
                })
                .sum(),
            self.reported_sessions.len() as u64,
            self.initial_access_tokens.len() as u64,
            self.roles.len() as u64,
            self.groups.len() as u64,
            self.group_members.len() as u64,
            self.role_assignments.len() as u64,
            self.cedar_policies.len() as u64,
            self.profile_metadata.len() as u64,
            self.directory_users.len() as u64,
            self.directory_sources.len() as u64,
            self.devices.len() as u64,
            self.device_attestations.len() as u64,
            self.device_auth_codes.len() as u64,
            self.profile_grants.len() as u64,
            self.upstream_providers.len() as u64,
            self.entry_connections.len() as u64,
            self.upstream_identities.len() as u64,
            self.personal_access_tokens.len() as u64,
            self.machine_users.len() as u64,
            self.machine_credentials.len() as u64,
            self.impersonation_grants.len() as u64,
            self.closure_requests.len() as u64,
            self.export_jobs.len() as u64,
            self.durable_work.len() as u64,
            self.operation_periods.active.len() as u64,
            self.operation_results.len() as u64,
            self.operation_resources.len() as u64,
            self.magic_link_sessions.len() as u64,
            self.session_intervals.len() as u64,
            self.scim_outbound_targets.len() as u64,
            self.scim_outbound_records.len() as u64,
            self.outbound_dlq_entries.len() as u64,
            self.branding_configs.len() as u64,
            self.consents.len() as u64,
            self.notification_preferences.len() as u64,
            self.push_subscriptions.len() as u64,
            self.flow_configs.len() as u64,
            self.flow_actions.len() as u64,
            self.invites.len() as u64,
            self.invite_redemptions.len() as u64,
            self.received_invitations.len() as u64,
            self.invitation_results.accepted.len() as u64,
            self.registration_sources.len() as u64,
            self.access_requests.len() as u64,
            u64::from(self.enrollment_policy.is_some()),
            u64::from(self.bootstrap_policy == BootstrapPolicy::CentrallyManaged),
            u64::from(self.administrative_work.is_some()),
            u64::from(self.login_settings.is_some()),
            u64::from(self.web_settings.is_some()),
            u64::from(self.email_provider.is_some()),
            u64::from(self.site_enrollment.is_some()),
            self.admitted_disclosures.len() as u64,
            self.binding_disclosures.len() as u64,
            u64::from(self.login_policy_epoch.is_some()),
            self.platform_cas.len() as u64,
            self.ip_allowlist.len() as u64,
            self.ip_reputation.len() as u64,
            self.anomaly_events.len() as u64,
            self.login_locations.len() as u64,
            self.reset_sessions.len() as u64,
            self.provisioning_connectors.len() as u64,
            self.provisioning_credentials.len() as u64,
            (self.ceremony.states.len() + self.ceremony.counts.len()) as u64,
        ];
        sizes.iter().sum()
    }
}

#[cfg(test)]
mod tests;
