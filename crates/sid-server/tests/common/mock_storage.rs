// SPDX-License-Identifier: AGPL-3.0-only
//! In-memory mock StorageBackend for integration tests.

use async_trait::async_trait;
use sid_core::Result as SidResult;
use sid_core::models::*;
use sid_plugin::{ClientResourceRegistry, CredentialStore, GrantStore, StorageBackend};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use uuid::Uuid;

/// A change another request commits to a credential just before a passkey
/// write: its removal, or its replacement (a password changed).
#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub enum Upset {
    Revoke,
    Replace,
}

#[derive(Default)]
pub struct MockStorageInner {
    profiles: HashMap<ProfileId, Profile>,
    profiles_by_username: HashMap<String, ProfileId>,
    profiles_by_email: HashMap<String, ProfileId>,
    credentials: HashMap<Uuid, Credential>,
    sessions: HashMap<SessionId, Session>,
    /// Native session generations by id, and their credentials' hashes.
    native_generations: HashMap<Uuid, NativePresented>,
    native_credentials: HashMap<Vec<u8>, Uuid>,
    oauth2_clients: HashMap<String, OAuth2Client>,
    applications: HashMap<ApplicationId, Application>,
    /// How many times every active application's pages were read.
    pub application_pages_reads: usize,
    roles: HashMap<RoleId, Role>,
    role_assignments: Vec<RoleAssignment>,
    resources: HashMap<ResourceId, ProtectedResource>,
    resource_access: Vec<ResourceAccess>,
    cedar_policies: Vec<CedarPolicy>,
    pub refresh_tokens_by_hash: HashMap<Vec<u8>, RefreshToken>,
    auth_codes_by_hash: HashMap<Vec<u8>, AuthorizationCode>,
    projects: HashMap<ProjectId, Project>,
    principals: HashMap<Uuid, Principal>,
    /// Uniqueness index: (principal_type, normalized_value) → principal_id
    principal_unique: HashSet<(String, String)>,
    /// Consent records: consent_id → ConsentRecord.
    consents: HashMap<Uuid, consent::ConsentRecord>,
    /// Browser authorization operations by id.
    authorization_operations: HashMap<
        sid_core::models::AuthorizationOperationId,
        sid_core::models::AuthorizationOperation,
    >,
    /// Anomaly event records.
    anomaly_events: Vec<AnomalyEventRecord>,
    /// Profile emails: email_id → ProfileEmail.
    profile_emails: HashMap<Uuid, ProfileEmail>,
    /// Profile phones: phone_id → ProfilePhone.
    profile_phones: HashMap<Uuid, ProfilePhone>,
    reset_sessions: HashMap<Uuid, PasswordResetSession>,
    access_requests: HashMap<sid_core::models::AccessRequestId, sid_core::models::AccessRequest>,
    email_provider: Option<sid_core::models::EmailProviderConfig>,
    login_settings: Option<sid_core::models::LoginSettings>,
    /// The maintenance setting; `None` reads as the initial OFF.
    maintenance: Option<MaintenanceState>,
    web_settings: Option<sid_core::models::WebSettings>,
    site_enrollment: Option<sid_core::models::SiteEnrollment>,
    admitted_disclosures:
        HashMap<ProfileId, sid_core::models::admitted_disclosure::AdmittedDisclosure>,
    machine_users: HashMap<MachineUserId, sid_core::models::MachineUser>,
    machine_credentials: Vec<sid_core::models::MachineUserCredential>,
    provisioning_connectors: HashMap<ProvisioningConnectorId, ProvisioningConnector>,
    provisioning_credentials: Vec<ProvisioningCredential>,
    impersonation_grants: Vec<ImpersonationGrant>,
    initial_access_tokens: HashMap<InitialAccessTokenId, InitialAccessToken>,
    magic_links: HashMap<Uuid, MagicLinkSession>,
    device_codes: HashMap<DeviceAuthCodeId, DeviceAuthorizationCode>,
    key_versions: Vec<sid_keys::KeyVersionParams>,
    instance_secrets: HashMap<sid_core::models::InstanceSecret, Vec<u8>>,
    /// The installation was recorded centrally managed.
    centrally_managed: bool,
    /// The result of the installation's claim.
    administrative_work: Option<sid_core::models::AdministrativeWork>,
    enrollment_policy: Option<sid_core::models::EnrollmentPolicy>,
    enrollment_policy_revision: u64,
    invites: Vec<sid_core::models::Invite>,
    instance_organization: Option<sid_core::models::Organization>,
    oidc_issuers: Vec<sid_core::models::OidcIssuer>,
    oidc_issuer_keys: Vec<sid_core::models::IssuerSigningKey>,
    service_bindings: Vec<sid_core::models::ServiceBinding>,
    /// Audit entries passed to `save_session`, in order.
    session_audits: Vec<AuditEntry>,
    /// Audit entries passed to `create_machine_user`, in order.
    machine_user_audits: Vec<AuditEntry>,
    /// Audit entries committed with profile revocations, in order.
    revocation_audits: Vec<AuditEntry>,
    devices: HashMap<DeviceId, Device>,
    /// Audit entries of device writes, in order.
    device_audits: Vec<AuditEntry>,
    /// Upstream providers passed to `create_upstream_provider`, with their
    /// audit entries, in order.
    upstream_creations: Vec<(UpstreamProvider, AuditEntry)>,
    /// Refresh-token revocation fails as a storage fault would.
    refresh_revocation_fails: bool,
    /// Refresh-token rotation fails as a storage fault would.
    refresh_rotation_fails: bool,
    /// Ending a session fails as a storage fault would.
    session_end_fails: bool,
    /// Counting a profile's active reset sessions fails as a storage fault would.
    reset_count_fails: bool,
    /// Storing a reset session fails as a storage fault would.
    reset_save_fails: bool,
    /// Committing a password reset fails as a storage fault would, before
    /// anything of it is stored.
    reset_completion_fails: bool,
    /// Reading a profile's sign-in history (recent sessions, designated
    /// countries) fails as a storage fault would.
    login_history_fails: bool,
    /// The IP reputation events recorded: the address and whether the
    /// sign-in succeeded.
    ip_reputation_events: Vec<(String, bool)>,
    /// Reading a profile's primary contacts and metadata fails as a storage
    /// fault would.
    contact_reads_fail: bool,
    /// See [`MockStorage::lose_next_delivery_reply`].
    delivery_reply_lost: Option<bool>,
    consent_reads_fail: bool,
    /// The next contact settings edit finds its contact made primary by a
    /// move committed after the editor read it.
    primary_moved_before_contact_edit: bool,
    /// See [`MockStorage::upset_before_next_passkey_write`].
    upset_before_passkey_write: Option<(CredentialId, Upset)>,
    /// Listing a profile's credentials fails as a storage fault would.
    credential_reads_fail: bool,
    /// Reading an OAuth2 client fails as a storage fault would.
    client_reads_fail: bool,
    /// Reading roles and role assignments fails as a storage fault would.
    role_reads_fail: bool,
    /// Reading a session by id fails as a storage fault would.
    session_reads_fail: bool,
    /// Reading the site counts fails.
    site_counts_fail: bool,
    /// Listing a profile's principals fails as a storage fault would.
    principal_reads_fail: bool,
    /// Reading a magic link session fails as a storage fault would.
    magic_link_reads_fail: bool,
    /// Reading a profile by id fails as a storage fault would.
    profile_reads_fail: bool,
    /// Listing the IP allowlist fails as a storage fault would.
    allowlist_reads_fail: bool,
    /// Consuming a magic link session fails as a storage fault would.
    magic_link_consume_fails: bool,
    /// The admin IP allowlist: CIDR, description and creation time.
    ip_allowlist: Vec<(String, String, jiff::Timestamp)>,
    /// Durable work items with their payload and lease deadline.
    work: HashMap<WorkId, StoredWork>,
    /// Completions of keyed commands by (namespace, key).
    operations: HashMap<(String, String), OperationRecord>,
    /// The identifiers keyed creations bound, by (namespace, key).
    operation_resources: HashMap<(String, String), sid_core::models::OperationResourceBinding>,
    /// The periods keyed commands are admitted under, by number.
    operation_periods: std::collections::BTreeMap<u64, sid_core::models::OperationPeriodRecord>,
    /// The last period issued.
    operation_periods_issued: u64,
    export_jobs: HashMap<Uuid, ExportJob>,
    /// Ready export jobs' archives.
    export_archives: HashMap<Uuid, Vec<u8>>,
    /// Password histories by owner, as the checker reads them.
    histories: HashMap<ProfileId, PasswordHistory>,
    /// The history evaluator's own store, in the same mock as a standalone
    /// installation keeps it in the same database: its epochs by owner
    /// domain, retired ones included, with their sealed keys.
    key_epochs: HashMap<[u8; 32], Vec<NewKeyEpoch>>,
    /// The evaluator's newest accepted (revision, live set) per owner domain.
    key_lifecycle: HashMap<[u8; 32], (i64, Vec<HistoryEpochId>)>,
    /// The revision from which each replaced epoch stopped being active.
    key_replaced: HashMap<HistoryEpochId, i64>,
    /// (operation, epoch, expiry) of each epoch a prepared operation uses.
    key_uses: Vec<(Uuid, HistoryEpochId, jiff::Timestamp)>,
    /// The evaluator's audit entries, in order.
    key_audits: Vec<AuditEntry>,
    /// The evaluator's own key custody versions.
    history_key_versions: Vec<sid_keys::KeyVersionParams>,
    /// Purged owner domains and when they were purged.
    key_purged: HashMap<[u8; 32], jiff::Timestamp>,
    /// The first enrollment that created each epoch it created.
    key_created_by: HashMap<HistoryEpochId, Uuid>,
    /// Aborted first enrollments: their owner domain and when they were.
    key_abandoned: HashMap<Uuid, ([u8; 32], jiff::Timestamp)>,
    /// The credential side's history write cutoff.
    history_write_cutoff: Option<jiff::Timestamp>,
    /// The evaluator's history write cutoff.
    key_write_cutoff: Option<jiff::Timestamp>,
    /// WebAuthn user handles by (profile, relying party).
    webauthn_user_handles: HashMap<(ProfileId, String), WebAuthnUserHandle>,
}

type StoredWork = (WorkRecord, Vec<u8>, Option<jiff::Timestamp>);

impl MockStorageInner {
    /// Whether `basis` still holds. No group memberships here, so an authority
    /// held through a group never does.
    fn authority_holds(&self, basis: &sid_core::models::AuthorityBasis) -> bool {
        basis.member.is_none()
            && self.role_assignments.iter().any(|a| {
                a.id == basis.assignment && a.revision == basis.revision && !a.is_expired()
            })
    }

    /// Whether `fence` still holds, as the storage engines check it at
    /// commit. This mock keeps no group memberships, so a membership fence
    /// never holds.
    fn check_fence(&self, fence: &AssignmentFence) -> SidResult<()> {
        let fenced = |what: &str| Err(sid_core::Error::Fenced(format!("{what} changed")));
        if !self.authority_holds(&fence.basis) {
            return fenced("the authorizing assignment");
        }
        let (role, checked) = &fence.role;
        let same = self.roles.get(role).is_some_and(|r| {
            r.permissions
                .iter()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>()
                == *checked
        });
        if !same {
            return fenced("the role's permissions");
        }
        if fence.recipient_membership.is_some() {
            return fenced("the group membership");
        }
        // No memberships here: a grantor is always outside the group.
        Ok(())
    }

    /// The Profiles holding a live installation administrator assignment.
    fn administrators(&self) -> Vec<ProfileId> {
        self.role_assignments
            .iter()
            .filter(|a| a.administers_installation())
            .filter_map(|a| match a.principal {
                RoleAssignmentPrincipal::Profile(id) => Some(id),
                _ => None,
            })
            .collect()
    }

    /// Make `profile` an installation administrator, as the engines do.
    fn grant_administrator(&mut self, profile: ProfileId) {
        self.role_assignments.push(
            RoleAssignment::new(
                RoleAssignmentPrincipal::Profile(profile),
                sid_core::models::Role::installation_administrator().id,
            )
            .on_installation(),
        );
    }

    /// Refuse removing `id` when it is the last live administrator
    /// assignment, as the engines do.
    fn keep_last_administrator(&self, id: RoleAssignmentId) -> SidResult<()> {
        let administrators: Vec<RoleAssignmentId> = self
            .role_assignments
            .iter()
            .filter(|a| a.administers_installation())
            .map(|a| a.id)
            .collect();
        if administrators == [id] {
            return Err(sid_core::Error::InvalidState(
                "the last administrator assignment cannot be removed".into(),
            ));
        }
        Ok(())
    }

    /// Remove assignment `id` and every assignment depending on it, as the
    /// engines' cascade does; whether it existed.
    fn remove_assignment(&mut self, id: RoleAssignmentId) -> bool {
        let existed = self.role_assignments.iter().any(|a| a.id == id);
        let mut gone = vec![id];
        while let Some(next) = gone.pop() {
            let dependents: Vec<RoleAssignmentId> = self
                .role_assignments
                .iter()
                .filter(|a| {
                    a.provenance
                        .as_ref()
                        .is_some_and(|p| p.depends_on == Some(next))
                })
                .map(|a| a.id)
                .collect();
            self.role_assignments.retain(|a| a.id != next);
            gone.extend(dependents);
        }
        existed
    }

    /// Why `client` cannot become the client role of its application, as the
    /// storage contract refuses it: the application must exist in the
    /// client's project and have no client role, and the id must be free.
    fn check_new_client(&self, client: &OAuth2Client) -> SidResult<()> {
        match self.applications.get(&client.application_id) {
            Some(app) if app.project_id == client.project_id => {}
            _ => {
                return Err(sid_core::Error::Storage(format!(
                    "application {} of client {} does not exist in its project",
                    client.application_id, client.client_id
                )));
            }
        }
        let taken = self.oauth2_clients.contains_key(&client.client_id)
            || self
                .oauth2_clients
                .values()
                .any(|c| c.application_id == client.application_id);
        if taken {
            return Err(sid_core::Error::Conflict(format!(
                "oauth2 client {} exists, or application {} already has a client role",
                client.client_id, client.application_id
            )));
        }
        if let Some(default) = client.default_resource
            && !self.resources.contains_key(&default)
        {
            return Err(sid_core::Error::Storage(format!(
                "default resource {default} does not exist"
            )));
        }
        Ok(())
    }

    /// Why `resource` cannot become the resource role of its application.
    fn check_new_resource(&self, resource: &ProtectedResource) -> SidResult<()> {
        let Some(app) = resource.application_id else {
            return Err(sid_core::Error::Validation(
                "a new resource names its application".into(),
            ));
        };
        if resource.state == ResourceState::Retired {
            return Err(sid_core::Error::Validation(
                "a new resource is not retired".into(),
            ));
        }
        let taken = self.resources.values().any(|r| {
            r.application_id == Some(app)
                || (r.issuer_id == resource.issuer_id && r.indicator == resource.indicator)
        }) || self.resources.contains_key(&resource.id);
        if taken {
            return Err(sid_core::Error::Conflict(
                "protected resource already exists".into(),
            ));
        }
        Ok(())
    }
}

pub struct MockStorage {
    pub inner: Mutex<MockStorageInner>,
    /// Ceremony state, as a single process holds it.
    ceremonies: sid_plugin::InProcessCeremonyState,
    /// A namespace whose admissions cannot be recorded, as when the database
    /// does not answer.
    unrecordable_admissions: Mutex<Option<&'static str>>,
}

impl MockStorage {
    /// End the sessions `matches` selects with what each owes under `end`,
    /// under one lock as the stores use one transaction.
    fn end_sessions_matching(
        &self,
        matches: impl Fn(&Session) -> bool,
        end: &SessionEnd,
        mut ctx: MutationContext,
    ) -> SidResult<Vec<Session>> {
        let mut inner = self.inner.lock().unwrap();
        let ended: Vec<Session> = inner
            .sessions
            .values()
            .filter(|s| matches(s))
            .cloned()
            .collect();
        let retries = inner.logout_retries();
        for session in &ended {
            ctx.work.extend(end.owed_by(session, &retries));
        }
        ctx.record_effect(&ended.len())?;
        // A completed command commits nothing, as the stores refuse it.
        inner.owe(&ctx)?;
        inner.sessions.retain(|_, s| !matches(s));
        Ok(ended)
    }

    /// Close the grace window of every rotated refresh token, as the passing
    /// of that window would: a replay of one then reads as theft.
    #[allow(dead_code)]
    pub fn end_refresh_grace(&self) {
        let past = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        for token in self
            .inner
            .lock()
            .unwrap()
            .refresh_tokens_by_hash
            .values_mut()
        {
            if token.grace_expires_at.is_some() {
                token.grace_expires_at = Some(past);
            }
        }
    }

    /// An installation already claimed by its first administrator (a profile
    /// no test signs in as), the state every installation serves users in.
    pub fn new() -> Self {
        let storage = Self::unclaimed();
        let admin = Profile::new(Some("site_administrator"));
        {
            let mut inner = storage.inner.lock().unwrap();
            inner.grant_administrator(admin.id);
            inner.profiles.insert(admin.id, admin);
        }
        storage
    }

    /// A fresh installation without an administrator: registration then
    /// requires the instance claim.
    /// It has issued period 1, accepting commands for as long as a test runs:
    /// the period test clients name their commands with.
    pub fn unclaimed() -> Self {
        let mut inner = MockStorageInner::default();
        let epoch = jiff::Timestamp::UNIX_EPOCH;
        inner.operation_periods_issued = 1;
        inner.operation_periods.insert(
            1,
            sid_core::models::OperationPeriodRecord {
                issued: sid_core::models::IssuedOperationPeriod {
                    period: sid_core::models::OperationPeriod::new(1),
                    accepted_until: epoch + jiff::SignedDuration::from_hours(365 * 1000 * 24),
                },
                issued_at: epoch,
            },
        );
        Self {
            inner: Mutex::new(inner),
            ceremonies: sid_plugin::InProcessCeremonyState::new(),
            unrecordable_admissions: Mutex::new(None),
        }
    }

    /// From now on, no admission or state in `namespace` can be recorded.
    #[allow(dead_code)]
    pub fn fail_admissions(&self, namespace: &'static str) {
        *self.unrecordable_admissions.lock().unwrap() = Some(namespace);
    }

    /// Bind `session` to `device`, as a real store binds a native session of
    /// the device's enrolled key at its commit (the backend conformance
    /// suite holds them to it); this double does not model enrollment.
    #[allow(dead_code)]
    pub fn bind_session_device(&self, session: SessionId, device: DeviceId) {
        let mut inner = self.inner.lock().unwrap();
        let bound = inner.sessions.get_mut(&session).expect("a stored session");
        bound.device = Some(device);
    }

    /// From now on, admissions and state are recorded in every namespace.
    #[allow(dead_code)]
    pub fn record_admissions(&self) {
        *self.unrecordable_admissions.lock().unwrap() = None;
    }

    /// Storage whose refresh-token revocation fails with a storage fault.
    #[allow(dead_code)]
    pub fn with_failing_refresh_revocation(self) -> Self {
        self.inner.lock().unwrap().refresh_revocation_fails = true;
        self
    }

    /// Storage whose session end (`delete_session`) fails with a storage fault.
    #[allow(dead_code)]
    pub fn with_failing_session_end(self) -> Self {
        self.inner.lock().unwrap().session_end_fails = true;
        self
    }

    /// Storage whose refresh-token rotation fails with a storage fault.
    #[allow(dead_code)]
    pub fn with_failing_refresh_rotation(self) -> Self {
        self.inner.lock().unwrap().refresh_rotation_fails = true;
        self
    }

    /// Every device's last poll moved past its interval, as if the device
    /// waited before polling again.
    #[allow(dead_code)]
    pub fn age_device_polls(&self) {
        let mut inner = self.inner.lock().unwrap();
        for code in inner.device_codes.values_mut() {
            if let Some(t) = code.last_polled_at.as_mut() {
                *t -= jiff::SignedDuration::from_secs(code.interval.into());
            }
        }
    }

    /// Every stored session of a client records `issued` as what its tokens
    /// carried, as a session issued under an earlier registration does.
    #[allow(dead_code)]
    pub fn sessions_issued(&self, issued: Option<sid_core::models::IssuedSubject>) {
        let mut inner = self.inner.lock().unwrap();
        for session in inner.sessions.values_mut() {
            if session.client_id.is_some() {
                session.issued = issued;
            }
        }
    }

    /// How many reset sessions are stored, whatever their state.
    #[allow(dead_code)]
    pub fn stored_reset_sessions(&self) -> usize {
        self.inner.lock().unwrap().reset_sessions.len()
    }

    /// How many sessions `profile` has stored.
    #[allow(dead_code)]
    pub fn sessions_of(&self, profile: ProfileId) -> usize {
        self.inner
            .lock()
            .unwrap()
            .sessions
            .values()
            .filter(|s| s.profile_id == profile)
            .count()
    }

    /// The IP reputation events recorded, in order.
    #[allow(dead_code)]
    pub fn ip_reputation_events(&self) -> Vec<(String, bool)> {
        self.inner.lock().unwrap().ip_reputation_events.clone()
    }

    /// Storage that cannot count a profile's active reset sessions.
    #[allow(dead_code)]
    pub fn with_failing_reset_count(self) -> Self {
        self.inner.lock().unwrap().reset_count_fails = true;
        self
    }

    /// Storage that cannot store a reset session.
    #[allow(dead_code)]
    pub fn with_failing_reset_save(self) -> Self {
        self.inner.lock().unwrap().reset_save_fails = true;
        self
    }

    /// From now on, committing a password reset fails and stores nothing
    /// (`fails`), or works again.
    #[allow(dead_code)]
    pub fn fail_reset_completion(&self, fails: bool) {
        self.inner.lock().unwrap().reset_completion_fails = fails;
    }

    /// Storage that cannot read a profile's sign-in history.
    #[allow(dead_code)]
    pub fn with_failing_login_history(self) -> Self {
        self.inner.lock().unwrap().login_history_fails = true;
        self
    }

    /// From now on, reading an OAuth2 client fails.
    #[allow(dead_code)]
    pub fn fail_client_reads(&self) {
        self.inner.lock().unwrap().client_reads_fail = true;
    }

    /// From now on, reading a profile by id fails.
    #[allow(dead_code)]
    pub fn fail_profile_reads(&self) {
        self.inner.lock().unwrap().profile_reads_fail = true;
    }

    /// From now on, reading a magic link session fails.
    #[allow(dead_code)]
    pub fn fail_magic_link_reads(&self) {
        self.inner.lock().unwrap().magic_link_reads_fail = true;
    }

    /// From now on, consuming a magic link session fails.
    #[allow(dead_code)]
    pub fn fail_magic_link_consume(&self) {
        self.inner.lock().unwrap().magic_link_consume_fails = true;
    }

    /// From now on, listing the IP allowlist fails.
    #[allow(dead_code)]
    pub fn fail_allowlist_reads(&self) {
        self.inner.lock().unwrap().allowlist_reads_fail = true;
    }

    /// From now on, listing a profile's principals fails.
    #[allow(dead_code)]
    pub fn fail_principal_reads(&self) {
        self.inner.lock().unwrap().principal_reads_fail = true;
    }

    /// From now on, reading a profile's primary contacts and metadata fails.
    #[allow(dead_code)]
    pub fn fail_contact_reads(&self) {
        self.inner.lock().unwrap().contact_reads_fail = true;
    }

    /// The next subscribed delivery commits and then reports an error, as a
    /// commit whose reply was lost; with `then_consents_unreadable`, reading
    /// consents fails from then on.
    #[allow(dead_code)]
    pub fn lose_next_delivery_reply(&self, then_consents_unreadable: bool) {
        let mut inner = self.inner.lock().unwrap();
        inner.delivery_reply_lost = Some(then_consents_unreadable);
    }

    /// The next contact settings edit finds its contact made primary since
    /// the editor read it, as a concurrent move committed in between.
    #[allow(dead_code)]
    pub fn move_primary_before_next_contact_edit(&self) {
        self.inner.lock().unwrap().primary_moved_before_contact_edit = true;
    }

    /// The next write of a passkey (a credential created alone, or bound by
    /// a sign-in's completion) finds `credential` changed by `upset`, as a
    /// change committed after every check before the write and before it.
    #[allow(dead_code)]
    pub fn upset_before_next_passkey_write(&self, credential: CredentialId, upset: Upset) {
        self.inner.lock().unwrap().upset_before_passkey_write = Some((credential, upset));
    }

    /// From now on, listing a profile's credentials fails.
    #[allow(dead_code)]
    pub fn fail_credential_reads(&self) {
        self.inner.lock().unwrap().credential_reads_fail = true;
    }

    /// Storage holding `client` as the client role of an application of its
    /// own (created when the client's application is not stored yet).
    pub fn with_client(self, client: OAuth2Client) -> Self {
        let mut inner = self.inner.lock().unwrap();
        inner
            .applications
            .entry(client.application_id)
            .or_insert_with(|| Application {
                id: client.application_id,
                project_id: client.project_id,
                name: client.client_name.clone(),
                system: None,
                operated_by_organization: false,
                pages: None,
                revision: 0,
                created_at: client.created_at,
                updated_at: client.created_at,
            });
        inner
            .oauth2_clients
            .insert(client.client_id.clone(), client);
        drop(inner);
        self
    }

    /// Storage holding `client` as the client role of the account
    /// integration's application, which SID provisions and keeps.
    #[allow(dead_code)]
    pub fn with_account_client(self, client: OAuth2Client) -> Self {
        let mut inner = self.inner.lock().unwrap();
        inner.applications.insert(
            client.application_id,
            Application {
                id: client.application_id,
                project_id: client.project_id,
                name: "Account".into(),
                system: Some(sid_core::models::SystemIntegration::Account),
                operated_by_organization: false,
                pages: None,
                revision: 0,
                created_at: client.created_at,
                updated_at: client.created_at,
            },
        );
        inner
            .oauth2_clients
            .insert(client.client_id.clone(), client);
        drop(inner);
        self
    }

    /// From now on, reading role assignments fails.
    #[allow(dead_code)]
    pub fn fail_role_reads(&self) {
        self.inner.lock().unwrap().role_reads_fail = true;
    }

    /// From now on, reading a session by id fails.
    #[allow(dead_code)]
    pub fn fail_session_reads(&self) {
        self.inner.lock().unwrap().session_reads_fail = true;
    }

    /// From now on, reading the site counts fails.
    #[allow(dead_code)]
    pub fn fail_site_counts(&self) {
        self.inner.lock().unwrap().site_counts_fail = true;
    }

    /// Stored role assignments that satisfy `keep`.
    fn assignments_where(
        &self,
        keep: impl Fn(&RoleAssignment) -> bool,
    ) -> SidResult<Vec<RoleAssignment>> {
        let inner = self.inner.lock().unwrap();
        if inner.role_reads_fail {
            return Err(sid_core::Error::Storage(
                "role assignments unreadable".into(),
            ));
        }
        Ok(inner
            .role_assignments
            .iter()
            .filter(|a| keep(a))
            .cloned()
            .collect())
    }

    /// Every stored client may obtain tokens for `resource` with all its
    /// scopes, and a client with no default resource uses it when a request
    /// names none: the choice an administrator makes for OIDC-only sign-in.
    pub fn open_to_every_client(&self, resource: &ProtectedResource) {
        let mut inner = self.inner.lock().unwrap();
        let clients: Vec<String> = inner.oauth2_clients.keys().cloned().collect();
        for client_id in clients {
            if !inner
                .resource_access
                .iter()
                .any(|a| a.client_id == client_id && a.resource_id == resource.id)
            {
                inner.resource_access.push(ResourceAccess {
                    client_id: client_id.clone(),
                    resource_id: resource.id,
                    scopes: resource.scopes.clone(),
                    created_at: jiff::Timestamp::now(),
                });
            }
            let client = inner
                .oauth2_clients
                .get_mut(&client_id)
                .expect("listed above");
            client.default_resource.get_or_insert(resource.id);
        }
    }

    pub fn with_project(self, project: Project) -> Self {
        let mut inner = self.inner.lock().unwrap();
        inner.projects.insert(project.id, project);
        drop(inner);
        self
    }

    pub fn with_system_project(self) -> Self {
        self.with_project(Project::system())
    }

    /// How many profiles the store holds.
    #[allow(dead_code)]
    pub fn profile_count(&self) -> usize {
        self.inner.lock().unwrap().profiles.len()
    }

    pub fn with_profile(self, profile: Profile) -> Self {
        let mut inner = self.inner.lock().unwrap();
        if let Some(ref username) = profile.username {
            inner
                .profiles_by_username
                .insert(username.clone(), profile.id);
        }
        inner.profiles.insert(profile.id, profile);
        drop(inner);
        self
    }

    /// `profile` holding its user name as a sign-in principal, as registration
    /// and import create an account: sign-in resolves only principals.
    #[allow(dead_code)]
    pub fn with_login_profile(self, profile: Profile) -> Self {
        let username = profile
            .username
            .clone()
            .expect("a login profile has a user name");
        let principal = sid_core::models::Principal::new_username(profile.id, username);
        let storage = self.with_profile(profile);
        storage
            .inner
            .lock()
            .unwrap()
            .bind_principal(&principal)
            .expect("the user name is free");
        storage
    }

    pub fn with_credential(self, credential: Credential) -> Self {
        let mut inner = self.inner.lock().unwrap();
        inner.credentials.insert(credential.id.0, credential);
        drop(inner);
        self
    }

    /// Put a stored credential into the state a test needs (revoked, other
    /// data), bypassing the rules the storage methods enforce.
    #[allow(dead_code)]
    pub fn set_credential(&self, credential: &Credential) {
        self.inner
            .lock()
            .unwrap()
            .credentials
            .insert(credential.id.0, credential.clone());
    }

    /// How many (operation, epoch) uses the evaluator has recorded: one per
    /// epoch each history preparation selected.
    #[allow(dead_code)]
    pub fn history_key_uses(&self) -> usize {
        self.inner.lock().unwrap().key_uses.len()
    }

    /// Put the email key `value` into the state the email policy cutover
    /// leaves a key written before revisions in: revision 0, quarantined.
    #[allow(dead_code)]
    pub fn quarantine_email_key(&self, value: &str) {
        for principal in self.inner.lock().unwrap().principals.values_mut() {
            if principal.principal_type == PrincipalType::Email && principal.value == value {
                principal.email_policy_revision = Some(0);
            }
        }
    }

    #[allow(dead_code)]
    pub fn with_session(self, session: Session) -> Self {
        let mut inner = self.inner.lock().unwrap();
        inner.sessions.insert(session.id, session);
        drop(inner);
        self
    }

    pub fn with_consent(self, consent: sid_core::models::consent::ConsentRecord) -> Self {
        let mut inner = self.inner.lock().unwrap();
        inner.consents.insert(consent.id.0, consent);
        drop(inner);
        self
    }

    pub fn with_machine_user(self, mu: sid_core::models::MachineUser) -> Self {
        let mut inner = self.inner.lock().unwrap();
        inner.machine_users.insert(mu.id, mu);
        drop(inner);
        self
    }

    pub fn with_machine_credential(self, cred: sid_core::models::MachineUserCredential) -> Self {
        let mut inner = self.inner.lock().unwrap();
        inner.machine_credentials.push(cred);
        drop(inner);
        self
    }

    pub fn with_impersonation_grant(self, grant: ImpersonationGrant) -> Self {
        let mut inner = self.inner.lock().unwrap();
        inner.impersonation_grants.push(grant);
        drop(inner);
        self
    }

    /// Audit entries written with sessions (`save_session`), in order.
    #[allow(dead_code)]
    pub fn session_audits(&self) -> Vec<AuditEntry> {
        self.inner.lock().unwrap().session_audits.clone()
    }

    /// Audit entries committed with profile revocations, in order.
    #[allow(dead_code)]
    pub fn revocation_audits(&self) -> Vec<AuditEntry> {
        self.inner.lock().unwrap().revocation_audits.clone()
    }

    /// Audit entries written with created machine users, in order.
    #[allow(dead_code)]
    pub fn machine_user_audits(&self) -> Vec<AuditEntry> {
        self.inner.lock().unwrap().machine_user_audits.clone()
    }

    /// Audit entries of device writes, in order.
    #[allow(dead_code)]
    pub fn device_audits(&self) -> Vec<AuditEntry> {
        self.inner.lock().unwrap().device_audits.clone()
    }

    /// Upstream providers created, with the audit entry of each, in order.
    #[allow(dead_code)]
    pub fn upstream_creations(&self) -> Vec<(UpstreamProvider, AuditEntry)> {
        self.inner.lock().unwrap().upstream_creations.clone()
    }

    pub fn with_initial_access_token(self, iat: InitialAccessToken) -> Self {
        let mut inner = self.inner.lock().unwrap();
        inner.initial_access_tokens.insert(iat.id, iat);
        drop(inner);
        self
    }

    /// The history evaluator's audit entries, in order.
    #[allow(dead_code)]
    pub fn history_key_audits(&self) -> Vec<AuditEntry> {
        self.inner.lock().unwrap().key_audits.clone()
    }
}

/// The owner's epochs not retired, in creation order.
fn live_key_epochs(epochs: &[NewKeyEpoch]) -> Vec<KeyEpoch> {
    let mut live: Vec<KeyEpoch> = epochs
        .iter()
        .map(|e| e.epoch.clone())
        .filter(|e| e.status != HistoryEpochUse::Retired)
        .collect();
    live.sort_by_key(|e| (e.created_at, e.id));
    live
}

/// The history evaluator's store, as the real backends keep it: keyed by
/// owner domain, one lock as one transaction.
#[async_trait]
impl sid_plugin::history_keys::HistoryKeyStore for MockStorage {
    async fn get_key_epochs(&self, owner_domain: &[u8; 32]) -> SidResult<KeyEpochs> {
        let inner = self.inner.lock().unwrap();
        Ok(KeyEpochs {
            epochs: live_key_epochs(inner.key_epochs.get(owner_domain).map_or(&[], |e| e)),
        })
    }

    async fn create_first_epoch(
        &self,
        new: &NewKeyEpoch,
        operation: Uuid,
        audit: AuditEntry,
    ) -> SidResult<KeyEpoch> {
        let mut inner = self.inner.lock().unwrap();
        inner.refuse_purged(&new.epoch.owner_domain)?;
        if inner.key_abandoned.contains_key(&operation) {
            return Err(sid_core::Error::Fenced(format!(
                "first enrollment {operation} was aborted"
            )));
        }
        let existing = inner.key_epochs.entry(new.epoch.owner_domain).or_default();
        match existing.as_slice() {
            [] => {}
            [only] if only.epoch == new.epoch => return Ok(only.epoch.clone()),
            _ => {
                return Err(sid_core::Error::Conflict(
                    "the owner already has a history epoch".into(),
                ));
            }
        }
        existing.push(new.clone());
        inner.key_created_by.insert(new.epoch.id, operation);
        inner.key_audits.push(audit);
        Ok(new.epoch.clone())
    }

    async fn abandon_enrollment(
        &self,
        owner_domain: &[u8; 32],
        operation: Uuid,
        audit: AuditEntry,
    ) -> SidResult<sid_core::models::EnrollmentCleanup> {
        use sid_core::models::EnrollmentCleanup;
        let mut inner = self.inner.lock().unwrap();
        if inner
            .key_abandoned
            .entry(operation)
            .or_insert((*owner_domain, jiff::Timestamp::now()))
            .0
            != *owner_domain
        {
            return Err(sid_core::Error::Validation(
                "the aborted enrollment was recorded for another owner".into(),
            ));
        }
        let epochs = inner
            .key_epochs
            .get(owner_domain)
            .cloned()
            .unwrap_or_default();
        let created: Vec<HistoryEpochId> = epochs
            .iter()
            .map(|e| e.epoch.id)
            .filter(|id| inner.key_created_by.get(id) == Some(&operation))
            .collect();
        let outcome = if created.is_empty() {
            EnrollmentCleanup::NothingCreated
        } else {
            let lifecycle = inner.key_lifecycle.contains_key(owner_domain);
            let others = epochs.len() - created.len();
            let uses = inner
                .key_uses
                .iter()
                .filter(|(op, epoch, _)| {
                    *op != operation && epochs.iter().any(|e| e.epoch.id == *epoch)
                })
                .count();
            if lifecycle || others > 0 || uses > 0 {
                EnrollmentCleanup::Retained(format!(
                    "lifecycle recorded: {lifecycle}, other epochs: {others}, other uses: {uses}"
                ))
            } else {
                inner.key_uses.retain(|(op, _, _)| *op != operation);
                inner.key_epochs.remove(owner_domain);
                for id in &created {
                    inner.key_created_by.remove(id);
                }
                EnrollmentCleanup::Reclaimed
            }
        };
        inner.key_audits.push(audit);
        Ok(outcome)
    }

    async fn enrollment_abandoned(&self, operation: Uuid) -> SidResult<bool> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .key_abandoned
            .contains_key(&operation))
    }

    async fn compact_abandoned(
        &self,
        before: jiff::Timestamp,
        audit: AuditEntry,
    ) -> SidResult<u64> {
        let mut inner = self.inner.lock().unwrap();
        let held = inner.key_abandoned.len() + inner.key_purged.len();
        inner.key_abandoned.retain(|_, (_, at)| *at >= before);
        inner.key_purged.retain(|_, at| *at >= before);
        let dropped = (held - inner.key_abandoned.len() - inner.key_purged.len()) as u64;
        if dropped > 0 {
            inner.key_audits.push(audit);
        }
        Ok(dropped)
    }

    async fn purge_owner(&self, owner_domain: &[u8; 32], audit: AuditEntry) -> SidResult<u64> {
        let mut inner = self.inner.lock().unwrap();
        inner
            .key_purged
            .entry(*owner_domain)
            .or_insert_with(jiff::Timestamp::now);
        let destroyed = inner.key_epochs.remove(owner_domain).unwrap_or_default();
        let ids: HashSet<HistoryEpochId> = destroyed.iter().map(|e| e.epoch.id).collect();
        inner.key_lifecycle.remove(owner_domain);
        inner.key_replaced.retain(|id, _| !ids.contains(id));
        inner.key_uses.retain(|(_, id, _)| !ids.contains(id));
        inner.key_created_by.retain(|id, _| !ids.contains(id));
        inner.key_audits.push(audit);
        Ok(destroyed.len() as u64)
    }

    async fn ensure_epoch(&self, new: &NewKeyEpoch, audit: AuditEntry) -> SidResult<KeyEpoch> {
        let mut inner = self.inner.lock().unwrap();
        inner.refuse_purged(&new.epoch.owner_domain)?;
        let existing = inner.key_epochs.entry(new.epoch.owner_domain).or_default();
        if let Some(active) = existing
            .iter()
            .find(|e| e.epoch.status == HistoryEpochUse::Active)
        {
            return Ok(active.epoch.clone());
        }
        existing.push(new.clone());
        inner.key_audits.push(audit);
        Ok(new.epoch.clone())
    }

    async fn rotate_epoch(
        &self,
        new: &NewKeyEpoch,
        replaces: HistoryEpochId,
        replaced_at_revision: i64,
        audit: AuditEntry,
    ) -> SidResult<KeyEpoch> {
        let mut inner = self.inner.lock().unwrap();
        inner.refuse_purged(&new.epoch.owner_domain)?;
        let existing = inner.key_epochs.entry(new.epoch.owner_domain).or_default();
        if let Some(active) = existing
            .iter()
            .find(|e| e.epoch.status == HistoryEpochUse::Active)
            && active.epoch.id != replaces
        {
            return Ok(active.epoch.clone());
        }
        for e in existing.iter_mut() {
            if e.epoch.id == replaces && e.epoch.status == HistoryEpochUse::Active {
                e.epoch.status = HistoryEpochUse::CompareOnly;
            }
        }
        existing.push(new.clone());
        inner
            .key_replaced
            .entry(replaces)
            .or_insert(replaced_at_revision);
        inner.key_audits.push(audit);
        Ok(new.epoch.clone())
    }

    async fn prepare_epochs(
        &self,
        prep: &sid_core::models::HistoryPreparation,
        audit: AuditEntry,
    ) -> SidResult<Vec<KeyEpoch>> {
        if !prep
            .window
            .iter()
            .all(|epoch| prep.live.live.contains(epoch))
        {
            return Err(sid_core::Error::Validation(
                "the comparison window names an epoch outside the live set".into(),
            ));
        }
        let mut inner = self.inner.lock().unwrap();
        let domain = prep.owner_domain;
        inner.refuse_purged(&domain)?;
        let owned: HashSet<HistoryEpochId> = inner
            .key_epochs
            .get(&domain)
            .map(|e| e.iter().map(|e| e.epoch.id).collect())
            .unwrap_or_default();
        if prep.live.live.iter().any(|e| !owned.contains(e)) {
            return Err(sid_core::Error::Validation(
                "the live set names an epoch that is not the owner's".into(),
            ));
        }
        let (revision, recorded) = match inner.key_lifecycle.get(&domain).cloned() {
            Some((stored, live)) if stored == prep.live.revision && live != prep.live.live => {
                return Err(sid_core::Error::Conflict(format!(
                    "history revision {stored} already has another live set"
                )));
            }
            Some(kept) if kept.0 >= prep.live.revision => kept,
            _ => (prep.live.revision, prep.live.live.clone()),
        };
        inner
            .key_lifecycle
            .insert(domain, (revision, recorded.clone()));
        inner.key_uses.retain(|(op, epoch, expires)| {
            !owned.contains(epoch) || (!prep.live.settled.contains(op) && *expires > prep.now)
        });
        let used: HashSet<HistoryEpochId> = inner.key_uses.iter().map(|u| u.1).collect();
        let replaced = inner.key_replaced.clone();
        let epochs = inner.key_epochs.entry(domain).or_default();
        for e in epochs.iter_mut() {
            if e.epoch.status == HistoryEpochUse::CompareOnly
                && replaced.get(&e.epoch.id).is_some_and(|r| *r <= revision)
                && !recorded.contains(&e.epoch.id)
                && !used.contains(&e.epoch.id)
            {
                e.epoch.status = HistoryEpochUse::Retired;
            }
        }
        let mut selected: Vec<KeyEpoch> = live_key_epochs(epochs)
            .into_iter()
            .filter(|e| {
                e.status == HistoryEpochUse::Active
                    || (e.status == HistoryEpochUse::CompareOnly && prep.window.contains(&e.id))
            })
            .collect();
        selected.sort_by_key(|e| (e.status != HistoryEpochUse::Active, e.created_at, e.id));
        for epoch in &selected {
            inner
                .key_uses
                .retain(|u| !(u.0 == prep.operation && u.1 == epoch.id));
            inner
                .key_uses
                .push((prep.operation, epoch.id, prep.expires_at));
        }
        inner.key_audits.push(audit);
        Ok(selected)
    }

    async fn get_epoch_key(&self, epoch: HistoryEpochId) -> SidResult<Option<WrappedHistoryKey>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .key_epochs
            .values()
            .flatten()
            .find(|e| e.epoch.id == epoch)
            .map(|e| e.key.clone()))
    }

    async fn write_cutoff(&self) -> SidResult<Option<jiff::Timestamp>> {
        Ok(self.inner.lock().unwrap().key_write_cutoff)
    }

    async fn raise_write_cutoff(
        &self,
        not_before: jiff::Timestamp,
        audit: AuditEntry,
    ) -> SidResult<jiff::Timestamp> {
        let not_before = sid_core::models::password_history::stored_instant(not_before);
        let mut inner = self.inner.lock().unwrap();
        match inner.key_write_cutoff {
            Some(current) if current >= not_before => Ok(current),
            _ => {
                inner.key_write_cutoff = Some(not_before);
                inner.key_audits.push(audit);
                Ok(not_before)
            }
        }
    }

    async fn list_key_versions(&self) -> SidResult<Vec<sid_keys::KeyVersionParams>> {
        let mut versions = self.inner.lock().unwrap().history_key_versions.clone();
        versions.sort_by_key(|v| v.version);
        Ok(versions)
    }

    async fn insert_key_version(
        &self,
        params: &sid_keys::KeyVersionParams,
        audit: AuditEntry,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        if inner
            .history_key_versions
            .iter()
            .any(|v| v.version == params.version)
        {
            return Ok(false);
        }
        inner.history_key_versions.push(params.clone());
        inner.key_audits.push(audit);
        Ok(true)
    }

    async fn export_keys(&self, _: &[u8; 32]) -> SidResult<Option<KeyArchive>> {
        unimplemented!("instance transfer is tested against the real backends")
    }

    async fn import_keys(&self, _: &KeyArchive, _: AuditEntry) -> SidResult<bool> {
        unimplemented!("instance transfer is tested against the real backends")
    }

    async fn export_key_records(&self) -> SidResult<sid_core::models::KeyStoreRecords> {
        unimplemented!("instance transfer is tested against the real backends")
    }

    async fn import_key_records(
        &self,
        _: &sid_core::models::KeyStoreRecords,
        _: AuditEntry,
    ) -> SidResult<bool> {
        unimplemented!("instance transfer is tested against the real backends")
    }
}

#[async_trait]
impl ClientResourceRegistry for MockStorage {
    async fn get_oauth2_client(&self, client_id: &str) -> SidResult<Option<OAuth2Client>> {
        let inner = self.inner.lock().unwrap();
        if inner.client_reads_fail {
            return Err(sid_core::Error::Storage("read oauth2 client".into()));
        }
        Ok(inner.oauth2_clients.get(client_id).cloned())
    }

    async fn get_protected_resource(&self, id: ResourceId) -> SidResult<Option<ProtectedResource>> {
        Ok(self.inner.lock().unwrap().resources.get(&id).cloned())
    }

    async fn protected_resource_by_indicator(
        &self,
        issuer: IssuerId,
        indicator: &ResourceIndicator,
    ) -> SidResult<Option<ProtectedResource>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .resources
            .values()
            .find(|r| r.issuer_id == issuer && &r.indicator == indicator)
            .cloned())
    }

    async fn resource_access(
        &self,
        client_id: &str,
        resource: ResourceId,
    ) -> SidResult<Option<ResourceAccess>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .resource_access
            .iter()
            .find(|a| a.client_id == client_id && a.resource_id == resource)
            .cloned())
    }

    async fn get_application(&self, id: ApplicationId) -> SidResult<Option<Application>> {
        Ok(self.inner.lock().unwrap().applications.get(&id).cloned())
    }

    async fn update_protected_resource(
        &self,
        resource: &ProtectedResource,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        if resource.state == ResourceState::Retired {
            return Ok(false);
        }
        let mut inner = self.inner.lock().unwrap();
        let Some(stored) = inner.resources.get(&resource.id) else {
            return Ok(false);
        };
        let same = stored.revision == resource.revision
            && stored.state != ResourceState::Retired
            && stored.application_id == resource.application_id
            && stored.issuer_id == resource.issuer_id
            && stored.indicator == resource.indicator
            && stored.created_at == resource.created_at;
        if !same {
            return Ok(false);
        }
        inner.owe(&ctx)?;
        let stored = inner
            .resources
            .get_mut(&resource.id)
            .expect("checked above");
        stored.scopes = resource.scopes.clone();
        stored.state = resource.state;
        stored.updated_at = resource.updated_at;
        stored.revision += 1;
        Ok(true)
    }
}

#[async_trait]
impl sid_plugin::IssuerStore for MockStorage {
    async fn oidc_issuer_for(
        &self,
        authority: sid_core::models::IssuerAuthority,
        recipient_org: sid_core::models::OrgId,
    ) -> SidResult<Option<sid_core::models::OidcIssuer>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .oidc_issuers
            .iter()
            .find(|i| i.authority == authority && i.recipient_org == recipient_org)
            .cloned())
    }

    async fn oidc_issuer_by_handle(
        &self,
        handle: &sid_core::models::IssuerHandle,
    ) -> SidResult<Option<sid_core::models::OidcIssuer>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .oidc_issuers
            .iter()
            .find(|i| &i.handle == handle)
            .cloned())
    }

    async fn insert_oidc_issuer(
        &self,
        issuer: &sid_core::models::OidcIssuer,
        first_keys: &[sid_core::models::IssuerSigningKey],
        _ctx: MutationContext,
    ) -> SidResult<bool> {
        issuer.check_provisioned_keys(first_keys)?;
        let mut inner = self.inner.lock().unwrap();
        if inner
            .oidc_issuers
            .iter()
            .any(|i| i.authority == issuer.authority && i.recipient_org == issuer.recipient_org)
        {
            return Ok(false);
        }
        if inner
            .oidc_issuers
            .iter()
            .any(|i| i.handle == issuer.handle || i.canonical_url == issuer.canonical_url)
        {
            return Err(sid_core::Error::Conflict(
                "oidc issuer already exists".into(),
            ));
        }
        inner.oidc_issuers.push(issuer.clone());
        inner.oidc_issuer_keys.extend_from_slice(first_keys);
        Ok(true)
    }

    async fn oidc_issuer_signing_keys(
        &self,
        issuer: sid_core::models::IssuerId,
    ) -> SidResult<Vec<sid_core::models::IssuerSigningKey>> {
        let inner = self.inner.lock().unwrap();
        let mut keys: Vec<_> = inner
            .oidc_issuer_keys
            .iter()
            .filter(|k| k.issuer_id == issuer)
            .cloned()
            .collect();
        keys.sort_by_key(|k| k.generation);
        Ok(keys)
    }

    async fn list_oidc_issuers(&self) -> SidResult<Vec<sid_core::models::OidcIssuer>> {
        Ok(self.inner.lock().unwrap().oidc_issuers.clone())
    }

    async fn import_oidc_issuer(
        &self,
        _: &sid_core::models::OidcIssuer,
        _: &[sid_core::models::IssuerSigningKey],
        _: MutationContext,
    ) -> SidResult<bool> {
        // The server tests never restore a snapshot into this mock.
        Err(sid_core::Error::Storage(
            "the mock store does not restore issuers".into(),
        ))
    }

    async fn add_oidc_issuer_signing_key(
        &self,
        key: &sid_core::models::IssuerSigningKey,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        let mine: Vec<_> = inner
            .oidc_issuer_keys
            .iter()
            .filter(|k| k.issuer_id == key.issuer_id)
            .collect();
        let next = mine.iter().map(|k| k.generation).max().map(|g| g + 1);
        if key.activated_at.is_some() || key.published_at.is_some() || next != Some(key.generation)
        {
            return Err(sid_core::Error::Conflict("not the next Standby key".into()));
        }
        inner.complete(&ctx)?;
        inner.oidc_issuer_keys.push(key.clone());
        Ok(())
    }

    async fn record_oidc_issuer_signing_key_published(
        &self,
        issuer: sid_core::models::IssuerId,
        key_id: &str,
        at: jiff::Timestamp,
        _: MutationContext,
    ) -> SidResult<Option<jiff::Timestamp>> {
        let mut inner = self.inner.lock().unwrap();
        Ok(inner
            .oidc_issuer_keys
            .iter_mut()
            .find(|k| k.issuer_id == issuer && k.key_id == key_id)
            .map(|k| *k.published_at.get_or_insert(at)))
    }

    async fn activate_oidc_issuer_signing_key(
        &self,
        issuer: sid_core::models::IssuerId,
        key_id: &str,
        published_by: jiff::Timestamp,
        now: jiff::Timestamp,
        ctx: MutationContext,
    ) -> SidResult<
        std::result::Result<
            sid_core::models::IssuerSigningKey,
            sid_core::models::KeyActivationRefusal,
        >,
    > {
        let mut inner = self.inner.lock().unwrap();
        let keys: Vec<_> = inner
            .oidc_issuer_keys
            .iter()
            .filter(|k| k.issuer_id == issuer)
            .cloned()
            .collect();
        let Some(target) = keys.iter().find(|k| k.key_id == key_id) else {
            return Ok(Err(sid_core::models::KeyActivationRefusal::Unknown));
        };
        if let Some(refusal) = target.activation_refusal(&keys, published_by) {
            return Ok(Err(refusal));
        }
        let at = sid_core::models::IssuerSigningKey::activation_time(&keys, now);
        inner.complete(&ctx)?;
        let stored = inner
            .oidc_issuer_keys
            .iter_mut()
            .find(|k| k.issuer_id == issuer && k.key_id == key_id)
            .expect("the key was just found");
        stored.activated_at = Some(at);
        Ok(Ok(stored.clone()))
    }
}

impl MockStorageInner {
    /// Store `session` as the stores' `create_session_atomic` does, under
    /// the one lock: while `proved_by` is current, evicting the oldest
    /// sessions beyond `max_sessions` (0: none), a sign-in's pending
    /// second-factor context neither counted nor evicted.
    fn create_session(
        &mut self,
        session: &Session,
        max_sessions: u32,
        proved_by: Option<sid_core::models::SignInProof<'_>>,
        ctx: MutationContext,
    ) -> SidResult<Vec<SessionId>> {
        if self.sessions.contains_key(&session.id) {
            return Err(sid_core::Error::Conflict("session already exists".into()));
        }
        let assignment = proved_by.and_then(sid_core::models::SignInProof::assignment);
        match (proved_by, assignment) {
            (Some(sid_core::models::SignInProof::Credential(fence)), _) => {
                let current = self.credentials.get(&fence.id.0).is_some_and(|c| {
                    c.status.is_active()
                        && c.profile_id == session.profile_id
                        && c.data == fence.data
                });
                if !current {
                    return Err(sid_core::Error::Fenced(
                        "the credential the sign-in proved changed before its session".into(),
                    ));
                }
            }
            // This double keeps no upstream links: none is current.
            (Some(sid_core::models::SignInProof::UpstreamLink(_)), _) => {
                return Err(sid_core::Error::Fenced(
                    "the upstream link the sign-in resolved was removed before its session".into(),
                ));
            }
            (_, Some((fence, kept))) => {
                if fence.profile != session.profile_id || !self.assignment_stands(&fence) {
                    return Err(sid_core::Error::Fenced(
                        "the assignment the sign-in resolved changed before its session".into(),
                    ));
                }
                if kept.is_some_and(|kept| {
                    self.admitted_disclosures.get(&session.profile_id) != Some(kept)
                }) {
                    return Err(sid_core::Error::Fenced(
                        "the held answer the sign-in referred to changed before its session".into(),
                    ));
                }
            }
            _ => {}
        }
        let mut evicted = Vec::new();
        if max_sessions > 0 {
            let now = jiff::Timestamp::now();
            let mut active: Vec<Session> = self
                .sessions
                .values()
                .filter(|s| {
                    s.profile_id == session.profile_id
                        && s.expires_at > now
                        && !s.awaits_second_factor()
                })
                .cloned()
                .collect();
            active.sort_by_key(|s| s.created_at);
            // Below the limit (the new session included) nothing is evicted.
            let excess = (active.len() + 1).saturating_sub(max_sessions as usize);
            let end = SessionEnd::new(RevocationReason::SessionLimit, "system");
            let retries = self.logout_retries();
            for oldest in active.into_iter().take(excess) {
                for ended in self.end_with_dependents(oldest.id) {
                    for owed in end.owed_by(&ended, &retries) {
                        self.enqueue(&owed)?;
                    }
                    evicted.push(ended.id);
                }
            }
        }
        self.owe(&ctx)?;
        self.sessions.insert(session.id, session.clone());
        Ok(evicted)
    }

    /// Whether session `id` is stored and unexpired: what a native
    /// generation's issue and rotation require of it.
    fn native_session_live(&self, id: SessionId) -> bool {
        self.sessions
            .get(&id)
            .is_some_and(|s| s.expires_at > jiff::Timestamp::now())
    }

    fn insert_native_generation(&mut self, generation: &NativeGeneration) {
        for hash in &generation.credential_hashes {
            self.native_credentials.insert(hash.clone(), generation.id);
        }
        self.native_generations.insert(
            generation.id,
            NativePresented {
                generation: generation.id,
                session_id: generation.session_id,
                key_jkt: generation.key_jkt.clone(),
                expires_at: generation.expires_at,
                state: NativeGenerationState::Current,
            },
        );
    }
}

#[async_trait]
impl GrantStore for MockStorage {
    type Owner = ProfileId;

    async fn create_session_atomic(
        &self,
        session: &Session,
        max_sessions: u32,
        proved_by: Option<sid_core::models::SignInProof<'_>>,
        ctx: MutationContext,
    ) -> SidResult<Vec<SessionId>> {
        self.inner
            .lock()
            .unwrap()
            .create_session(session, max_sessions, proved_by, ctx)
    }

    async fn complete_pending_session(
        &self,
        pending: SessionId,
        end: &SessionEnd,
        session: &Session,
        max_sessions: u32,
        proved_by: Option<sid_core::models::SignInProof<'_>>,
        binds: Option<&Credential>,
        ctx: MutationContext,
    ) -> SidResult<Vec<SessionId>> {
        let mut inner = self.inner.lock().unwrap();
        if binds.is_some() {
            inner.upset_before_passkey_write();
        }
        if !inner
            .sessions
            .get(&pending)
            .is_some_and(|s| s.profile_id == session.profile_id && !s.is_expired())
        {
            return Err(sid_core::Error::Fenced(
                "the pending sign-in has ended".into(),
            ));
        }
        if binds.is_some_and(|c| {
            c.profile_id != session.profile_id || inner.credentials.contains_key(&c.id.0)
        }) {
            return Err(sid_core::Error::Conflict(
                "the credential a completion binds".into(),
            ));
        }
        // Atomic like a backend: a failed spend ends nothing.
        if let Some(spend) = &ctx.spend {
            inner.check_spend(spend)?;
        }
        let retries = inner.logout_retries();
        for ended in inner.end_with_dependents(pending) {
            for owed in end.owed_by(&ended, &retries) {
                inner.enqueue(&owed)?;
            }
        }
        let evicted = inner.create_session(session, max_sessions, proved_by, ctx)?;
        // The credential the completion registers, only with its session.
        if let Some(credential) = binds {
            inner
                .credentials
                .insert(credential.id.0, credential.clone());
        }
        Ok(evicted)
    }

    async fn get_session(&self, id: SessionId) -> SidResult<Option<Session>> {
        let inner = self.inner.lock().unwrap();
        if inner.session_reads_fail {
            return Err(sid_core::Error::Storage("sessions unreadable".into()));
        }
        Ok(inner.sessions.get(&id).cloned())
    }

    async fn get_session_by_browser_secret(
        &self,
        hash: &sid_core::models::BrowserSecretHash,
    ) -> SidResult<Option<Session>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .sessions
            .values()
            .find(|s| s.browser_secret_hash.as_ref() == Some(hash))
            .cloned())
    }

    async fn list_sessions(&self, owner: &ProfileId) -> SidResult<Vec<Session>> {
        let inner = self.inner.lock().unwrap();
        let mut sessions: Vec<Session> = inner
            .sessions
            .values()
            .filter(|s| &s.profile_id == owner)
            .cloned()
            .collect();
        sessions.sort_by_key(|s| std::cmp::Reverse(s.created_at));
        Ok(sessions)
    }

    /// Reports are exercised against the real stores (the storage
    /// conformance suite); this mock keeps none.
    async fn report_application_session(
        &self,
        _report: &sid_core::models::ApplicationSessionReport,
        _ctx: MutationContext,
    ) -> SidResult<sid_core::models::ReportOutcome> {
        Err(sid_core::Error::Unavailable(
            "the mock storage keeps no application session reports".into(),
        ))
    }

    async fn list_application_sessions(
        &self,
        _owner: &ProfileId,
    ) -> SidResult<Vec<sid_core::models::ReportedApplicationSession<ProfileId>>> {
        Ok(Vec::new())
    }

    async fn touch_session(&self, id: SessionId, at: jiff::Timestamp) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if let Some(session) = inner.sessions.get_mut(&id) {
            session.last_activity_at = Some(session.last_activity_at.map_or(at, |t| t.max(at)));
        }
        Ok(())
    }

    async fn delete_session(
        &self,
        id: SessionId,
        end: &SessionEnd,
        mut ctx: MutationContext,
    ) -> SidResult<Vec<SessionId>> {
        let mut inner = self.inner.lock().unwrap();
        if inner.session_end_fails {
            return Err(sid_core::Error::Storage("storage unavailable".into()));
        }
        let ended = inner.end_with_dependents(id);
        let retries = inner.logout_retries();
        for session in &ended {
            ctx.work.extend(end.owed_by(session, &retries));
        }
        inner.owe(&ctx)?;
        Ok(ended.into_iter().map(|session| session.id).collect())
    }

    async fn native_generation_by_credential(
        &self,
        hash: &[u8],
    ) -> SidResult<Option<NativePresented>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .native_credentials
            .get(hash)
            .and_then(|id| inner.native_generations.get(id))
            .cloned())
    }

    async fn rotate_native_generation(
        &self,
        rotation: NativeRotation<'_>,
        _ctx: MutationContext,
    ) -> SidResult<NativeRotationOutcome> {
        let mut inner = self.inner.lock().unwrap();
        let now = jiff::Timestamp::now();
        let Some(presented) = inner.native_generations.get(&rotation.presented).cloned() else {
            return Ok(NativeRotationOutcome::Ended);
        };
        if !inner.native_session_live(presented.session_id) {
            return Ok(NativeRotationOutcome::Ended);
        }
        match presented.state {
            NativeGenerationState::Current => {
                // Its predecessor's redelivery ends now that this one is used.
                for generation in inner.native_generations.values_mut() {
                    if let NativeGenerationState::Rotated {
                        successor, sealed, ..
                    } = &mut generation.state
                        && *successor == rotation.presented
                    {
                        *sealed = None;
                    }
                }
                inner
                    .native_generations
                    .get_mut(&rotation.presented)
                    .expect("read above under the same lock")
                    .state = NativeGenerationState::Rotated {
                    exchange: rotation.exchange,
                    successor: rotation.successor.id,
                    redeliver_until: rotation.redeliver_until,
                    sealed: Some(rotation.sealed.to_vec()),
                };
                inner.insert_native_generation(rotation.successor);
                Ok(NativeRotationOutcome::Rotated)
            }
            NativeGenerationState::Rotated {
                exchange,
                redeliver_until,
                sealed: Some(sealed),
                ..
            } if exchange == rotation.exchange && now < redeliver_until => {
                Ok(NativeRotationOutcome::Redeliver(sealed))
            }
            NativeGenerationState::Rotated { .. } => Ok(NativeRotationOutcome::Retired),
        }
    }

    async fn get_refresh_token_by_hash(&self, hash: &[u8]) -> SidResult<Option<RefreshToken>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner.refresh_tokens_by_hash.get(hash).cloned())
    }

    async fn revoke_refresh_tokens_by_session(
        &self,
        session_id: SessionId,
        _audit: MutationContext,
    ) -> SidResult<u64> {
        let mut inner = self.inner.lock().unwrap();
        let mut count = 0u64;
        for token in inner.refresh_tokens_by_hash.values_mut() {
            if token.session_id == session_id
                && (!token.revoked || token.grace_expires_at.is_some())
            {
                token.revoked = true;
                token.grace_expires_at = None;
                count += 1;
            }
        }
        Ok(count)
    }

    async fn revoke_refresh_tokens_by_family(
        &self,
        family_id: Uuid,
        _audit: MutationContext,
    ) -> SidResult<u64> {
        let mut inner = self.inner.lock().unwrap();
        if inner.refresh_revocation_fails {
            return Err(sid_core::Error::Storage("storage unavailable".into()));
        }
        let mut count = 0u64;
        for token in inner.refresh_tokens_by_hash.values_mut() {
            if token.family_id == family_id && (!token.revoked || token.grace_expires_at.is_some())
            {
                token.revoked = true;
                token.grace_expires_at = None;
                count += 1;
            }
        }
        Ok(count)
    }

    async fn rotate_refresh_token(
        &self,
        old_id: Uuid,
        new: &RefreshToken,
        grace_expires_at: jiff::Timestamp,
        _audit: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        if inner.refresh_rotation_fails {
            return Err(sid_core::Error::Storage("storage unavailable".into()));
        }
        let Some(old) = inner
            .refresh_tokens_by_hash
            .values_mut()
            .find(|t| t.id == old_id)
        else {
            return Ok(false);
        };
        if old.is_expired() || (old.revoked && !old.is_within_grace_window()) {
            return Ok(false);
        }
        old.revoked = true;
        old.replaced_by = Some(new.id);
        old.grace_expires_at.get_or_insert(grace_expires_at);
        inner
            .refresh_tokens_by_hash
            .insert(new.token_hash.clone(), new.clone());
        Ok(true)
    }

    async fn create_auth_code(
        &self,
        code: &AuthorizationCode,
        _audit: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if inner.auth_codes_by_hash.contains_key(&code.code_hash) {
            return Err(sid_core::Error::Conflict(
                "authorization code exists".into(),
            ));
        }
        inner
            .auth_codes_by_hash
            .insert(code.code_hash.clone(), code.clone());
        Ok(())
    }

    async fn get_auth_code_by_hash(&self, hash: &[u8]) -> SidResult<Option<AuthorizationCode>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner.auth_codes_by_hash.get(hash).cloned())
    }

    async fn redeem_auth_code(
        &self,
        hash: &[u8],
        session: &Session,
        refresh_token: &RefreshToken,
        _audit: MutationContext,
    ) -> SidResult<AuthCodeRedemption> {
        // One lock covers the check and the writes, like the database transaction.
        let mut inner = self.inner.lock().unwrap();
        let Some(code) = inner.auth_codes_by_hash.get_mut(hash) else {
            return Ok(AuthCodeRedemption::AlreadyRedeemed { session_id: None });
        };
        if code.used {
            return Ok(AuthCodeRedemption::AlreadyRedeemed {
                session_id: code.session_id,
            });
        }
        code.used = true;
        code.session_id = Some(session.id);
        inner.sessions.insert(session.id, session.clone());
        inner
            .refresh_tokens_by_hash
            .insert(refresh_token.token_hash.clone(), refresh_token.clone());
        Ok(AuthCodeRedemption::Redeemed)
    }
}

#[async_trait]
impl sid_plugin::SingleUseAdmissions for MockStorage {
    async fn admit_once(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        ttl: std::time::Duration,
    ) -> SidResult<bool> {
        if *self.unrecordable_admissions.lock().unwrap() == Some(namespace) {
            return Err(sid_core::Error::Storage("admissions unavailable".into()));
        }
        sid_plugin::SingleUseAdmissions::admit_once(&self.ceremonies, namespace, key, ttl).await
    }
    async fn admit_for(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        holder: &[u8],
        ttl: std::time::Duration,
    ) -> SidResult<bool> {
        if *self.unrecordable_admissions.lock().unwrap() == Some(namespace) {
            return Err(sid_core::Error::Storage("admissions unavailable".into()));
        }
        sid_plugin::SingleUseAdmissions::admit_for(&self.ceremonies, namespace, key, holder, ttl)
            .await
    }
}

/// The double registers no entry connection: none is found, and a write is
/// refused, so a test that needs one uses a real store.
#[async_trait]
impl sid_plugin::authorization_operation::AuthorizationOperationStore for MockStorage {
    async fn create_authorization_operation(
        &self,
        operation: &sid_core::models::AuthorizationOperation,
        _ctx: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if inner.authorization_operations.contains_key(&operation.id) {
            return Err(sid_core::Error::Conflict(
                "authorization operation exists".into(),
            ));
        }
        inner
            .authorization_operations
            .insert(operation.id, operation.clone());
        Ok(())
    }

    async fn authorization_operation(
        &self,
        id: sid_core::models::AuthorizationOperationId,
    ) -> SidResult<Option<sid_core::models::AuthorizationOperation>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .authorization_operations
            .get(&id)
            .cloned())
    }

    async fn decide_authorization_operation(
        &self,
        id: sid_core::models::AuthorizationOperationId,
        session: SessionId,
        revision: u64,
        decision: &sid_core::models::AuthorizationDecision,
        shown: &[(String, Option<sid_core::models::DisclosedValue>)],
        reviewed: Option<&sid_core::models::ConsentRecord>,
        disclosure: Option<&sid_core::models::binding_disclosure::ApprovalDisclosure>,
        now: jiff::Timestamp,
        ctx: MutationContext,
    ) -> SidResult<sid_core::models::DecisionOutcome> {
        use sid_core::models::{AuthorizationDecision, DecisionOutcome, DecisionStep};
        assert!(
            disclosure.is_none(),
            "a Binding's approved disclosure is tested against the real backends"
        );
        // The one lock orders it as the stores' row lock does.
        let mut inner = self.inner.lock().unwrap();
        let Some(held) = inner.authorization_operations.get(&id).cloned() else {
            return Ok(DecisionOutcome::NotFound);
        };
        let decided = match held.decide(session, revision, decision, now) {
            DecisionStep::Apply(decided) => *decided,
            DecisionStep::Replayed => {
                inner.complete(&ctx)?;
                return Ok(DecisionOutcome::Replayed(held));
            }
            DecisionStep::Conflict => return Ok(DecisionOutcome::Conflict),
            DecisionStep::NotThisStep => return Ok(DecisionOutcome::NotThisStep),
            DecisionStep::NotFound => return Ok(DecisionOutcome::NotFound),
        };
        if matches!(decision, AuthorizationDecision::Approve { .. }) {
            // As the stores: an approval grants nothing to a client gone or
            // disabled since the review.
            if !inner
                .oauth2_clients
                .get(&decided.client_id)
                .is_some_and(|client| client.active)
            {
                return Ok(DecisionOutcome::NotFound);
            }
            let owner = decided.profile_id;
            let values = inner
                .profiles
                .get(&owner)
                .map(|profile| {
                    sid_core::models::consent::claim_values(
                        profile,
                        inner
                            .profile_emails
                            .values()
                            .find(|e| e.profile_id == owner && e.is_primary),
                        inner
                            .profile_phones
                            .values()
                            .find(|p| p.profile_id == owner && p.is_primary),
                        inner.admitted_disclosures.get(&owner),
                        jiff::Timestamp::now(),
                    )
                })
                .unwrap_or(sid_core::models::consent::ClaimValues {
                    values: Vec::new(),
                    confirmed: Vec::new(),
                    whole: false,
                    uses: Some(Vec::new()),
                });
            if decided.shown(&values) != shown {
                return Ok(DecisionOutcome::Stale);
            }
        }
        if let AuthorizationDecision::Approve {
            choices, absent, ..
        } = decision
        {
            let held_consent = inner
                .consents
                .values()
                .find(|c| c.profile_id == decided.profile_id && c.client_id == decided.client_id)
                .cloned();
            // As the stores: only over the consent the review was built on.
            let unchanged = match (reviewed, held_consent.as_ref()) {
                (None, None) => true,
                (Some(reviewed), Some(current)) => current.same_state(reviewed),
                _ => false,
            };
            if !unchanged {
                return Ok(DecisionOutcome::Stale);
            }
            let consent = decided.approved_consent(held_consent, choices, absent);
            inner.consents.insert(consent.id.0, consent);
        }
        inner.complete(&ctx)?;
        inner.authorization_operations.insert(id, decided.clone());
        Ok(DecisionOutcome::Recorded(decided))
    }

    async fn binding_disclosure(
        &self,
        _: ProfileId,
        _: &sid_core::models::BindingScope,
    ) -> SidResult<Option<sid_core::models::binding_disclosure::BindingDisclosure>> {
        // Never written here: see decide_authorization_operation.
        Ok(None)
    }

    async fn commit_binding_disclosure(
        &self,
        _: ProfileId,
        _: &sid_core::models::binding_disclosure::BindingDisclosureReplacement,
        _: sid_core::models::binding_disclosure::BindingDisclosureDecisionId,
        _: &[(String, Option<sid_core::models::DisclosedValue>)],
        _: jiff::Timestamp,
        _: MutationContext,
    ) -> SidResult<sid_core::models::binding_disclosure::DisclosureCommit> {
        unimplemented!("no coordinated disclosure is committed through the mock")
    }

    async fn keep_binding_disclosure_evidence(
        &self,
        _: ProfileId,
        _: &sid_core::models::BindingScope,
        _: &sid_core::models::binding_disclosure::DisclosureEvidence<'_>,
        _: MutationContext,
    ) -> SidResult<bool> {
        // Never written here: see decide_authorization_operation.
        Ok(false)
    }

    async fn binding_disclosures_of(
        &self,
        _: ProfileId,
    ) -> SidResult<Vec<sid_core::models::binding_disclosure::BindingDisclosure>> {
        Ok(Vec::new())
    }

    async fn import_binding_disclosure(
        &self,
        _: &sid_core::models::binding_disclosure::BindingDisclosure,
        _: MutationContext,
    ) -> SidResult<bool> {
        unimplemented!("instance transfer is tested against the real backends")
    }

    async fn complete_authorization_operation(
        &self,
        id: sid_core::models::AuthorizationOperationId,
        code: Option<&AuthorizationCode>,
        now: jiff::Timestamp,
        ctx: MutationContext,
    ) -> SidResult<sid_core::models::CompletionOutcome> {
        use sid_core::models::{AuthorizationStatus, CompletionOutcome};
        let mut inner = self.inner.lock().unwrap();
        let completable = inner
            .authorization_operations
            .get(&id)
            .is_some_and(|held| held.completable_at(now));
        if !completable {
            return Ok(CompletionOutcome::NotDecided);
        }
        if let Some(code) = code {
            if inner.auth_codes_by_hash.contains_key(&code.code_hash) {
                return Err(sid_core::Error::Conflict(
                    "authorization code exists".into(),
                ));
            }
            inner
                .auth_codes_by_hash
                .insert(code.code_hash.clone(), code.clone());
        }
        inner.complete(&ctx)?;
        if let Some(held) = inner.authorization_operations.get_mut(&id) {
            held.status = AuthorizationStatus::Completed;
        }
        Ok(CompletionOutcome::Completed)
    }
}

#[async_trait]
impl sid_plugin::entry_connection::EntryConnectionStore for MockStorage {
    async fn entry_connection(
        &self,
        _handle: sid_core::models::EntryHandle,
    ) -> SidResult<Option<sid_core::models::EntryConnection>> {
        Ok(None)
    }
    async fn list_entry_connections(&self) -> SidResult<Vec<sid_core::models::EntryConnection>> {
        Ok(Vec::new())
    }
    async fn create_entry_connection(
        &self,
        _connection: &sid_core::models::EntryConnection,
        _ctx: MutationContext,
    ) -> SidResult<()> {
        Err(sid_core::Error::Storage(
            "the double keeps no entry connection".into(),
        ))
    }
    async fn update_entry_connection(
        &self,
        _connection: &sid_core::models::EntryConnection,
        _ctx: MutationContext,
    ) -> SidResult<bool> {
        Ok(false)
    }
    async fn remove_entry_connection(
        &self,
        _handle: sid_core::models::EntryHandle,
        _revision: u64,
        _ctx: MutationContext,
    ) -> SidResult<bool> {
        Ok(false)
    }
}

/// The double holds no platform CA set: it reads as never provisioned and
/// refuses every write, so a test that needs one uses a real store.
#[async_trait]
impl sid_plugin::platform_ca::PlatformCaStore for MockStorage {
    async fn apply_platform_cas(
        &self,
        _set: &sid_plugin::platform_ca::PlatformCaSet,
        _ctx: MutationContext,
    ) -> Result<sid_plugin::platform_ca::Applied, sid_plugin::platform_ca::PlatformCaError> {
        Err(sid_core::Error::Storage("the double keeps no platform CA set".into()).into())
    }
    async fn record_platform_ca_status(
        &self,
        _status: &[sid_plugin::platform_ca::GenerationStatus],
        _ctx: MutationContext,
    ) -> Result<(), sid_plugin::platform_ca::PlatformCaError> {
        Err(sid_core::Error::Storage("the double keeps no platform CA set".into()).into())
    }
    async fn held_platform_cas(
        &self,
        _now: i64,
    ) -> Result<sid_plugin::platform_ca::HeldAnchors, sid_plugin::platform_ca::PlatformCaError>
    {
        Err(sid_plugin::platform_ca::PlatformCaError::NotProvisioned)
    }
    async fn record_issuer_status(
        &self,
        _status: &sid_plugin::platform_ca::IssuerStatus,
        _ctx: MutationContext,
    ) -> Result<(), sid_plugin::platform_ca::PlatformCaError> {
        Err(sid_core::Error::Storage("the double keeps no platform CA set".into()).into())
    }
    async fn held_issuer_status(
        &self,
        _issuer: &[u8; 32],
    ) -> Result<sid_plugin::platform_ca::AnchorStatus, sid_plugin::platform_ca::PlatformCaError>
    {
        Ok(Default::default())
    }
    async fn export_platform_cas(
        &self,
    ) -> Result<sid_plugin::platform_ca::PlatformCaArchive, sid_plugin::platform_ca::PlatformCaError>
    {
        Ok(Default::default())
    }
    async fn import_platform_cas(
        &self,
        _archive: &sid_plugin::platform_ca::PlatformCaArchive,
        _ctx: MutationContext,
    ) -> Result<bool, sid_plugin::platform_ca::PlatformCaError> {
        Err(sid_core::Error::Storage("the double keeps no platform CA set".into()).into())
    }
}

#[async_trait]
impl sid_plugin::CeremonyStateStore for MockStorage {
    async fn put_ceremony_state(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        value: &[u8],
        ttl: std::time::Duration,
    ) -> SidResult<()> {
        if *self.unrecordable_admissions.lock().unwrap() == Some(namespace) {
            return Err(sid_core::Error::Storage("state unavailable".into()));
        }
        self.ceremonies
            .put_ceremony_state(namespace, key, value, ttl)
            .await
    }
    async fn take_ceremony_state(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
    ) -> SidResult<Option<Vec<u8>>> {
        self.ceremonies.take_ceremony_state(namespace, key).await
    }
    async fn read_ceremony_state(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
    ) -> SidResult<Option<Vec<u8>>> {
        self.ceremonies.read_ceremony_state(namespace, key).await
    }
    async fn replace_ceremony_state(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        expected: &[u8],
        value: &[u8],
        ttl: std::time::Duration,
    ) -> SidResult<bool> {
        self.ceremonies
            .replace_ceremony_state(namespace, key, expected, value, ttl)
            .await
    }
    // The double keeps state and work apart, so it orders the two writes and
    // undoes the first when the second fails; the real stores commit both in
    // one transaction (the backend conformance suite holds them to it).
    async fn put_ceremony_state_owing(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        value: &[u8],
        ttl: std::time::Duration,
        owed: &NewWork,
    ) -> SidResult<()> {
        self.inner.lock().unwrap().enqueue(owed)?;
        if let Err(e) = self.put_ceremony_state(namespace, key, value, ttl).await {
            self.inner.lock().unwrap().work.remove(&owed.id);
            return Err(e);
        }
        Ok(())
    }
    // Checked and written apart: the double serves one test caller at a
    // time; the real stores decide it in one transaction (conformance).
    async fn create_ceremony_state(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        value: &[u8],
        ttl: std::time::Duration,
        limit: &sid_plugin::WindowLimit<'_>,
        ctx: MutationContext,
    ) -> SidResult<sid_plugin::Creation> {
        if self
            .ceremonies
            .read_ceremony_state(namespace, key)
            .await?
            .is_some()
        {
            return Ok(sid_plugin::Creation::Held);
        }
        if self
            .ceremonies
            .count_in_window(limit.namespace, limit.key, limit.window)
            .await?
            > limit.max
        {
            return Ok(sid_plugin::Creation::Limited);
        }
        self.inner.lock().unwrap().owe(&ctx)?;
        self.ceremonies
            .put_ceremony_state(namespace, key, value, ttl)
            .await?;
        Ok(sid_plugin::Creation::Created)
    }
    async fn replace_ceremony_state_owing(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        expected: &[u8],
        value: &[u8],
        ttl: std::time::Duration,
        owed: &NewWork,
    ) -> SidResult<bool> {
        if !self
            .ceremonies
            .replace_ceremony_state(namespace, key, expected, value, ttl)
            .await?
        {
            return Ok(false);
        }
        let owing = self.inner.lock().unwrap().enqueue(owed);
        if let Err(e) = owing {
            self.ceremonies
                .replace_ceremony_state(namespace, key, value, expected, ttl)
                .await?;
            return Err(e);
        }
        Ok(true)
    }
    async fn count_event(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        window: std::time::Duration,
    ) -> SidResult<sid_plugin::CountedEvent> {
        self.ceremonies.count_event(namespace, key, window).await
    }
    async fn uncount_event(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        event: &sid_plugin::CountedEvent,
    ) -> SidResult<()> {
        self.ceremonies.uncount_event(namespace, key, event).await
    }
    async fn read_count(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
    ) -> SidResult<u64> {
        self.ceremonies.read_count(namespace, key).await
    }
    async fn clear_count(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
    ) -> SidResult<()> {
        self.ceremonies.clear_count(namespace, key).await
    }
    async fn purge_expired_ceremony_state(&self) -> SidResult<u64> {
        self.ceremonies.purge_expired_ceremony_state().await
    }
}

#[async_trait]
impl sid_plugin::OperationResultStore for MockStorage {
    async fn operation_period_policy(&self) -> SidResult<sid_core::models::OperationPeriodPolicy> {
        Ok(sid_core::models::OperationPeriodPolicy {
            acceptance: jiff::SignedDuration::from_hours(1),
            retention: jiff::SignedDuration::from_hours(24),
            result_bytes: sid_core::models::DEFAULT_RESULT_BYTES,
        })
    }
    async fn current_operation_period(
        &self,
        now: jiff::Timestamp,
        acceptance: jiff::SignedDuration,
    ) -> SidResult<sid_core::models::IssuedOperationPeriod> {
        let mut inner = self.inner.lock().unwrap();
        if let Some(current) = inner
            .operation_periods
            .values()
            .rev()
            .find(|p| p.issued_at <= now && p.issued.accepted_until > now)
        {
            return Ok(current.issued);
        }
        inner.operation_periods_issued += 1;
        let next = inner.operation_periods_issued;
        let issued = sid_core::models::IssuedOperationPeriod {
            period: sid_core::models::OperationPeriod::new(next),
            accepted_until: now + acceptance,
        };
        inner.operation_periods.insert(
            next,
            sid_core::models::OperationPeriodRecord {
                issued,
                issued_at: now,
            },
        );
        Ok(issued)
    }
    async fn admit_operation_period(
        &self,
        period: sid_core::models::OperationPeriod,
    ) -> SidResult<()> {
        self.inner.lock().unwrap().admit_operation_period(period)
    }
    async fn retire_operation_periods(&self, before: jiff::Timestamp) -> SidResult<u64> {
        let mut inner = self.inner.lock().unwrap();
        let ended: Vec<u64> = inner
            .operation_periods
            .iter()
            .filter(|(_, p)| p.issued.accepted_until < before)
            .map(|(&period, _)| period)
            .collect();
        inner.retire_operation_periods(&ended);
        Ok(ended.len() as u64)
    }
    async fn export_operation_periods(&self) -> SidResult<sid_core::models::OperationPeriodState> {
        let inner = self.inner.lock().unwrap();
        Ok(sid_core::models::OperationPeriodState {
            issued_through: sid_core::models::OperationPeriod::new(inner.operation_periods_issued),
            active: inner.operation_periods.values().copied().collect(),
        })
    }
    async fn import_operation_periods(
        &self,
        state: &sid_core::models::OperationPeriodState,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        let last = inner.operation_periods_issued;
        let source_last = state.issued_through.get();
        let admitted = |period: u64| state.active.iter().any(|a| a.issued.period.get() == period);
        let retired: Vec<u64> = inner
            .operation_periods
            .keys()
            .copied()
            .filter(|&period| period <= source_last && !admitted(period))
            .collect();
        inner.retire_operation_periods(&retired);
        for record in &state.active {
            if record.issued.period.get() > last {
                inner
                    .operation_periods
                    .insert(record.issued.period.get(), *record);
            }
        }
        inner.operation_periods_issued = last.max(source_last);
        Ok(())
    }
    async fn record_outcome(&self, ctx: MutationContext) -> SidResult<()> {
        self.inner.lock().unwrap().owe(&ctx)
    }
    async fn purge_operation_results(
        &self,
        namespace: &str,
        method: &str,
        before: jiff::Timestamp,
    ) -> SidResult<u64> {
        let mut inner = self.inner.lock().unwrap();
        let held = inner.operations.len();
        inner.operations.retain(|(ns, _), r| {
            ns != namespace || r.completion.method != method || r.completed_at >= before
        });
        Ok((held - inner.operations.len()) as u64)
    }
    async fn purge_expired_operation_results(&self, now: jiff::Timestamp) -> SidResult<u64> {
        let mut inner = self.inner.lock().unwrap();
        let held = inner.operations.len();
        inner
            .operations
            .retain(|_, r| r.completion.retain_until.is_none_or(|until| until > now));
        Ok((held - inner.operations.len()) as u64)
    }
    async fn get_operation_result(
        &self,
        namespace: &str,
        key: &OperationKey,
    ) -> SidResult<Option<OperationRecord>> {
        let inner = self.inner.lock().unwrap();
        let now = jiff::Timestamp::now();
        Ok(inner
            .operations
            .get(&(namespace.to_string(), key.as_str().to_string()))
            .filter(|r| r.completion.retain_until.is_none_or(|until| until > now))
            .cloned())
    }
    async fn export_operation_results(&self) -> SidResult<Vec<OperationRecord>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .operations
            .values()
            .cloned()
            .collect())
    }
    async fn import_operation_result(&self, record: &OperationRecord) -> SidResult<bool> {
        let slot = (
            record.completion.namespace.clone(),
            record.completion.key.as_str().to_string(),
        );
        let mut inner = self.inner.lock().unwrap();
        if inner.operations.contains_key(&slot)
            || record
                .completion
                .period
                .is_some_and(|p| inner.admit_operation_period(p).is_err())
        {
            return Ok(false);
        }
        inner.operations.insert(slot, record.clone());
        Ok(true)
    }
    async fn bind_operation_resource(
        &self,
        proposal: &sid_core::models::OperationResourceBinding,
    ) -> SidResult<uuid::Uuid> {
        let slot = (
            proposal.namespace.clone(),
            proposal.key.as_str().to_string(),
        );
        let reused = || sid_core::Error::OperationKeyReused(proposal.key.as_str().into());
        let mut inner = self.inner.lock().unwrap();
        if let Some(period) = proposal.period {
            inner.admit_operation_period(period)?;
        }
        let now = jiff::Timestamp::now();
        match inner.operations.get(&slot) {
            Some(r) if r.completion.retain_until.is_some_and(|until| until <= now) => {
                inner.operations.remove(&slot);
                inner.operation_resources.remove(&slot);
            }
            Some(r)
                if r.completion.method != proposal.method
                    || r.completion.fingerprint != proposal.fingerprint
                    || r.completion.period != proposal.period =>
            {
                return Err(reused());
            }
            _ => {}
        }
        match inner.operation_resources.get(&slot) {
            Some(held) if held.same_command(proposal) => Ok(held.resource),
            Some(_) => Err(reused()),
            None => {
                inner.operation_resources.insert(slot, proposal.clone());
                Ok(proposal.resource)
            }
        }
    }
    async fn drop_unfinished_bindings(&self, method: &str) -> SidResult<u64> {
        let mut inner = self.inner.lock().unwrap();
        let last = inner.operation_periods_issued;
        let retired: Vec<_> = inner
            .operation_resources
            .iter()
            .filter(|(slot, b)| {
                b.method == method
                    && b.period.is_some_and(|p| {
                        p.get() <= last && !inner.operation_periods.contains_key(&p.get())
                    })
                    && !inner.operations.contains_key(*slot)
            })
            .map(|(slot, _)| slot.clone())
            .collect();
        for slot in &retired {
            inner.operation_resources.remove(slot);
        }
        Ok(retired.len() as u64)
    }
    async fn export_operation_resources(
        &self,
    ) -> SidResult<Vec<sid_core::models::OperationResourceBinding>> {
        let inner = self.inner.lock().unwrap();
        let now = jiff::Timestamp::now();
        Ok(inner
            .operation_resources
            .iter()
            .filter(|(slot, _)| {
                !inner
                    .operations
                    .get(*slot)
                    .is_some_and(|r| r.completion.retain_until.is_some_and(|u| u <= now))
            })
            .map(|(_, b)| b.clone())
            .collect())
    }
    async fn import_operation_resource(
        &self,
        binding: &sid_core::models::OperationResourceBinding,
    ) -> SidResult<bool> {
        let slot = (binding.namespace.clone(), binding.key.as_str().to_string());
        let mut inner = self.inner.lock().unwrap();
        // A binding under a retired period is an unfinished creation's: it is
        // carried; one under a period never issued here is not.
        let unissued = binding.period.is_some_and(|p| {
            matches!(
                inner.admit_operation_period(p),
                Err(sid_core::Error::OperationPeriodRefused(
                    sid_core::models::OperationPeriodRefusal::NotIssued
                ))
            )
        });
        if inner.operation_resources.contains_key(&slot) || unissued {
            return Ok(false);
        }
        inner.operation_resources.insert(slot, binding.clone());
        Ok(true)
    }
}

#[async_trait]
impl sid_plugin::InstanceSecretStore for MockStorage {
    async fn get_instance_secret(
        &self,
        secret: sid_core::models::InstanceSecret,
    ) -> SidResult<Option<Vec<u8>>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .instance_secrets
            .get(&secret)
            .cloned())
    }

    async fn insert_instance_secret(
        &self,
        secret: sid_core::models::InstanceSecret,
        sealed: &[u8],
        _audit: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        if inner.centrally_managed && secret == sid_core::models::InstanceSecret::AdminClaim {
            return Err(sid_core::Error::InvalidState(
                "centrally managed installation: no administrator claim".into(),
            ));
        }
        if inner.instance_secrets.contains_key(&secret) {
            return Ok(false);
        }
        inner.instance_secrets.insert(secret, sealed.to_vec());
        Ok(true)
    }

    async fn replace_instance_secret(
        &self,
        secret: sid_core::models::InstanceSecret,
        expected: &[u8],
        sealed: &[u8],
        _audit: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        match inner.instance_secrets.get_mut(&secret) {
            Some(stored) if stored.as_slice() == expected => {
                *stored = sealed.to_vec();
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

#[async_trait]
impl sid_plugin::SignInHistoryStore for MockStorage {
    type Owner = ProfileId;

    async fn get_most_recent_session_ip(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Option<(std::net::IpAddr, jiff::Timestamp)>> {
        let inner = self.inner.lock().unwrap();
        if inner.login_history_fails {
            return Err(sid_core::Error::Storage("read recent session".into()));
        }
        let most_recent = inner
            .sessions
            .values()
            .filter(|s| s.profile_id == profile_id && !s.awaits_second_factor())
            .filter_map(|s| s.ip_address.map(|ip| (ip, s.created_at)))
            .max_by_key(|(_, created_at)| *created_at);
        Ok(most_recent)
    }

    async fn has_recent_session_from_ip(
        &self,
        profile_id: ProfileId,
        ip: std::net::IpAddr,
        window: std::time::Duration,
    ) -> SidResult<bool> {
        let inner = self.inner.lock().unwrap();
        if inner.login_history_fails {
            return Err(sid_core::Error::Storage("read sessions by ip".into()));
        }
        let cutoff =
            jiff::Timestamp::now() - jiff::SignedDuration::from_secs(window.as_secs() as i64);
        let found = inner.sessions.values().any(|s| {
            s.profile_id == profile_id
                && s.ip_address == Some(ip)
                && s.created_at > cutoff
                && !s.awaits_second_factor()
        });
        Ok(found)
    }

    async fn has_recent_session_from_device(
        &self,
        profile_id: ProfileId,
        device_id: uuid::Uuid,
        window: std::time::Duration,
    ) -> SidResult<bool> {
        let inner = self.inner.lock().unwrap();
        if inner.login_history_fails {
            return Err(sid_core::Error::Storage("read sessions by device".into()));
        }
        let cutoff =
            jiff::Timestamp::now() - jiff::SignedDuration::from_secs(window.as_secs() as i64);
        let found = inner.sessions.values().any(|s| {
            s.profile_id == profile_id
                && s.user_agent_fingerprint == Some(device_id)
                && s.created_at > cutoff
                && !s.awaits_second_factor()
        });
        Ok(found)
    }

    async fn record_login_location(
        &self,
        _profile_id: ProfileId,
        _country: &str,
        _designated_threshold: u32,
    ) -> SidResult<()> {
        Ok(())
    }

    async fn get_designated_countries(&self, _profile_id: ProfileId) -> SidResult<Vec<String>> {
        if self.inner.lock().unwrap().login_history_fails {
            return Err(sid_core::Error::Storage("read designated countries".into()));
        }
        Ok(vec![])
    }
}

#[async_trait]
impl sid_plugin::PrincipalStore for MockStorage {
    type Owner = ProfileId;

    async fn resolve_sign_in_principal(
        &self,
        principal_type: PrincipalType,
        value: &str,
        key_revision: Option<i64>,
    ) -> SidResult<Option<ProfileId>> {
        sid_plugin::principal_store::resolve_profile_principal(
            self,
            principal_type,
            value,
            key_revision,
        )
        .await
    }
}

#[async_trait]
impl CredentialStore for MockStorage {
    type Owner = ProfileId;

    async fn get_credential(&self, id: CredentialId) -> SidResult<Option<Credential>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner.credentials.get(&id.0).cloned())
    }

    async fn get_credentials_by_profile(
        &self,
        profile_id: ProfileId,
        credential_type: Option<CredentialType>,
    ) -> SidResult<Vec<Credential>> {
        let inner = self.inner.lock().unwrap();
        if inner.credential_reads_fail {
            return Err(sid_core::Error::Storage("credentials unreadable".into()));
        }
        Ok(inner
            .credentials
            .values()
            .filter(|c| {
                c.profile_id == profile_id && credential_type.is_none_or(|t| c.credential_type == t)
            })
            .cloned()
            .collect())
    }

    async fn holds_opaque_credentials(&self) -> SidResult<bool> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .credentials
            .values()
            .any(|c| c.credential_type == CredentialType::Opaque))
    }

    async fn mark_credential_used(
        &self,
        id: sid_core::models::CredentialId,
        _audit: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        match inner.credentials.get_mut(&id.0) {
            Some(credential) if credential.status.is_active() => {
                credential.mark_used();
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn replace_credential_data(
        &self,
        id: sid_core::models::CredentialId,
        expected: &[u8],
        data: &[u8],
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        match inner.credentials.get_mut(&id.0) {
            Some(credential)
                if credential.status.is_active() && credential.data.expose() == expected =>
            {
                credential.data = sid_core::models::CredentialData::new(data.to_vec());
                credential.mark_used();
                // Work is owed only by the swap that happened.
                inner.owe(&ctx)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn create_credential(
        &self,
        credential: &Credential,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if credential.credential_type == CredentialType::WebAuthn {
            inner.upset_before_passkey_write();
        }
        // Same invariants as the keys of the real backends: a create never
        // replaces, and one active OPAQUE credential per profile.
        let is_active_password =
            |c: &Credential| c.credential_type == CredentialType::Opaque && c.status.is_active();
        if inner.credentials.contains_key(&credential.id.0)
            || (is_active_password(credential)
                && inner
                    .credentials
                    .values()
                    .any(|c| c.profile_id == credential.profile_id && is_active_password(c)))
        {
            return Err(sid_core::Error::Conflict(
                "credential already exists".into(),
            ));
        }
        inner.owe(&ctx)?;
        inner
            .credentials
            .insert(credential.id.0, credential.clone());
        Ok(())
    }

    async fn set_credential_label(
        &self,
        id: CredentialId,
        label: Option<&str>,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        if !inner
            .credentials
            .get(&id.0)
            .is_some_and(|c| c.status.is_active())
        {
            return Ok(false);
        }
        inner.owe(&ctx)?;
        if let Some(credential) = inner.credentials.get_mut(&id.0) {
            credential.label = label.map(str::to_string);
        }
        Ok(true)
    }

    async fn change_password(
        &self,
        id: CredentialId,
        expected: &[u8],
        new: &Credential,
        history: Option<&HistoryCommit>,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        if !inner
            .credentials
            .get(&id.0)
            .is_some_and(|c| c.status.is_active() && c.data.expose() == expected)
        {
            return Ok(false);
        }
        if let Some(history) = history {
            if Some(history.owner) != inner.credentials.get(&id.0).map(|c| c.profile_id) {
                return Err(sid_core::Error::Validation(
                    "password history belongs to the credential's profile".into(),
                ));
            }
            if !inner.apply_history(history)? {
                return Ok(false);
            }
        }
        inner.owe(&ctx)?;
        if let Some(credential) = inner.credentials.get_mut(&id.0) {
            credential.data = new.data.clone();
            credential.policy_evidence = new.policy_evidence;
            credential.opaque_credential_identifier = new.opaque_credential_identifier;
            credential.last_used_at = Some(jiff::Timestamp::now());
        }
        Ok(true)
    }

    async fn get_password_history(&self, owner: ProfileId) -> SidResult<PasswordHistory> {
        let inner = self.inner.lock().unwrap();
        Ok(inner.histories.get(&owner).cloned().unwrap_or_default())
    }

    async fn history_write_cutoff(&self) -> SidResult<Option<jiff::Timestamp>> {
        Ok(self.inner.lock().unwrap().history_write_cutoff)
    }

    async fn raise_history_write_cutoff(
        &self,
        not_before: jiff::Timestamp,
        ctx: MutationContext,
    ) -> SidResult<jiff::Timestamp> {
        let not_before = sid_core::models::password_history::stored_instant(not_before);
        let mut inner = self.inner.lock().unwrap();
        match inner.history_write_cutoff {
            Some(current) if current >= not_before => Ok(current),
            _ => {
                inner.owe(&ctx)?;
                inner.history_write_cutoff = Some(not_before);
                Ok(not_before)
            }
        }
    }

    async fn reseal_credential_data(
        &self,
        id: CredentialId,
        expected: &[u8],
        data: &[u8],
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        if !inner
            .credentials
            .get(&id.0)
            .is_some_and(|c| c.data.expose() == expected)
        {
            return Ok(false);
        }
        inner.owe(&ctx)?;
        if let Some(credential) = inner.credentials.get_mut(&id.0) {
            credential.data = sid_core::models::CredentialData::new(data.to_vec());
        }
        Ok(true)
    }

    async fn replace_credential(
        &self,
        credential: &Credential,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let replaced = credential.credential_type.replaces();
        if replaced.is_empty() {
            return Err(sid_core::Error::Validation(
                "this credential type is added, not replaced".into(),
            ));
        }
        let mut inner = self.inner.lock().unwrap();
        inner.owe(&ctx)?;
        inner.credentials.retain(|_, c| {
            c.profile_id != credential.profile_id || !replaced.contains(&c.credential_type)
        });
        inner
            .credentials
            .insert(credential.id.0, credential.clone());
        Ok(())
    }

    async fn enroll_credential(
        &self,
        credential: &Credential,
        recovery: Option<&Credential>,
        ctx: MutationContext,
    ) -> SidResult<()> {
        if let Some(set) = recovery
            && set.credential_type != CredentialType::Recovery
        {
            return Err(sid_core::Error::Validation(
                "not a recovery-code set".into(),
            ));
        }
        self.create_credential(credential, ctx).await?;
        if let Some(set) = recovery {
            self.replace_credential(set, AuditEntry::system("mock", "enroll").into())
                .await?;
        }
        Ok(())
    }

    async fn delete_credential(&self, id: CredentialId, ctx: MutationContext) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        inner.credentials.remove(&id.0);
        inner.owe(&ctx)
    }

    async fn revoke_credential(
        &self,
        id: CredentialId,
        ctx: MutationContext,
    ) -> SidResult<CredentialRevocation> {
        // One lock: the check and the revocation are one step, as in a
        // transaction of the real backends.
        let mut inner = self.inner.lock().unwrap();
        let Some(target) = inner.credentials.get(&id.0).cloned() else {
            return Ok(CredentialRevocation::AlreadyGone);
        };
        if !target.status.is_active() {
            return Ok(CredentialRevocation::AlreadyGone);
        }
        let other_primary = inner.credentials.values().any(|c| {
            c.id != id
                && c.profile_id == target.profile_id
                && c.status.is_active()
                && c.credential_type.is_primary()
        });
        if target.credential_type.is_primary() && !other_primary {
            return Ok(CredentialRevocation::LastPrimary);
        }
        if let Some(credential) = inner.credentials.get_mut(&id.0) {
            credential.status = sid_core::models::credential::CredentialStatus::Revoked;
        }
        inner.owe(&ctx)?;
        Ok(CredentialRevocation::Revoked)
    }

    async fn delete_credentials_by_profile(
        &self,
        profile_id: ProfileId,
        _audit: MutationContext,
    ) -> SidResult<u64> {
        let mut inner = self.inner.lock().unwrap();
        let before = inner.credentials.len();
        inner.credentials.retain(|_, c| c.profile_id != profile_id);
        Ok((before - inner.credentials.len()) as u64)
    }

    async fn ensure_webauthn_user_handle(
        &self,
        profile_id: ProfileId,
        rp_id: &str,
        candidate: WebAuthnUserHandle,
        ctx: MutationContext,
    ) -> SidResult<WebAuthnUserHandle> {
        let mut inner = self.inner.lock().unwrap();
        if !inner.profiles.contains_key(&profile_id) {
            return Err(sid_core::Error::NotFound(format!("profile {profile_id}")));
        }
        let key = (profile_id, rp_id.to_string());
        if let Some(stored) = inner.webauthn_user_handles.get(&key) {
            return Ok(*stored);
        }
        let taken = inner
            .webauthn_user_handles
            .iter()
            .any(|((_, rp), h)| rp == rp_id && *h == candidate);
        if taken {
            return Err(sid_core::Error::Conflict(
                "WebAuthn user handle already exists".into(),
            ));
        }
        inner.owe(&ctx)?;
        inner.webauthn_user_handles.insert(key, candidate);
        Ok(candidate)
    }

    async fn get_profile_by_webauthn_user_handle(
        &self,
        rp_id: &str,
        handle: WebAuthnUserHandle,
    ) -> SidResult<Option<ProfileId>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .webauthn_user_handles
            .iter()
            .find(|((_, rp), h)| rp == rp_id && **h == handle)
            .map(|((profile, _), _)| *profile))
    }
}

#[async_trait]
impl StorageBackend for MockStorage {
    fn name(&self) -> &'static str {
        "mock"
    }

    async fn get_profile(&self, id: ProfileId) -> SidResult<Option<Profile>> {
        let inner = self.inner.lock().unwrap();
        if inner.profile_reads_fail {
            return Err(sid_core::Error::Storage("read profile".into()));
        }
        Ok(inner.profiles.get(&id).cloned())
    }

    async fn profiles_by_ids(&self, ids: &[ProfileId]) -> SidResult<Vec<Profile>> {
        let inner = self.inner.lock().unwrap();
        if inner.profile_reads_fail {
            return Err(sid_core::Error::Storage("read profiles".into()));
        }
        Ok(inner
            .profiles
            .values()
            .filter(|p| ids.contains(&p.id))
            .cloned()
            .collect())
    }

    async fn get_profile_with_primary_contacts(
        &self,
        id: ProfileId,
    ) -> SidResult<Option<sid_plugin::storage::ProfileContacts>> {
        // One lock: the read sees one state, as the stores' snapshots do.
        let inner = self.inner.lock().unwrap();
        if inner.profile_reads_fail || inner.contact_reads_fail {
            return Err(sid_core::Error::Storage("read profile".into()));
        }
        Ok(inner
            .profiles
            .get(&id)
            .cloned()
            .map(|profile| sid_plugin::storage::ProfileContacts {
                profile,
                email: inner
                    .profile_emails
                    .values()
                    .find(|e| e.profile_id == id && e.is_primary)
                    .cloned(),
                phone: inner
                    .profile_phones
                    .values()
                    .find(|p| p.profile_id == id && p.is_primary)
                    .cloned(),
            }))
    }

    async fn get_profile_by_username(&self, username: &str) -> SidResult<Option<Profile>> {
        let inner = self.inner.lock().unwrap();
        let profile = inner
            .profiles_by_username
            .get(username)
            .and_then(|id| inner.profiles.get(id))
            .cloned();
        Ok(profile)
    }

    async fn get_profile_by_email(&self, email: &str) -> SidResult<Option<Profile>> {
        let inner = self.inner.lock().unwrap();
        if inner.profile_reads_fail {
            return Err(sid_core::Error::Storage("read profile".into()));
        }
        let profile = inner
            .profiles_by_email
            .get(email)
            .and_then(|id| inner.profiles.get(id))
            .cloned();
        Ok(profile)
    }

    async fn create_profile(&self, profile: &Profile, ctx: MutationContext) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        let name_taken = profile
            .username
            .as_ref()
            .is_some_and(|u| inner.profiles_by_username.contains_key(u));
        if inner.profiles.contains_key(&profile.id) || name_taken {
            return Err(sid_core::Error::Conflict("profile already exists".into()));
        }
        inner.profiles.insert(profile.id, profile.clone());
        if let Some(ref username) = profile.username {
            inner
                .profiles_by_username
                .insert(username.clone(), profile.id);
        }
        inner.owe(&ctx)
    }

    async fn update_profile(&self, profile: &Profile, ctx: MutationContext) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        let Some(stored) = inner.profiles.get(&profile.id) else {
            return Ok(false);
        };
        if stored.revision != profile.revision {
            return Ok(false);
        }
        let old_username = stored.username.clone();
        let mut next = profile.clone();
        next.created_at = stored.created_at;
        next.revision += 1;
        // A completed command commits nothing, as the stores refuse it.
        inner.owe(&ctx)?;
        inner.profiles.insert(profile.id, next);
        if let Some(old) = old_username {
            inner.profiles_by_username.remove(&old);
        }
        if let Some(ref username) = profile.username {
            inner
                .profiles_by_username
                .insert(username.clone(), profile.id);
        }
        Ok(true)
    }

    async fn delete_profile(&self, id: ProfileId, ctx: MutationContext) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        inner.profiles.remove(&id);
        inner.owe(&ctx)
    }

    async fn register_profile(
        &self,
        registration: &NewRegistration,
        ctx: MutationContext,
    ) -> SidResult<()> {
        // One lock for the whole registration: atomic for the mock, as a transaction
        // is for the real backends.
        let mut inner = self.inner.lock().unwrap();
        let principal = &registration.principal;
        let taken = inner
            .principals
            .values()
            .any(|p| p.principal_type == principal.principal_type && p.value == principal.value);
        if taken {
            return Err(sid_core::Error::Conflict(
                "principal already registered".into(),
            ));
        }
        if let Some(ref gate) = registration.enrollment {
            let stored = inner.enrollment_policy.clone();
            let shown = gate
                .admit(stored)
                .map_err(sid_core::Error::RegistrationRestricted)?
                .invite;
            if let Some(shown) = shown {
                let invite = inner.invites.iter_mut().find(|i| {
                    (match shown {
                        PresentedInvite::Code(code) => i.code.eq_ignore_ascii_case(code.trim()),
                        PresentedInvite::ConfirmedMailbox(id)
                        | PresentedInvite::ConfirmedHolder(id) => i.id == *id,
                    }) && i.is_usable()
                        && i.is_used_by(shown)
                });
                let Some(invite) = invite else {
                    return Err(sid_core::Error::RegistrationRestricted(
                        sid_core::enrollment::EnrollmentDenialReason::InviteInvalid,
                    ));
                };
                invite.use_count += 1;
            }
        }
        let assigned = registration.target == sid_core::models::RegistrationTarget::AssignedAccount;
        if assigned {
            let id = registration.profile.id;
            let free = inner
                .profiles
                .get(&id)
                .is_some_and(|p| p.profile_type.is_local())
                && !inner.principals.values().any(|p| p.profile_id == id)
                && !inner.credentials.values().any(|c| c.profile_id == id);
            if !free {
                return Err(sid_core::Error::InvalidState(
                    "the account already has a sign-in factor".into(),
                ));
            }
        }
        if let sid_core::models::RegistrationTarget::InstanceClaim(ref claim) = registration.target
        {
            let key = sid_core::models::InstanceSecret::AdminClaim;
            // The claim enrolls the account the installation prepared and no
            // other.
            let prepared = sid_core::models::AdministrativeWork {
                profile: registration.profile.id,
                claimed: false,
                holder: None,
            };
            let open = inner.instance_secrets.get(&key) == Some(claim)
                && !inner.centrally_managed
                && inner.administrators().is_empty()
                && inner.administrative_work == Some(prepared)
                && inner.profiles.contains_key(&prepared.profile);
            if !open {
                return Err(sid_core::Error::InvalidState(
                    "the installation has no open administrator claim".into(),
                ));
            }
            inner.instance_secrets.remove(&key);
            inner.grant_administrator(registration.profile.id);
            inner.administrative_work = Some(sid_core::models::AdministrativeWork {
                claimed: true,
                ..prepared
            });
        }
        // An assigned account keeps its stored profile.
        let profile = &registration.profile;
        if !assigned {
            if let Some(ref username) = profile.username {
                inner
                    .profiles_by_username
                    .insert(username.clone(), profile.id);
            }
            inner.profiles.insert(profile.id, profile.clone());
        }
        if let Some(ref email) = registration.email {
            inner
                .profiles_by_email
                .insert(email.email.clone(), email.profile_id);
            inner.profile_emails.insert(email.id.0, email.clone());
        }
        if let Some(ref phone) = registration.phone {
            inner.profile_phones.insert(phone.id.0, phone.clone());
        }
        inner.bind_principal(principal)?;
        if let Some(ref credential) = registration.credential {
            inner
                .credentials
                .insert(credential.id.0, credential.clone());
        }
        // The first passkey's account handle at its RP, as the real backends
        // store it in the same commit.
        if let Some(ref user_handle) = registration.webauthn_user_handle {
            inner
                .webauthn_user_handles
                .insert((profile.id, user_handle.rp_id.clone()), user_handle.handle);
        }
        if let Some(ref history) = registration.history
            && !inner.apply_history(history)?
        {
            return Err(sid_core::Error::Conflict(
                "password history moved past the registration's revision".into(),
            ));
        }
        inner.owe(&ctx)
    }

    async fn write_directory_user(
        &self,
        _: &sid_core::models::DirectoryUserWrite,
        _: MutationContext,
    ) -> SidResult<Vec<Session>> {
        unimplemented!("directory writes are exercised by the storage conformance suite")
    }

    async fn find_directory_user(
        &self,
        _: sid_core::models::DirectoryUserId,
    ) -> SidResult<Option<sid_core::models::DirectoryResource>> {
        unimplemented!("directory resources are exercised by the storage conformance suite")
    }

    async fn directory_users_of(
        &self,
        _: &[ProfileId],
    ) -> SidResult<Vec<sid_core::models::DirectoryResource>> {
        unimplemented!("directory resources are exercised by the storage conformance suite")
    }

    async fn export_directory_users(&self) -> SidResult<Vec<sid_core::models::DirectoryResource>> {
        unimplemented!("directory resources are exercised by the storage conformance suite")
    }

    async fn import_directory_users(
        &self,
        _: ProfileId,
        _: &[sid_core::models::DirectoryResource],
        _: &[sid_core::models::DirectorySource],
        _: MutationContext,
    ) -> SidResult<()> {
        unimplemented!("directory resources are exercised by the storage conformance suite")
    }

    async fn directory_sources(
        &self,
        _: Option<sid_core::models::ProvisioningConnectorId>,
        _: &[sid_core::models::DirectoryUserId],
    ) -> SidResult<Vec<sid_core::models::DirectorySource>> {
        unimplemented!("directory sources are exercised by the storage conformance suite")
    }

    async fn find_directory_source(
        &self,
        _: sid_core::models::ProvisioningConnectorId,
        _: &str,
    ) -> SidResult<Option<sid_core::models::DirectorySource>> {
        unimplemented!("directory sources are exercised by the storage conformance suite")
    }

    async fn export_directory_sources(&self) -> SidResult<Vec<sid_core::models::DirectorySource>> {
        unimplemented!("directory sources are exercised by the storage conformance suite")
    }

    async fn set_directory_rights(
        &self,
        _: sid_core::models::ProvisioningConnectorId,
        _: i64,
        _: sid_core::models::DirectoryRights,
        _: MutationContext,
    ) -> SidResult<bool> {
        unimplemented!("directory management is exercised by the storage conformance suite")
    }

    async fn manage_directory_user(
        &self,
        _: sid_core::models::ProvisioningConnectorId,
        _: i64,
        _: sid_core::models::DirectoryUserId,
        _: sid_core::models::DirectoryRights,
        _: MutationContext,
    ) -> SidResult<sid_core::models::ManagementOutcome> {
        unimplemented!("directory management is exercised by the storage conformance suite")
    }

    async fn write_directory_group(
        &self,
        _: &sid_core::models::DirectoryGroupWrite,
        _: MutationContext,
    ) -> SidResult<()> {
        unimplemented!("directory writes are exercised by the storage conformance suite")
    }

    // === PROFILE PHONE ===
    async fn get_profile_phone(&self, id: ProfilePhoneId) -> SidResult<Option<ProfilePhone>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner.profile_phones.get(&id.0).cloned())
    }
    async fn list_profile_phones(&self, profile_id: ProfileId) -> SidResult<Vec<ProfilePhone>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .profile_phones
            .values()
            .filter(|p| p.profile_id == profile_id)
            .cloned()
            .collect())
    }
    async fn get_primary_profile_phone(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Option<ProfilePhone>> {
        let inner = self.inner.lock().unwrap();
        if inner.contact_reads_fail {
            return Err(sid_core::Error::Storage("read primary phone".into()));
        }
        Ok(inner
            .profile_phones
            .values()
            .find(|p| p.profile_id == profile_id && p.is_primary)
            .cloned())
    }
    async fn primary_profile_phones(
        &self,
        profile_ids: &[ProfileId],
    ) -> SidResult<Vec<ProfilePhone>> {
        let inner = self.inner.lock().unwrap();
        if inner.contact_reads_fail {
            return Err(sid_core::Error::Storage("read primary phones".into()));
        }
        Ok(inner
            .profile_phones
            .values()
            .filter(|p| p.is_primary && profile_ids.contains(&p.profile_id))
            .cloned()
            .collect())
    }
    async fn create_profile_phone(
        &self,
        phone: &ProfilePhone,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if inner.profile_phones.contains_key(&phone.id.0) {
            return Err(sid_core::Error::Conflict("phone already exists".into()));
        }
        inner.owe(&audit)?;
        if phone.is_primary {
            for p in inner.profile_phones.values_mut() {
                if p.profile_id == phone.profile_id {
                    p.is_primary = false;
                }
            }
        }
        inner.profile_phones.insert(phone.id.0, phone.clone());
        Ok(())
    }
    async fn update_profile_phone_settings(
        &self,
        profile_id: ProfileId,
        id: ProfilePhoneId,
        settings: &sid_core::models::PhoneSettings,
        at: jiff::Timestamp,
        mut audit: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        if std::mem::take(&mut inner.primary_moved_before_contact_edit) {
            for p in inner.profile_phones.values_mut() {
                if p.profile_id == profile_id {
                    p.is_primary = p.id == id;
                }
            }
        }
        let Some(mut phone) = inner
            .profile_phones
            .get(&id.0)
            .filter(|p| p.profile_id == profile_id)
            .cloned()
        else {
            return Ok(false);
        };
        if let Some(label) = &settings.label {
            phone.label = label.clone();
        }
        if let Some(custom) = &settings.custom_label {
            phone.custom_label = custom.clone();
        }
        if let Some(v) = settings.can_receive_sms {
            phone.can_receive_sms = v;
        }
        if let Some(v) = settings.can_receive_fax {
            phone.can_receive_fax = v;
        }
        if let Some(v) = settings.can_receive_voice {
            phone.can_receive_voice = v;
        }
        phone.updated_at = at;
        audit.record_effect(&phone)?;
        inner.owe(&audit)?;
        inner.profile_phones.insert(id.0, phone);
        Ok(true)
    }
    async fn set_primary_profile_phone(
        &self,
        profile_id: ProfileId,
        id: ProfilePhoneId,
        at: jiff::Timestamp,
        mut audit: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        let Some(mut phone) = inner
            .profile_phones
            .get(&id.0)
            .filter(|p| p.profile_id == profile_id)
            .cloned()
        else {
            return Ok(false);
        };
        phone.is_primary = true;
        phone.updated_at = at;
        audit.record_effect(&phone)?;
        inner.owe(&audit)?;
        for p in inner.profile_phones.values_mut() {
            if p.profile_id == profile_id {
                p.is_primary = p.id == id;
            }
        }
        inner.profile_phones.insert(id.0, phone);
        Ok(true)
    }
    async fn delete_profile_phone(
        &self,
        id: ProfilePhoneId,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        inner.owe(&audit)?;
        inner.profile_phones.remove(&id.0);
        Ok(())
    }

    // === PROFILE EMAIL ===
    async fn get_profile_email(&self, id: ProfileEmailId) -> SidResult<Option<ProfileEmail>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner.profile_emails.get(&id.0).cloned())
    }
    async fn list_profile_emails(&self, profile_id: ProfileId) -> SidResult<Vec<ProfileEmail>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .profile_emails
            .values()
            .filter(|e| e.profile_id == profile_id)
            .cloned()
            .collect())
    }
    async fn get_primary_profile_email(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Option<ProfileEmail>> {
        let inner = self.inner.lock().unwrap();
        if inner.contact_reads_fail {
            return Err(sid_core::Error::Storage("read primary email".into()));
        }
        Ok(inner
            .profile_emails
            .values()
            .find(|e| e.profile_id == profile_id && e.is_primary)
            .cloned())
    }
    async fn primary_profile_emails(
        &self,
        profile_ids: &[ProfileId],
    ) -> SidResult<Vec<ProfileEmail>> {
        let inner = self.inner.lock().unwrap();
        if inner.contact_reads_fail {
            return Err(sid_core::Error::Storage("read primary emails".into()));
        }
        Ok(inner
            .profile_emails
            .values()
            .filter(|e| e.is_primary && profile_ids.contains(&e.profile_id))
            .cloned()
            .collect())
    }
    async fn create_profile_email(
        &self,
        email: &ProfileEmail,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if inner.profile_emails.contains_key(&email.id.0) {
            return Err(sid_core::Error::Conflict("email already exists".into()));
        }
        inner.owe(&audit)?;
        if email.is_primary {
            for e in inner.profile_emails.values_mut() {
                if e.profile_id == email.profile_id {
                    e.is_primary = false;
                }
            }
        }
        inner
            .profiles_by_email
            .insert(email.email.clone(), email.profile_id);
        inner.profile_emails.insert(email.id.0, email.clone());
        Ok(())
    }
    async fn update_profile_email_settings(
        &self,
        profile_id: ProfileId,
        id: ProfileEmailId,
        settings: &sid_core::models::EmailSettings,
        at: jiff::Timestamp,
        mut audit: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        if std::mem::take(&mut inner.primary_moved_before_contact_edit) {
            for e in inner.profile_emails.values_mut() {
                if e.profile_id == profile_id {
                    e.is_primary = e.id == id;
                }
            }
        }
        let Some(mut email) = inner
            .profile_emails
            .get(&id.0)
            .filter(|e| e.profile_id == profile_id)
            .cloned()
        else {
            return Ok(false);
        };
        if let Some(label) = &settings.label {
            email.label = label.clone();
        }
        if let Some(custom) = &settings.custom_label {
            email.custom_label = custom.clone();
        }
        email.updated_at = at;
        audit.record_effect(&email)?;
        inner.owe(&audit)?;
        inner.profile_emails.insert(id.0, email);
        Ok(true)
    }
    async fn confirm_profile_email_by_code(
        &self,
        profile_id: ProfileId,
        id: ProfileEmailId,
        address: &str,
        at: jiff::Timestamp,
        mut audit: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        let Some(mut email) = inner
            .profile_emails
            .get(&id.0)
            .filter(|e| e.profile_id == profile_id && e.email == address)
            .cloned()
        else {
            return Ok(false);
        };
        email.verified = true;
        email.verified_at = Some(at);
        email.code_confirmed_at = Some(at);
        email.updated_at = at;
        audit.record_effect(&email)?;
        inner.owe(&audit)?;
        inner.profile_emails.insert(id.0, email);
        Ok(true)
    }
    async fn set_primary_profile_email(
        &self,
        profile_id: ProfileId,
        id: ProfileEmailId,
        at: jiff::Timestamp,
        mut audit: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        let Some(mut email) = inner
            .profile_emails
            .get(&id.0)
            .filter(|e| e.profile_id == profile_id)
            .cloned()
        else {
            return Ok(false);
        };
        email.is_primary = true;
        email.updated_at = at;
        audit.record_effect(&email)?;
        inner.owe(&audit)?;
        for e in inner.profile_emails.values_mut() {
            if e.profile_id == profile_id {
                e.is_primary = e.id == id;
            }
        }
        inner.profile_emails.insert(id.0, email);
        Ok(true)
    }
    async fn delete_profile_email(
        &self,
        id: ProfileEmailId,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        inner.owe(&audit)?;
        inner.profile_emails.remove(&id.0);
        Ok(())
    }

    async fn get_principal(&self, id: PrincipalId) -> SidResult<Option<Principal>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .claims(id)
            .next()
            .cloned()
            .map(Principal::as_seen_by_subject))
    }

    async fn get_principals_by_profile(&self, profile_id: ProfileId) -> SidResult<Vec<Principal>> {
        let inner = self.inner.lock().unwrap();
        if inner.principal_reads_fail {
            return Err(sid_core::Error::Storage("list principals".into()));
        }
        Ok(inner
            .principals
            .values()
            .filter(|p| p.profile_id == profile_id)
            .cloned()
            .map(Principal::as_seen_by_subject)
            .collect())
    }

    async fn principals_of_profiles(&self, profile_ids: &[ProfileId]) -> SidResult<Vec<Principal>> {
        let inner = self.inner.lock().unwrap();
        if inner.principal_reads_fail {
            return Err(sid_core::Error::Storage("list principals".into()));
        }
        Ok(inner
            .principals
            .values()
            .filter(|p| profile_ids.contains(&p.profile_id))
            .cloned()
            .map(Principal::as_seen_by_subject)
            .collect())
    }

    async fn get_profile_by_principal(
        &self,
        principal_type: PrincipalType,
        value: &str,
    ) -> SidResult<Option<Profile>> {
        let inner = self.inner.lock().unwrap();
        let Some(entity) = inner
            .principals
            .values()
            .find(|p| p.principal_type == principal_type && p.value == value)
        else {
            return Ok(None);
        };
        let Some(assigned) = entity.assigned_profile_id else {
            return Ok(None);
        };
        let holds = inner.claims(entity.id).any(|p| p.profile_id == assigned);
        Ok(holds
            .then(|| inner.profiles.get(&assigned).cloned())
            .flatten())
    }

    async fn issued_subject_owner(&self, subject: uuid::Uuid) -> SidResult<Option<ProfileId>> {
        // Derived from the records themselves: a local Profile owns its own
        // id, a federated record the subject its live assignment names.
        let inner = self.inner.lock().unwrap();
        if let Ok(id) = ProfileId::from_uuid(subject)
            && inner
                .profiles
                .get(&id)
                .is_some_and(|p| p.profile_type.is_local())
        {
            return Ok(Some(id));
        }
        Ok(inner.principals.values().find_map(|p| {
            let assigned = p.assigned_profile_id.filter(|a| *a == p.profile_id)?;
            (sid_core::models::issued_subject_of(p.principal_type, &p.value) == Some(subject))
                .then_some(assigned)
        }))
    }

    async fn save_principal(
        &self,
        principal: &Principal,
        mut ctx: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        // A refused bind commits nothing, owed work included.
        inner.check_login_handle(principal)?;
        let before = inner.principals.clone();
        inner.bind_principal(principal)?;
        if ctx.operation.is_some() {
            let stored = inner
                .principals
                .values()
                .find(|p| {
                    p.profile_id == principal.profile_id
                        && p.principal_type == principal.principal_type
                        && p.value == principal.value
                })
                .cloned()
                .map(Principal::as_seen_by_subject)
                .expect("bound above");
            ctx.record_effect(&stored)?;
        }
        if let Err(e) = inner.owe(&ctx) {
            inner.principals = before;
            return Err(e);
        }
        Ok(())
    }

    async fn get_principal_by_value(
        &self,
        principal_type: PrincipalType,
        value: &str,
    ) -> SidResult<Option<PrincipalEntity>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .principals
            .values()
            .find(|p| p.principal_type == principal_type && p.value == value)
            .map(PrincipalEntity::from))
    }

    async fn unbind_principal(
        &self,
        principal_id: PrincipalId,
        profile_id: ProfileId,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        let Some(key) = inner
            .principals
            .iter()
            .find(|(_, p)| p.id == principal_id && p.profile_id == profile_id)
            .map(|(key, _)| *key)
        else {
            return Ok(false);
        };
        inner.owe(&ctx)?;
        inner.principals.remove(&key);
        // The holder's release clears the route and the proof; nobody is
        // elected in its place.
        for row in inner
            .principals
            .values_mut()
            .filter(|p| p.id == principal_id)
        {
            if row.assigned_profile_id == Some(profile_id) {
                row.assigned_profile_id = None;
                row.assignment_revision += 1;
                row.verified = false;
                row.verified_at = None;
                row.verification_expires = None;
            }
        }
        Ok(true)
    }

    async fn expire_principal_verifications(&self, _ctx: MutationContext) -> SidResult<i64> {
        let mut inner = self.inner.lock().unwrap();
        let now = jiff::Timestamp::now();
        let mut lapsed = std::collections::HashSet::new();
        for principal in inner.principals.values_mut() {
            if principal.verified && principal.verification_expires.is_some_and(|e| e < now) {
                principal.verified = false;
                lapsed.insert(principal.id);
            }
        }
        Ok(lapsed.len() as i64)
    }

    async fn reconcile_email_key(
        &self,
        principal_id: PrincipalId,
        profile_id: ProfileId,
        contact: &ProfileEmail,
        _reason: &str,
        mut ctx: MutationContext,
    ) -> SidResult<bool> {
        if contact.profile_id != profile_id {
            return Err(sid_core::Error::Validation(
                "the evidence is a contact of another profile".into(),
            ));
        }
        let mut inner = self.inner.lock().unwrap();
        let Some(held) = inner
            .principals
            .values()
            .find(|p| {
                p.id == principal_id
                    && p.profile_id == profile_id
                    && p.email_policy_revision == Some(0)
                    && p.assigned_profile_id == Some(profile_id)
            })
            .cloned()
        else {
            return Ok(false);
        };
        if ctx.operation.is_some() {
            // The claim as the profile holds it after this commit.
            let mut held = held;
            held.email_policy_revision = Some(sid_core::models::INSTALLATION_EMAIL_POLICY_REVISION);
            held.source_field = Some("email".into());
            held.source_email_id = Some(contact.id);
            ctx.record_effect(&held.as_seen_by_subject())?;
        }
        inner.owe(&ctx)?;
        inner.profile_emails.insert(contact.id.0, contact.clone());
        for p in inner
            .principals
            .values_mut()
            .filter(|p| p.id == principal_id)
        {
            p.email_policy_revision = Some(sid_core::models::INSTALLATION_EMAIL_POLICY_REVISION);
            if p.profile_id == profile_id {
                p.source_field = Some("email".into());
                p.source_email_id = Some(contact.id);
            }
        }
        Ok(true)
    }

    async fn get_principal_bindings(
        &self,
        principal_id: PrincipalId,
    ) -> SidResult<Vec<sid_core::models::PrincipalBinding>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .claims(principal_id)
            .map(|p| sid_core::models::PrincipalBinding::new(principal_id, p.profile_id))
            .collect())
    }

    async fn count_active_principal_bindings(&self, principal_id: PrincipalId) -> SidResult<i64> {
        let inner = self.inner.lock().unwrap();
        let count = inner
            .claims(principal_id)
            .filter(|p| {
                inner
                    .profiles
                    .get(&p.profile_id)
                    .is_some_and(|prof| prof.status == ProfileStatus::Active)
            })
            .count();
        Ok(count as i64)
    }

    async fn revoke_consents_by_profile(
        &self,
        profile_id: ProfileId,
        ctx: MutationContext,
    ) -> SidResult<u64> {
        let mut inner = self.inner.lock().unwrap();
        inner.owe(&ctx)?;
        let mut revoked = 0;
        for consent in inner
            .consents
            .values_mut()
            .filter(|c| c.profile_id == profile_id)
        {
            if let Some(active) = consent.as_active() {
                active.revoke_all();
                revoked += 1;
            }
        }
        Ok(revoked)
    }

    async fn create_consent(
        &self,
        consent: &sid_core::models::consent::ConsentRecord,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        let taken = inner.consents.values().any(|c| {
            c.id == consent.id
                || (c.profile_id == consent.profile_id && c.client_id == consent.client_id)
        });
        if taken {
            return Err(sid_core::Error::Conflict("consent already exists".into()));
        }
        inner.owe(&ctx)?;
        inner.consents.insert(consent.id.0, consent.clone());
        Ok(())
    }

    async fn change_claim_grant(
        &self,
        id: sid_core::models::consent::ConsentId,
        claim_name: &str,
        decision: sid_core::models::consent::ClaimDecision,
        ctx: MutationContext,
    ) -> SidResult<sid_core::models::consent::ClaimGrantChange> {
        use sid_core::models::consent::{ClaimDecision, ClaimGrantChange};
        let mut inner = self.inner.lock().unwrap();
        let Some(consent) = inner.consents.get(&id.0) else {
            return Ok(ClaimGrantChange::ConsentNotActive);
        };
        if !consent.status.is_active() {
            return Ok(ClaimGrantChange::ConsentNotActive);
        }
        let mut changed = consent.clone();
        match decision {
            ClaimDecision::Grant(claim_type) => {
                // As the stores: a claim granted from account management is
                // a snapshot without a reviewed value, renewed or new.
                changed.grant_claim(
                    claim_name,
                    claim_type,
                    sid_core::models::ConsentMode::Static,
                );
                if let Some(grant) = changed
                    .grants
                    .iter_mut()
                    .find(|g| g.claim_name == claim_name && g.is_active())
                {
                    grant.disclosed = None;
                }
            }
            ClaimDecision::Revoke => {
                if let Some(mut active) = changed.as_active() {
                    active.revoke_claim(claim_name);
                }
            }
        }
        let active_of = |c: &sid_core::models::consent::ConsentRecord| {
            c.grants
                .iter()
                .any(|g| g.claim_name == claim_name && g.is_active())
        };
        if active_of(consent) == active_of(&changed) {
            inner.complete(&ctx)?;
            return Ok(ClaimGrantChange::Unchanged);
        }
        inner.owe(&ctx)?;
        inner.consents.insert(id.0, changed);
        Ok(ClaimGrantChange::Changed)
    }

    async fn deliver_subscribed(
        &self,
        held: &sid_core::models::consent::ConsentRecord,
        updates: &[sid_core::models::consent::DisclosureUpdate],
        ctx: MutationContext,
    ) -> SidResult<Option<sid_core::models::consent::ConsentRecord>> {
        let mut inner = self.inner.lock().unwrap();
        // As the stores: only over the consent exactly as it was read.
        if !inner
            .consents
            .get(&held.id.0)
            .is_some_and(|stored| stored.status.is_active() && stored.same_state(held))
        {
            return Ok(None);
        }
        let delivered = held.with_delivery(updates);
        inner.owe(&ctx)?;
        inner.consents.insert(held.id.0, delivered.clone());
        if let Some(then_unreadable) = inner.delivery_reply_lost.take() {
            inner.consent_reads_fail = then_unreadable;
            return Err(sid_core::Error::Storage("delivery reply lost".into()));
        }
        Ok(Some(delivered))
    }

    async fn get_consent(
        &self,
        id: sid_core::models::consent::ConsentId,
    ) -> SidResult<Option<sid_core::models::consent::ConsentRecord>> {
        Ok(self.inner.lock().unwrap().consents.get(&id.0).cloned())
    }

    async fn get_consent_by_client(
        &self,
        profile_id: ProfileId,
        client_id: &str,
    ) -> SidResult<Option<sid_core::models::consent::ConsentRecord>> {
        let inner = self.inner.lock().unwrap();
        if inner.consent_reads_fail {
            return Err(sid_core::Error::Storage("read consent".into()));
        }
        Ok(inner
            .consents
            .values()
            .find(|c| c.profile_id == profile_id && c.client_id == client_id)
            .cloned())
    }

    async fn list_consents_by_profile(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Vec<sid_core::models::consent::ConsentRecord>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .consents
            .values()
            .filter(|c| c.profile_id == profile_id)
            .cloned()
            .collect())
    }

    async fn delete_consent(
        &self,
        id: sid_core::models::consent::ConsentId,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        if !inner.consents.contains_key(&id.0) {
            return Ok(false);
        }
        inner.owe(&ctx)?;
        if let Some(consent) = inner.consents.remove(&id.0) {
            // As the stores: the disconnect supersedes the pair's requests
            // still awaiting a decision.
            for op in inner.authorization_operations.values_mut() {
                if op.profile_id == consent.profile_id
                    && op.client_id == consent.client_id
                    && op.status == sid_core::models::AuthorizationStatus::AwaitingConsent
                {
                    op.status = sid_core::models::AuthorizationStatus::Expired;
                }
            }
        }
        Ok(true)
    }

    async fn save_anomaly_event(&self, event: &AnomalyEventRecord) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        inner.anomaly_events.push(event.clone());
        Ok(())
    }

    async fn list_anomaly_events(
        &self,
        rule_id: Option<&str>,
        limit: i32,
        offset: i32,
    ) -> SidResult<Vec<AnomalyEventRecord>> {
        let inner = self.inner.lock().unwrap();
        let filtered: Vec<_> = inner
            .anomaly_events
            .iter()
            .filter(|e| rule_id.is_none_or(|r| e.rule_id == r))
            .rev() // newest first
            .skip(offset as usize)
            .take(limit as usize)
            .cloned()
            .collect();
        Ok(filtered)
    }

    async fn record_ip_reputation_event(&self, ip: &str, success: bool) -> SidResult<()> {
        self.inner
            .lock()
            .unwrap()
            .ip_reputation_events
            .push((ip.to_string(), success));
        Ok(())
    }

    async fn get_ip_reputation_score(&self, _ip: &str) -> SidResult<Option<f32>> {
        Ok(None)
    }

    async fn list_suspicious_ips(
        &self,
        _min_score: f32,
        _limit: i64,
    ) -> SidResult<Vec<(String, f32)>> {
        Ok(vec![])
    }

    async fn decay_ip_reputation(&self, _older_than: std::time::Duration) -> SidResult<u64> {
        Ok(0)
    }

    async fn add_ip_allowlist_entry(
        &self,
        cidr: &str,
        description: &str,
        mut ctx: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        let mut left = inner.ip_allowlist.clone();
        match left.iter_mut().find(|(c, _, _)| c == cidr) {
            Some(entry) => entry.1 = description.to_string(),
            None => left.push((
                cidr.to_string(),
                description.to_string(),
                jiff::Timestamp::now(),
            )),
        }
        ctx.record_effect(&left)?;
        inner.owe(&ctx)?;
        inner.ip_allowlist = left;
        Ok(())
    }
    async fn remove_ip_allowlist_entry(
        &self,
        cidr: &str,
        mut ctx: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        let mut left = inner.ip_allowlist.clone();
        left.retain(|(c, _, _)| c != cidr);
        ctx.record_effect(&left)?;
        inner.owe(&ctx)?;
        inner.ip_allowlist = left;
        Ok(())
    }
    async fn list_ip_allowlist_entries(&self) -> SidResult<Vec<(String, String, jiff::Timestamp)>> {
        let inner = self.inner.lock().unwrap();
        if inner.allowlist_reads_fail {
            return Err(sid_core::Error::Storage("list the allowlist".into()));
        }
        Ok(inner.ip_allowlist.clone())
    }

    async fn create_session(&self, session: &Session, audit: MutationContext) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if inner.sessions.contains_key(&session.id) {
            return Err(sid_core::Error::Conflict("session already exists".into()));
        }
        inner.owe(&audit)?;
        inner.sessions.insert(session.id, session.clone());
        inner.session_audits.push(audit.audit);
        Ok(())
    }

    async fn record_session_authentication(
        &self,
        id: SessionId,
        expected: &sid_core::models::SessionAuthentication,
        new: &sid_core::models::SessionAuthentication,
        browser: Option<&sid_core::models::BrowserRotation>,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        let applies = inner.sessions.get(&id).is_some_and(|s| {
            !s.is_expired()
                && s.authentication() == *expected
                && browser.is_none_or(|b| s.browser_secret_hash == Some(b.replaced))
        });
        if !applies {
            return Ok(false);
        }
        inner.owe(&audit)?;
        let session = inner.sessions.get_mut(&id).expect("checked above");
        session.assurance_level = new.assurance_level;
        session.elevation = new.elevation;
        session.authenticated_at = new.authenticated_at;
        session.amr = new.amr.clone();
        if let Some(rotation) = browser {
            session.browser_secret_hash = Some(rotation.secret_hash);
            session.browser_csrf = Some(rotation.csrf);
        }
        inner.session_audits.push(audit.audit);
        Ok(true)
    }

    async fn delete_sessions_by_profile(
        &self,
        profile_id: ProfileId,
        end: &SessionEnd,
        mut ctx: MutationContext,
    ) -> SidResult<Vec<Session>> {
        let mut inner = self.inner.lock().unwrap();
        let ended: Vec<Session> = inner
            .sessions
            .values()
            .filter(|s| s.profile_id == profile_id)
            .cloned()
            .collect();
        let retries = inner.logout_retries();
        for session in &ended {
            ctx.work.extend(end.owed_by(session, &retries));
        }
        ctx.record_effect(&ended.len())?;
        // A completed command commits nothing, as the stores refuse it.
        inner.owe(&ctx)?;
        inner.sessions.retain(|_, s| s.profile_id != profile_id);
        Ok(ended)
    }

    async fn list_active_sessions(
        &self,
        filter: &sid_core::models::SessionFilter,
        now: jiff::Timestamp,
    ) -> SidResult<Vec<Session>> {
        let inner = self.inner.lock().unwrap();
        let mut sessions: Vec<Session> = inner
            .sessions
            .values()
            .filter(|s| {
                s.expires_at > now
                    && filter
                        .client_id
                        .as_deref()
                        .is_none_or(|c| s.client_id.as_deref() == Some(c))
                    && filter
                        .profiles
                        .as_ref()
                        .is_none_or(|p| p.contains(&s.profile_id))
                    && filter.ip.is_none_or(|ip| s.ip_address == Some(ip))
                    && filter.started_after.is_none_or(|t| s.created_at >= t)
                    && filter.started_before.is_none_or(|t| s.created_at < t)
            })
            .cloned()
            .collect();
        sessions.sort_by_key(|s| std::cmp::Reverse((s.created_at, s.id)));
        Ok(sessions)
    }

    // This double keeps no intervals of deleted sessions: activity is read
    // from the stored sessions alone (the stores' kept intervals are their
    // conformance).
    async fn session_activity(
        &self,
        since: jiff::Timestamp,
        now: jiff::Timestamp,
    ) -> SidResult<Vec<(jiff::Timestamp, jiff::Timestamp)>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .sessions
            .values()
            .filter(|s| s.expires_at > since && s.created_at <= now)
            .map(|s| (s.created_at, s.expires_at.min(now)))
            .collect())
    }

    async fn prune_session_intervals(
        &self,
        _before: jiff::Timestamp,
        _ctx: MutationContext,
    ) -> SidResult<u64> {
        Ok(0)
    }

    async fn export_session_intervals(&self) -> SidResult<Vec<sid_core::models::SessionInterval>> {
        Ok(Vec::new())
    }

    async fn import_session_intervals(
        &self,
        _intervals: &[sid_core::models::SessionInterval],
        _ctx: MutationContext,
    ) -> SidResult<()> {
        Ok(())
    }

    async fn delete_sessions_by_client(
        &self,
        client_id: &str,
        end: &SessionEnd,
        ctx: MutationContext,
    ) -> SidResult<Vec<Session>> {
        self.end_sessions_matching(|s| s.client_id.as_deref() == Some(client_id), end, ctx)
    }

    async fn delete_all_sessions(
        &self,
        end: &SessionEnd,
        ctx: MutationContext,
    ) -> SidResult<Vec<Session>> {
        self.end_sessions_matching(|_| true, end, ctx)
    }

    // One lock for the whole transition, as the stores use one transaction.
    async fn revoke_profile(
        &self,
        profile: &Profile,
        end: &SessionEnd,
        _revoked_by: &str,
        mut ctx: MutationContext,
    ) -> SidResult<Option<sid_core::models::ProfileRevocation>> {
        let mut inner = self.inner.lock().unwrap();
        let Some(stored) = inner.profiles.get(&profile.id) else {
            return Ok(None);
        };
        if stored.revision != profile.revision {
            return Ok(None);
        }
        let mut next = profile.clone();
        next.created_at = stored.created_at;
        next.revision += 1;
        let sessions: Vec<Session> = inner
            .sessions
            .values()
            .filter(|s| s.profile_id == profile.id)
            .cloned()
            .collect();
        let retries = inner.logout_retries();
        for session in &sessions {
            ctx.work.extend(end.owed_by(session, &retries));
        }
        let credentials = inner
            .credentials
            .values()
            .filter(|c| c.profile_id == profile.id && c.status.is_active())
            .count() as u64;
        let consents = inner
            .consents
            .values()
            .filter(|c| {
                c.profile_id == profile.id
                    && c.status == sid_core::models::consent::ConsentStatus::Active
            })
            .count() as u64;
        // This double keeps no PATs (see `revoke_active_pats_by_profile`).
        let revocation = sid_core::models::ProfileRevocation {
            sessions,
            pats: 0,
            credentials,
            consents,
        };
        revocation.record(profile.id, end, &mut ctx)?;
        // A completed command commits nothing, as the stores refuse it.
        inner.owe(&ctx)?;
        inner.profiles.insert(profile.id, next);
        inner.sessions.retain(|_, s| s.profile_id != profile.id);
        for c in inner
            .credentials
            .values_mut()
            .filter(|c| c.profile_id == profile.id && c.status.is_active())
        {
            c.status = sid_core::models::credential::CredentialStatus::Revoked;
        }
        for consent in inner
            .consents
            .values_mut()
            .filter(|c| c.profile_id == profile.id)
        {
            if let Some(active) = consent.as_active() {
                active.revoke_all();
            }
        }
        inner.revocation_audits.push(ctx.audit);
        Ok(Some(revocation))
    }

    async fn update_oauth2_client(
        &self,
        client: &OAuth2Client,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        let Some(stored) = inner.oauth2_clients.get(&client.client_id) else {
            return Ok(false);
        };
        let same_origin = stored.revision == client.revision
            && stored.registration_iat == client.registration_iat
            && stored.client_id_issued_at == client.client_id_issued_at
            && stored.created_at == client.created_at;
        if !same_origin {
            return Ok(false);
        }
        inner.owe(&audit)?;
        let stored = inner
            .oauth2_clients
            .get_mut(&client.client_id)
            .expect("checked above");
        *stored = client.clone();
        stored.revision += 1;
        Ok(true)
    }

    async fn update_client_ending_own_operation(
        &self,
        client: &OAuth2Client,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        if !self.update_oauth2_client(client, ctx).await? {
            return Ok(false);
        }
        let mut inner = self.inner.lock().unwrap();
        if let Some(app) = inner.applications.get_mut(&client.application_id)
            && app.operated_by_organization
        {
            app.operated_by_organization = false;
            app.updated_at = jiff::Timestamp::now();
            app.revision += 1;
        }
        Ok(true)
    }

    async fn create_oauth2_client(
        &self,
        client: &OAuth2Client,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        inner.check_new_client(client)?;
        inner.owe(&audit)?;
        inner
            .oauth2_clients
            .insert(client.client_id.clone(), client.clone());
        Ok(())
    }

    async fn delete_oauth2_client(
        &self,
        client_id: &str,
        _audit: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if let Some(client) = inner.oauth2_clients.remove(client_id) {
            inner.resource_access.retain(|a| a.client_id != client_id);
            inner.role_assignments.retain(|a| {
                !matches!(&a.principal, RoleAssignmentPrincipal::OAuthClient(c) if c == client_id)
            });
            let app = client.application_id;
            if !inner
                .resources
                .values()
                .any(|r| r.application_id == Some(app))
            {
                inner.applications.remove(&app);
            }
        }
        Ok(())
    }

    async fn oauth2_client_of_application(
        &self,
        id: ApplicationId,
    ) -> SidResult<Option<OAuth2Client>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .oauth2_clients
            .values()
            .find(|c| c.application_id == id)
            .cloned())
    }

    async fn create_application(
        &self,
        app: &Application,
        client: Option<&OAuth2Client>,
        resource: Option<&ProtectedResource>,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if client.is_some_and(|c| c.application_id != app.id || c.project_id != app.project_id)
            || resource.is_some_and(|r| r.application_id != Some(app.id))
        {
            return Err(sid_core::Error::Validation(
                "a role names another application".into(),
            ));
        }
        if inner.applications.contains_key(&app.id) {
            return Err(sid_core::Error::Conflict("application exists".into()));
        }
        if app.system.is_some() && inner.applications.values().any(|a| a.system == app.system) {
            return Err(sid_core::Error::Conflict(
                "system integration exists".into(),
            ));
        }
        // Checked against a copy holding the application: all or nothing.
        inner.applications.insert(app.id, app.clone());
        let checked = resource
            .map(|r| inner.check_new_resource(r))
            .transpose()
            .and_then(|_| {
                if let Some(r) = resource {
                    inner.resources.insert(r.id, r.clone());
                }
                client.map(|c| inner.check_new_client(c)).transpose()
            })
            .and_then(|_| inner.owe(&ctx));
        if let Err(e) = checked {
            inner.applications.remove(&app.id);
            if let Some(r) = resource {
                inner.resources.remove(&r.id);
            }
            return Err(e);
        }
        if let Some(c) = client {
            inner.oauth2_clients.insert(c.client_id.clone(), c.clone());
        }
        Ok(())
    }

    async fn system_application(
        &self,
        kind: sid_core::models::SystemIntegration,
    ) -> SidResult<Option<Application>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .applications
            .values()
            .find(|a| a.system == Some(kind))
            .cloned())
    }

    async fn active_application_pages(&self) -> SidResult<Vec<ApplicationPages>> {
        self.inner.lock().unwrap().application_pages_reads += 1;
        // Other requests come while a store answers.
        tokio::task::yield_now().await;
        let inner = self.inner.lock().unwrap();
        let disabled = |id| {
            let mut clients = inner.oauth2_clients.values();
            clients.any(|c| c.application_id == id && !c.active)
        };
        Ok(inner
            .applications
            .values()
            .filter(|a| !disabled(a.id))
            .filter_map(|a| a.pages.clone())
            .collect())
    }

    async fn list_applications_by_project(
        &self,
        project_id: ProjectId,
        offset: u64,
        limit: u64,
    ) -> SidResult<Vec<Application>> {
        let inner = self.inner.lock().unwrap();
        let mut apps: Vec<_> = inner
            .applications
            .values()
            .filter(|a| a.project_id == project_id)
            .cloned()
            .collect();
        apps.sort_by_key(|a| (a.created_at, a.id));
        Ok(apps
            .into_iter()
            .skip(offset as usize)
            .take(limit as usize)
            .collect())
    }

    async fn update_application(&self, app: &Application, ctx: MutationContext) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        let Some(stored) = inner.applications.get(&app.id) else {
            return Ok(false);
        };
        if stored.revision != app.revision
            || stored.project_id != app.project_id
            || stored.created_at != app.created_at
        {
            return Ok(false);
        }
        inner.owe(&ctx)?;
        let stored = inner.applications.get_mut(&app.id).expect("checked above");
        stored.name = app.name.clone();
        stored.operated_by_organization = app.operated_by_organization;
        stored.pages = app.pages.clone();
        stored.updated_at = app.updated_at;
        stored.revision += 1;
        Ok(true)
    }

    async fn delete_application(
        &self,
        id: ApplicationId,
        end: &SessionEnd,
        mut ctx: MutationContext,
    ) -> SidResult<Option<Vec<Session>>> {
        let mut inner = self.inner.lock().unwrap();
        if !inner.applications.contains_key(&id) {
            return Ok(None);
        }
        let removed: Vec<String> = inner
            .oauth2_clients
            .values()
            .filter(|c| c.application_id == id)
            .map(|c| c.client_id.clone())
            .collect();
        let issued = |s: &Session| s.client_id.as_ref().is_some_and(|c| removed.contains(c));
        let ended: Vec<Session> = inner
            .sessions
            .values()
            .filter(|s| issued(s))
            .cloned()
            .collect();
        let retries = inner.logout_retries();
        for session in &ended {
            ctx.work.extend(end.owed_by(session, &retries));
        }
        inner.owe(&ctx)?;
        inner.sessions.retain(|_, s| !issued(s));
        inner.applications.remove(&id);
        for client_id in &removed {
            inner.oauth2_clients.remove(client_id);
        }
        inner
            .resource_access
            .retain(|a| !removed.contains(&a.client_id));
        let retired: Vec<ResourceId> = inner
            .resources
            .values_mut()
            .filter(|r| r.application_id == Some(id))
            .map(|r| {
                r.application_id = None;
                r.state = ResourceState::Retired;
                r.revision += 1;
                r.updated_at = jiff::Timestamp::now();
                r.id
            })
            .collect();
        inner
            .resource_access
            .retain(|a| !retired.contains(&a.resource_id));
        for client in inner.oauth2_clients.values_mut() {
            if client
                .default_resource
                .is_some_and(|d| retired.contains(&d))
            {
                client.default_resource = None;
                client.revision += 1;
            }
        }
        Ok(Some(ended))
    }

    async fn create_protected_resource(
        &self,
        resource: &ProtectedResource,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if resource
            .application_id
            .is_some_and(|a| !inner.applications.contains_key(&a))
        {
            return Err(sid_core::Error::Storage(
                "application does not exist".into(),
            ));
        }
        inner.check_new_resource(resource)?;
        inner.owe(&ctx)?;
        inner.resources.insert(resource.id, resource.clone());
        Ok(())
    }

    async fn protected_resource_of_application(
        &self,
        id: ApplicationId,
    ) -> SidResult<Option<ProtectedResource>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .resources
            .values()
            .find(|r| r.application_id == Some(id))
            .cloned())
    }

    async fn list_protected_resources(
        &self,
        offset: u64,
        limit: u64,
    ) -> SidResult<Vec<ProtectedResource>> {
        let inner = self.inner.lock().unwrap();
        let mut all: Vec<_> = inner.resources.values().cloned().collect();
        all.sort_by_key(|r| (r.created_at, r.id));
        Ok(all
            .into_iter()
            .skip(offset as usize)
            .take(limit as usize)
            .collect())
    }

    async fn import_protected_resource(
        &self,
        resource: &ProtectedResource,
        _ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        if inner.resources.contains_key(&resource.id) {
            return Ok(false);
        }
        let taken = inner.resources.values().any(|r| {
            (r.issuer_id == resource.issuer_id && r.indicator == resource.indicator)
                || (resource.application_id.is_some()
                    && r.application_id == resource.application_id)
        });
        if taken {
            return Err(sid_core::Error::Conflict("protected resource".into()));
        }
        inner.resources.insert(resource.id, resource.clone());
        Ok(true)
    }

    async fn set_resource_access(
        &self,
        access: &ResourceAccess,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        match inner.resources.get(&access.resource_id) {
            None => return Err(sid_core::Error::NotFound("protected resource".into())),
            Some(r) if r.state == ResourceState::Retired => {
                return Err(sid_core::Error::InvalidState("retired resource".into()));
            }
            Some(_) => {}
        }
        // An OAuth client or a live machine user, as the real stores accept.
        let machine = inner.machine_users.values().any(|m| {
            m.client_id == access.client_id
                && m.status != sid_core::models::machine_user::MachineUserStatus::Deleted
        });
        if !inner.oauth2_clients.contains_key(&access.client_id) && !machine {
            return Err(sid_core::Error::NotFound(format!(
                "client {}",
                access.client_id
            )));
        }
        inner.owe(&ctx)?;
        match inner
            .resource_access
            .iter_mut()
            .find(|a| a.client_id == access.client_id && a.resource_id == access.resource_id)
        {
            Some(existing) => existing.scopes = access.scopes.clone(),
            None => inner.resource_access.push(access.clone()),
        }
        Ok(())
    }

    async fn replace_resource_access_scopes(
        &self,
        client_id: &str,
        resource: ResourceId,
        expected: &[String],
        scopes: &[String],
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        let Some(at) = inner.resource_access.iter().position(|a| {
            a.client_id == client_id && a.resource_id == resource && a.allows_exactly(expected)
        }) else {
            return Ok(false);
        };
        inner.owe(&ctx)?;
        inner.resource_access[at].scopes = scopes.to_vec();
        Ok(true)
    }

    async fn remove_resource_access(
        &self,
        client_id: &str,
        resource: ResourceId,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        inner.owe(&ctx)?;
        let before = inner.resource_access.len();
        inner
            .resource_access
            .retain(|a| !(a.client_id == client_id && a.resource_id == resource));
        Ok(inner.resource_access.len() != before)
    }

    async fn list_resource_access_by_client(
        &self,
        client_id: &str,
    ) -> SidResult<Vec<ResourceAccess>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .resource_access
            .iter()
            .filter(|a| a.client_id == client_id)
            .cloned()
            .collect())
    }

    async fn list_resource_access_by_resource(
        &self,
        resource: ResourceId,
    ) -> SidResult<Vec<ResourceAccess>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .resource_access
            .iter()
            .filter(|a| a.resource_id == resource)
            .cloned()
            .collect())
    }

    async fn list_oauth2_clients(&self, offset: u64, limit: u64) -> SidResult<Vec<OAuth2Client>> {
        let inner = self.inner.lock().unwrap();
        let clients: Vec<_> = inner
            .oauth2_clients
            .values()
            .skip(offset as usize)
            .take(limit as usize)
            .cloned()
            .collect();
        Ok(clients)
    }

    async fn oauth2_client_names_of(
        &self,
        orgs: &[sid_core::models::OrgId],
    ) -> SidResult<Vec<(sid_core::models::OrgId, String)>> {
        let inner = self.inner.lock().unwrap();
        let mut names: Vec<_> = inner
            .oauth2_clients
            .values()
            .filter_map(|c| {
                c.org_id
                    .filter(|org| orgs.contains(org))
                    .map(|org| (org, c.client_name.clone()))
            })
            .collect();
        names.sort_by(|(a, x), (b, y)| a.into_uuid().cmp(&b.into_uuid()).then_with(|| x.cmp(y)));
        Ok(names)
    }

    async fn list_profiles(&self, offset: u64, limit: u64) -> SidResult<Vec<Profile>> {
        let inner = self.inner.lock().unwrap();
        // The trait's order: oldest first, then id.
        let mut profiles: Vec<_> = inner.profiles.values().collect();
        profiles.sort_by_key(|p| (p.created_at, p.id));
        Ok(profiles
            .into_iter()
            .skip(offset as usize)
            .take(limit as usize)
            .cloned()
            .collect())
    }

    async fn count_profiles(&self) -> SidResult<u64> {
        let inner = self.inner.lock().unwrap();
        Ok(inner.profiles.len() as u64)
    }

    async fn site_counts(&self, now: jiff::Timestamp) -> SidResult<sid_core::models::SiteCounts> {
        let inner = self.inner.lock().unwrap();
        if inner.site_counts_fail {
            return Err(sid_core::Error::Storage("counts unreadable".into()));
        }
        Ok(sid_core::models::SiteCounts {
            profiles: inner.profiles.len() as u64,
            external_profiles: inner
                .profiles
                .values()
                .filter(|p| p.profile_type == sid_core::models::ProfileType::Federated)
                .count() as u64,
            sessions: inner
                .sessions
                .values()
                .filter(|s| s.expires_at > now)
                .count() as u64,
            applications: inner.applications.len() as u64,
        })
    }

    /// The unfiltered directory, in the trait's order. Filters are matched by
    /// the real engines only (storage conformance, the SCIM HTTP tests): a
    /// second copy of their semantics here would drift from them.
    async fn query_directory(
        &self,
        query: &sid_core::models::DirectoryQuery,
    ) -> SidResult<sid_core::models::DirectoryPage> {
        if query.filter.is_some() {
            return Err(sid_core::Error::Storage(
                "the mock storage matches no directory filter".into(),
            ));
        }
        let mut profiles: Vec<Profile> = {
            let inner = self.inner.lock().unwrap();
            inner
                .profiles
                .values()
                .filter(|p| !p.status.is_terminal())
                .cloned()
                .collect()
        };
        profiles.sort_by_key(|p| (p.created_at, p.id));
        let total = profiles.len() as u64;
        let mut users = Vec::new();
        for profile in profiles
            .into_iter()
            .skip(query.offset as usize)
            .take(query.limit as usize)
        {
            users.push(sid_core::models::DirectoryUser {
                // The mock keeps no directory resources: an identifier that
                // is stable per account and is not the account's own.
                id: sid_core::models::DirectoryUserId(uuid::Uuid::from_u128(
                    profile.id.into_uuid().as_u128() ^ 1,
                )),
                // And no source correlations either.
                external_id: None,
                active: profile.status.is_in_use(),
                principals: self.get_principals_by_profile(profile.id).await?,
                emails: self.list_profile_emails(profile.id).await?,
                phones: self.list_profile_phones(profile.id).await?,
                metadata: self.list_profile_metadata(profile.id).await?,
                profile,
            });
        }
        Ok(sid_core::models::DirectoryPage { total, users })
    }

    async fn list_profiles_with_status(&self, status: ProfileStatus) -> SidResult<Vec<Profile>> {
        let inner = self.inner.lock().unwrap();
        let mut found: Vec<Profile> = inner
            .profiles
            .values()
            .filter(|p| p.status == status)
            .cloned()
            .collect();
        found.sort_by_key(|p| p.id.into_uuid());
        Ok(found)
    }

    async fn list_profiles_with_pending_migration(&self) -> SidResult<Vec<Profile>> {
        Ok(vec![])
    }

    async fn end_legacy_migration(
        &self,
        profile: &Profile,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        if !self.update_profile(profile, ctx).await? {
            return Ok(false);
        }
        self.inner.lock().unwrap().credentials.retain(|_, c| {
            c.profile_id != profile.id || c.credential_type != CredentialType::LegacyHash
        });
        Ok(true)
    }

    async fn create_refresh_token(
        &self,
        token: &RefreshToken,
        _audit: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if inner.refresh_tokens_by_hash.contains_key(&token.token_hash) {
            return Err(sid_core::Error::Conflict("refresh token exists".into()));
        }
        inner
            .refresh_tokens_by_hash
            .insert(token.token_hash.clone(), token.clone());
        Ok(())
    }

    // === INITIAL ACCESS TOKEN OPERATIONS (DCR) ===
    async fn create_initial_access_token(
        &self,
        token: &InitialAccessToken,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        inner.owe(&audit)?;
        inner.initial_access_tokens.insert(token.id, token.clone());
        Ok(())
    }
    async fn list_key_versions(&self) -> SidResult<Vec<sid_keys::KeyVersionParams>> {
        let mut versions = self.inner.lock().unwrap().key_versions.clone();
        versions.sort_by_key(|v| v.version);
        Ok(versions)
    }
    async fn insert_key_version(
        &self,
        params: &sid_keys::KeyVersionParams,
        _audit: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        if inner
            .key_versions
            .iter()
            .any(|v| v.version == params.version)
        {
            return Ok(false);
        }
        inner.key_versions.push(params.clone());
        Ok(true)
    }

    async fn instance_organization(&self) -> SidResult<Option<sid_core::models::Organization>> {
        Ok(self.inner.lock().unwrap().instance_organization.clone())
    }

    async fn insert_instance_organization(
        &self,
        org: &sid_core::models::Organization,
        _ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        if inner.instance_organization.is_some() {
            return Ok(false);
        }
        inner.instance_organization = Some(org.clone());
        Ok(true)
    }

    async fn insert_organization_reference(
        &self,
        _org: &sid_core::models::OrganizationReference,
        _ctx: MutationContext,
    ) -> SidResult<bool> {
        unimplemented!("the server tests register no recipient organization")
    }

    async fn organization_references(
        &self,
    ) -> SidResult<Vec<sid_core::models::OrganizationReference>> {
        Ok(Vec::new())
    }

    async fn assign_unowned_clients(
        &self,
        org_id: sid_core::models::OrgId,
        _ctx: MutationContext,
    ) -> SidResult<u64> {
        let mut inner = self.inner.lock().unwrap();
        let mut assigned = 0;
        for client in inner.oauth2_clients.values_mut() {
            if client.org_id.is_none() {
                client.org_id = Some(org_id);
                client.revision += 1;
                assigned += 1;
            }
        }
        Ok(assigned)
    }

    async fn admin_exists(&self) -> SidResult<bool> {
        Ok(!self.inner.lock().unwrap().administrators().is_empty())
    }

    async fn bootstrap_policy(&self) -> SidResult<sid_core::models::BootstrapPolicy> {
        Ok(if self.inner.lock().unwrap().centrally_managed {
            sid_core::models::BootstrapPolicy::CentrallyManaged
        } else {
            sid_core::models::BootstrapPolicy::SelfManaged
        })
    }

    async fn adopt_central_management(
        &self,
        _ctx: MutationContext,
    ) -> SidResult<sid_core::models::CentralAdoption> {
        use sid_core::models::CentralAdoption;
        let mut inner = self.inner.lock().unwrap();
        if inner.centrally_managed {
            return Ok(CentralAdoption::AlreadyCentral);
        }
        if !inner.administrators().is_empty() {
            return Ok(CentralAdoption::LocalAdministrator);
        }
        inner.centrally_managed = true;
        inner
            .instance_secrets
            .remove(&sid_core::models::InstanceSecret::AdminClaim);
        Ok(CentralAdoption::Adopted)
    }

    async fn enrollment_policy(&self) -> SidResult<Option<sid_core::models::EnrollmentPolicy>> {
        Ok(self.inner.lock().unwrap().enrollment_policy.clone())
    }

    async fn enrollment_policy_revision(&self) -> SidResult<u64> {
        Ok(self.inner.lock().unwrap().enrollment_policy_revision)
    }

    async fn set_enrollment_policy(
        &self,
        policy: &sid_core::models::EnrollmentPolicy,
        _ctx: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        let stored = policy.clone();
        if stored.mode == sid_core::models::EnrollmentMode::DomainRestricted
            && stored.allowed_domains.is_empty()
        {
            return Err(sid_core::Error::Validation(
                "a domain-restricted enrollment mode needs an allowed domain".into(),
            ));
        }
        inner.enrollment_policy = Some(stored);
        inner.enrollment_policy_revision += 1;
        Ok(())
    }

    async fn administrative_work(&self) -> SidResult<Option<sid_core::models::AdministrativeWork>> {
        Ok(self.inner.lock().unwrap().administrative_work)
    }
    async fn prepare_administrative_work(
        &self,
        candidate: &Profile,
        _ctx: MutationContext,
    ) -> SidResult<ProfileId> {
        let mut inner = self.inner.lock().unwrap();
        if let Some(held) = inner.administrative_work {
            return Ok(held.profile);
        }
        if inner.centrally_managed {
            return Err(sid_core::Error::InvalidState(
                "a centrally managed installation prepares no administrative account".into(),
            ));
        }
        inner.profiles.insert(candidate.id, candidate.clone());
        inner.administrative_work = Some(sid_core::models::AdministrativeWork {
            profile: candidate.id,
            claimed: false,
            holder: None,
        });
        Ok(candidate.id)
    }
    async fn create_installation_work(
        &self,
        candidate: &Profile,
        holder: ProfileId,
        _ctx: MutationContext,
    ) -> SidResult<sid_core::models::AdministrativeWork> {
        let mut inner = self.inner.lock().unwrap();
        match inner.administrative_work {
            Some(held) if held.holder.is_some() => return Ok(held),
            Some(_) => {
                return Err(sid_core::Error::InvalidState(
                    "the installation's Work was prepared for its claim".into(),
                ));
            }
            None => {}
        }
        if !inner.centrally_managed {
            return Err(sid_core::Error::InvalidState(
                "a self-managed installation prepares its Work for its claim".into(),
            ));
        }
        inner.profiles.insert(candidate.id, candidate.clone());
        let work = sid_core::models::AdministrativeWork {
            profile: candidate.id,
            claimed: false,
            holder: Some(holder),
        };
        inner.administrative_work = Some(work);
        Ok(work)
    }
    async fn import_administrative_work(
        &self,
        work: sid_core::models::AdministrativeWork,
        _ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        match inner.administrative_work {
            Some(held) if held == work => Ok(false),
            Some(held) if held.profile != work.profile || held.claimed => Err(
                sid_core::Error::Conflict("the installation records another claim".into()),
            ),
            _ => {
                inner.administrative_work = Some(work);
                Ok(true)
            }
        }
    }
    async fn service_binding(
        &self,
        profile_id: ProfileId,
        scope: &sid_core::models::BindingScope,
        ctx: MutationContext,
    ) -> SidResult<sid_core::models::ServiceBinding> {
        let mut inner = self.inner.lock().unwrap();
        let now = jiff::Timestamp::now();
        if let Some(existing) = inner
            .service_bindings
            .iter_mut()
            .find(|b| b.profile_id == profile_id && b.scope == *scope)
        {
            existing.last_used_at = now;
            return Ok(existing.clone());
        }
        if !inner.profiles.contains_key(&profile_id) {
            return Err(sid_core::Error::NotFound(format!("profile {profile_id}")));
        }
        let binding_index = inner
            .service_bindings
            .iter()
            .filter(|b| b.profile_id == profile_id)
            .map(|b| b.binding_index + 1)
            .max()
            .unwrap_or(0);
        let binding = sid_core::models::ServiceBinding {
            binding_id: sid_core::models::BindingId::generate(),
            profile_id,
            scope: scope.clone(),
            binding_index,
            created_at: now,
            last_used_at: now,
        };
        inner.owe(&ctx)?;
        inner.service_bindings.push(binding.clone());
        Ok(binding)
    }
    async fn find_service_binding(
        &self,
        profile_id: ProfileId,
        scope: &sid_core::models::BindingScope,
    ) -> SidResult<Option<sid_core::models::ServiceBinding>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .service_bindings
            .iter()
            .find(|b| b.profile_id == profile_id && b.scope == *scope)
            .cloned())
    }
    async fn service_binding_by_id(
        &self,
        id: sid_core::models::BindingId,
    ) -> SidResult<Option<sid_core::models::ServiceBinding>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .service_bindings
            .iter()
            .find(|b| b.binding_id == id)
            .cloned())
    }
    async fn list_service_bindings(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Vec<sid_core::models::ServiceBinding>> {
        let inner = self.inner.lock().unwrap();
        let mut found: Vec<_> = inner
            .service_bindings
            .iter()
            .filter(|b| b.profile_id == profile_id)
            .cloned()
            .collect();
        found.sort_by_key(|b| b.binding_index);
        Ok(found)
    }
    async fn import_service_binding(
        &self,
        imported: &sid_core::models::ServiceBinding,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        let clash = inner.service_bindings.iter().find(|b| {
            b.binding_id == imported.binding_id
                || (b.profile_id == imported.profile_id
                    && (b.scope == imported.scope || b.binding_index == imported.binding_index))
        });
        match clash {
            Some(b)
                if b.binding_id == imported.binding_id
                    && b.profile_id == imported.profile_id
                    && b.scope == imported.scope
                    && b.binding_index == imported.binding_index =>
            {
                Ok(false)
            }
            Some(_) => Err(sid_core::Error::Conflict(format!(
                "binding {} collides with a stored binding",
                imported.binding_id
            ))),
            None => {
                inner.owe(&ctx)?;
                inner.service_bindings.push(imported.clone());
                Ok(true)
            }
        }
    }
    async fn list_credentials_by_type(
        &self,
        credential_type: CredentialType,
        after: Option<CredentialId>,
        limit: u32,
    ) -> SidResult<Vec<Credential>> {
        let inner = self.inner.lock().unwrap();
        let mut found: Vec<Credential> = inner
            .credentials
            .values()
            .filter(|c| c.credential_type == credential_type)
            .filter(|c| after.is_none_or(|a| c.id.0 > a.0))
            .cloned()
            .collect();
        found.sort_by_key(|c| c.id.0);
        found.truncate(limit as usize);
        Ok(found)
    }
    async fn register_dynamic_client(
        &self,
        app: &Application,
        client: &OAuth2Client,
        iat: InitialAccessTokenId,
        _audit: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if client.application_id != app.id || client.project_id != app.project_id {
            return Err(sid_core::Error::Validation(
                "registered client names another application".into(),
            ));
        }
        let token = inner
            .initial_access_tokens
            .get(&iat)
            .ok_or_else(|| sid_core::Error::NotFound(format!("initial access token {iat}")))?;
        if token.revoked {
            return Err(sid_core::Error::Revoked("initial access token".into()));
        }
        if token.expires_at <= jiff::Timestamp::now() {
            return Err(sid_core::Error::Expired("initial access token".into()));
        }
        if token.max_clients > 0 && token.clients_registered >= token.max_clients {
            return Err(sid_core::Error::InvalidState(
                "initial access token reached its client limit".into(),
            ));
        }
        if inner.applications.contains_key(&app.id) {
            return Err(sid_core::Error::Conflict("application exists".into()));
        }
        inner.applications.insert(app.id, app.clone());
        if let Err(e) = inner.check_new_client(client) {
            inner.applications.remove(&app.id);
            return Err(e);
        }
        if let Some(token) = inner.initial_access_tokens.get_mut(&iat) {
            token.clients_registered += 1;
        }
        inner
            .oauth2_clients
            .insert(client.client_id.clone(), client.clone());
        Ok(())
    }
    async fn get_initial_access_token(
        &self,
        id: InitialAccessTokenId,
    ) -> SidResult<Option<InitialAccessToken>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner.initial_access_tokens.get(&id).cloned())
    }
    async fn get_initial_access_token_by_hash(
        &self,
        token_hash: &[u8],
    ) -> SidResult<Option<InitialAccessToken>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .initial_access_tokens
            .values()
            .find(|t| t.token_hash == token_hash)
            .cloned())
    }
    async fn list_initial_access_tokens_by_project(
        &self,
        project_id: ProjectId,
    ) -> SidResult<Vec<InitialAccessToken>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .initial_access_tokens
            .values()
            .filter(|t| t.project_id == project_id)
            .cloned()
            .collect())
    }
    async fn revoke_initial_access_token(
        &self,
        id: InitialAccessTokenId,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        inner.owe(&audit)?;
        if let Some(iat) = inner.initial_access_tokens.get_mut(&id) {
            iat.revoked = true;
        }
        Ok(())
    }

    // === PROJECT OPERATIONS ===
    async fn get_project(&self, id: ProjectId) -> SidResult<Option<Project>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner.projects.get(&id).cloned())
    }

    async fn create_project(&self, project: &Project, ctx: MutationContext) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if inner.projects.contains_key(&project.id) {
            return Err(sid_core::Error::Conflict("project already exists".into()));
        }
        inner.owe(&ctx)?;
        inner.projects.insert(project.id, project.clone());
        Ok(())
    }

    async fn update_project(
        &self,
        id: ProjectId,
        change: &sid_core::models::ProjectChange,
        ctx: MutationContext,
    ) -> SidResult<Option<Project>> {
        let mut inner = self.inner.lock().unwrap();
        let Some(mut project) = inner.projects.get(&id).filter(|p| !p.is_system).cloned() else {
            return Ok(None);
        };
        if let Some(name) = &change.name {
            project.name = name.clone();
        }
        if let Some(description) = &change.description {
            project.description = description.clone();
        }
        project.updated_at = change.updated_at;
        let mut ctx = ctx;
        ctx.record_effect(&project)?;
        inner.owe(&ctx)?;
        inner.projects.insert(id, project.clone());
        Ok(Some(project))
    }

    async fn delete_project(&self, id: ProjectId, ctx: MutationContext) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if let Some(project) = inner.projects.get(&id)
            && project.is_system
        {
            return Err(sid_core::Error::Validation(
                "Cannot delete system project".into(),
            ));
        }
        // As every backend: an application keeps its project.
        if inner.applications.values().any(|a| a.project_id == id) {
            return Err(sid_core::Error::InvalidState(format!(
                "project {id} is in use"
            )));
        }
        inner.owe(&ctx)?;
        inner.projects.remove(&id);
        Ok(())
    }

    async fn list_projects(&self, offset: u64, limit: u64) -> SidResult<Vec<Project>> {
        let inner = self.inner.lock().unwrap();
        let projects: Vec<_> = inner
            .projects
            .values()
            .skip(offset as usize)
            .take(limit as usize)
            .cloned()
            .collect();
        Ok(projects)
    }

    async fn count_projects(&self) -> SidResult<u64> {
        let inner = self.inner.lock().unwrap();
        Ok(inner.projects.len() as u64)
    }

    async fn list_oauth2_clients_by_project(
        &self,
        project_id: ProjectId,
        offset: u64,
        limit: u64,
    ) -> SidResult<Vec<OAuth2Client>> {
        let inner = self.inner.lock().unwrap();
        let clients: Vec<_> = inner
            .oauth2_clients
            .values()
            .filter(|c| c.project_id == project_id)
            .skip(offset as usize)
            .take(limit as usize)
            .cloned()
            .collect();
        Ok(clients)
    }

    async fn ensure_system_project(&self, _audit: MutationContext) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        let system_id = ProjectId::SYSTEM;
        if !inner.projects.contains_key(&system_id) {
            let system = Project::system();
            inner.projects.insert(system.id, system);
        }
        Ok(())
    }

    // === ROLE OPERATIONS (RBAC) ===
    async fn get_role(&self, id: RoleId) -> SidResult<Option<Role>> {
        Ok(self.inner.lock().unwrap().roles.get(&id).cloned())
    }
    async fn get_roles(&self, ids: &[RoleId]) -> SidResult<Vec<Role>> {
        let inner = self.inner.lock().unwrap();
        Ok(ids
            .iter()
            .filter_map(|id| inner.roles.get(id))
            .cloned()
            .collect())
    }
    async fn get_role_by_name(&self, p: ProjectId, n: &str) -> SidResult<Option<Role>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .roles
            .values()
            .find(|r| r.project_id == p && r.name == n)
            .cloned())
    }
    async fn create_role(&self, r: &Role, audit: MutationContext) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        // A project holds one role per key and per name; a role is never replaced.
        if inner.roles.contains_key(&r.id)
            || inner
                .roles
                .values()
                .any(|s| s.project_id == r.project_id && (s.key == r.key || s.name == r.name))
        {
            return Err(sid_core::Error::Conflict(format!("role {}", r.key)));
        }
        inner.owe(&audit)?;
        inner.roles.insert(r.id, r.clone());
        Ok(())
    }
    async fn update_role(&self, r: &Role, _audit: MutationContext) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        match inner.roles.get_mut(&r.id) {
            Some(stored) if stored.revision == r.revision => {
                let key = stored.key.clone();
                *stored = r.clone();
                stored.key = key;
                stored.revision += 1;
                Ok(true)
            }
            _ => Ok(false),
        }
    }
    async fn update_role_fenced(
        &self,
        r: &Role,
        fence: &sid_core::models::RoleEditFence,
        audit: MutationContext,
    ) -> SidResult<bool> {
        {
            let inner = self.inner.lock().unwrap();
            let fenced = |what: &str| Err(sid_core::Error::Fenced(format!("{what} changed")));
            if !inner.authority_holds(&fence.authority) {
                return fenced("the editor's authority");
            }
            if let Some(bounded) = &fence.bounded {
                let unseen = inner.role_assignments.iter().any(|a| {
                    a.role_id == r.id
                        && a.provenance.as_ref().is_some_and(|p| p.ceiling.is_some())
                        && !bounded.contains(&a.id)
                });
                if unseen {
                    return fenced("the approved assignments");
                }
            }
        }
        self.update_role(r, audit).await
    }
    async fn delete_role(&self, id: RoleId, audit: MutationContext) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        // As the backends: the administrator role goes only once unassigned.
        if inner
            .role_assignments
            .iter()
            .any(|a| a.role_id == id && a.administers_installation())
        {
            return Err(sid_core::Error::InvalidState(
                "the installation administrator role cannot be deleted while it is assigned".into(),
            ));
        }
        inner.owe(&audit)?;
        inner.roles.remove(&id);
        inner.role_assignments.retain(|a| a.role_id != id);
        Ok(())
    }
    async fn list_roles(&self, p: ProjectId) -> SidResult<Vec<Role>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .roles
            .values()
            .filter(|r| r.project_id == p)
            .cloned()
            .collect())
    }

    // === GROUP OPERATIONS — stubs ===
    async fn get_group(&self, _id: GroupId) -> SidResult<Option<Group>> {
        Ok(None)
    }
    async fn create_group(&self, _g: &Group, _audit: MutationContext) -> SidResult<()> {
        Ok(())
    }
    async fn set_group_description(
        &self,
        _id: GroupId,
        _description: Option<&str>,
        _audit: MutationContext,
    ) -> SidResult<bool> {
        // No group is ever stored, so none can be changed.
        Ok(false)
    }
    async fn delete_group(&self, _id: GroupId, _audit: MutationContext) -> SidResult<()> {
        Ok(())
    }
    async fn list_groups(&self, _p: ProjectId) -> SidResult<Vec<Group>> {
        Ok(vec![])
    }
    async fn add_to_group(&self, _m: &GroupMember, _audit: MutationContext) -> SidResult<()> {
        Ok(())
    }
    async fn remove_from_group(
        &self,
        _g: GroupId,
        _p: ProfileId,
        _audit: MutationContext,
    ) -> SidResult<()> {
        Ok(())
    }
    async fn list_group_members(&self, _g: GroupId) -> SidResult<Vec<GroupMember>> {
        Ok(vec![])
    }
    async fn list_groups_for_profile(&self, _p: ProfileId) -> SidResult<Vec<Group>> {
        Ok(vec![])
    }

    async fn list_group_assignments(
        &self,
        _of: sid_core::models::AssignmentsOf,
    ) -> SidResult<Vec<sid_core::models::GroupAssignment>> {
        Ok(vec![])
    }

    // === ROLE ASSIGNMENT OPERATIONS ===
    async fn create_role_assignment(
        &self,
        a: &RoleAssignment,
        _audit: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if inner.role_assignments.iter().any(|s| s.id == a.id) {
            return Err(sid_core::Error::Conflict(format!("assignment {}", a.id)));
        }
        // An OAuth client principal must exist, as its foreign key requires.
        if let RoleAssignmentPrincipal::OAuthClient(client) = &a.principal
            && !inner.oauth2_clients.contains_key(client)
        {
            return Err(sid_core::Error::Storage(format!(
                "oauth client {client} does not exist"
            )));
        }
        inner.role_assignments.push(a.clone());
        Ok(())
    }

    async fn import_role_assignment(
        &self,
        _: &RoleAssignment,
        _: MutationContext,
    ) -> SidResult<bool> {
        unimplemented!("instance transfer is tested against the real backends")
    }
    async fn delete_role_assignment(
        &self,
        id: RoleAssignmentId,
        _audit: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        inner.keep_last_administrator(id)?;
        inner.remove_assignment(id);
        Ok(())
    }
    async fn get_role_assignment(&self, id: RoleAssignmentId) -> SidResult<Option<RoleAssignment>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .role_assignments
            .iter()
            .find(|a| a.id == id)
            .cloned())
    }
    async fn create_role_assignment_fenced(
        &self,
        a: &RoleAssignment,
        fence: &sid_core::models::AssignmentFence,
        audit: MutationContext,
    ) -> SidResult<()> {
        self.inner.lock().unwrap().check_fence(fence)?;
        self.create_role_assignment(a, audit).await
    }
    async fn delete_role_assignment_fenced(
        &self,
        id: RoleAssignmentId,
        fence: &sid_core::models::AssignmentFence,
        _audit: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        inner.check_fence(fence)?;
        inner.keep_last_administrator(id)?;
        Ok(inner.remove_assignment(id))
    }
    async fn role_assignment_set(
        &self,
        _: &sid_core::models::AssignmentSet,
    ) -> SidResult<(u64, Vec<RoleAssignment>)> {
        unimplemented!("assignment sets are exercised against the storage engines")
    }
    async fn replace_role_assignments(
        &self,
        _: &sid_core::models::AssignmentSetChange,
        _: MutationContext,
    ) -> SidResult<u64> {
        unimplemented!("assignment sets are exercised against the storage engines")
    }
    async fn list_role_assignments_for_profile(
        &self,
        p: ProfileId,
    ) -> SidResult<Vec<RoleAssignment>> {
        self.assignments_where(|a| a.principal == RoleAssignmentPrincipal::Profile(p))
    }
    async fn list_role_assignments_for_group(&self, g: GroupId) -> SidResult<Vec<RoleAssignment>> {
        self.assignments_where(|a| a.principal == RoleAssignmentPrincipal::Group(g))
    }
    // No group memberships are held here, so a profile holds only its own.
    async fn list_role_assignments_held_by_profile(
        &self,
        p: ProfileId,
    ) -> SidResult<Vec<RoleAssignment>> {
        self.assignments_where(|a| a.principal == RoleAssignmentPrincipal::Profile(p))
    }
    async fn list_role_assignments_for_machine_user(
        &self,
        m: MachineUserId,
    ) -> SidResult<Vec<RoleAssignment>> {
        self.assignments_where(|a| a.principal == RoleAssignmentPrincipal::MachineUser(m))
    }
    async fn list_role_assignments_for_oauth_client(
        &self,
        client_id: &str,
    ) -> SidResult<Vec<RoleAssignment>> {
        self.assignments_where(
            |a| matches!(&a.principal, RoleAssignmentPrincipal::OAuthClient(c) if c == client_id),
        )
    }
    async fn list_role_assignments_for_provisioning_connector(
        &self,
        connector: sid_ids::ProvisioningConnectorId,
    ) -> SidResult<Vec<RoleAssignment>> {
        self.assignments_where(|a| {
            matches!(&a.principal, RoleAssignmentPrincipal::ProvisioningConnector(c) if *c == connector)
        })
    }
    async fn list_role_assignments_for_role(&self, r: RoleId) -> SidResult<Vec<RoleAssignment>> {
        self.assignments_where(|a| a.role_id == r)
    }
    async fn role_assignments_of_profiles(
        &self,
        role_id: RoleId,
        profile_ids: &[ProfileId],
    ) -> SidResult<Vec<RoleAssignment>> {
        self.assignments_where(|a| {
            a.role_id == role_id
                && matches!(&a.principal, RoleAssignmentPrincipal::Profile(p) if profile_ids.contains(p))
        })
    }
    async fn list_expiring_role_assignments(
        &self,
        _within_hours: i64,
    ) -> SidResult<Vec<RoleAssignment>> {
        Ok(vec![])
    }
    async fn cleanup_expired_role_assignments(
        &self,
        _audit: MutationContext,
    ) -> SidResult<Vec<RoleAssignment>> {
        Ok(vec![])
    }
    // === CEDAR POLICY OPERATIONS ===
    async fn get_cedar_policy(&self, id: CedarPolicyId) -> SidResult<Option<CedarPolicy>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner.cedar_policies.iter().find(|p| p.id == id).cloned())
    }
    async fn create_cedar_policy(
        &self,
        policy: &CedarPolicy,
        _audit: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if inner
            .cedar_policies
            .iter()
            .any(|p| p.id == policy.id || (p.scope == policy.scope && p.name == policy.name))
        {
            return Err(sid_core::Error::Conflict("policy already exists".into()));
        }
        inner.cedar_policies.push(policy.clone());
        Ok(())
    }
    async fn update_cedar_policy(
        &self,
        policy: &CedarPolicy,
        _audit: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        let Some(stored) = inner
            .cedar_policies
            .iter_mut()
            .find(|p| p.id == policy.id && p.revision == policy.revision)
        else {
            return Ok(false);
        };
        *stored = CedarPolicy {
            revision: policy.revision + 1,
            ..policy.clone()
        };
        Ok(true)
    }
    async fn delete_cedar_policy(
        &self,
        id: CedarPolicyId,
        _audit: MutationContext,
    ) -> SidResult<()> {
        self.inner
            .lock()
            .unwrap()
            .cedar_policies
            .retain(|p| p.id != id);
        Ok(())
    }
    async fn list_cedar_policies(
        &self,
        scope: sid_core::models::PolicyScope,
    ) -> SidResult<Vec<CedarPolicy>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .cedar_policies
            .iter()
            .filter(|p| p.scope == scope)
            .cloned()
            .collect())
    }

    // === PROFILE METADATA ===
    async fn get_profile_metadata(
        &self,
        _profile_id: ProfileId,
        _key: &str,
    ) -> SidResult<Option<ProfileMetadata>> {
        Ok(None)
    }
    async fn set_profile_metadata(
        &self,
        metadata: &ProfileMetadata,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if !inner.profiles.contains_key(&metadata.profile_id) {
            return Err(sid_core::Error::NotFound(format!(
                "profile {}",
                metadata.profile_id
            )));
        }
        inner.owe(&audit)
    }
    async fn delete_profile_metadata(
        &self,
        _profile_id: ProfileId,
        _key: &str,
        audit: MutationContext,
    ) -> SidResult<()> {
        self.inner.lock().unwrap().owe(&audit)
    }
    async fn list_profile_metadata(
        &self,
        _profile_id: ProfileId,
    ) -> SidResult<Vec<ProfileMetadata>> {
        if self.inner.lock().unwrap().contact_reads_fail {
            return Err(sid_core::Error::Storage("read profile metadata".into()));
        }
        Ok(vec![])
    }

    // === PROFILE GRANT OPERATIONS — stubs ===
    async fn get_profile_grant(&self, _id: ProfileGrantId) -> SidResult<Option<ProfileGrant>> {
        Ok(None)
    }
    async fn create_profile_grant(
        &self,
        _grant: &ProfileGrant,
        _audit: MutationContext,
    ) -> SidResult<()> {
        Ok(())
    }
    async fn delete_profile_grant(
        &self,
        _id: ProfileGrantId,
        _audit: MutationContext,
    ) -> SidResult<()> {
        Ok(())
    }
    async fn list_profile_grants_for_profile(
        &self,
        _profile_id: ProfileId,
    ) -> SidResult<Vec<ProfileGrant>> {
        Ok(vec![])
    }
    async fn list_profile_grants_for_project(
        &self,
        _project_id: ProjectId,
    ) -> SidResult<Vec<ProfileGrant>> {
        Ok(vec![])
    }

    // === DEVICE MANAGEMENT ===
    async fn create_device(&self, device: &Device, audit: MutationContext) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        inner.devices.insert(device.id, device.clone());
        inner.device_audits.push(audit.audit);
        Ok(())
    }
    async fn rename_device(
        &self,
        id: DeviceId,
        display_name: Option<&str>,
        mut audit: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        let Some(mut device) = inner.devices.get(&id).cloned() else {
            return Ok(false);
        };
        device.display_name = display_name.map(str::to_owned);
        audit.record_effect(&device)?;
        inner.owe(&audit)?;
        inner.devices.insert(id, device);
        inner.device_audits.push(audit.audit);
        Ok(true)
    }
    async fn set_device_trust(
        &self,
        id: DeviceId,
        trusted: bool,
        max_trusted: usize,
        mut audit: MutationContext,
    ) -> SidResult<sid_core::models::DeviceTrustChange> {
        use sid_core::models::DeviceTrustChange;
        let mut inner = self.inner.lock().unwrap();
        let Some(mut device) = inner.devices.get(&id).cloned() else {
            return Ok(DeviceTrustChange::NotFound);
        };
        if device.trusted == trusted {
            audit.record_effect(&device)?;
            inner.complete(&audit)?;
            return Ok(DeviceTrustChange::Unchanged);
        }
        let already_trusted = inner
            .devices
            .values()
            .filter(|d| d.profile_id == device.profile_id && d.trusted)
            .count();
        if trusted && already_trusted >= max_trusted {
            return Ok(DeviceTrustChange::LimitReached);
        }
        device.trusted = trusted;
        audit.record_effect(&device)?;
        inner.owe(&audit)?;
        inner.devices.insert(id, device);
        inner.device_audits.push(audit.audit);
        Ok(DeviceTrustChange::Changed)
    }
    async fn get_device(&self, id: DeviceId) -> SidResult<Option<Device>> {
        Ok(self.inner.lock().unwrap().devices.get(&id).cloned())
    }
    async fn list_devices_by_profile(&self, profile_id: ProfileId) -> SidResult<Vec<Device>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .devices
            .values()
            .filter(|d| d.profile_id == profile_id)
            .cloned()
            .collect())
    }
    async fn delete_device(
        &self,
        id: DeviceId,
        end: &SessionEnd,
        mut audit: MutationContext,
    ) -> SidResult<Vec<Session>> {
        let mut inner = self.inner.lock().unwrap();
        // The device's sessions and the sessions they authenticated.
        let bound: Vec<SessionId> = inner
            .sessions
            .values()
            .filter(|s| s.device == Some(id))
            .map(|s| s.id)
            .collect();
        let ended: Vec<Session> = inner
            .sessions
            .values()
            .filter(|s| {
                bound.contains(&s.id) || s.authenticated_by.is_some_and(|a| bound.contains(&a))
            })
            .cloned()
            .collect();
        let retries = inner.logout_retries();
        for session in &ended {
            audit.work.extend(end.owed_by(session, &retries));
        }
        inner.owe(&audit)?;
        inner
            .sessions
            .retain(|_, s| !ended.iter().any(|e| e.id == s.id));
        inner.devices.remove(&id);
        inner.device_audits.push(audit.audit);
        Ok(ended)
    }
    async fn get_device_by_fingerprint(
        &self,
        _profile_id: ProfileId,
        _fingerprint_hash: &str,
    ) -> SidResult<Option<Device>> {
        Ok(None)
    }

    // === DEVICE ATTESTATION — stubs ===
    /// Device enrollment is not modelled here: it is refused rather than
    /// reported as committed.
    async fn commit_device_enrollment(
        &self,
        _enrollment: &sid_core::models::DeviceEnrollment,
        _ctx: MutationContext,
    ) -> SidResult<()> {
        Err(sid_core::Error::Storage(
            "device enrollment is not supported by the mock store".into(),
        ))
    }
    async fn import_device_attestation(
        &self,
        _: &sid_core::models::DeviceAttestation,
        _: &str,
        _: MutationContext,
    ) -> SidResult<bool> {
        // The server tests never restore a snapshot into this mock.
        Err(sid_core::Error::Storage(
            "the mock store does not restore device bindings".into(),
        ))
    }
    // The server tests never move a snapshot through this mock.
    async fn export_principals(
        &self,
        _: Option<sid_core::models::PrincipalId>,
        _: u32,
    ) -> SidResult<Vec<sid_core::models::StoredPrincipal>> {
        Err(sid_core::Error::Storage(
            "the mock store exports no snapshot".into(),
        ))
    }
    async fn import_principal(
        &self,
        _: &sid_core::models::StoredPrincipal,
        _: MutationContext,
    ) -> SidResult<bool> {
        Err(sid_core::Error::Storage(
            "the mock store imports no snapshot".into(),
        ))
    }
    async fn email_policy_activation(&self) -> SidResult<sid_core::models::EmailPolicyActivation> {
        Err(sid_core::Error::Storage(
            "the mock store exports no snapshot".into(),
        ))
    }
    async fn export_webauthn_user_handles(
        &self,
        _: ProfileId,
    ) -> SidResult<Vec<sid_core::models::StoredUserHandle>> {
        Err(sid_core::Error::Storage(
            "the mock store exports no snapshot".into(),
        ))
    }
    async fn import_webauthn_user_handle(
        &self,
        _: &sid_core::models::StoredUserHandle,
        _: MutationContext,
    ) -> SidResult<bool> {
        Err(sid_core::Error::Storage(
            "the mock store imports no snapshot".into(),
        ))
    }
    async fn import_email_policy_activation(
        &self,
        _: &sid_core::models::EmailPolicyActivation,
        _: MutationContext,
    ) -> SidResult<bool> {
        Err(sid_core::Error::Storage(
            "the mock store imports no snapshot".into(),
        ))
    }
    async fn export_principal_quarantine(
        &self,
    ) -> SidResult<Vec<sid_core::models::QuarantinedPrincipal>> {
        Err(sid_core::Error::Storage(
            "the mock store exports no snapshot".into(),
        ))
    }
    async fn import_principal_quarantine(
        &self,
        _: &sid_core::models::QuarantinedPrincipal,
        _: MutationContext,
    ) -> SidResult<bool> {
        Err(sid_core::Error::Storage(
            "the mock store imports no snapshot".into(),
        ))
    }
    async fn revoke_device_attestation(
        &self,
        _device_id: DeviceId,
        _audit: MutationContext,
    ) -> SidResult<bool> {
        Ok(false)
    }
    async fn get_device_attestation(
        &self,
        _id: sid_core::models::DeviceAttestationId,
    ) -> SidResult<Option<sid_core::models::DeviceAttestation>> {
        Ok(None)
    }
    async fn get_device_attestation_by_device_id(
        &self,
        _device_id: DeviceId,
    ) -> SidResult<Option<sid_core::models::DeviceAttestation>> {
        Ok(None)
    }
    async fn list_device_attestations_by_profile(
        &self,
        _profile_id: ProfileId,
    ) -> SidResult<Vec<sid_core::models::DeviceAttestation>> {
        Ok(vec![])
    }
    async fn delete_device_attestation(
        &self,
        _device_id: DeviceId,
        _audit: MutationContext,
    ) -> SidResult<()> {
        Ok(())
    }

    // === DEVICE AUTHORIZATION — stubs ===
    async fn create_device_auth_code(
        &self,
        code: &DeviceAuthorizationCode,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        let taken = inner.device_codes.values().any(|c| {
            c.id == code.id
                || c.device_code_hash == code.device_code_hash
                || c.user_code == code.user_code
        });
        if taken {
            return Err(sid_core::Error::Conflict(
                "device authorization already exists".into(),
            ));
        }
        inner.owe(&audit)?;
        inner.device_codes.insert(code.id, code.clone());
        Ok(())
    }
    async fn get_device_auth_by_device_code_hash(
        &self,
        hash: &[u8],
    ) -> SidResult<Option<DeviceAuthorizationCode>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .device_codes
            .values()
            .find(|c| c.device_code_hash == hash)
            .cloned())
    }
    async fn get_device_auth_by_user_code(
        &self,
        code: &str,
    ) -> SidResult<Option<DeviceAuthorizationCode>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .device_codes
            .values()
            .find(|c| c.user_code == code)
            .cloned())
    }
    async fn decide_device_auth(
        &self,
        id: DeviceAuthCodeId,
        decision: sid_core::models::DeviceAuthDecision,
        audit: MutationContext,
    ) -> SidResult<bool> {
        use sid_core::models::DeviceAuthDecision;
        let mut inner = self.inner.lock().unwrap();
        let pending = inner
            .device_codes
            .get(&id)
            .is_some_and(|c| c.status == DeviceAuthStatus::Pending && !c.is_expired());
        if !pending {
            return Ok(false);
        }
        inner.owe(&audit)?;
        let code = inner.device_codes.get_mut(&id).expect("checked above");
        let pending = code.as_pending().expect("checked above");
        match decision {
            DeviceAuthDecision::Authorize {
                profile,
                authentication,
                own_use,
            } => pending.authorize(profile, authentication, own_use),
            DeviceAuthDecision::Deny => pending.deny(),
        }
        Ok(true)
    }
    async fn record_device_poll(
        &self,
        id: DeviceAuthCodeId,
        audit: MutationContext,
    ) -> SidResult<sid_core::models::DevicePoll> {
        use sid_core::models::DevicePoll;
        let mut inner = self.inner.lock().unwrap();
        inner.owe(&audit)?;
        let code = inner
            .device_codes
            .get_mut(&id)
            .ok_or_else(|| sid_core::Error::NotFound(format!("device authorization {id}")))?;
        let now = jiff::Timestamp::now();
        let too_soon = code.last_polled_at.is_some_and(|t| {
            now.duration_since(t) < jiff::SignedDuration::from_secs(code.interval.into())
        });
        code.last_polled_at = Some(now);
        if too_soon {
            code.interval += 5;
            return Ok(DevicePoll::SlowDown);
        }
        Ok(DevicePoll::Allowed)
    }
    async fn redeem_device_code(
        &self,
        hash: &[u8],
        session: &Session,
        refresh_token: &RefreshToken,
        audit: MutationContext,
    ) -> SidResult<sid_core::models::DeviceCodeRedemption> {
        use sid_core::models::DeviceCodeRedemption;
        // One lock covers the check and the writes, like the database transaction.
        let mut inner = self.inner.lock().unwrap();
        let Some(code) = inner
            .device_codes
            .values()
            .find(|c| c.device_code_hash == hash)
        else {
            return Ok(DeviceCodeRedemption::NotAuthorized);
        };
        match code.status {
            DeviceAuthStatus::Redeemed => {
                return Ok(DeviceCodeRedemption::AlreadyRedeemed {
                    session_id: code.redeemed_session_id,
                });
            }
            DeviceAuthStatus::Authorized if !code.is_expired() => {}
            _ => return Ok(DeviceCodeRedemption::NotAuthorized),
        }
        let id = code.id;
        if let Some(approver) = session.authenticated_by
            && !inner.sessions.contains_key(&approver)
        {
            return Err(sid_core::Error::NotFound(
                "the session that approved the device ended".into(),
            ));
        }
        inner.owe(&audit)?;
        let code = inner.device_codes.get_mut(&id).expect("found above");
        code.status = DeviceAuthStatus::Redeemed;
        code.redeemed_session_id = Some(session.id);
        inner.sessions.insert(session.id, session.clone());
        inner
            .refresh_tokens_by_hash
            .insert(refresh_token.token_hash.clone(), refresh_token.clone());
        Ok(DeviceCodeRedemption::Redeemed)
    }
    async fn cleanup_expired_device_auth_codes(&self, _audit: MutationContext) -> SidResult<u64> {
        Ok(0)
    }

    // === UPSTREAM PROVIDER — the created ones are read back ===
    async fn get_upstream_provider(
        &self,
        id: UpstreamProviderId,
    ) -> SidResult<Option<UpstreamProvider>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .upstream_creations
            .iter()
            .find(|(p, _)| p.id == id)
            .map(|(p, _)| p.clone()))
    }
    async fn create_upstream_provider(
        &self,
        provider: &UpstreamProvider,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        inner.owe(&audit)?;
        inner
            .upstream_creations
            .push((provider.clone(), audit.audit));
        Ok(())
    }
    async fn update_upstream_provider(
        &self,
        _provider: &UpstreamProvider,
        _audit: MutationContext,
    ) -> SidResult<bool> {
        Ok(false)
    }
    async fn delete_upstream_provider(
        &self,
        _id: UpstreamProviderId,
        _audit: MutationContext,
    ) -> SidResult<()> {
        Ok(())
    }
    async fn list_enabled_upstream_providers(&self) -> SidResult<Vec<UpstreamProvider>> {
        Ok(vec![])
    }
    async fn list_upstream_providers(&self) -> SidResult<Vec<UpstreamProvider>> {
        Ok(vec![])
    }

    // === UPSTREAM IDENTITY — stubs ===
    async fn get_upstream_identity_by_provider_subject(
        &self,
        _provider_id: UpstreamProviderId,
        _upstream_subject: &str,
    ) -> SidResult<Option<UpstreamIdentity>> {
        Ok(None)
    }
    async fn create_upstream_identity(
        &self,
        _identity: &UpstreamIdentity,
        _audit: MutationContext,
    ) -> SidResult<()> {
        Ok(())
    }
    async fn record_upstream_login(
        &self,
        _id: sid_core::models::UpstreamIdentityId,
        _login: &sid_core::models::UpstreamLogin,
        _audit: MutationContext,
    ) -> SidResult<bool> {
        Ok(false)
    }
    async fn list_upstream_identities_by_profile(
        &self,
        _profile_id: ProfileId,
    ) -> SidResult<Vec<UpstreamIdentity>> {
        Ok(vec![])
    }
    async fn delete_upstream_identity(
        &self,
        _id: UpstreamIdentityId,
        _audit: MutationContext,
    ) -> SidResult<()> {
        Ok(())
    }

    // === PERSONAL ACCESS TOKEN — stubs ===
    async fn get_pat(&self, _id: PatId) -> SidResult<Option<PersonalAccessToken>> {
        Ok(None)
    }
    async fn get_pat_by_token_hash(
        &self,
        _token_hash: &str,
    ) -> SidResult<Option<PersonalAccessToken>> {
        Ok(None)
    }
    async fn create_pat(
        &self,
        _pat: &PersonalAccessToken,
        _active_limit: Option<u64>,
        audit: MutationContext,
    ) -> SidResult<()> {
        self.inner.lock().unwrap().owe(&audit)
    }
    async fn record_pat_use(
        &self,
        _id: PatId,
        _ip: Option<&str>,
        _audit: MutationContext,
    ) -> SidResult<bool> {
        Ok(false)
    }
    async fn revoke_pat(
        &self,
        _id: PatId,
        _revoked_by: &str,
        _audit: MutationContext,
    ) -> SidResult<bool> {
        Ok(false)
    }
    async fn list_pats_by_profile(
        &self,
        _profile_id: ProfileId,
    ) -> SidResult<Vec<PersonalAccessToken>> {
        Ok(vec![])
    }
    async fn list_all_pats(&self) -> SidResult<Vec<PersonalAccessToken>> {
        Ok(vec![])
    }
    async fn count_active_pats_by_profile(&self, _profile_id: ProfileId) -> SidResult<u64> {
        Ok(0)
    }
    async fn revoke_active_pats_by_profile(
        &self,
        _profile_id: ProfileId,
        _revoked_by: &str,
        _audit: MutationContext,
    ) -> SidResult<u64> {
        Ok(0)
    }
    async fn revoke_unused_pats(&self, _days: u32, _audit: MutationContext) -> SidResult<u64> {
        Ok(0)
    }

    // === MACHINE USER — stubs ===
    async fn get_machine_user(&self, id: MachineUserId) -> SidResult<Option<MachineUser>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner.machine_users.get(&id).cloned())
    }
    async fn get_machine_user_by_client_id(
        &self,
        client_id: &str,
    ) -> SidResult<Option<MachineUser>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .machine_users
            .values()
            .find(|mu| mu.client_id == client_id)
            .cloned())
    }
    async fn create_machine_user(&self, mu: &MachineUser, audit: MutationContext) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if inner.machine_users.contains_key(&mu.id) {
            return Err(sid_core::Error::Conflict(
                "machine user already exists".into(),
            ));
        }
        inner.owe(&audit)?;
        inner.machine_users.insert(mu.id, mu.clone());
        inner.machine_user_audits.push(audit.audit);
        Ok(())
    }
    async fn update_machine_user(
        &self,
        mu: &MachineUser,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        let live = inner.machine_users.get(&mu.id).is_some_and(|m| {
            m.status != sid_core::models::machine_user::MachineUserStatus::Deleted
        });
        if !live {
            return Ok(false);
        }
        inner.owe(&audit)?;
        let stored = inner.machine_users.get_mut(&mu.id).expect("read above");
        let status = stored.status;
        *stored = mu.clone();
        stored.status = status;
        stored.updated_at = jiff::Timestamp::now();
        Ok(true)
    }
    async fn transition_machine_user(
        &self,
        id: MachineUserId,
        from: sid_core::models::machine_user::MachineUserStatus,
        to: sid_core::models::machine_user::MachineUserStatus,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        if !inner
            .machine_users
            .get(&id)
            .is_some_and(|m| m.status == from)
        {
            return Ok(false);
        }
        inner.owe(&audit)?;
        let stored = inner.machine_users.get_mut(&id).expect("read above");
        stored.status = to;
        stored.updated_at = jiff::Timestamp::now();
        Ok(true)
    }
    async fn delete_machine_user(
        &self,
        id: MachineUserId,
        _audit: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        // A deleted machine user keeps no access to any resource.
        if let Some(mu) = inner.machine_users.remove(&id) {
            inner
                .resource_access
                .retain(|a| a.client_id != mu.client_id);
        }
        Ok(())
    }
    async fn list_machine_users_by_project(
        &self,
        project_id: ProjectId,
    ) -> SidResult<Vec<MachineUser>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .machine_users
            .values()
            .filter(|mu| mu.project_id == project_id)
            .cloned()
            .collect())
    }

    // === MACHINE USER CREDENTIAL ===
    async fn get_machine_credential_by_kid(
        &self,
        kid: &str,
    ) -> SidResult<Option<MachineUserCredential>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .machine_credentials
            .iter()
            .find(|c| c.kid == kid)
            .cloned())
    }
    async fn get_provisioning_connector(
        &self,
        id: ProvisioningConnectorId,
    ) -> SidResult<Option<ProvisioningConnector>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .provisioning_connectors
            .get(&id)
            .cloned())
    }

    async fn get_provisioning_connector_by_client_id(
        &self,
        client_id: &str,
    ) -> SidResult<Option<ProvisioningConnector>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .provisioning_connectors
            .values()
            .find(|c| c.client_id == client_id)
            .cloned())
    }

    async fn list_provisioning_connectors(
        &self,
        org_id: OrgId,
    ) -> SidResult<Vec<ProvisioningConnector>> {
        let inner = self.inner.lock().unwrap();
        let mut found: Vec<_> = inner
            .provisioning_connectors
            .values()
            .filter(|c| c.org_id == org_id)
            .cloned()
            .collect();
        found.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(b.id.cmp(&a.id)));
        Ok(found)
    }

    async fn create_provisioning_connector(
        &self,
        connector: &ProvisioningConnector,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if inner.provisioning_connectors.contains_key(&connector.id)
            || inner
                .provisioning_connectors
                .values()
                .any(|c| c.client_id == connector.client_id)
        {
            return Err(sid_core::Error::Conflict(
                "provisioning connector already exists".into(),
            ));
        }
        inner.owe(&ctx)?;
        inner
            .provisioning_connectors
            .insert(connector.id, connector.clone());
        Ok(())
    }

    async fn rename_provisioning_connector(
        &self,
        id: ProvisioningConnectorId,
        revision: i64,
        display_name: &str,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        let Some(c) = inner.provisioning_connectors.get(&id) else {
            return Ok(false);
        };
        if c.revision != revision || c.state == ConnectorState::Retired {
            return Ok(false);
        }
        inner.owe(&ctx)?;
        let c = inner
            .provisioning_connectors
            .get_mut(&id)
            .expect("read above");
        c.display_name = display_name.to_string();
        c.revision += 1;
        c.updated_at = jiff::Timestamp::now();
        Ok(true)
    }

    async fn transition_provisioning_connector(
        &self,
        id: ProvisioningConnectorId,
        from: ConnectorState,
        to: ConnectorState,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        if !from.may_become(to)
            || inner.provisioning_connectors.get(&id).map(|c| c.state) != Some(from)
        {
            return Ok(false);
        }
        inner.owe(&ctx)?;
        let c = inner
            .provisioning_connectors
            .get_mut(&id)
            .expect("read above");
        c.state = to;
        c.revision += 1;
        c.updated_at = jiff::Timestamp::now();
        if to == ConnectorState::Retired {
            for cred in inner
                .provisioning_credentials
                .iter_mut()
                .filter(|cred| cred.connector_id == id && cred.status.is_usable())
            {
                cred.status = sid_core::models::machine_user::CredentialStatus::Revoked;
            }
        }
        Ok(true)
    }

    async fn add_provisioning_credential(
        &self,
        credential: &ProvisioningCredential,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        if !inner
            .provisioning_connectors
            .get(&credential.connector_id)
            .is_some_and(ProvisioningConnector::is_active)
        {
            return Ok(false);
        }
        if inner
            .provisioning_credentials
            .iter()
            .any(|c| c.id == credential.id || c.verifier == credential.verifier)
        {
            return Err(sid_core::Error::Conflict(
                "provisioning credential already exists".into(),
            ));
        }
        let usable = inner
            .provisioning_credentials
            .iter()
            .filter(|c| c.connector_id == credential.connector_id && c.status.is_usable())
            .count();
        if usable >= sid_core::models::provisioning_connector::MAX_USABLE_CONNECTOR_CREDENTIALS {
            return Err(sid_core::Error::ResourceExhausted(
                "too many connector credentials".into(),
            ));
        }
        inner.owe(&ctx)?;
        inner.provisioning_credentials.push(credential.clone());
        Ok(true)
    }

    async fn rotate_provisioning_credential(
        &self,
        connector_id: ProvisioningConnectorId,
        old: ProvisioningCredentialId,
        new: &ProvisioningCredential,
        grace_until: jiff::Timestamp,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        use sid_core::models::machine_user::CredentialStatus;

        let mut inner = self.inner.lock().unwrap();
        let active_connector = inner
            .provisioning_connectors
            .get(&connector_id)
            .is_some_and(ProvisioningConnector::is_active);
        let Some(index) = inner.provisioning_credentials.iter().position(|c| {
            c.id == old && c.connector_id == connector_id && c.status == CredentialStatus::Active
        }) else {
            return Ok(false);
        };
        if !active_connector {
            return Ok(false);
        }
        if inner
            .provisioning_credentials
            .iter()
            .any(|c| c.id == new.id || c.verifier == new.verifier)
        {
            return Err(sid_core::Error::Conflict(
                "provisioning credential already exists".into(),
            ));
        }
        inner.owe(&ctx)?;
        let old_cred = &mut inner.provisioning_credentials[index];
        old_cred.status = CredentialStatus::GracePeriod;
        old_cred.expires_at = Some(grace_until);
        inner.provisioning_credentials.push(new.clone());
        Ok(true)
    }

    async fn revoke_provisioning_credential(
        &self,
        connector_id: ProvisioningConnectorId,
        id: ProvisioningCredentialId,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        let Some(index) = inner
            .provisioning_credentials
            .iter()
            .position(|c| c.id == id && c.connector_id == connector_id && c.status.is_usable())
        else {
            return Ok(false);
        };
        inner.owe(&ctx)?;
        inner.provisioning_credentials[index].status =
            sid_core::models::machine_user::CredentialStatus::Revoked;
        Ok(true)
    }

    async fn list_provisioning_credentials(
        &self,
        connector_id: ProvisioningConnectorId,
    ) -> SidResult<Vec<ProvisioningCredential>> {
        let inner = self.inner.lock().unwrap();
        let mut found: Vec<_> = inner
            .provisioning_credentials
            .iter()
            .filter(|c| c.connector_id == connector_id)
            .cloned()
            .collect();
        found.sort_by_key(|c| std::cmp::Reverse(c.created_at));
        Ok(found)
    }

    async fn find_provisioning_credential(
        &self,
        verifier: &str,
    ) -> SidResult<Option<(ProvisioningCredential, ProvisioningConnector)>> {
        let inner = self.inner.lock().unwrap();
        let Some(cred) = inner
            .provisioning_credentials
            .iter()
            .find(|c| c.verifier == verifier)
        else {
            return Ok(None);
        };
        let connector = inner
            .provisioning_connectors
            .get(&cred.connector_id)
            .cloned()
            .ok_or_else(|| {
                sid_core::Error::Storage(format!("credential {} names no connector", cred.id))
            })?;
        Ok(Some((cred.clone(), connector)))
    }

    async fn add_machine_credential(
        &self,
        cred: &MachineUserCredential,
        active_limit: Option<u64>,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if inner.machine_credentials.iter().any(|c| c.kid == cred.kid) {
            return Err(sid_core::Error::Conflict(
                "machine credential already exists".into(),
            ));
        }
        let usable = inner
            .machine_credentials
            .iter()
            .filter(|c| {
                c.machine_user_id == cred.machine_user_id && c.status.is_usable() && !c.is_expired()
            })
            .count() as u64;
        if active_limit.is_some_and(|limit| usable >= limit) {
            return Err(sid_core::Error::ResourceExhausted(
                "too many machine credentials".into(),
            ));
        }
        inner.owe(&audit)?;
        inner.machine_credentials.push(cred.clone());
        Ok(())
    }
    async fn rotate_machine_credential(
        &self,
        machine_user_id: MachineUserId,
        old_kid: &str,
        new: &MachineUserCredential,
        grace_until: jiff::Timestamp,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        let rotates = |c: &MachineUserCredential| {
            c.kid == old_kid
                && c.machine_user_id == machine_user_id
                && matches!(
                    c.status,
                    sid_core::models::CredentialStatus::Active
                        | sid_core::models::CredentialStatus::Expired
                )
        };
        if !inner.machine_credentials.iter().any(rotates) {
            return Ok(false);
        }
        inner.owe(&audit)?;
        let old = inner
            .machine_credentials
            .iter_mut()
            .find(|c| rotates(c))
            .expect("read above");
        old.status = sid_core::models::CredentialStatus::GracePeriod;
        old.expires_at = Some(
            old.expires_at
                .map_or(grace_until, |own| own.min(grace_until)),
        );
        inner.machine_credentials.push(new.clone());
        Ok(true)
    }
    async fn revoke_machine_credential(
        &self,
        machine_user_id: MachineUserId,
        kid: &str,
        _audit: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        match inner.machine_credentials.iter_mut().find(|c| {
            c.kid == kid
                && c.machine_user_id == machine_user_id
                && c.status != sid_core::models::CredentialStatus::Revoked
        }) {
            Some(c) => {
                c.status = sid_core::models::CredentialStatus::Revoked;
                Ok(true)
            }
            None => Ok(false),
        }
    }
    async fn expire_machine_credential(
        &self,
        kid: &str,
        now: jiff::Timestamp,
        audit: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        let Some(index) = inner.machine_credentials.iter().position(|c| {
            c.kid == kid
                && c.status == sid_core::models::CredentialStatus::Active
                && c.expires_at.is_some_and(|end| end <= now)
        }) else {
            return Ok(false);
        };
        inner.owe(&audit)?;
        inner.machine_credentials[index].status = sid_core::models::CredentialStatus::Expired;
        Ok(true)
    }
    async fn list_machine_credentials_by_user(
        &self,
        id: MachineUserId,
    ) -> SidResult<Vec<MachineUserCredential>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .machine_credentials
            .iter()
            .filter(|c| c.machine_user_id == id)
            .cloned()
            .collect())
    }
    async fn list_expiring_machine_credentials(
        &self,
        _within_days: u32,
    ) -> SidResult<Vec<MachineUserCredential>> {
        Ok(vec![])
    }

    // === IMPERSONATION GRANT ===
    async fn save_impersonation_grant(
        &self,
        grant: &ImpersonationGrant,
        _audit: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        inner.impersonation_grants.push(grant.clone());
        Ok(())
    }
    async fn delete_impersonation_grant(
        &self,
        machine_user_id: MachineUserId,
        target_type: &str,
        target: &str,
        _audit: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        inner.impersonation_grants.retain(|g| {
            !(g.machine_user_id == machine_user_id
                && format!("{:?}", g.target_type).to_lowercase() == target_type
                && g.target == target)
        });
        Ok(())
    }
    async fn list_impersonation_grants(
        &self,
        machine_user_id: MachineUserId,
    ) -> SidResult<Vec<ImpersonationGrant>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .impersonation_grants
            .iter()
            .filter(|g| g.machine_user_id == machine_user_id)
            .cloned()
            .collect())
    }

    // === PRINCIPAL QUARANTINE ===
    async fn quarantine_principal(
        &self,
        _: &str,
        _: &str,
        _: jiff::Timestamp,
        _audit: MutationContext,
    ) -> SidResult<()> {
        Ok(())
    }
    async fn is_principal_quarantined(&self, _: &str) -> SidResult<bool> {
        Ok(false)
    }
    async fn cleanup_expired_quarantine(&self, _audit: MutationContext) -> SidResult<u64> {
        Ok(0)
    }

    // === CLOSURE REQUEST ===
    async fn create_closure_request(
        &self,
        _: &ClosureRequest,
        _audit: MutationContext,
    ) -> SidResult<()> {
        Ok(())
    }
    async fn request_profile_closure(
        &self,
        profile: &Profile,
        _: &ClosureRequest,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        {
            let inner = self.inner.lock().unwrap();
            let administrators = inner.administrators();
            if administrators.contains(&profile.id) {
                // As the stores do: another administrator must stay.
                let others = administrators
                    .iter()
                    .filter(|id| **id != profile.id)
                    .filter_map(|id| inner.profiles.get(id))
                    .filter(|p| {
                        matches!(
                            p.status,
                            sid_core::models::ProfileStatus::Active
                                | sid_core::models::ProfileStatus::Suspended
                        )
                    })
                    .count();
                if others == 0 {
                    return Err(sid_core::Error::InvalidState(
                        "the last administrator cannot request closure".into(),
                    ));
                }
            }
        }
        self.update_profile(profile, ctx).await
    }
    async fn cancel_profile_closure(
        &self,
        profile: &Profile,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.update_profile(profile, ctx).await
    }
    async fn get_closure_request(&self, _: ProfileId) -> SidResult<Option<ClosureRequest>> {
        Ok(None)
    }

    // === DATA EXPORT ===
    async fn create_export_job(
        &self,
        job: &ExportJob,
        archive: Option<&[u8]>,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if inner.export_jobs.contains_key(&job.id) {
            return Err(sid_core::Error::Conflict(
                "export job already exists".into(),
            ));
        }
        inner.owe(&ctx)?;
        inner.export_jobs.insert(job.id, job.clone());
        if let Some(archive) = archive {
            inner.export_archives.insert(job.id, archive.to_vec());
        }
        Ok(())
    }
    async fn get_export_archive(&self, id: Uuid) -> SidResult<Option<Vec<u8>>> {
        let inner = self.inner.lock().unwrap();
        let ready = inner
            .export_jobs
            .get(&id)
            .is_some_and(|job| job.status == ExportStatus::Ready);
        Ok(ready
            .then(|| inner.export_archives.get(&id).cloned())
            .flatten())
    }
    async fn acknowledge_export_job(
        &self,
        id: Uuid,
        at: jiff::Timestamp,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        let ready = inner.export_jobs.get(&id).is_some_and(|job| {
            job.status == ExportStatus::Ready && job.expires_at.is_some_and(|e| e > at)
        });
        if !ready {
            return Ok(false);
        }
        inner.owe(&ctx)?;
        if let Some(job) = inner.export_jobs.get_mut(&id) {
            job.status = ExportStatus::Downloaded;
        }
        inner.export_archives.remove(&id);
        Ok(true)
    }
    async fn expire_export_job(
        &self,
        id: Uuid,
        at: jiff::Timestamp,
        _: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        let expired = match inner.export_jobs.get_mut(&id) {
            Some(job)
                if job.status == ExportStatus::Ready && job.expires_at.is_some_and(|e| e <= at) =>
            {
                job.status = ExportStatus::Expired;
                true
            }
            _ => false,
        };
        if expired {
            inner.export_archives.remove(&id);
        }
        Ok(expired)
    }
    async fn get_export_job(&self, profile_id: ProfileId) -> SidResult<Option<ExportJob>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner
            .export_jobs
            .values()
            .filter(|j| j.profile_id == profile_id)
            .max_by_key(|j| j.created_at)
            .cloned())
    }
    async fn get_export_job_by_id(&self, id: uuid::Uuid) -> SidResult<Option<ExportJob>> {
        Ok(self.inner.lock().unwrap().export_jobs.get(&id).cloned())
    }

    // === MAGIC LINK ===
    async fn create_magic_link_session(
        &self,
        session: &MagicLinkSession,
        audit: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if inner.magic_links.contains_key(&session.id) {
            return Err(sid_core::Error::Conflict(
                "magic link already exists".into(),
            ));
        }
        inner.owe(&audit)?;
        inner.magic_links.insert(session.id, session.clone());
        Ok(())
    }
    async fn get_magic_link_session(&self, id: uuid::Uuid) -> SidResult<Option<MagicLinkSession>> {
        let inner = self.inner.lock().unwrap();
        if inner.magic_link_reads_fail {
            return Err(sid_core::Error::Storage("read magic link".into()));
        }
        Ok(inner.magic_links.get(&id).cloned())
    }
    async fn consume_magic_link_session(
        &self,
        id: uuid::Uuid,
        _audit: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if let Some(link) = inner.magic_links.get_mut(&id) {
            link.consumed = true;
        }
        Ok(())
    }
    async fn try_consume_magic_link_session(
        &self,
        id: uuid::Uuid,
        _audit: MutationContext,
    ) -> SidResult<Option<MagicLinkSession>> {
        let mut inner = self.inner.lock().unwrap();
        if inner.magic_link_consume_fails {
            return Err(sid_core::Error::Storage("consume magic link".into()));
        }
        match inner.magic_links.get_mut(&id) {
            Some(link) if !link.consumed => {
                link.consumed = true;
                Ok(Some(link.clone()))
            }
            _ => Ok(None),
        }
    }
    async fn delete_expired_magic_link_sessions(&self, _audit: MutationContext) -> SidResult<u64> {
        let mut inner = self.inner.lock().unwrap();
        let before = inner.magic_links.len();
        inner.magic_links.retain(|_, link| !link.is_expired());
        Ok((before - inner.magic_links.len()) as u64)
    }
    async fn export_magic_link_sessions(
        &self,
    ) -> SidResult<Vec<sid_core::models::MagicLinkSession>> {
        Err(sid_core::Error::Storage(
            "the mock store exports no snapshot".into(),
        ))
    }
    async fn export_device_auth_codes(
        &self,
    ) -> SidResult<Vec<sid_core::models::DeviceAuthorizationCode>> {
        Err(sid_core::Error::Storage(
            "the mock store exports no snapshot".into(),
        ))
    }
    async fn import_anomaly_event(
        &self,
        _: &sid_core::models::AnomalyEventRecord,
        _: MutationContext,
    ) -> SidResult<bool> {
        unimplemented!("instance transfer is tested against the real backends")
    }
    async fn export_ip_reputation(&self) -> SidResult<Vec<sid_core::models::IpReputation>> {
        unimplemented!("instance transfer is tested against the real backends")
    }
    async fn import_ip_reputation(
        &self,
        _: &sid_core::models::IpReputation,
        _: MutationContext,
    ) -> SidResult<bool> {
        unimplemented!("instance transfer is tested against the real backends")
    }
    async fn import_ip_allowlist_entry(
        &self,
        _: &str,
        _: &str,
        _: jiff::Timestamp,
        _: MutationContext,
    ) -> SidResult<bool> {
        unimplemented!("instance transfer is tested against the real backends")
    }
    async fn login_settings(&self) -> SidResult<Option<sid_core::models::LoginSettings>> {
        Ok(self.inner.lock().unwrap().login_settings.clone())
    }
    async fn maintenance_state(&self) -> SidResult<MaintenanceState> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .maintenance
            .unwrap_or(MaintenanceState::INITIAL))
    }
    /// The holder is exercised against the real backends by the storage
    /// conformance suite.
    async fn maintenance_holding(&self) -> SidResult<sid_core::models::MaintenanceHolding> {
        Ok(sid_core::models::MaintenanceHolding {
            state: self.maintenance_state().await?,
            holder: None,
        })
    }
    /// The setting only: the commit barrier is exercised against the real
    /// backends by the storage conformance suite.
    async fn set_maintenance_state(
        &self,
        level: MaintenanceLevel,
        expected_revision: u64,
        _holder: Option<&str>,
        ctx: MutationContext,
    ) -> SidResult<MaintenanceTransition> {
        let mut inner = self.inner.lock().unwrap();
        let current = inner.maintenance.unwrap_or(MaintenanceState::INITIAL);
        if current.revision != expected_revision {
            return Ok(MaintenanceTransition::Stale(current));
        }
        let set = MaintenanceState {
            level,
            revision: current.revision + 1,
        };
        inner.owe(&ctx)?;
        inner.maintenance = Some(set);
        Ok(MaintenanceTransition::Set(set))
    }
    async fn web_settings(&self) -> SidResult<Option<sid_core::models::WebSettings>> {
        Ok(self.inner.lock().unwrap().web_settings.clone())
    }
    async fn set_web_settings(
        &self,
        settings: &sid_core::models::WebSettings,
        expected: Option<&sid_core::models::WebSettings>,
        end_browser: Option<&SessionEnd>,
        mut ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        if inner.web_settings.as_ref() != expected {
            return Ok(false);
        }
        // The browser sessions and the application sessions they signed in.
        let browsers: std::collections::HashSet<_> = inner
            .sessions
            .values()
            .filter(|s| s.browser_secret_hash.is_some())
            .map(|s| s.id)
            .collect();
        let ended = |s: &sid_core::models::Session| {
            browsers.contains(&s.id) || s.authenticated_by.is_some_and(|b| browsers.contains(&b))
        };
        if let Some(end) = end_browser {
            let retries = inner.logout_retries();
            for session in inner.sessions.values() {
                if ended(session) {
                    ctx.work.extend(end.owed_by(session, &retries));
                }
            }
        }
        inner.owe(&ctx)?;
        if end_browser.is_some() {
            inner.sessions.retain(|_, s| !ended(s));
        }
        inner.web_settings = Some(settings.clone());
        Ok(true)
    }
    async fn set_login_settings(
        &self,
        settings: &sid_core::models::LoginSettings,
        expected: Option<&sid_core::models::LoginSettings>,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        if inner.login_settings.as_ref() != expected {
            return Ok(false);
        }
        // As the backends: a confirmation commits only while its record's
        // certificate is held.
        if let Some(record) = sid_core::models::LoginSettings::confirmed_record(expected, settings)
            && !record.is_for(
                inner
                    .site_enrollment
                    .as_ref()
                    .map(|held| held.certificate.as_slice()),
            )
        {
            return Ok(false);
        }
        inner.login_settings = Some(settings.clone());
        inner.owe(&ctx)?;
        Ok(true)
    }
    async fn import_login_settings(
        &self,
        _: &sid_core::models::LoginSettings,
        _: MutationContext,
    ) -> SidResult<bool> {
        unimplemented!("instance transfer is tested against the real backends")
    }
    async fn site_enrollment(&self) -> SidResult<Option<sid_core::models::SiteEnrollment>> {
        Ok(self.inner.lock().unwrap().site_enrollment.clone())
    }
    async fn set_site_enrollment(
        &self,
        enrollment: &sid_core::models::SiteEnrollment,
        expected: Option<&sid_core::models::SiteEnrollment>,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        enrollment.check()?;
        let mut inner = self.inner.lock().unwrap();
        if inner.site_enrollment.as_ref() != expected {
            return Ok(false);
        }
        inner.site_enrollment = Some(enrollment.clone());
        inner.owe(&ctx)?;
        Ok(true)
    }
    async fn admitted_disclosure(
        &self,
        local_reference: ProfileId,
    ) -> SidResult<Option<sid_core::models::admitted_disclosure::AdmittedDisclosure>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .admitted_disclosures
            .get(&local_reference)
            .cloned())
    }
    async fn set_admitted_disclosure(
        &self,
        disclosure: &sid_core::models::admitted_disclosure::AdmittedDisclosure,
        expected: Option<&sid_core::models::admitted_disclosure::AdmittedDisclosure>,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        disclosure
            .check()
            .map_err(|e| sid_core::Error::Validation(e.to_string()))?;
        let mut inner = self.inner.lock().unwrap();
        if inner
            .profiles
            .get(&disclosure.local_reference)
            .map(|p| p.profile_type)
            != Some(sid_core::models::ProfileType::Federated)
        {
            return Err(sid_core::Error::Validation(
                "an admitted disclosure belongs to a Federated reference".into(),
            ));
        }
        if inner.admitted_disclosures.get(&disclosure.local_reference) != expected {
            return Ok(false);
        }
        inner
            .admitted_disclosures
            .insert(disclosure.local_reference, disclosure.clone());
        inner.owe(&ctx)?;
        Ok(true)
    }
    async fn export_login_policy_epoch(&self) -> SidResult<Option<i64>> {
        unimplemented!("instance transfer is tested against the real backends")
    }
    async fn import_login_policy_epoch(&self, _: i64, _: MutationContext) -> SidResult<bool> {
        unimplemented!("instance transfer is tested against the real backends")
    }
    async fn export_provisioning_connectors(
        &self,
    ) -> SidResult<Vec<sid_core::models::ProvisioningConnector>> {
        unimplemented!("instance transfer is tested against the real backends")
    }
    async fn import_provisioning_credential(
        &self,
        _: &sid_core::models::ProvisioningCredential,
        _: MutationContext,
    ) -> SidResult<bool> {
        unimplemented!("instance transfer is tested against the real backends")
    }
    async fn receive_invitation(
        &self,
        _: &sid_core::models::ReceivedInvitation,
        _: MutationContext,
    ) -> SidResult<bool> {
        unimplemented!("received invitations are tested against the real backends")
    }
    async fn list_received_invitations(
        &self,
        _: ProfileId,
        _: u64,
        _: u64,
    ) -> SidResult<
        Vec<(
            sid_core::models::ReceivedInvitation,
            sid_core::models::Invite,
        )>,
    > {
        // Nothing is ever received here.
        Ok(Vec::new())
    }
    async fn dismiss_received_invitation(
        &self,
        _: ProfileId,
        _: sid_core::models::InviteId,
        _: MutationContext,
    ) -> SidResult<bool> {
        unimplemented!("received invitations are tested against the real backends")
    }
    async fn export_received_invitations(
        &self,
    ) -> SidResult<Vec<sid_core::models::ReceivedInvitation>> {
        unimplemented!("instance transfer is tested against the real backends")
    }
    async fn purge_ended_received_invitations(&self) -> SidResult<u64> {
        unimplemented!("received invitations are tested against the real backends")
    }
    async fn create_invite_with_payload(
        &self,
        _: &sid_core::models::Invite,
        _: &sid_core::models::ApplicationPayload,
        _: MutationContext,
    ) -> SidResult<()> {
        unimplemented!("accepted invitations are tested against the real backends")
    }
    async fn invitation_standing(
        &self,
        _: ProfileId,
        _: sid_core::models::InviteId,
    ) -> SidResult<sid_core::models::InvitationStanding> {
        unimplemented!("accepted invitations are tested against the real backends")
    }
    async fn accepted_invitation(
        &self,
        _: ProfileId,
        _: sid_core::models::InviteId,
    ) -> SidResult<
        Option<(
            sid_core::models::AcceptedInvitation,
            Option<sid_core::models::ApplicationPayload>,
        )>,
    > {
        unimplemented!("accepted invitations are tested against the real backends")
    }
    async fn export_invitation_results(&self) -> SidResult<sid_core::models::InvitationResults> {
        unimplemented!("instance transfer is tested against the real backends")
    }
    async fn import_accepted_invitation(
        &self,
        _: &sid_core::models::AcceptedInvitation,
        _: MutationContext,
    ) -> SidResult<bool> {
        unimplemented!("instance transfer is tested against the real backends")
    }
    async fn purge_invitation_results(&self, _: jiff::Timestamp) -> SidResult<u64> {
        unimplemented!("accepted invitations are tested against the real backends")
    }
    async fn import_invite_redemption(
        &self,
        _: sid_core::models::InviteId,
        _: &sid_core::models::InviteRedemption,
        _: MutationContext,
    ) -> SidResult<bool> {
        unimplemented!("instance transfer is tested against the real backends")
    }
    async fn import_registration_source(
        &self,
        _: sid_core::models::ProfileId,
        _: &sid_core::models::RegistrationSource,
        _: MutationContext,
    ) -> SidResult<bool> {
        unimplemented!("instance transfer is tested against the real backends")
    }
    async fn export_access_requests(&self) -> SidResult<Vec<sid_core::models::AccessRequest>> {
        unimplemented!("instance transfer is tested against the real backends")
    }
    async fn export_reset_sessions(
        &self,
    ) -> SidResult<Vec<sid_core::models::PasswordResetSession>> {
        unimplemented!("instance transfer is tested against the real backends")
    }
    async fn count_active_magic_links_for_email(&self, email: &str) -> SidResult<u32> {
        let inner = self.inner.lock().unwrap();
        let active = inner
            .magic_links
            .values()
            .filter(|link| link.email == email && !link.consumed && !link.is_expired())
            .count();
        Ok(active as u32)
    }
    async fn create_scim_outbound_target(
        &self,
        _: &ScimOutboundTarget,
        _: MutationContext,
    ) -> SidResult<()> {
        Ok(())
    }
    async fn get_scim_outbound_target(
        &self,
        _: ScimOutboundTargetId,
    ) -> SidResult<Option<ScimOutboundTarget>> {
        Ok(None)
    }
    async fn list_scim_outbound_targets(&self, _: ProjectId) -> SidResult<Vec<ScimOutboundTarget>> {
        Ok(vec![])
    }
    async fn delete_scim_outbound_target(
        &self,
        _: ScimOutboundTargetId,
        _: MutationContext,
    ) -> SidResult<()> {
        Ok(())
    }
    async fn create_scim_outbound_record(
        &self,
        _: &ScimOutboundRecord,
        _: MutationContext,
    ) -> SidResult<()> {
        Ok(())
    }
    async fn record_scim_outbound_sync(
        &self,
        _: &ScimOutboundRecord,
        _: MutationContext,
    ) -> SidResult<()> {
        Ok(())
    }
    async fn record_scim_outbound_dead_letter(
        &self,
        _: &OutboundDlqEntry,
        _: MutationContext,
    ) -> SidResult<()> {
        Ok(())
    }
    async fn get_scim_outbound_record(
        &self,
        _: ScimOutboundTargetId,
        _: Uuid,
        _: OutboundEntityType,
    ) -> SidResult<Option<ScimOutboundRecord>> {
        Ok(None)
    }
    async fn list_scim_outbound_records(
        &self,
        _: ScimOutboundTargetId,
    ) -> SidResult<Vec<ScimOutboundRecord>> {
        Ok(Vec::new())
    }
    async fn create_outbound_dlq_entry(
        &self,
        _: &OutboundDlqEntry,
        _: MutationContext,
    ) -> SidResult<()> {
        Ok(())
    }
    async fn list_outbound_dlq_entries(
        &self,
        _: ScimOutboundTargetId,
    ) -> SidResult<Vec<OutboundDlqEntry>> {
        Ok(vec![])
    }
    async fn delete_outbound_dlq_entry(&self, _: Uuid, _: MutationContext) -> SidResult<()> {
        Ok(())
    }
    async fn get_flow_config(
        &self,
        _: ProjectId,
        _: sid_core::models::FlowType,
    ) -> SidResult<Option<sid_core::models::FlowConfig>> {
        Ok(None)
    }
    async fn save_flow_config(
        &self,
        _: &sid_core::models::FlowConfig,
        _: MutationContext,
    ) -> SidResult<()> {
        Ok(())
    }
    async fn list_flow_configs(
        &self,
        _: ProjectId,
    ) -> SidResult<Vec<sid_core::models::FlowConfig>> {
        Ok(vec![])
    }
    async fn create_flow_action(
        &self,
        _: &sid_core::models::FlowAction,
        _: MutationContext,
    ) -> SidResult<()> {
        Ok(())
    }
    async fn update_flow_action(
        &self,
        _: &sid_core::models::FlowAction,
        _: MutationContext,
    ) -> SidResult<bool> {
        Ok(false)
    }
    async fn get_flow_action(
        &self,
        _: sid_core::models::FlowActionId,
    ) -> SidResult<Option<sid_core::models::FlowAction>> {
        Ok(None)
    }
    async fn list_flow_actions(
        &self,
        _: ProjectId,
        _: sid_core::models::FlowType,
        _: Option<sid_core::models::ActionPoint>,
    ) -> SidResult<Vec<sid_core::models::FlowAction>> {
        Ok(vec![])
    }
    async fn replay_dead_delivery(
        &self,
        id: WorkId,
        kind: &WorkKind,
        ctx: MutationContext,
    ) -> SidResult<sid_core::models::WorkReplay> {
        let replay = sid_plugin::WorkStore::replay_failed_work(self, id, kind).await?;
        if replay == sid_core::models::WorkReplay::Owed {
            self.inner.lock().unwrap().complete(&ctx)?;
        }
        Ok(replay)
    }
    async fn delete_flow_action(
        &self,
        _: sid_core::models::FlowActionId,
        _: MutationContext,
    ) -> SidResult<()> {
        Ok(())
    }
    async fn create_branding_config(
        &self,
        _: &sid_core::models::BrandingConfig,
        _: MutationContext,
    ) -> SidResult<()> {
        Ok(())
    }
    async fn update_branding_draft(
        &self,
        _: &sid_core::models::BrandingConfig,
        _: MutationContext,
    ) -> SidResult<bool> {
        Ok(false)
    }
    async fn publish_branding_config(
        &self,
        _: sid_core::models::BrandingConfigId,
        _: ProjectId,
        _: jiff::Timestamp,
        _: MutationContext,
    ) -> SidResult<bool> {
        Ok(false)
    }
    async fn get_published_branding(
        &self,
        _: ProjectId,
    ) -> SidResult<Option<sid_core::models::BrandingConfig>> {
        Ok(None)
    }
    async fn get_branding_config(
        &self,
        _: sid_core::models::BrandingConfigId,
    ) -> SidResult<Option<sid_core::models::BrandingConfig>> {
        Ok(None)
    }
    async fn list_branding_configs(
        &self,
        _: ProjectId,
    ) -> SidResult<Vec<sid_core::models::BrandingConfig>> {
        Ok(vec![])
    }
    async fn delete_branding_config(
        &self,
        _: sid_core::models::BrandingConfigId,
        _: MutationContext,
    ) -> SidResult<bool> {
        Ok(false)
    }
    async fn create_invites(
        &self,
        invites: &[sid_core::models::Invite],
        ctx: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        inner.owe(&ctx)?;
        inner.invites.extend_from_slice(invites);
        Ok(())
    }
    async fn get_invite(
        &self,
        id: sid_core::models::InviteId,
    ) -> SidResult<Option<sid_core::models::Invite>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .invites
            .iter()
            .find(|i| i.id == id)
            .cloned())
    }
    async fn get_invite_by_code(&self, code: &str) -> SidResult<Option<sid_core::models::Invite>> {
        let code = code.trim().to_uppercase();
        Ok(self
            .inner
            .lock()
            .unwrap()
            .invites
            .iter()
            .find(|i| i.code.to_uppercase() == code)
            .cloned())
    }
    async fn list_invites(
        &self,
        _: &sid_core::models::InviteFilter,
        _: u64,
        _: u64,
    ) -> SidResult<Vec<sid_core::models::Invite>> {
        Ok(vec![])
    }
    async fn count_invites(&self, _: &sid_core::models::InviteFilter) -> SidResult<u64> {
        Ok(0)
    }
    async fn list_invite_redemptions(
        &self,
        _: sid_core::models::InviteId,
        _: u64,
        _: u64,
    ) -> SidResult<Vec<sid_core::models::InviteRedemption>> {
        Ok(vec![])
    }

    async fn revoke_invite(
        &self,
        _: sid_core::models::InviteId,
        _: MutationContext,
    ) -> SidResult<()> {
        Ok(())
    }
    async fn keep_invite_receiver(
        &self,
        id: sid_core::models::InviteId,
        receiver: sid_core::models::InviteReceiver,
        _: MutationContext,
    ) -> SidResult<Option<sid_core::models::InviteReceiver>> {
        let mut inner = self.inner.lock().unwrap();
        Ok(inner
            .invites
            .iter_mut()
            .find(|i| i.id == id)
            .map(|invite| *invite.receiver.get_or_insert(receiver)))
    }
    async fn get_registration_source(
        &self,
        _: ProfileId,
    ) -> SidResult<Option<sid_core::models::RegistrationSource>> {
        Ok(None)
    }
    async fn count_registrations_by_source(
        &self,
        _: jiff::Timestamp,
    ) -> SidResult<Vec<(sid_core::models::RegistrationSourceType, u64)>> {
        Ok(vec![])
    }
    async fn top_referrers(&self, _: jiff::Timestamp, _: u64) -> SidResult<Vec<(ProfileId, u64)>> {
        Ok(vec![])
    }
    async fn try_job_lock(&self, _: i64) -> SidResult<Option<sid_plugin::storage::JobLock>> {
        unimplemented!("job locks are exercised by the storage conformance suite")
    }
    async fn ensure_audit_partition(&self, _: jiff::civil::Date) -> SidResult<bool> {
        unimplemented!("audit retention is exercised by the storage conformance suite")
    }
    async fn drop_expired_audit_records(
        &self,
        _: jiff::Timestamp,
        _: MutationContext,
    ) -> SidResult<u64> {
        unimplemented!("audit retention is exercised by the storage conformance suite")
    }
    async fn get_notification_preferences(
        &self,
        _: sid_core::models::ProfileId,
    ) -> SidResult<Option<sid_core::models::notification::NotificationPreferences>> {
        Ok(None)
    }
    async fn save_notification_preferences(
        &self,
        _: &sid_core::models::notification::NotificationPreferences,
        _: Option<&sid_core::models::notification::NotificationPreferences>,
        _: MutationContext,
    ) -> SidResult<bool> {
        unimplemented!("preferences are exercised by the storage conformance suite")
    }
    async fn set_push_subscription(
        &self,
        _: &sid_core::models::PushSubscription,
        _: MutationContext,
    ) -> SidResult<bool> {
        unimplemented!("push subscriptions are exercised by the storage conformance suite")
    }
    async fn list_push_subscriptions(
        &self,
        _: sid_core::models::ProfileId,
    ) -> SidResult<Vec<sid_core::models::PushSubscription>> {
        unimplemented!("push subscriptions are exercised by the storage conformance suite")
    }
    async fn remove_push_subscription(
        &self,
        _: sid_core::models::ProfileId,
        _: sid_core::models::PushEndpointDigest,
        _: MutationContext,
    ) -> SidResult<bool> {
        unimplemented!("push subscriptions are exercised by the storage conformance suite")
    }
    async fn count_orphaned_sessions(&self) -> SidResult<u64> {
        Ok(0)
    }
    async fn count_orphaned_credentials(&self) -> SidResult<u64> {
        Ok(0)
    }
    async fn count_orphaned_role_assignments(&self) -> SidResult<u64> {
        Ok(0)
    }
    async fn create_access_request(
        &self,
        request: &sid_core::models::AccessRequest,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if inner.access_requests.contains_key(&request.id) {
            return Err(sid_core::Error::Conflict(
                "access request already exists".into(),
            ));
        }
        inner.access_requests.insert(request.id, request.clone());
        inner.owe(&ctx)
    }
    async fn get_access_request(
        &self,
        id: sid_core::models::AccessRequestId,
    ) -> SidResult<Option<sid_core::models::AccessRequest>> {
        Ok(self.inner.lock().unwrap().access_requests.get(&id).cloned())
    }
    async fn list_pending_access_requests(
        &self,
    ) -> SidResult<Vec<sid_core::models::AccessRequest>> {
        let now = jiff::Timestamp::now();
        Ok(self
            .inner
            .lock()
            .unwrap()
            .access_requests
            .values()
            .filter(|r| {
                r.status == sid_core::models::AccessRequestStatus::Pending
                    && r.expires_at.is_none_or(|e| e > now)
            })
            .cloned()
            .collect())
    }
    async fn decide_access_request(
        &self,
        request: &sid_core::models::AccessRequest,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        request.check_plain_decision()?;
        let mut inner = self.inner.lock().unwrap();
        let Some(stored) = inner.access_requests.get_mut(&request.id) else {
            return Ok(false);
        };
        if stored.status != sid_core::models::AccessRequestStatus::Pending {
            return Ok(false);
        }
        stored.status = request.status;
        stored.reviewed_by = request.reviewed_by;
        stored.review_comment = request.review_comment.clone();
        stored.reviewed_at = request.reviewed_at;
        inner.owe(&ctx)?;
        Ok(true)
    }

    async fn approve_access_request(
        &self,
        request: &sid_core::models::AccessRequest,
        grant: &RoleAssignment,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        request.check_approval(grant)?;
        let mut inner = self.inner.lock().unwrap();
        match inner.access_requests.get(&request.id) {
            Some(stored) if stored.status == sid_core::models::AccessRequestStatus::Pending => {}
            _ => return Ok(false),
        }
        // The assignment is checked before anything is written, as one
        // transaction would roll back both.
        if !inner.roles.contains_key(&grant.role_id) {
            return Err(sid_core::Error::Storage(format!(
                "role {} does not exist",
                grant.role_id
            )));
        }
        if inner.role_assignments.iter().any(|a| a.id == grant.id) {
            return Err(sid_core::Error::Conflict(format!(
                "assignment {}",
                grant.id
            )));
        }
        inner.owe(&ctx)?;
        let stored = inner
            .access_requests
            .get_mut(&request.id)
            .expect("checked above");
        stored.status = request.status;
        stored.reviewed_by = request.reviewed_by;
        stored.review_comment = request.review_comment.clone();
        stored.reviewed_at = request.reviewed_at;
        inner.role_assignments.push(grant.clone());
        Ok(true)
    }

    // ── Password Reset Session ──

    async fn create_reset_session(
        &self,
        session: &PasswordResetSession,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if inner.reset_save_fails {
            return Err(sid_core::Error::Storage("save reset session".into()));
        }
        if inner.reset_sessions.contains_key(&session.id.0) {
            return Err(sid_core::Error::Conflict(
                "reset session already exists".into(),
            ));
        }
        inner.owe(&ctx)?;
        inner.reset_sessions.insert(session.id.0, session.clone());
        Ok(())
    }

    async fn get_reset_session(
        &self,
        id: ResetSessionId,
    ) -> SidResult<Option<PasswordResetSession>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .reset_sessions
            .get(&id.0)
            .cloned())
    }

    async fn verify_reset_session(
        &self,
        id: ResetSessionId,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        let Some(reset) = inner.reset_sessions.get_mut(&id.0) else {
            return Ok(false);
        };
        if reset.status != ResetSessionStatus::Pending || reset.is_expired() {
            return Ok(false);
        }
        reset.status = ResetSessionStatus::Verified;
        reset.verified_at = Some(jiff::Timestamp::now());
        inner.owe(&ctx)?;
        Ok(true)
    }

    async fn complete_password_reset(
        &self,
        id: ResetSessionId,
        credential: &Credential,
        history: Option<&HistoryCommit>,
        end: &SessionEnd,
        mut ctx: MutationContext,
    ) -> SidResult<Option<Vec<Session>>> {
        if history.is_some_and(|h| h.owner != credential.profile_id) {
            return Err(sid_core::Error::Validation(
                "password history belongs to the credential's profile".into(),
            ));
        }
        let mut inner = self.inner.lock().unwrap();
        if inner.reset_completion_fails {
            return Err(sid_core::Error::Storage("commit password reset".into()));
        }
        let Some(reset) = inner.reset_sessions.get(&id.0) else {
            return Ok(None);
        };
        if reset.status != ResetSessionStatus::Verified || reset.is_expired() {
            return Ok(None);
        }
        if reset.profile_id != credential.profile_id {
            return Err(sid_core::Error::Validation(
                "the new password belongs to another profile than the reset".into(),
            ));
        }
        if let Some(history) = history
            && !inner.apply_history(history)?
        {
            return Ok(None);
        }
        let reset = inner.reset_sessions.get_mut(&id.0).expect("checked above");
        reset.status = ResetSessionStatus::Completed;
        reset.completed_at = Some(jiff::Timestamp::now());
        let profile_id = reset.profile_id;
        inner.credentials.retain(|_, c| {
            c.profile_id != profile_id
                || !matches!(
                    c.credential_type,
                    CredentialType::Opaque | CredentialType::LegacyHash
                )
        });
        inner
            .credentials
            .insert(credential.id.0, credential.clone());
        let ended: Vec<Session> = inner
            .sessions
            .values()
            .filter(|s| s.profile_id == profile_id)
            .cloned()
            .collect();
        inner.sessions.retain(|_, s| s.profile_id != profile_id);
        let retries = inner.logout_retries();
        for session in &ended {
            ctx.work.extend(end.owed_by(session, &retries));
        }
        inner.owe(&ctx)?;
        Ok(Some(ended))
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
        let mut inner = self.inner.lock().unwrap();
        let Some(profile_id) = inner
            .credentials
            .get(&id.0)
            .filter(|c| c.status.is_active() && c.data.expose() == expected)
            .map(|c| c.profile_id)
        else {
            return Ok(None);
        };
        if history.is_some_and(|h| h.owner != profile_id)
            || replacement.is_some_and(|s| s.profile_id != profile_id)
        {
            return Err(sid_core::Error::Validation(
                "the history and the replacement session belong to the credential's profile".into(),
            ));
        }
        if let Some(history) = history
            && !inner.apply_history(history)?
        {
            return Ok(None);
        }
        let ended: Vec<Session> = inner
            .sessions
            .values()
            .filter(|s| s.profile_id == profile_id)
            .cloned()
            .collect();
        let retries = inner.logout_retries();
        for session in &ended {
            ctx.work.extend(end.owed_by(session, &retries));
        }
        inner.owe(&ctx)?;
        inner.sessions.retain(|_, s| s.profile_id != profile_id);
        if let Some(replacement) = replacement {
            inner.sessions.insert(replacement.id, replacement.clone());
        }
        if let Some(credential) = inner.credentials.get_mut(&id.0) {
            credential.data = new.data.clone();
            credential.policy_evidence = new.policy_evidence;
            credential.opaque_credential_identifier = new.opaque_credential_identifier;
            credential.last_used_at = Some(jiff::Timestamp::now());
        }
        Ok(Some(ended))
    }

    async fn delete_expired_reset_sessions(&self, ctx: MutationContext) -> SidResult<u64> {
        let mut inner = self.inner.lock().unwrap();
        let before = inner.reset_sessions.len();
        inner
            .reset_sessions
            .retain(|_, s| !(s.is_expired() && s.status == ResetSessionStatus::Pending));
        let removed = (before - inner.reset_sessions.len()) as u64;
        inner.owe(&ctx)?;
        Ok(removed)
    }

    async fn get_email_provider_config(
        &self,
    ) -> SidResult<Option<sid_core::models::EmailProviderConfig>> {
        Ok(self.inner.lock().unwrap().email_provider.clone())
    }

    async fn upsert_email_provider_config(
        &self,
        config: &sid_core::models::EmailProviderConfig,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let mut inner = self.inner.lock().unwrap();
        inner.email_provider = Some(config.clone());
        inner.owe(&ctx)
    }

    async fn count_active_reset_sessions(&self, profile_id: ProfileId) -> SidResult<u32> {
        let inner = self.inner.lock().unwrap();
        if inner.reset_count_fails {
            return Err(sid_core::Error::Storage("count reset sessions".into()));
        }
        let count = inner
            .reset_sessions
            .values()
            .filter(|s| {
                s.profile_id == profile_id
                    && !s.is_expired()
                    && matches!(
                        s.status,
                        ResetSessionStatus::Pending | ResetSessionStatus::Verified
                    )
            })
            .count();
        Ok(count as u32)
    }
}

impl MockStorageInner {
    /// Record `p`'s claim as the real backends do: one row per claim, all
    /// rows of a value sharing its entity state. A new value is first used by
    /// its claimant; an existing one keeps its assignment and proof. A login
    /// handle held by another subject is `Conflict`.
    fn bind_principal(&mut self, p: &Principal) -> SidResult<()> {
        self.check_login_handle(p)?;
        let entity = self
            .principals
            .values()
            .find(|r| r.principal_type == p.principal_type && r.value == p.value)
            .cloned();
        let mut row = p.clone();
        match entity {
            Some(e) => {
                row.id = e.id;
                row.verified = e.verified;
                row.verified_at = e.verified_at;
                row.verification_expires = e.verification_expires;
                row.assigned_profile_id = e.assigned_profile_id;
                row.assignment_revision = e.assignment_revision;
                row.created_at = e.created_at;
                row.updated_at = e.updated_at;
            }
            None => {
                row.assigned_profile_id = Some(p.profile_id);
                row.assignment_revision = 1;
            }
        }
        let key = self
            .principals
            .iter()
            .find(|(_, r)| r.id == row.id && r.profile_id == row.profile_id)
            .map_or_else(Uuid::now_v7, |(key, _)| *key);
        self.principals.insert(key, row);
        Ok(())
    }

    /// A login handle another profile holds refuses `p`'s claim.
    fn check_login_handle(&self, p: &Principal) -> SidResult<()> {
        let taken = !p.principal_type.is_contestable()
            && self.principals.values().any(|r| {
                r.principal_type == p.principal_type
                    && r.value == p.value
                    && r.profile_id != p.profile_id
            });
        if taken {
            return Err(sid_core::Error::Conflict(
                "login handle already exists".into(),
            ));
        }
        Ok(())
    }

    /// The claim rows of principal `id`.
    fn claims(&self, id: PrincipalId) -> impl Iterator<Item = &Principal> {
        self.principals.values().filter(move |r| r.id == id)
    }

    /// The logout retries of every stored client, as a session's end reads
    /// those of the clients it concerns.
    fn logout_retries(&self) -> sid_core::models::LogoutRetriesByClient {
        self.oauth2_clients
            .iter()
            .map(|(id, client)| (id.clone(), client.backchannel_logout_retries))
            .collect()
    }

    /// Remove session `id` and the sessions it authenticated, with their
    /// refresh tokens (the real backends' foreign key cascade); returns them.
    fn end_with_dependents(&mut self, id: SessionId) -> Vec<Session> {
        let ended: Vec<Session> = self
            .sessions
            .values()
            .filter(|s| s.id == id || s.authenticated_by == Some(id))
            .cloned()
            .collect();
        for session in &ended {
            self.sessions.remove(&session.id);
        }
        self.refresh_tokens_by_hash
            .retain(|_, token| !ended.iter().any(|s| s.id == token.session_id));
        ended
    }

    /// Apply `commit` to its owner's history as the real backends do:
    /// `Ok(false)` when the history is no longer at the commit's revision;
    /// a description that differs from the recorded one, or names another
    /// owner's epoch, is a conflict and changes nothing. The first epoch
    /// becomes the owner's one active epoch, every other one it names or
    /// that was active compare-only.
    fn apply_history(&mut self, commit: &HistoryCommit) -> SidResult<bool> {
        commit.validate()?;
        commit.check_write_cutoff(self.history_write_cutoff)?;
        for d in &commit.epochs {
            let recorded = self
                .histories
                .iter()
                .find_map(|(owner, h)| h.epochs.iter().find(|e| e.id == d.id).map(|e| (*owner, e)));
            if let Some((owner, e)) = recorded
                && (owner != commit.owner || e.descriptor() != *d)
            {
                return Err(sid_core::Error::Conflict(
                    "the history epoch is recorded with another description".into(),
                ));
            }
        }
        let history = self.histories.entry(commit.owner).or_default();
        if history.revision != commit.expected_revision {
            return Ok(false);
        }
        history.revision += 1;
        for d in &commit.epochs {
            if !history.epochs.iter().any(|e| e.id == d.id) {
                history.epochs.push(HistoryEpoch {
                    id: d.id,
                    owner: commit.owner,
                    suite: d.suite,
                    public_key: d.public_key,
                    ksf: d.ksf,
                    ksf_salt: d.ksf_salt,
                    status: HistoryEpochUse::CompareOnly,
                    created_at: d.created_at,
                });
            }
        }
        let active = commit.epochs[0].id;
        for epoch in &mut history.epochs {
            if epoch.id == active {
                epoch.status = HistoryEpochUse::Active;
            } else if epoch.status == HistoryEpochUse::Active {
                epoch.status = HistoryEpochUse::CompareOnly;
            }
        }
        let seq = history.entries.iter().map(|e| e.seq).max().unwrap_or(0) + 1;
        for (epoch, entry) in &commit.entries {
            history.entries.push(HistoryEntry {
                epoch: *epoch,
                seq,
                entry: *entry,
                evidence: commit.evidence.clone(),
                created_at: jiff::Timestamp::now(),
            });
        }
        // Retain the newest `depth` accepted passwords; an emptied epoch is
        // retired by the evaluator's preparation, not here.
        history
            .entries
            .retain(|e| e.seq > seq - i64::from(commit.retention));
        // Age retention: the newest (this commit's) always stays.
        if let Some(before) = commit.expires_before(jiff::Timestamp::now()) {
            history
                .entries
                .retain(|e| e.seq == seq || e.created_at >= before);
        }
        Ok(true)
    }

    /// Refuse a purged history owner, as the evaluator's store does.
    fn refuse_purged(&self, owner_domain: &[u8; 32]) -> SidResult<()> {
        if self.key_purged.contains_key(owner_domain) {
            return Err(sid_core::Error::Fenced(
                "the history owner was deleted".into(),
            ));
        }
        Ok(())
    }

    /// Apply the change [`MockStorage::upset_before_next_passkey_write`] set,
    /// once.
    fn upset_before_passkey_write(&mut self) {
        let Some((id, upset)) = self.upset_before_passkey_write.take() else {
            return;
        };
        let held = self
            .credentials
            .get_mut(&id.0)
            .expect("the upset credential is stored");
        match upset {
            Upset::Revoke => held.status = sid_core::models::credential::CredentialStatus::Revoked,
            Upset::Replace => {
                let mut data = held.data.expose().to_vec();
                data.push(0xA5);
                held.data = sid_core::models::CredentialData::new(data);
            }
        }
    }

    /// Commit what `ctx` carries besides the mutation. Called before the
    /// mutation's own change: a keyed command already completed commits
    /// nothing.
    fn owe(&mut self, ctx: &MutationContext) -> SidResult<()> {
        use sid_core::models::ActorFence;
        if let Some(
            ActorFence::Assignment(assignment)
            | ActorFence::Session {
                assignment: Some(assignment),
                ..
            },
        ) = &ctx.fence
            && !self.assignment_stands(assignment)
        {
            return Err(sid_core::Error::Fenced(
                "the assignment the holder acted by changed".into(),
            ));
        }
        self.complete(ctx)?;
        if let Some(spend) = &ctx.spend {
            self.check_spend(spend)?;
            let credential = self
                .credentials
                .get_mut(&spend.credential.0)
                .expect("checked above");
            credential.data = sid_core::models::CredentialData::new(spend.left.clone());
            credential.mark_used();
        }
        if let Some(generation) = &ctx.generation {
            self.insert_native_generation(generation);
        }
        for owed in &ctx.work {
            self.enqueue(owed)?;
        }
        Ok(())
    }

    /// Whether `fence` is still its principal's assignment.
    fn assignment_stands(&self, fence: &sid_core::models::PrincipalAssignmentFence) -> bool {
        self.claims(fence.principal).any(|p| {
            p.assigned_profile_id == Some(fence.profile) && p.assignment_revision == fence.revision
        })
    }

    /// Refuse a spend whose credential is no longer active and as read.
    fn check_spend(&self, spend: &sid_core::models::CredentialSpend) -> SidResult<()> {
        let holds = self
            .credentials
            .get(&spend.credential.0)
            .is_some_and(|c| c.status.is_active() && c.data.expose() == spend.read.as_slice());
        if holds {
            Ok(())
        } else {
            Err(sid_core::Error::Fenced(
                "the credential state it spends changed".into(),
            ))
        }
    }

    /// Refuse `period` when it has no record: retired when its number was
    /// issued, else never issued.
    fn admit_operation_period(&self, period: sid_core::models::OperationPeriod) -> SidResult<()> {
        use sid_core::models::OperationPeriodRefusal;
        if self.operation_periods.contains_key(&period.get()) {
            return Ok(());
        }
        let refusal = if period.get() <= self.operation_periods_issued {
            OperationPeriodRefusal::Retired
        } else {
            OperationPeriodRefusal::NotIssued
        };
        Err(sid_core::Error::OperationPeriodRefused(refusal))
    }

    /// Retire `periods` with the completions named with them.
    fn retire_operation_periods(&mut self, periods: &[u64]) {
        for period in periods {
            self.operation_periods.remove(period);
        }
        self.operations.retain(|_, r| {
            r.completion
                .period
                .is_none_or(|p| !periods.contains(&p.get()))
        });
    }

    /// Record a keyed command's completion, as a mutation that changed
    /// nothing still does; refused when another commit completed it.
    fn complete(&mut self, ctx: &MutationContext) -> SidResult<()> {
        if let Some(operation) = &ctx.operation {
            if let Some(period) = operation.period {
                self.admit_operation_period(period)?;
            }
            let slot = (
                operation.namespace.clone(),
                operation.key.as_str().to_string(),
            );
            // A completion past its retention no longer holds the key: it
            // goes with its binding.
            let now = jiff::Timestamp::now();
            match self.operations.get(&slot) {
                Some(r) if r.completion.retain_until.is_none_or(|until| until > now) => {
                    return Err(sid_core::Error::OperationCompleted(slot.1));
                }
                Some(_) => {
                    self.operations.remove(&slot);
                    self.operation_resources.remove(&slot);
                }
                None => {}
            }
            // A key a creation bound completes only that creation's command.
            if self.operation_resources.get(&slot).is_some_and(|held| {
                held.method != operation.method
                    || held.fingerprint != operation.fingerprint
                    || held.period != operation.period
            }) {
                return Err(sid_core::Error::OperationKeyReused(slot.1));
            }
            self.operations.insert(
                slot,
                OperationRecord {
                    completion: operation.clone(),
                    completed_at: jiff::Timestamp::now(),
                },
            );
        }
        Ok(())
    }

    fn enqueue(&mut self, work: &NewWork) -> SidResult<bool> {
        if self.work.contains_key(&work.id) {
            return Ok(false);
        }
        let now = jiff::Timestamp::now();
        let record = WorkRecord {
            id: work.id,
            kind: work.kind.clone(),
            state: WorkState::Pending,
            attempts: 0,
            max_attempts: work.max_attempts,
            generation: 0,
            last_error: None,
            ambiguous: false,
            result: None,
            not_before: work.not_before.unwrap_or(now),
            expires_at: work.expires_at,
            created_at: now,
            updated_at: now,
        };
        self.work
            .insert(work.id, (record, work.payload.clone(), None));
        Ok(true)
    }
}

#[async_trait]
impl sid_plugin::WorkStore for MockStorage {
    async fn enqueue_work(&self, work: &NewWork) -> SidResult<bool> {
        self.inner.lock().unwrap().enqueue(work)
    }

    async fn claim_work(
        &self,
        kinds: &[WorkKind],
        _worker: &str,
        limit: u32,
        lease: std::time::Duration,
    ) -> SidResult<Vec<ClaimedWork>> {
        let now = jiff::Timestamp::now();
        let lease_until = now + jiff::SignedDuration::try_from(lease).expect("lease in range");
        let mut inner = self.inner.lock().unwrap();
        let mut claimed = Vec::new();
        for (record, payload, until) in inner.work.values_mut() {
            if !kinds.contains(&record.kind) {
                continue;
            }
            let open = matches!(record.state, WorkState::Pending | WorkState::Claimed);
            if open && record.expires_at.is_some_and(|e| e <= now) {
                record.state = WorkState::Expired;
                *until = None;
                continue;
            }
            // A lapsed last attempt is claimed too, beyond its maximum, for
            // its worker to end it with its dead-letter alert.
            let lease_over = record.state == WorkState::Claimed && until.is_some_and(|u| u <= now);
            let due =
                (record.state == WorkState::Pending && record.not_before <= now) || lease_over;
            if !due || claimed.len() >= limit as usize {
                continue;
            }
            record.state = WorkState::Claimed;
            record.attempts += 1;
            record.generation += 1;
            record.updated_at = now;
            *until = Some(lease_until);
            claimed.push(ClaimedWork {
                id: record.id,
                kind: record.kind.clone(),
                payload: payload.clone(),
                attempt: record.attempts,
                max_attempts: record.max_attempts,
                generation: record.generation,
                expires_at: record.expires_at,
                created_at: record.created_at,
                due_at: record.not_before,
            });
        }
        Ok(claimed)
    }

    async fn complete_work_owing(
        &self,
        id: WorkId,
        generation: i64,
        result: Option<&str>,
        owed: &[NewWork],
    ) -> SidResult<bool> {
        // One lock over both: the children and the completion land together.
        let mut inner = self.inner.lock().unwrap();
        let claimed = inner
            .work
            .get(&id)
            .is_some_and(|(r, _, _)| r.generation == generation && r.state == WorkState::Claimed);
        if !claimed {
            return Ok(false);
        }
        for work in owed {
            inner.enqueue(work)?;
        }
        let (r, _, until) = inner.work.get_mut(&id).expect("checked above");
        r.state = WorkState::Completed;
        r.result = result.map(str::to_string);
        r.updated_at = jiff::Timestamp::now();
        *until = None;
        Ok(true)
    }

    async fn complete_work(
        &self,
        id: WorkId,
        generation: i64,
        result: Option<&str>,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        match inner.work.get_mut(&id) {
            Some((r, _, until)) if r.generation == generation && r.state == WorkState::Claimed => {
                r.state = WorkState::Completed;
                r.result = result.map(str::to_string);
                r.updated_at = jiff::Timestamp::now();
                *until = None;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn fail_work(
        &self,
        id: WorkId,
        generation: i64,
        failure: &WorkFailure,
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        let dead = match inner.work.get_mut(&id) {
            Some((r, payload, until))
                if r.generation == generation && r.state == WorkState::Claimed =>
            {
                if let Some(progress) = &failure.progress {
                    payload.clone_from(progress);
                }
                let dead = !failure.cancelled
                    && (failure.retry_at.is_none() || r.attempts >= r.max_attempts);
                r.state = if failure.cancelled {
                    WorkState::Cancelled
                } else if dead {
                    WorkState::Failed
                } else {
                    WorkState::Pending
                };
                if let Some(at) = failure.retry_at {
                    r.not_before = at;
                }
                r.last_error = Some(failure.error.clone());
                r.ambiguous = failure.ambiguous;
                r.updated_at = jiff::Timestamp::now();
                *until = None;
                dead
            }
            _ => return Ok(false),
        };
        if dead && let Some(alert) = &failure.on_dead {
            inner.enqueue(alert)?;
        }
        Ok(true)
    }

    async fn record_work_plan(
        &self,
        id: WorkId,
        generation: i64,
        payload: &[u8],
    ) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        match inner.work.get_mut(&id) {
            Some((r, stored, _)) if r.generation == generation && r.state == WorkState::Claimed => {
                *stored = payload.to_vec();
                r.updated_at = jiff::Timestamp::now();
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn get_work(&self, id: WorkId) -> SidResult<Option<WorkRecord>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .work
            .get(&id)
            .map(|(r, _, _)| r.clone()))
    }

    async fn list_failed_work(
        &self,
        kind: &WorkKind,
        after: Option<sid_core::models::FailedWorkCursor>,
        limit: u32,
    ) -> SidResult<Vec<WorkSnapshot>> {
        let inner = self.inner.lock().unwrap();
        let mut failed: Vec<WorkSnapshot> = inner
            .work
            .values()
            .filter(|(r, _, _)| r.kind == *kind && r.state == WorkState::Failed)
            .map(|(record, payload, _)| WorkSnapshot {
                record: record.clone(),
                payload: payload.clone(),
            })
            .collect();
        let place = |w: &WorkSnapshot| (w.record.updated_at, w.record.id.0);
        failed.sort_unstable_by_key(|w| std::cmp::Reverse(place(w)));
        Ok(failed
            .into_iter()
            .filter(|w| after.is_none_or(|after| place(w) < (after.failed_at, after.id.0)))
            .take(limit as usize)
            .collect())
    }

    async fn replay_failed_work(
        &self,
        id: WorkId,
        kind: &WorkKind,
    ) -> SidResult<sid_core::models::WorkReplay> {
        use sid_core::models::WorkReplay;
        let now = jiff::Timestamp::now();
        let mut inner = self.inner.lock().unwrap();
        Ok(match inner.work.get_mut(&id) {
            Some((r, _, _)) if r.kind == *kind => {
                if r.state != WorkState::Failed {
                    WorkReplay::NotFailed
                } else if r.expires_at.is_some_and(|e| e <= now) {
                    WorkReplay::Expired
                } else {
                    r.state = WorkState::Pending;
                    r.max_attempts = r.attempts + 1;
                    r.not_before = now;
                    r.updated_at = now;
                    WorkReplay::Owed
                }
            }
            _ => WorkReplay::Absent,
        })
    }

    async fn export_work(&self) -> SidResult<Vec<WorkSnapshot>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .work
            .values()
            .map(|(record, payload, _)| WorkSnapshot {
                record: record.clone(),
                payload: payload.clone(),
            })
            .collect())
    }

    async fn import_work(&self, work: &WorkSnapshot) -> SidResult<bool> {
        let mut inner = self.inner.lock().unwrap();
        if inner.work.contains_key(&work.record.id) {
            return Ok(false);
        }
        inner
            .work
            .insert(work.record.id, (work.at_rest(), work.payload.clone(), None));
        Ok(true)
    }

    async fn purge_ended_work(
        &self,
        kind: &WorkKind,
        ended: sid_core::models::EndedWork,
        before: jiff::Timestamp,
    ) -> SidResult<u64> {
        let mut inner = self.inner.lock().unwrap();
        let held = inner.work.len();
        inner.work.retain(|_, (r, _, _)| {
            r.kind != *kind
                || matches!(r.state, WorkState::Pending | WorkState::Claimed)
                || (r.state == WorkState::Failed
                    && ended == sid_core::models::EndedWork::AllButFailed)
                || r.updated_at >= before
        });
        Ok((held - inner.work.len()) as u64)
    }
}
