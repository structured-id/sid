// SPDX-License-Identifier: AGPL-3.0-only
//! Authorization domain models.
//!
//! CE RBAC: roles, groups, role assignments, Cedar policies.
//! All checks = flat SQL queries. No recursion. No graph. No ReBAC.

use core::num::NonZeroU8;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::event::{Event, event_types};
use super::{MachineUserId, ProfileId, ProjectId, ProvisioningConnectorId, ResourceId};

pub mod admin;
pub use admin::{
    AdminEnvelope, AdminOperation, AssignmentFence, AssignmentProvenance, AuthorityBasis,
    EnvelopeError, PolicyAuthority, PolicyOperation, RecipientKind, RoleEditFence, Uncovered,
};

// ── Role ──────────────────────────────────────────────────────────────

/// Validated identifier of a role: a UUIDv7, or a built-in role
/// ([`RoleId::builtin`]); construction and decoding go through `sid_ids`.
pub use sid_ids::RoleId;

/// Role represents a named collection of permissions.
///
/// Scoped to a project — each project defines its own role set.
/// `key` is the stable machine identifier (used in Cedar policies, tokens).
/// `name` is the human-readable display name.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Role {
    pub id: RoleId,
    pub project_id: ProjectId,
    /// Machine identifier used in Cedar policies and JWT claims.
    /// e.g., "admin", "editor", "viewer"
    pub key: String,
    /// Human-readable display name.
    pub name: String,
    pub description: Option<String>,
    /// Optional UI grouping label (e.g., "Content", "Settings").
    pub group: Option<String>,
    /// Permissions (actions) granted by this role.
    /// e.g., ["profiles:read", "clients:write"]
    pub permissions: Vec<String>,
    /// Stored revision: 0 for a new role, moved on by every update. An update
    /// applies only over the revision it was read at.
    pub revision: u64,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl Role {
    pub fn new(project_id: ProjectId, key: impl Into<String>, name: impl Into<String>) -> Self {
        let now = Timestamp::now();
        Self {
            id: RoleId::generate(),
            project_id,
            key: key.into(),
            name: name.into(),
            description: None,
            group: None,
            permissions: Vec::new(),
            revision: 0,
            created_at: now,
            updated_at: now,
        }
    }

    /// Check if this role grants a specific permission.
    pub fn has_permission(&self, permission: &str) -> bool {
        self.permissions.iter().any(|p| p == permission)
    }

    /// Permissions as space-separated string (for DB storage).
    pub fn permissions_string(&self) -> String {
        self.permissions.join(" ")
    }

    /// Parse permissions from space-separated string.
    pub fn parse_permissions(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    /// The built-in role of the system project granting [`TOKEN_INTROSPECT`],
    /// assigned on one protected resource at a time.
    pub fn token_inspector() -> Self {
        let mut role = Self::new(ProjectId::SYSTEM, TOKEN_INSPECTOR_ROLE, "Token inspector");
        // One id in every installation: a snapshot restored where the role was
        // already provisioned names the same role.
        role.id = TOKEN_INSPECTOR_ROLE_ID;
        role.description = Some("Inspects access tokens issued for a protected resource".into());
        role.permissions = vec![TOKEN_INTROSPECT.to_string()];
        role
    }

    /// The built-in role of the system project granting [`AUTHZ_CHECK`],
    /// assigned to a service on one protected resource at a time.
    pub fn permission_checker() -> Self {
        let mut role = Self::new(
            ProjectId::SYSTEM,
            PERMISSION_CHECKER_ROLE,
            "Permission checker",
        );
        role.id = PERMISSION_CHECKER_ROLE_ID;
        role.description =
            Some("Asks whether a subject may act on a protected resource's objects".into());
        role.permissions = vec![AUTHZ_CHECK.to_string()];
        role
    }

    /// The built-in role of the system project granting every SCIM directory
    /// action, assigned to a provisioning connector on one organization's
    /// directory resource. A narrower custom role grants a subset.
    pub fn scim_provisioner() -> Self {
        let mut role = Self::new(ProjectId::SYSTEM, SCIM_PROVISIONER_ROLE, "SCIM provisioner");
        role.id = SCIM_PROVISIONER_ROLE_ID;
        role.description =
            Some("Provisions an organization's directory users and groups over SCIM".into());
        role.permissions = SCIM_ACTIONS.iter().map(|a| a.to_string()).collect();
        role
    }

    /// The built-in role of the installation's administrator: assigned across
    /// the installation, it allows every action on every project and
    /// protected resource there. Its authority is the assignment, not a
    /// permission list.
    pub fn installation_administrator() -> Self {
        let mut role = Self::new(
            ProjectId::SYSTEM,
            INSTALLATION_ADMINISTRATOR_ROLE,
            "Installation administrator",
        );
        role.id = INSTALLATION_ADMINISTRATOR_ROLE_ID;
        role.description = Some("Administers the whole installation".into());
        role
    }

    /// The built-in role of the system project granting every invite action,
    /// assigned to a service on the enrollment API resource.
    pub fn invite_issuer() -> Self {
        let mut role = Self::new(ProjectId::SYSTEM, INVITE_ISSUER_ROLE, "Invite issuer");
        role.id = INVITE_ISSUER_ROLE_ID;
        role.description = Some("Issues, reads and revokes registration invites".into());
        role.permissions = INVITE_ACTIONS.iter().map(|a| a.to_string()).collect();
        role
    }
}

/// Invite actions a service can be granted on the enrollment API resource.
pub const INVITE_CREATE: &str = "enrollment.invite.create";
/// Reading invites, with the registrations that used them.
pub const INVITE_READ: &str = "enrollment.invite.read";
pub const INVITE_REVOKE: &str = "enrollment.invite.revoke";

/// Every invite action.
pub const INVITE_ACTIONS: [&str; 3] = [INVITE_CREATE, INVITE_READ, INVITE_REVOKE];

/// Reading what a user accepted, with the application's own data, by the
/// token of that user's sign-in to it. A scope of the enrollment API only: no
/// role grants it and it is no invite action.
pub const ACCEPTANCE_READ: &str = "enrollment.acceptance.read";

/// Every scope of the enrollment API: a service's invite actions, and the
/// read an application makes with a user's sign-in.
pub const ENROLLMENT_API_SCOPES: [&str; 4] =
    [INVITE_CREATE, INVITE_READ, INVITE_REVOKE, ACCEPTANCE_READ];

/// Whether `action` is an invite action: held by a machine user only, since
/// only such a caller can exercise it. Held on the enrollment API it manages
/// invites; held on an application it acts for that application, whose users'
/// acceptances then return the inviter's own data to it.
pub fn is_invite_action(action: &str) -> bool {
    INVITE_ACTIONS.contains(&action)
}

/// Reading an issuer's token-signing keys, an action on its signing-key API
/// resource.
pub const SIGNING_KEY_READ: &str = "signing_key.read";
/// Creating and activating an issuer's token-signing keys.
pub const SIGNING_KEY_CHANGE: &str = "signing_key.change";

/// Every action of an issuer's signing-key API.
pub const SIGNING_KEY_ACTIONS: [&str; 2] = [SIGNING_KEY_READ, SIGNING_KEY_CHANGE];

/// Key of the built-in installation administrator role.
pub const INSTALLATION_ADMINISTRATOR_ROLE: &str = "installation-administrator";

/// Id of the built-in installation administrator role, fixed like the token
/// inspector's.
const INSTALLATION_ADMINISTRATOR_ROLE_ID: RoleId = RoleId::builtin(NonZeroU8::new(5).unwrap());

/// Scope of an assignment across the whole installation, as stored.
pub const INSTALLATION_SCOPE: &str = "installation";

/// Key of the built-in role holding every invite action.
pub const INVITE_ISSUER_ROLE: &str = "invite-issuer";

/// Id of the built-in invite issuer role, fixed like the token inspector's.
const INVITE_ISSUER_ROLE_ID: RoleId = RoleId::builtin(NonZeroU8::new(4).unwrap());

/// SCIM directory actions a provisioning connector can be granted on its
/// organization's directory resource. Every one starts with
/// [`SCIM_ACTION_PREFIX`], the only actions a connector is ever checked for.
pub const SCIM_USER_READ: &str = "scim.user.read";
pub const SCIM_USER_CREATE: &str = "scim.user.create";
pub const SCIM_USER_UPDATE: &str = "scim.user.update";
/// `active=false`: the account stays, its access ends.
pub const SCIM_USER_DEACTIVATE: &str = "scim.user.deactivate";
/// DELETE: the record leaves the SCIM collection (RFC 7644 §3.6).
pub const SCIM_USER_DELETE: &str = "scim.user.delete";
pub const SCIM_GROUP_READ: &str = "scim.group.read";
pub const SCIM_GROUP_CREATE: &str = "scim.group.create";
pub const SCIM_GROUP_UPDATE: &str = "scim.group.update";
pub const SCIM_GROUP_DELETE: &str = "scim.group.delete";
/// Adding or removing group members.
pub const SCIM_GROUP_MEMBERSHIP: &str = "scim.group.membership";

/// Prefix of every SCIM directory action.
pub const SCIM_ACTION_PREFIX: &str = "scim.";

/// Every SCIM directory action.
pub const SCIM_ACTIONS: [&str; 10] = [
    SCIM_USER_READ,
    SCIM_USER_CREATE,
    SCIM_USER_UPDATE,
    SCIM_USER_DEACTIVATE,
    SCIM_USER_DELETE,
    SCIM_GROUP_READ,
    SCIM_GROUP_CREATE,
    SCIM_GROUP_UPDATE,
    SCIM_GROUP_DELETE,
    SCIM_GROUP_MEMBERSHIP,
];

/// Key of the built-in role holding every SCIM directory action.
pub const SCIM_PROVISIONER_ROLE: &str = "scim-provisioner";

/// Id of the built-in SCIM provisioner role, fixed like the token inspector's.
const SCIM_PROVISIONER_ROLE_ID: RoleId = RoleId::builtin(NonZeroU8::new(2).unwrap());

/// The action of inspecting access tokens issued for one protected resource
/// (RFC 7662), independent of the right to obtain them.
pub const TOKEN_INTROSPECT: &str = "oauth.token.introspect";

/// Key of the built-in role holding [`TOKEN_INTROSPECT`].
pub const TOKEN_INSPECTOR_ROLE: &str = "token-inspector";

/// Id of the built-in token inspector role, fixed like the system project's.
const TOKEN_INSPECTOR_ROLE_ID: RoleId = RoleId::builtin(NonZeroU8::new(1).unwrap());

/// The action of asking whether another subject may act on one protected
/// resource's objects; the asking service is not that subject and gains none
/// of its rights (D054).
pub const AUTHZ_CHECK: &str = "authz.check";

/// The capability of administering roles, their assignments and policies
/// through the authorization API with a service's own token; the service's
/// current role administration still decides each change.
pub const AUTHZ_ADMINISTER: &str = "authz.administer";

/// Key of the built-in role holding [`AUTHZ_CHECK`].
pub const PERMISSION_CHECKER_ROLE: &str = "permission-checker";

/// Id of the built-in permission checker role, fixed like the token
/// inspector's.
const PERMISSION_CHECKER_ROLE_ID: RoleId = RoleId::builtin(NonZeroU8::new(3).unwrap());

/// Scope prefix of an assignment on one protected resource; the resource
/// fixes its issuer.
const OAUTH_RESOURCE_SCOPE: &str = "oauth_resource:";

/// Scope prefix of an assignment on one application: it counts there only,
/// never for the application's project or another application of it.
const APPLICATION_SCOPE: &str = "application:";

// ── Group ─────────────────────────────────────────────────────────────

/// Validated UUIDv7 identifier of a group; construction and decoding go
/// through `sid_ids`.
pub use sid_ids::GroupId;

/// Group represents a collection of profiles.
///
/// Scoped to a project — each project defines its own groups.
/// Groups are flat (parent_group_id always None).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Group {
    pub id: GroupId,
    pub project_id: ProjectId,
    pub name: String,
    pub description: Option<String>,
    /// Parent group for nested hierarchies; always None.
    pub parent_group_id: Option<GroupId>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl Group {
    pub fn new(project_id: ProjectId, name: impl Into<String>) -> Self {
        let now = Timestamp::now();
        Self {
            id: GroupId::generate(),
            project_id,
            name: name.into(),
            description: None,
            parent_group_id: None,
            created_at: now,
            updated_at: now,
        }
    }

    /// Check if this is a root group (no parent).
    pub fn is_root(&self) -> bool {
        self.parent_group_id.is_none()
    }
}

/// Group membership record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroupMember {
    pub group_id: GroupId,
    pub profile_id: ProfileId,
    pub added_at: Timestamp,
}

impl GroupMember {
    pub fn new(group_id: GroupId, profile_id: ProfileId) -> Self {
        Self {
            group_id,
            profile_id,
            added_at: Timestamp::now(),
        }
    }
}

// ── Role Assignment ───────────────────────────────────────────────────

/// Validated UUIDv7 identifier of a role assignment; construction and decoding
/// go through `sid_ids`.
pub use sid_ids::RoleAssignmentId;

/// Who receives the role: a profile, group, machine user, an independent
/// OAuth client acting as a service (its `client_id`), or a provisioning
/// connector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RoleAssignmentPrincipal {
    Profile(ProfileId),
    Group(GroupId),
    MachineUser(MachineUserId),
    OAuthClient(String),
    ProvisioningConnector(ProvisioningConnectorId),
}

/// A conditional replacement of the managed part of one assignment set, as
/// decided and authorized: committed in one transaction only while the set
/// is at `expected_revision` and every fence holds, moving the revision
/// whatever it changes. `hold` fences authority the change rests on without
/// an effect of its own (an empty or unchanged replacement).
#[derive(Debug, Clone, PartialEq)]
pub struct AssignmentSetChange {
    pub set: AssignmentSet,
    pub expected_revision: u64,
    /// Assignments to store, each with the authority it was granted under.
    pub create: Vec<(RoleAssignment, super::AssignmentFence)>,
    /// Assignments of the set to remove, each with the authority it was
    /// revoked under.
    pub delete: Vec<(RoleAssignmentId, super::AssignmentFence)>,
    pub hold: Vec<super::AssignmentFence>,
}

/// One holder's assignments in one exact scope (`None`: its unscoped ones
/// only): the unit a conditional replacement sets, whose revision every
/// change of it moves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssignmentSet {
    pub principal: RoleAssignmentPrincipal,
    pub scope: Option<String>,
}

/// The holder and the scope (`*` for the unscoped set), as an audit target
/// names the set.
impl std::fmt::Display for AssignmentSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.principal {
            RoleAssignmentPrincipal::Profile(id) => write!(f, "profile:{id}")?,
            RoleAssignmentPrincipal::Group(id) => write!(f, "group:{id}")?,
            RoleAssignmentPrincipal::MachineUser(id) => write!(f, "machine_user:{id}")?,
            RoleAssignmentPrincipal::OAuthClient(id) => write!(f, "oauth_client:{id}")?,
            RoleAssignmentPrincipal::ProvisioningConnector(id) => {
                write!(f, "provisioning_connector:{id}")?
            }
        }
        match &self.scope {
            Some(scope) => write!(f, " scope:{scope}"),
            None => f.write_str(" scope:*"),
        }
    }
}

impl AssignmentSet {
    /// The set `assignment` belongs to.
    pub fn of(assignment: &RoleAssignment) -> Self {
        Self {
            principal: assignment.principal.clone(),
            scope: assignment.scope.clone(),
        }
    }

    /// Whether `assignment` belongs to this set.
    pub fn holds(&self, assignment: &RoleAssignment) -> bool {
        assignment.principal == self.principal && assignment.scope == self.scope
    }

    /// The set's storage key: the holder's kind, its id's length (4 bytes,
    /// big-endian) and bytes, then 0 for no scope or 1 and the scope's
    /// bytes. Distinct sets have distinct keys.
    pub fn key(&self) -> Vec<u8> {
        let (kind, id): (u8, &[u8]) = match &self.principal {
            RoleAssignmentPrincipal::Profile(id) => (1, id.as_bytes()),
            RoleAssignmentPrincipal::Group(id) => (2, id.as_bytes()),
            RoleAssignmentPrincipal::MachineUser(id) => (3, id.as_bytes()),
            RoleAssignmentPrincipal::OAuthClient(id) => (4, id.as_bytes()),
            RoleAssignmentPrincipal::ProvisioningConnector(id) => (5, id.as_bytes()),
        };
        // No stored row holds an id of 4 GiB.
        let length = u32::try_from(id.len()).expect("a principal id fits u32 bytes");
        let mut key = Vec::with_capacity(6 + id.len() + self.scope.as_ref().map_or(0, String::len));
        key.push(kind);
        key.extend_from_slice(&length.to_be_bytes());
        key.extend_from_slice(id);
        match &self.scope {
            None => key.push(0),
            Some(scope) => {
                key.push(1);
                key.extend_from_slice(scope.as_bytes());
            }
        }
        key
    }
}

/// Principal reference for authorization checks.
/// Used by `AuthzCheckRequest.subject` parsing.
/// Different from `RoleAssignmentPrincipal` — this is for CHECK operations,
/// not for assignment (no Group variant; group membership resolves to individual roles).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AuthzPrincipal {
    /// Human user: subject format `user:<profile_id_uuid>`
    Profile(ProfileId),
    /// Machine user: subject format `machine:<machine_user_id_uuid>`
    MachineUser(MachineUserId),
    /// Independent OAuth client: subject format `oauth_client:<client_id>`
    OAuthClient(String),
    /// Provisioning connector: subject format `provisioning_connector:<uuid>`.
    /// Checked only for SCIM directory actions on a protected resource.
    ProvisioningConnector(ProvisioningConnectorId),
}

impl AuthzPrincipal {
    /// Extract ProfileId if this is a Profile principal.
    pub fn as_profile_id(&self) -> Option<ProfileId> {
        match self {
            Self::Profile(id) => Some(*id),
            Self::MachineUser(_) | Self::OAuthClient(_) | Self::ProvisioningConnector(_) => None,
        }
    }

    /// Extract MachineUserId if this is a MachineUser principal.
    pub fn as_machine_user_id(&self) -> Option<MachineUserId> {
        match self {
            Self::MachineUser(id) => Some(*id),
            Self::Profile(_) | Self::OAuthClient(_) | Self::ProvisioningConnector(_) => None,
        }
    }
}

/// Scope type for role assignments.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScopeType {
    /// Global scope — applies everywhere.
    #[default]
    Global,
    /// Scoped to a specific project.
    Project,
    /// Scoped to a specific site (OAuth2 client).
    Site,
}

impl ScopeType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Project => "project",
            Self::Site => "site",
        }
    }
}

impl std::fmt::Display for ScopeType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Alert thresholds for expiring role assignments (hours before expiry).
pub const ROLE_EXPIRY_ALERT_HOURS: &[i64] = &[72, 24, 1];

/// Role assignment — binds a role to a principal within an optional scope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoleAssignment {
    pub id: RoleAssignmentId,
    pub principal: RoleAssignmentPrincipal,
    pub role_id: RoleId,
    /// Optional scope constraint (e.g., "project:abc123").
    pub scope: Option<String>,
    /// Optional expiry (temporary role assignment).
    pub expires_at: Option<Timestamp>,
    pub created_at: Timestamp,
    /// For an administrative assignment, what its holder may administer in
    /// its scope (D050 B); `None` for an ordinary working assignment.
    #[serde(default)]
    pub admin: Option<AdminEnvelope>,
    /// What its holder may do with the policies of the protected resource
    /// `scope` names; `None` for an assignment that administers none.
    #[serde(default)]
    pub policy_admin: Option<PolicyAuthority>,
    /// Who created it and on what authority; `None` where it was not
    /// recorded, which confers no delegation authority.
    #[serde(default)]
    pub provenance: Option<AssignmentProvenance>,
    /// For a grant to a group, the member it never reaches: the Profile that
    /// granted it on a basis that did not cover assigning to itself (D050 B
    /// point 4). That member may join the group, yet receives neither the
    /// role nor its administrative authority from this assignment, for as
    /// long as the assignment exists. A snapshot carries it; an archive
    /// written before it was recorded is of an older format and refused.
    #[serde(default)]
    pub withheld_from: Option<ProfileId>,
    /// Stored revision: 0 when created, moved on by every change, so a
    /// mutation authorized by this assignment commits only over the
    /// revision it was checked at.
    #[serde(default)]
    pub revision: u64,
}

impl RoleAssignment {
    pub fn new(principal: RoleAssignmentPrincipal, role_id: RoleId) -> Self {
        Self {
            id: RoleAssignmentId::generate(),
            principal,
            role_id,
            scope: None,
            expires_at: None,
            created_at: Timestamp::now(),
            admin: None,
            policy_admin: None,
            provenance: None,
            withheld_from: None,
            revision: 0,
        }
    }

    /// Whether it reaches `profile` through its group: false only for the
    /// member it is withheld from.
    pub fn reaches_member(&self, profile: ProfileId) -> bool {
        self.withheld_from != Some(profile)
    }

    /// Whether it carries any administrative authority: role administration,
    /// policy administration or both.
    pub fn administers(&self) -> bool {
        self.admin.is_some() || self.policy_admin.is_some()
    }

    /// Make this an administrative assignment bounded by `envelope`.
    pub fn administering(mut self, envelope: AdminEnvelope) -> Self {
        self.admin = Some(envelope);
        self
    }

    /// Record who created this assignment and on what authority.
    pub fn granted(mut self, provenance: AssignmentProvenance) -> Self {
        self.provenance = Some(provenance);
        self
    }

    /// Scope this assignment to one protected resource.
    pub fn on_resource(mut self, resource: super::ResourceId) -> Self {
        self.scope = Some(format!("{OAUTH_RESOURCE_SCOPE}{resource}"));
        self
    }

    /// Scope this assignment to the whole installation.
    pub fn on_installation(mut self) -> Self {
        self.scope = Some(INSTALLATION_SCOPE.to_owned());
        self
    }

    /// Whether this is an unexpired assignment of the installation
    /// administrator role across the installation: the one assignment that
    /// allows every action on every project and protected resource.
    pub fn administers_installation(&self) -> bool {
        self.administers_installation_at(Timestamp::now())
    }

    /// [`Self::administers_installation`] at the instant `at`.
    pub fn administers_installation_at(&self, at: Timestamp) -> bool {
        self.role_id == INSTALLATION_ADMINISTRATOR_ROLE_ID
            && self.scope.as_deref() == Some(INSTALLATION_SCOPE)
            && !self.is_expired_at(at)
    }

    /// The protected resource this assignment is scoped to, if any.
    pub fn resource_scope(&self) -> Option<super::ResourceId> {
        self.scope
            .as_deref()?
            .strip_prefix(OAUTH_RESOURCE_SCOPE)
            .and_then(|id| super::ResourceId::parse(id).ok())
    }

    /// Scope this assignment to one application.
    pub fn on_application(mut self, application: super::ApplicationId) -> Self {
        self.scope = Some(format!("{APPLICATION_SCOPE}{application}"));
        self
    }

    /// The application this assignment is scoped to, if any.
    pub fn application_scope(&self) -> Option<super::ApplicationId> {
        self.scope
            .as_deref()?
            .strip_prefix(APPLICATION_SCOPE)
            .and_then(|id| super::ApplicationId::parse(id).ok())
    }

    /// Whether this assignment counts on one protected resource or one
    /// application only, and so brings its role nowhere else. A scope of
    /// either kind naming no valid one counts nowhere, not everywhere.
    pub fn on_one_target(&self) -> bool {
        self.scope.as_deref().is_some_and(|scope| {
            scope.starts_with(OAUTH_RESOURCE_SCOPE) || scope.starts_with(APPLICATION_SCOPE)
        })
    }

    /// Set expiry for this role assignment (builder pattern).
    pub fn with_expiry(mut self, expires_at: Timestamp) -> Self {
        self.expires_at = Some(expires_at);
        self
    }

    /// Check if this assignment has expired.
    pub fn is_expired(&self) -> bool {
        self.is_expired_at(Timestamp::now())
    }

    /// Whether this assignment has ended at the instant `at`: it holds until
    /// its expiry and no longer from that instant on. One without an expiry
    /// never ends.
    pub fn is_expired_at(&self, at: Timestamp) -> bool {
        self.expires_at.is_some_and(|end| at >= end)
    }

    /// Hours remaining until expiry, or None if no expiry / already expired.
    pub fn hours_until_expiry(&self) -> Option<i64> {
        self.expires_at.and_then(|exp| {
            let hours = exp.duration_since(Timestamp::now()).as_hours();
            if hours >= 0 { Some(hours) } else { None }
        })
    }

    /// The `sid.governance.role_expired.v1` event of this assignment, owed by
    /// the commit that removes it at its expiry. Its id follows from the
    /// assignment, so the expiry is announced once.
    pub fn expired_event(&self) -> Event {
        self.governance_event(
            event_types::GOVERNANCE_ROLE_EXPIRED,
            format!("expired:{}", self.id),
            serde_json::json!({ "expired_at": self.expires_at.map(|t| t.to_string()) }),
        )
    }

    /// The warning that this assignment expires within `threshold` hours.
    /// Its id follows from the assignment and the threshold, so each warning
    /// is announced once however often the expiry scan sees it.
    pub fn expiring_event(&self, threshold: i64, hours_left: i64) -> Event {
        self.governance_event(
            event_types::GOVERNANCE_ROLE_EXPIRING,
            format!("expiring:{}:{threshold}", self.id),
            serde_json::json!({
                "expires_at": self.expires_at.map(|t| t.to_string()),
                "hours_left": hours_left,
                "threshold": threshold,
            }),
        )
    }

    fn governance_event(
        &self,
        event_type: &str,
        identity: String,
        extra: serde_json::Value,
    ) -> Event {
        let mut data = serde_json::json!({
            "assignment_id": self.id,
            "principal": self.principal,
            "role_id": self.role_id,
            "scope": self.scope,
        });
        if let (Some(data), serde_json::Value::Object(extra)) = (data.as_object_mut(), extra) {
            data.extend(extra);
        }
        let mut event = Event::new("sid-governance", event_type)
            .with_subject(format!("role_assignment/{}", self.id))
            .with_data(data);
        event.id = Uuid::new_v5(&ROLE_ASSIGNMENT_EVENT_NAMESPACE, identity.as_bytes()).to_string();
        event
    }
}

/// Namespace of role-assignment event ids.
const ROLE_ASSIGNMENT_EVENT_NAMESPACE: Uuid =
    Uuid::from_u128(0x5d2e_8a41_c936_4f07_b1e8_7c94_2a6d_f013);

// ── Cedar Policy ──────────────────────────────────────────────────────

/// Validated UUIDv7 identifier of a Cedar policy; construction and decoding go
/// through `sid_ids`.
pub use sid_ids::CedarPolicyId;

/// Cedar policy effect.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyEffect {
    #[default]
    Permit,
    Forbid,
}

impl PolicyEffect {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Permit => "permit",
            Self::Forbid => "forbid",
        }
    }
}

parse_stored!(PolicyEffect, "policy effect", [Permit, Forbid]);

impl std::fmt::Display for PolicyEffect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a policy applies to within its installation. A decision on a
/// protected resource applies the installation's, its parent project's and
/// its own policies; a decision on a project, the installation's and the
/// project's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum PolicyScope {
    /// Every decision of the installation.
    Installation,
    /// Decisions on one project and on its applications' protected resources.
    Project(ProjectId),
    /// Decisions on one registered protected resource.
    Resource(ResourceId),
}

impl PolicyScope {
    /// The project this scope names, if it names one.
    pub fn project(&self) -> Option<ProjectId> {
        match self {
            Self::Project(id) => Some(*id),
            Self::Installation | Self::Resource(_) => None,
        }
    }

    /// The protected resource this scope names, if it names one.
    pub fn resource(&self) -> Option<ResourceId> {
        match self {
            Self::Resource(id) => Some(*id),
            Self::Installation | Self::Project(_) => None,
        }
    }

    /// The scope stored as its project and resource columns: neither for the
    /// installation, exactly one otherwise.
    pub fn from_columns(
        project: Option<ProjectId>,
        resource: Option<ResourceId>,
    ) -> Result<Self, String> {
        match (project, resource) {
            (None, None) => Ok(Self::Installation),
            (Some(project), None) => Ok(Self::Project(project)),
            (None, Some(resource)) => Ok(Self::Resource(resource)),
            (Some(_), Some(_)) => Err("a policy scope names a project and a resource".into()),
        }
    }
}

/// Cedar policy stored in the database.
///
/// Policies are validated on write (Cedar compile check).
/// CE evaluates policies via embedded cedar-policy crate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CedarPolicy {
    pub id: CedarPolicyId,
    /// What the policy applies to; fixed at creation.
    pub scope: PolicyScope,
    pub name: String,
    pub description: Option<String>,
    pub policy_text: String,
    pub effect: PolicyEffect,
    pub enabled: bool,
    /// Stored revision: 0 for a new policy, moved on by every update. An
    /// update applies only over the revision it was read at.
    pub revision: u64,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl CedarPolicy {
    pub fn new(
        scope: PolicyScope,
        name: impl Into<String>,
        policy_text: impl Into<String>,
        effect: PolicyEffect,
    ) -> Self {
        let now = Timestamp::now();
        Self {
            id: CedarPolicyId::generate(),
            scope,
            name: name.into(),
            description: None,
            policy_text: policy_text.into(),
            effect,
            enabled: true,
            revision: 0,
            created_at: now,
            updated_at: now,
        }
    }
}

// ── User Grant ───────────────────────────────────────────────────────

/// Unique identifier for a user grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProfileGrantId(pub Uuid);

impl core::fmt::Display for ProfileGrantId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

impl ProfileGrantId {
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }
}

impl Default for ProfileGrantId {
    fn default() -> Self {
        Self::new()
    }
}

/// User grant — assigns a set of roles to a profile within a project.
///
/// Unlike RoleAssignment (which is a single role→principal binding),
/// ProfileGrant bundles all roles a profile has in a specific project.
/// This is the "application access" entity shown in admin UIs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProfileGrant {
    pub id: ProfileGrantId,
    /// Project scope of this grant.
    pub project_id: ProjectId,
    /// Profile receiving the roles.
    pub profile_id: ProfileId,
    /// Role keys assigned within this project (e.g., ["admin", "editor"]).
    pub role_keys: Vec<String>,
    /// Who granted this access (admin profile ID or "system").
    pub granted_by: Option<String>,
    /// Optional expiry (temporary access).
    pub expires_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl ProfileGrant {
    pub fn new(project_id: ProjectId, profile_id: ProfileId, role_keys: Vec<String>) -> Self {
        let now = Timestamp::now();
        Self {
            id: ProfileGrantId::new(),
            project_id,
            profile_id,
            role_keys,
            granted_by: None,
            expires_at: None,
            created_at: now,
            updated_at: now,
        }
    }

    /// Check if this grant has expired.
    pub fn is_expired(&self) -> bool {
        self.expires_at
            .map(|exp| Timestamp::now() > exp)
            .unwrap_or(false)
    }

    /// Check if this grant includes a specific role key.
    pub fn has_role(&self, role_key: &str) -> bool {
        self.role_keys.iter().any(|k| k == role_key)
    }
}

// ── Internal Roles (CE RBAC) ──────────────────────────────────────────

/// Well-known internal role names used by SID itself.
pub mod internal_roles {
    /// Full system access (sid-operator).
    pub const SUPERADMIN: &str = "superadmin";
    /// Organization owner (can delete org).
    pub const ORG_OWNER: &str = "org:owner";
    /// Organization admin (manage members, policies).
    pub const ORG_ADMIN: &str = "org:admin";
    /// Organization member (view, basic actions).
    pub const ORG_MEMBER: &str = "org:member";
    /// Site/OIDC client owner.
    pub const SITE_OWNER: &str = "site:owner";
    /// Site admin (configure claims, view sessions).
    pub const SITE_ADMIN: &str = "site:admin";
    /// Profile self-management (always assigned to self).
    pub const PROFILE_OWNER: &str = "profile:owner";
}

// ── Separation of Duties (SoD) ──────────────────────────────────────

/// Severity of an SoD conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SodSeverity {
    /// Warning only, admin can override.
    Warning,
    /// Blocks assignment unless exception approved.
    Block,
}

impl SodSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Warning => "warning",
            Self::Block => "block",
        }
    }
}

parse_stored!(SodSeverity, "sod severity", [Warning, Block]);

/// A separation of duties conflict rule, as the installation configuration
/// defines it.
///
/// Defines pairs of roles that should not be assigned to the same principal.
/// Conflicts produce warnings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SodConflictRule {
    /// Rule name (e.g., "payment_segregation").
    pub name: String,
    /// Human-readable description.
    #[serde(default)]
    pub description: Option<String>,
    /// Roles that conflict with each other.
    pub conflicting_roles: Vec<String>,
    /// Severity level.
    pub severity: SodSeverity,
}

/// A detected SoD conflict.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SodConflict {
    /// Rule that was violated.
    pub rule_name: String,
    /// Description of the conflict.
    pub description: String,
    /// Severity.
    pub severity: SodSeverity,
    /// The specific roles that conflict.
    pub conflicting_roles: Vec<String>,
}

#[cfg(test)]
mod tests;
