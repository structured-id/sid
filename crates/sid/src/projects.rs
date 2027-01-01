// SPDX-License-Identifier: AGPL-3.0-only
//! Project management: projects, their applications with client and resource
//! roles, access of clients to resources, project roles and the initial
//! access tokens of dynamic client registration, plus that registration
//! itself (RFC 7591, RFC 7592). The same operations for the service and an
//! embedding application. An administrative operation takes a verified
//! [`Caller`] and checks its authority itself; a registration operation
//! takes the initial or registration access token its client presents. A
//! keyed operation takes the caller's operation context, commits its state,
//! audit and completion together and answers a retry with what the first
//! attempt recorded.

use std::sync::Arc;

use prost::Message;
use secrecy::{ExposeSecret, SecretBox};
use sid_authn::caller::{Caller, CallerError};
use sid_authn::dcr;
use sid_authn::operation::{CommandError, Effect, KeyedCommand, OperationError};
use sid_core::Error as SidError;
use sid_core::models::{
    self as model, ApplicationId, ApplicationType, AuditEntry, InitialAccessToken,
    InitialAccessTokenId, LoginStrategy, MutationContext, OAuth2Client, OperationContext, Project,
    ProjectChange, ProjectId, ResourceId, ResourceIndicator, ResourceState, Role, RoleId,
};
use sid_fed::admission::Admission;
use sid_fed::recipient::PresentedIdentities;
use sid_keys::KeyManager;
use sid_plugin::storage::StorageBackend;
use sid_proto::keyed::projects::project_service as keyed;
use sid_proto::sid::v1::{
    self as v1, AddClientRoleRequest, AddResourceRoleRequest, AddRoleRequest, Application,
    ClientRoleSettings, CreateApplicationRequest, CreateApplicationResponse,
    CreateInitialAccessTokenRequest, CreateInitialAccessTokenResponse, CreateProjectRequest,
    DeleteApplicationRequest, DeleteProjectRequest, DeleteRegisteredClientRequest,
    GetApplicationRequest, GetProjectRequest, GetRegisteredClientRequest, ListApplicationsRequest,
    ListApplicationsResponse, ListInitialAccessTokensRequest, ListInitialAccessTokensResponse,
    ListProjectsRequest, ListProjectsResponse, ListResourceAccessRequest,
    ListResourceAccessResponse, OAuthClient, RegisterClientRequest, RegisterClientResponse,
    RemoveResourceAccessRequest, RemoveRoleRequest, ResourceRoleSettings,
    RevokeInitialAccessTokenRequest, RotateClientSecretRequest, SetResourceAccessRequest,
    UpdateApplicationRequest, UpdateClientRoleRequest, UpdateProjectRequest,
    UpdateRegisteredClientRequest, UpdateResourceRoleRequest,
};
use tracing::{info, warn};

use crate::paging::{next_page, page_limit, page_offset};
use crate::wire::{FieldError, wire_id};

mod mappings;
mod pages;
mod view;

use sid_authn::registered_client::client_view as client_to_proto;
use view::{
    access_to_proto, application_to_proto, iat_to_proto, project_to_proto, resource_to_proto,
    role_to_proto,
};

/// Which check a refused registration or self-service update failed: the
/// request's own metadata, or what its initial access token allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationCheck {
    /// The metadata is malformed or unsupported (`invalid_client_metadata`).
    Metadata,
    /// The initial access token does not allow it.
    TokenPolicy,
}

/// Why a project operation was refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum ProjectError {
    /// The caller is not admitted.
    #[error(transparent)]
    Caller(#[from] CallerError),
    /// The keyed command conflicts, is refused its period or its outcome is
    /// unknown.
    #[error(transparent)]
    Operation(#[from] OperationError),
    /// The store failed.
    #[error("store: {0}")]
    Store(#[from] SidError),
    /// A failure of this installation (a broken invariant); its cause is in
    /// the log, not the refusal.
    #[error("internal error")]
    Internal,
    /// A required field is absent.
    #[error("{0} is required")]
    MissingField(&'static str),
    /// A field holds a value the operation does not take.
    #[error("{field}: {reason}")]
    InvalidField { field: &'static str, reason: String },
    /// Client metadata the issuer refuses (RFC 7591 §3.2.2
    /// `invalid_client_metadata`), naming the field.
    #[error("{field}: {message}")]
    Metadata {
        field: &'static str,
        message: String,
    },
    /// A registration or self-service update the dynamic registration rules
    /// refused.
    #[error("{error}")]
    Registration {
        error: dcr::DcrError,
        check: RegistrationCheck,
    },
    #[error("project {0} not found")]
    ProjectNotFound(ProjectId),
    #[error("application {0} not found")]
    ApplicationNotFound(ApplicationId),
    /// No client has this identifier (the client an edit names).
    #[error("no client {0}")]
    ClientNotFound(String),
    /// No client was found to answer an update with: it was deleted.
    #[error("client {0} not found")]
    ClientGone(String),
    /// Neither a client nor a live machine user has this identifier.
    #[error("no client or machine user {0}")]
    RequesterNotFound(String),
    #[error("protected resource {0} not found")]
    ResourceNotFound(ResourceId),
    #[error("role {0} not found")]
    RoleNotFound(RoleId),
    #[error("initial access token {0} not found")]
    IatNotFound(InitialAccessTokenId),
    /// No OIDC issuer has this handle here.
    #[error("no OIDC issuer {0}")]
    IssuerNotFound(String),
    /// The project still has applications or SCIM targets.
    #[error("project {0} is in use")]
    ProjectInUse(ProjectId),
    /// SID provisions and keeps the system project.
    #[error("the system project cannot be changed: {0}")]
    SystemProject(&'static str),
    /// SID provisions and keeps the installation's own integrations.
    #[error("the application is managed by SID: {what}")]
    SystemManaged {
        application: ApplicationId,
        what: &'static str,
    },
    /// The application already has a role of this kind.
    #[error("the application already has a {role} role")]
    RoleExists {
        application: ApplicationId,
        role: &'static str,
    },
    /// The issuer has, or had, a protected resource with this indicator.
    #[error("indicator {0} is taken")]
    IndicatorTaken(ResourceIndicator),
    /// The protected resource is retired with its application.
    #[error("protected resource {0} is retired")]
    ResourceRetired(ResourceId),
    /// A resource is retired only by removing its application.
    #[error("protected resource {0} is retired only with its application")]
    RetireByRemoval(ResourceId),
    /// The client and the resource belong to different issuers.
    #[error("the client and resource {0} belong to different issuers")]
    IssuerMismatch(ResourceId),
    /// The project already has a role with this key or display name.
    #[error("the project already has role {0}")]
    RoleTaken(String),
    /// An application needs a client role, a resource role, or both.
    #[error("an application needs a client role, a resource role, or both")]
    RoleRequired,
    /// Resource access is listed for a client or a resource.
    #[error("name a client or a resource")]
    SubjectRequired,
    /// Changing a client's subject type needs the identity migration.
    #[error("client {0} needs the identity migration")]
    SubjectMigrationRequired(String),
    /// The client is public or proves itself with its own keys: it has no
    /// secret to replace.
    #[error("client {0} does not authenticate with a secret")]
    ClientHoldsNoSecret(String),
    /// The initial access token is unknown, revoked, expired or used up.
    #[error("the initial access token is not valid")]
    IatUnusable,
    /// The initial access token is expired or revoked.
    #[error("the initial access token is expired or revoked")]
    IatEnded,
    /// The registration access token does not manage this client.
    #[error("the registration access token is not valid")]
    RatInvalid,
    /// The client was not registered dynamically.
    #[error("client {0} was not dynamically registered")]
    NotRegisteredDynamically(String),
    /// The initial access token the client was registered with is gone.
    #[error("initial access token {0} no longer exists")]
    IatDeleted(InitialAccessTokenId),
    /// The record changed since it was read.
    #[error("changed concurrently")]
    ChangedConcurrently,
    /// A federation site's admission could not be decided now: the status
    /// its policy requires is not at hand. The same request may be retried.
    #[error("the site's evidence cannot be checked now: {0}")]
    SiteEvidenceUnavailable(String),
    /// The host serving this installation could not record the address of
    /// a site's issuer now. The same request may be retried.
    #[error("the site issuer's address is not recorded now: {0}")]
    IssuerAddressUnavailable(String),
}

impl From<ProjectError> for Effect<ProjectError> {
    fn from(e: ProjectError) -> Self {
        Self::Refused(e)
    }
}

impl From<CommandError<ProjectError>> for ProjectError {
    fn from(e: CommandError<ProjectError>) -> Self {
        e.refusal()
    }
}

impl From<FieldError> for ProjectError {
    fn from(FieldError { field, reason }: FieldError) -> Self {
        Self::InvalidField { field, reason }
    }
}

impl From<FieldError> for Effect<ProjectError> {
    fn from(e: FieldError) -> Self {
        Self::Refused(e.into())
    }
}

fn invalid_field(field: &'static str, reason: impl Into<String>) -> ProjectError {
    ProjectError::InvalidField {
        field,
        reason: reason.into(),
    }
}

fn metadata_refusal(field: &'static str, message: impl Into<String>) -> ProjectError {
    ProjectError::Metadata {
        field,
        message: message.into(),
    }
}

/// Who operates `app` after the audited change: its sign-ins rest on it with
/// no consent of the user's, so its record names the administrator who said so.
fn operating_authority(app: &model::Application) -> serde_json::Value {
    serde_json::json!({ "operated_by_organization": app.operated_by_organization })
}

/// Whether `updated` can be delivered codes or tokens where `current` could
/// not: at a redirect URI it did not register, or on a device, which has
/// none (RFC 8628 §3.4).
fn delivers_elsewhere(current: &OAuth2Client, updated: &OAuth2Client) -> bool {
    let device =
        |client: &OAuth2Client| client.is_grant_type_allowed(crate::oauth::DEVICE_CODE_GRANT);
    (device(updated) && !device(current))
        || updated
            .redirect_uris
            .iter()
            .any(|uri| !current.redirect_uris.contains(uri))
}

/// Another organization's federation site named, in `field`, together with
/// an application the installation's organization operates itself.
fn site_operated_elsewhere(field: &'static str) -> ProjectError {
    invalid_field(
        field,
        "a federation site is operated by its own organization",
    )
}

/// An internal failure of `operation`: logged with its cause.
fn internal(operation: &'static str, cause: impl std::fmt::Display) -> ProjectError {
    tracing::error!(operation, error = %cause, "internal failure");
    ProjectError::Internal
}

/// What a created client role or application answers with, and the secret
/// issued with it, handed to the caller once and never recorded.
pub struct Issued<T> {
    pub response: T,
    pub client_secret: Option<SecretBox<String>>,
}

/// The project management of one installation's organization and issuer.
pub struct Projects {
    storage: Arc<dyn StorageBackend>,
    /// The installation's organization: every application registered here
    /// belongs to it, except another organization's federation site.
    org: model::OrgId,
    /// That organization's OIDC issuer, the one its applications configure.
    issuer: model::OidcIssuer,
    /// The issuers' signers: a client agrees only an ID token algorithm its
    /// issuer signs with.
    signers: Arc<sid_authn::issuer::IssuerRegistry>,
    /// What registering another organization's federation site needs; an
    /// installation without it registers none.
    sites: Option<SiteRegistrar>,
    /// Checks a registered sign-in page against the host that signs in
    /// there; an engine whose host serves no browser sign-in checks none.
    action_pages: Option<Arc<crate::action_pages::ActionPages>>,
}

/// What registers another organization's federation site as a client here:
/// the verifier of its signed admission, and what this installation's issuer
/// for that organization is made with.
pub struct SiteRegistrar {
    /// Verifies the site's statement under the platform CA set.
    pub identities: Arc<dyn PresentedIdentities>,
    /// Seals the signing key of a new issuer.
    pub keys: Arc<dyn KeyManager>,
    /// The deployment's public URL new issuers are addressed under.
    pub base: url::Url,
    /// Where the host serving this installation addresses the issuers it
    /// keeps for other organizations; none for an installation whose
    /// issuers are served wherever it is reached (standalone, embedded).
    pub addressing: Option<Arc<dyn IssuerAddressing>>,
}

/// The host's addressing of an installation's issuers: on a shared host the
/// host, not the installation, routes `/i/{handle}` to the installation, so
/// an issuer the installation keeps for another organization reaches no one
/// until the host records it.
#[async_trait::async_trait]
pub trait IssuerAddressing: Send + Sync + 'static {
    /// Record `issuer` as one of this installation's, served where the
    /// installation is. Called on every authorized registration needing it,
    /// before its client is created, with the issuer already stored on a
    /// retry: the same issuer again changes nothing.
    async fn address(&self, issuer: &model::OidcIssuer) -> Result<(), IssuerAddressingError>;
}

/// Why the host did not record an issuer's address.
#[derive(Debug, thiserror::Error)]
pub enum IssuerAddressingError {
    /// The host's record could not be written now; the same registration
    /// may be retried.
    #[error("the issuer's address is not recorded now: {0}")]
    Unavailable(String),
    /// The host refuses the address: its handle is another installation's.
    #[error("the issuer's address is refused: {0}")]
    Refused(String),
}

/// A federation site's registration, as its verified statement settles it.
struct SiteClient {
    /// The organization the statement authenticates.
    org: model::OrgId,
    /// The one redirect URI: the site's admitted mount and the shared
    /// federation callback route.
    redirect_uri: String,
    /// The statement as received, kept with the client.
    statement: Vec<u8>,
}

/// The request fields a new resource role's indicator and scopes come from.
#[derive(Clone, Copy)]
struct ResourceFields {
    indicator: &'static str,
    scopes: &'static str,
}

/// The fields of `CreateApplicationRequest.resource`.
const CREATE_RESOURCE_FIELDS: ResourceFields = ResourceFields {
    indicator: "resource.indicator",
    scopes: "resource.scopes",
};

/// The fields of `AddResourceRoleRequest.settings`.
const ADD_RESOURCE_FIELDS: ResourceFields = ResourceFields {
    indicator: "settings.indicator",
    scopes: "settings.scopes",
};

impl Projects {
    pub fn new(
        storage: Arc<dyn StorageBackend>,
        issuer: model::OidcIssuer,
        signers: Arc<sid_authn::issuer::IssuerRegistry>,
    ) -> Self {
        Self {
            storage,
            org: issuer.recipient_org,
            issuer,
            signers,
            sites: None,
            action_pages: None,
        }
    }

    /// The same management, checking the sign-in pages applications register
    /// with `pages`.
    #[must_use]
    pub fn with_action_pages(mut self, pages: Arc<crate::action_pages::ActionPages>) -> Self {
        self.action_pages = Some(pages);
        self
    }

    /// Refuse `client` when its issuer signs no ID token in the algorithm
    /// it agreed (OIDC Registration 1.0 §2): the host's provider makes no
    /// key of it or signs none with it. No other algorithm stands in.
    async fn agreed_algorithm_signed(&self, client: &OAuth2Client) -> Result<(), ProjectError> {
        if !client.receives_id_tokens() {
            return Ok(());
        }
        let Some(issuer) = self.client_issuer(client).await? else {
            warn!(client_id = %client.client_id, "application without an issuer here");
            return Err(ProjectError::Internal);
        };
        self.issuer_signs(&issuer, client).await
    }

    /// Refuse `client`'s ID token agreement unless `issuer` signs ID tokens
    /// in that algorithm. A client that is never issued an ID token, one not
    /// allowed `openid`, agrees nothing that needs signing.
    async fn issuer_signs(
        &self,
        issuer: &model::OidcIssuer,
        client: &OAuth2Client,
    ) -> Result<(), ProjectError> {
        sid_authn::registered_client::id_token_agreement(&self.signers, issuer, client)
            .await?
            .map_err(|unsigned| {
                metadata_refusal("id_token_signed_response_alg", unsigned.to_string())
            })
    }

    /// These projects, registering other organizations' federation sites
    /// with `registrar`.
    pub fn with_site_registrar(mut self, registrar: SiteRegistrar) -> Self {
        self.sites = Some(registrar);
        self
    }

    /// The registration of the federation site whose signed statement
    /// `settings` carries, `requested_org` being the organization the
    /// request names, if any; `None` for any other client. The statement is
    /// verified now, under the installation's status policy: the client's
    /// organization is the one it authenticates and its redirect URI the
    /// shared callback at its mount, so nothing an administrator types pairs
    /// a real organization with another callback. That organization is held
    /// as a reference and gets this installation's issuer for it; both are
    /// kept when this registration is retried or refused later.
    async fn site_client(
        &self,
        settings: &ClientRoleSettings,
        requested_org: Option<model::OrgId>,
    ) -> Result<Option<SiteClient>, ProjectError> {
        const FIELD: &str = "client.participant_admission";
        let Some(statement) = settings.participant_admission.as_ref() else {
            return Ok(None);
        };
        let registrar = self.site_registrar(FIELD)?;
        if !settings.redirect_uris.is_empty() {
            return Err(invalid_field(
                "client.redirect_uris",
                "a federation site's callback comes from its admission",
            ));
        }
        if !matches!(proto_to_app_type(settings.r#type), ApplicationType::Web) {
            return Err(invalid_field(FIELD, "a federation site is a web client"));
        }
        let admission = self.verified_admission(registrar, FIELD, statement).await?;
        let org = model::OrgId::from_uuid(admission.recipient_org)
            .map_err(|e| invalid_field(FIELD, e.to_string()))?;
        if org == self.org {
            return Err(invalid_field(
                FIELD,
                "the site is this installation's own organization's",
            ));
        }
        if requested_org.is_some_and(|requested| requested != org) {
            return Err(invalid_field(
                "org_id",
                "the site's admission authenticates another organization",
            ));
        }
        let reference = model::OrganizationReference {
            id: org,
            created_at: jiff::Timestamp::now(),
        };
        self.storage
            .insert_organization_reference(
                &reference,
                AuditEntry::system("organization_reference.created", org.to_string()).into(),
            )
            .await?;
        let issuer = sid_authn::issuer::ensure_local_issuer(
            self.storage.as_ref(),
            registrar.keys.as_ref(),
            &registrar.base,
            org,
        )
        .await?;
        // Addressed by the host before the client exists, so a site never
        // holds a client of an issuer nobody serves.
        if let Some(addressing) = &registrar.addressing {
            addressing.address(&issuer).await.map_err(|e| match e {
                IssuerAddressingError::Unavailable(reason) => {
                    ProjectError::IssuerAddressUnavailable(reason)
                }
                IssuerAddressingError::Refused(reason) => {
                    warn!(issuer = %issuer.id, reason, "the host refused a site issuer's address");
                    ProjectError::Internal
                }
            })?;
        }
        // The site signs in as an OIDC client of that issuer: its UserInfo
        // is the token target the administrator gives the site access to.
        // Its existence grants nothing.
        sid_authn::issuer::ensure_userinfo_resource(self.storage.as_ref(), &issuer).await?;
        Ok(Some(SiteClient {
            org,
            redirect_uri: admission
                .mount
                .at(sid_core::models::entry_connection::CALLBACK),
            statement: statement.clone(),
        }))
    }

    /// What verifies federation sites here; an installation without it
    /// refuses the statement in `field`.
    fn site_registrar(&self, field: &'static str) -> Result<&SiteRegistrar, ProjectError> {
        self.sites
            .as_ref()
            .ok_or_else(|| invalid_field(field, "this installation registers no federation sites"))
    }

    /// The admission a site's signed `statement` in `field` states, verified
    /// now under the installation's status policy.
    async fn verified_admission(
        &self,
        registrar: &SiteRegistrar,
        field: &'static str,
        statement: &[u8],
    ) -> Result<Admission, ProjectError> {
        let policy = crate::login_settings::in_force(self.storage.as_ref())
            .await?
            .status_policy;
        registrar
            .identities
            .accept_admission(statement, &policy, std::time::SystemTime::now())
            .await
            .map(|verified| verified.admission)
            .map_err(|e| {
                if e.undecided() {
                    ProjectError::SiteEvidenceUnavailable(e.to_string())
                } else {
                    invalid_field(field, e.to_string())
                }
            })
    }

    /// Check that `statement` is a verified admission of the very site
    /// `client` is registered for: the same organization, site and mount, so
    /// newer evidence never hands the client to another recipient or
    /// callback.
    async fn admission_of_registered_site(
        &self,
        client: &OAuth2Client,
        statement: &[u8],
    ) -> Result<(), ProjectError> {
        const FIELD: &str = "participant_admission";
        let Some(registered) = &client.participant_admission else {
            return Err(invalid_field(FIELD, "the client is no federation site's"));
        };
        let registered = Admission::registered(registered).ok_or_else(|| {
            internal(
                "registered admission",
                format!("client {}", client.client_id),
            )
        })?;
        let presented = self
            .verified_admission(self.site_registrar(FIELD)?, FIELD, statement)
            .await?;
        if (presented.recipient_org, presented.site, &presented.mount)
            != (registered.recipient_org, registered.site, &registered.mount)
        {
            return Err(invalid_field(
                FIELD,
                "the admission is not of the organization, site and entry the client is registered for",
            ));
        }
        Ok(())
    }

    /// Projects, applications (OAuth clients and their secrets), project
    /// roles and registration tokens are instance administration.
    fn admin(caller: &Caller) -> Result<(), ProjectError> {
        Ok(caller.require_admin()?)
    }

    /// The exact issuer `client` is registered under: the installation
    /// organization's for its own applications, this installation's issuer
    /// for another organization for that organization's federation site. A
    /// client with neither has no issuer to report, which is an internal
    /// inconsistency, never an empty value a relying party would configure.
    async fn issuer_of(&self, client: &OAuth2Client) -> Result<String, ProjectError> {
        match self.client_issuer(client).await? {
            Some(issuer) => Ok(issuer.canonical_url),
            None => {
                warn!(client_id = %client.client_id, "application without an issuer here");
                Err(ProjectError::Internal)
            }
        }
    }

    /// The issuer that serves `client`: the installation organization's for
    /// its own applications, the one kept for another organization for that
    /// organization's federation site, none otherwise.
    async fn client_issuer(
        &self,
        client: &OAuth2Client,
    ) -> Result<Option<model::OidcIssuer>, ProjectError> {
        if self.issuer.serves(client.org_id) {
            return Ok(Some(self.issuer.clone()));
        }
        if client.participant_admission.is_some()
            && let Some(org) = client.org_id
        {
            return Ok(self
                .storage
                .oidc_issuer_for(model::IssuerAuthority::Local, org)
                .await?);
        }
        Ok(None)
    }

    /// `client` as the API shows it, with its issuer.
    async fn client_view(&self, client: &OAuth2Client) -> Result<OAuthClient, ProjectError> {
        Ok(client_to_proto(client, &self.issuer_of(client).await?))
    }

    /// The exact issuer whose tokens `resource` accepts: the installation
    /// organization's, or one this installation keeps for another
    /// organization it issues to (that issuer's UserInfo). Any other is an
    /// internal inconsistency.
    async fn resource_issuer(
        &self,
        resource: &model::ProtectedResource,
    ) -> Result<String, ProjectError> {
        if resource.issuer_id == self.issuer.id {
            return Ok(self.issuer.canonical_url.clone());
        }
        match self
            .storage
            .list_oidc_issuers()
            .await?
            .into_iter()
            .find(|issuer| issuer.id == resource.issuer_id)
        {
            Some(issuer) => Ok(issuer.canonical_url),
            None => {
                warn!(resource = %resource.id, "resource of no issuer here");
                Err(ProjectError::Internal)
            }
        }
    }

    /// `resource` as the API shows it, with its issuer.
    async fn resource_view(
        &self,
        resource: &model::ProtectedResource,
    ) -> Result<v1::ProtectedResource, ProjectError> {
        Ok(resource_to_proto(
            resource,
            &self.resource_issuer(resource).await?,
        ))
    }

    /// `app` with the roles given.
    async fn application_with(
        &self,
        app: &model::Application,
        client: Option<&OAuth2Client>,
        resource: Option<&model::ProtectedResource>,
    ) -> Result<Application, ProjectError> {
        let client = match client {
            Some(client) => Some(self.client_view(client).await?),
            None => None,
        };
        let resource = match resource {
            Some(resource) => Some(self.resource_view(resource).await?),
            None => None,
        };
        Ok(application_to_proto(app, client, resource))
    }

    /// `app` with its stored roles.
    async fn application_view(
        &self,
        app: &model::Application,
    ) -> Result<Application, ProjectError> {
        let client = self.storage.oauth2_client_of_application(app.id).await?;
        let resource = self
            .storage
            .protected_resource_of_application(app.id)
            .await?;
        self.application_with(app, client.as_ref(), resource.as_ref())
            .await
    }

    /// The stored application `id` names (field `field`).
    async fn load_application(
        &self,
        field: &'static str,
        id: Option<&sid_ids_proto::ApplicationId>,
    ) -> Result<model::Application, ProjectError> {
        let id: ApplicationId = wire_id(id, field)?;
        self.storage
            .get_application(id)
            .await?
            .ok_or(ProjectError::ApplicationNotFound(id))
    }

    /// The stored client `client_id` names.
    async fn load_client(&self, client_id: &str) -> Result<OAuth2Client, ProjectError> {
        if client_id.is_empty() {
            return Err(ProjectError::MissingField("client_id"));
        }
        self.storage
            .get_oauth2_client(client_id)
            .await?
            .ok_or_else(|| ProjectError::ClientNotFound(client_id.to_owned()))
    }

    /// The issuer that serves the client `client_id` names: for an OAuth
    /// client the one [`Self::client_issuer`] finds, for a live machine user
    /// the installation organization's. Neither is NOT_FOUND. An OAuth
    /// client is looked up first, as the token endpoint does.
    async fn requester_issuer(
        &self,
        client_id: &str,
    ) -> Result<Option<model::IssuerId>, ProjectError> {
        if client_id.is_empty() {
            return Err(ProjectError::MissingField("client_id"));
        }
        if let Some(client) = self.storage.get_oauth2_client(client_id).await? {
            return Ok(self.client_issuer(&client).await?.map(|issuer| issuer.id));
        }
        match self
            .storage
            .get_machine_user_by_client_id(client_id)
            .await?
        {
            Some(machine) if machine.status != model::machine_user::MachineUserStatus::Deleted => {
                Ok(Some(self.issuer.id))
            }
            _ => Err(ProjectError::RequesterNotFound(client_id.to_owned())),
        }
    }

    /// Whether application `id` is one of the installation's own integrations.
    async fn is_system(&self, id: ApplicationId) -> Result<bool, ProjectError> {
        Ok(self
            .storage
            .get_application(id)
            .await?
            .is_some_and(|app| app.system.is_some()))
    }

    /// The integration application whose client `client_id` is, if it is one.
    async fn system_client(&self, client_id: &str) -> Result<Option<ApplicationId>, ProjectError> {
        let Some(client) = self.storage.get_oauth2_client(client_id).await? else {
            return Ok(None);
        };
        Ok(self
            .is_system(client.application_id)
            .await?
            .then_some(client.application_id))
    }

    /// The stored resource `id` names (field `field`), retired ones included.
    async fn load_resource(
        &self,
        field: &'static str,
        id: Option<&sid_ids_proto::ResourceId>,
    ) -> Result<model::ProtectedResource, ProjectError> {
        let id: ResourceId = wire_id(id, field)?;
        self.storage
            .get_protected_resource(id)
            .await?
            .ok_or(ProjectError::ResourceNotFound(id))
    }

    /// A new client role of `app` from `settings`, with the secret a
    /// confidential client is issued.
    fn new_client(
        &self,
        app: &model::Application,
        settings: ClientRoleSettings,
        site: Option<SiteClient>,
    ) -> Result<(OAuth2Client, Option<SecretBox<String>>), ProjectError> {
        let app_type = proto_to_app_type(settings.r#type);
        // Generate client_id and secret. The whole id: a UUIDv7 prefix is a
        // timestamp, so a prefix repeats across clients created close together.
        let client_id = format!("sid_{}", uuid::Uuid::now_v7().simple());
        // Browser and native applications are public clients: a secret
        // shipped in them is readable by anyone, so they get none and
        // authenticate with PKCE alone (RFC 8252 §8.4, OAuth 2.1 §2.1).
        let public = matches!(app_type, ApplicationType::Spa | ApplicationType::Native);
        // A client that brings its keys proves itself with them (RFC 7523
        // §2.2): it gets no secret. A public client holds no credential.
        let jwks = requested_jwks(settings.jwks.as_deref())?;
        if public && jwks.is_some() {
            return Err(metadata_refusal(
                "client.jwks",
                "a native or single-page client is public and registers no keys",
            ));
        }
        dcr::validate_post_logout_redirect_uris(&settings.post_logout_redirect_uris, app_type)
            .map_err(|e| invalid_field("client.post_logout_redirect_uris", e.to_string()))?;
        let logout_endpoint = LogoutEndpoint::from_wire(
            settings.backchannel_logout,
            "client.backchannel_logout.uri",
        )?;
        let (dpop_mode, dpop_proof_max_age) = issuer_dpop(
            settings.dpop,
            "client.dpop.mode",
            "client.dpop.proof_max_age_seconds",
        )?;
        let client_secret = (!public && jwks.is_none()).then(generate_client_secret);
        let secret_hash = client_secret
            .as_ref()
            .map(|secret| hash_secret(secret.expose_secret()))
            .transpose()?;
        let now = jiff::Timestamp::now();
        // A federation site's organization, callback and evidence come from
        // its verified statement (`site_client`), never from the request.
        let (org_id, redirect_uris, participant_admission) = match site {
            Some(site) => (site.org, vec![site.redirect_uri], Some(site.statement)),
            None => (self.org, settings.redirect_uris, None),
        };
        let client = OAuth2Client {
            client_id,
            project_id: app.project_id,
            application_id: app.id,
            default_resource: None,
            application_type: app_type,
            client_secret_hash: secret_hash.map(String::into_bytes),
            redirect_uris,
            allowed_scopes: if settings.allowed_scopes.is_empty() {
                vec!["openid".into(), "profile".into(), "email".into()]
            } else {
                settings.allowed_scopes
            },
            grant_types: if settings.grant_types.is_empty() {
                vec!["authorization_code".into(), "refresh_token".into()]
            } else {
                settings.grant_types
            },
            client_name: app.name.clone(),
            logo_uri: None,
            active: true,
            // A confidential client without keys gets the registration default
            // (RFC 7591 §2).
            token_endpoint_auth_method: match (public, &jwks) {
                (true, _) => model::TokenEndpointAuthMethod::None,
                (false, Some(_)) => model::TokenEndpointAuthMethod::PrivateKeyJwt,
                (false, None) => model::TokenEndpointAuthMethod::ClientSecretBasic,
            },
            jwks,
            participant_admission,
            response_types: vec!["code".into()],
            // The documented registration value (registration metadata A):
            // issuer-relative public, which does not decide a user's subject.
            subject_type: model::SubjectType::Public,
            // As agreed at creation; unspecified is the registration default,
            // RS256 (OIDC Registration 1.0 §2).
            id_token_signed_response_alg: requested_id_token_algorithm(
                settings.id_token_signed_response_alg,
            )?,
            sector_identifier_uri: None,
            contacts: vec![],
            client_id_issued_at: now,
            client_secret_expires_at: None,
            registration_iat: None,
            registration_access_token_hash: None,
            required_acr: None,
            required_amr: vec![],
            enforcement_mode: model::EnforcementMode::Audit,
            min_device_assurance: None,
            require_verified_email: None,
            require_verified_phone: None,
            backchannel_logout_uri: logout_endpoint.uri,
            backchannel_logout_session_required: logout_endpoint.session_required,
            backchannel_logout_retries: logout_retries(
                settings.backchannel_logout_retries,
                "client.backchannel_logout_retries",
            )?,
            post_logout_redirect_uris: settings.post_logout_redirect_uris,
            // The issuer's settings as the administrator gave them; the
            // client itself declared nothing.
            dpop: model::DpopPolicy {
                mode: dpop_mode,
                proof_max_age: dpop_proof_max_age,
                client_bound: false,
            },
            // The attributes the organization adds to the client's access
            // tokens, held to field ownership before anything is created.
            claim_mappings: mappings::claim_mappings_from_wire(settings.claim_mappings)
                .map_err(|e| invalid_field("client.claim_mappings", e))?,
            // What the client asks for, as the administrator registered it;
            // the holder decides on each in the consent review.
            claim_requests: crate::oauth::consent::claim_requests_from_wire(
                settings.claim_requests,
            )
            .map_err(|e| invalid_field("client.claim_requests", e))?,
            login_strategy: LoginStrategy::LocalFirst,
            show_federation_button: true,
            federation_timeout_ms: 500,
            unified_input: false,
            org_id: Some(org_id),
            revision: 0,
            created_at: now,
        };
        check_registered_metadata(&client)?;
        Ok((client, client_secret))
    }

    /// A new resource role of `app` from `settings`, under the installation
    /// organization's issuer. `fields` name the request's indicator and
    /// scopes fields in a refusal.
    fn new_resource(
        &self,
        app: &model::Application,
        fields: ResourceFields,
        settings: ResourceRoleSettings,
    ) -> Result<model::ProtectedResource, ProjectError> {
        let indicator = ResourceIndicator::parse(&settings.indicator)
            .map_err(|e| invalid_field(fields.indicator, e))?;
        let scopes =
            model::scope_list(&settings.scopes).map_err(|e| invalid_field(fields.scopes, e))?;
        let now = jiff::Timestamp::now();
        Ok(model::ProtectedResource {
            id: ResourceId::generate(),
            application_id: Some(app.id),
            issuer_id: self.issuer.id,
            indicator,
            scopes,
            state: ResourceState::Active,
            revision: 0,
            created_at: now,
            updated_at: now,
        })
    }

    /// Why a new resource role of `app` was refused as a conflict: `app`
    /// already has one, or its indicator is taken under the issuer.
    async fn resource_conflict(
        &self,
        app: ApplicationId,
        indicator: &ResourceIndicator,
    ) -> ProjectError {
        match self.storage.protected_resource_of_application(app).await {
            Ok(Some(_)) => ProjectError::RoleExists {
                application: app,
                role: "resource",
            },
            Ok(None) => ProjectError::IndicatorTaken(indicator.clone()),
            Err(e) => ProjectError::Store(e),
        }
    }

    /// The issuer a registration request names by `handle`. Clients register
    /// only under the installation organization's issuer; any other handle
    /// names no issuer here and never falls back to it.
    fn registering_issuer(&self, handle: &str) -> Result<&model::OidcIssuer, ProjectError> {
        if handle == self.issuer.handle.as_str() {
            Ok(&self.issuer)
        } else {
            Err(ProjectError::IssuerNotFound(handle.to_owned()))
        }
    }

    // ── Project CRUD ────────────────────────────────────────────────

    pub async fn create_project(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: CreateProjectRequest,
    ) -> Result<v1::Project, ProjectError> {
        Self::admin(caller)?;
        if req.name.is_empty() {
            return Err(ProjectError::MissingField("name"));
        }

        // A retry of a completed create returns the project it created.
        let command = KeyedCommand::of::<keyed::CreateProject>(
            format!("profile:{}", caller.profile_id),
            operation,
            &req,
        );
        if let Some(result) = command.completed(&*self.storage).await? {
            return decode_result(&result);
        }
        // A failure a concurrent attempt of this command caused (a value its
        // project took) is that attempt's answer.
        let answer: Result<v1::Project, ProjectError> = async {
            let owner_id = req
                .owner_profile_id
                .as_ref()
                .map(|id| wire_id(Some(id), "owner_profile_id"))
                .transpose()?;

            let mut project = Project::new(&req.name, owner_id);
            project.description = req.description;
            let response = project_to_proto(&project);

            let ctx: MutationContext = AuditEntry::admin(
                caller.profile_id.to_string(),
                "project.create",
                project.id.to_string(),
            )
            .into();
            match self
                .storage
                .create_project(
                    &project,
                    ctx.with_operation(command.completion(response.encode_to_vec())),
                )
                .await
            {
                Ok(()) => {}
                // A concurrent attempt of this command committed first.
                Err(SidError::OperationCompleted(_)) => {
                    let result = command.committed_elsewhere(&*self.storage).await?;
                    return decode_result(&result);
                }
                Err(e) => return Err(ProjectError::Store(e)),
            }

            info!("Created project '{}' ({})", project.name, project.id);

            Ok(response)
        }
        .await;
        command
            .settle(&*self.storage, answer)
            .await
            .map_err(CommandError::refusal)
    }

    pub async fn get_project(
        &self,
        caller: &Caller,
        req: GetProjectRequest,
    ) -> Result<v1::Project, ProjectError> {
        Self::admin(caller)?;
        let project_id = wire_id(req.id.as_ref(), "id")?;
        match self.storage.get_project(project_id).await? {
            Some(p) => Ok(project_to_proto(&p)),
            None => Err(ProjectError::ProjectNotFound(project_id)),
        }
    }

    pub async fn list_projects(
        &self,
        caller: &Caller,
        req: ListProjectsRequest,
    ) -> Result<ListProjectsResponse, ProjectError> {
        Self::admin(caller)?;
        // A negative size asks for the default, as an absent one does.
        let limit = page_limit(u32::try_from(req.page_size).unwrap_or(0));
        let offset = page_offset(&req.page_token)?;

        let projects = self.storage.list_projects(offset, limit).await?;

        Ok(ListProjectsResponse {
            projects: projects.iter().map(project_to_proto).collect(),
            next_page_token: next_page(offset, limit, projects.len()),
        })
    }

    pub async fn update_project(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: UpdateProjectRequest,
    ) -> Result<v1::Project, ProjectError> {
        Self::admin(caller)?;
        let project_id = wire_id(req.id.as_ref(), "id")?;

        if project_id.is_system() {
            return Err(ProjectError::SystemProject("update"));
        }

        // A retry of a completed edit returns the project as that edit left
        // it, and never writes its fields again over a later edit.
        let command = KeyedCommand::of::<keyed::UpdateProject>(
            format!("profile:{}", caller.profile_id),
            operation,
            &req,
        );
        let change = ProjectChange {
            name: req.name,
            description: req.description,
            updated_at: jiff::Timestamp::now(),
        };
        let project: Project = command
            .execute_recorded(&*self.storage, || async {
                let ctx = MutationContext::from(AuditEntry::admin(
                    caller.profile_id.to_string(),
                    "project.update",
                    project_id.to_string(),
                ))
                .with_operation(command.effect_completion());
                // Only the fields given are written: an edit racing a deletion
                // never recreates the project, and two edits of different
                // fields keep both.
                self.storage
                    .update_project(project_id, &change, ctx)
                    .await?
                    .ok_or_else(|| ProjectError::ProjectNotFound(project_id).into())
            })
            .await?;

        Ok(project_to_proto(&project))
    }

    pub async fn delete_project(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: DeleteProjectRequest,
    ) -> Result<(), ProjectError> {
        Self::admin(caller)?;
        let project_id = wire_id(req.id.as_ref(), "id")?;

        if project_id.is_system() {
            return Err(ProjectError::SystemProject("delete"));
        }

        // A retry of a completed deletion answers as the deletion did, not
        // with the absence it left.
        let command = KeyedCommand::of::<keyed::DeleteProject>(
            format!("profile:{}", caller.profile_id),
            operation,
            &req,
        );
        command
            .execute(&*self.storage, || async {
                self.storage
                    .get_project(project_id)
                    .await?
                    .ok_or(ProjectError::ProjectNotFound(project_id))?;
                let ctx = MutationContext::from(AuditEntry::admin(
                    caller.profile_id.to_string(),
                    "project.delete",
                    project_id.to_string(),
                ))
                .with_operation(command.completion(().encode_to_vec()));
                self.storage
                    .delete_project(project_id, ctx)
                    .await
                    .map_err(|e| match e {
                        SidError::InvalidState(_) => {
                            Effect::from(ProjectError::ProjectInUse(project_id))
                        }
                        e => Effect::from(e),
                    })?;
                info!("Deleted project {project_id}");
                Ok(())
            })
            .await
            .map_err(CommandError::refusal)
    }

    // ── Application CRUD ────────────────────────────────────────────

    /// Create an application; its client secret, if one is issued, is
    /// handed back beside the response and never recorded. A retry answers
    /// with the application it created, without the secret: SID keeps only
    /// its hash, and a retry creates no second application.
    pub async fn create_application(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: CreateApplicationRequest,
    ) -> Result<Issued<CreateApplicationResponse>, ProjectError> {
        Self::admin(caller)?;
        let command = KeyedCommand::by_profile::<keyed::CreateApplication>(
            caller.profile_id,
            operation,
            &req,
        );
        let mut issued = None;
        let response = command
            .execute(&*self.storage, || async {
                let (recorded, secret) =
                    self.new_application(caller, &command, req.clone()).await?;
                issued = secret;
                Ok(recorded)
            })
            .await?;
        Ok(Issued {
            response,
            client_secret: issued,
        })
    }

    pub async fn get_application(
        &self,
        caller: &Caller,
        req: GetApplicationRequest,
    ) -> Result<Application, ProjectError> {
        Self::admin(caller)?;
        let app = self.load_application("id", req.id.as_ref()).await?;
        self.application_view(&app).await
    }

    pub async fn list_applications(
        &self,
        caller: &Caller,
        req: ListApplicationsRequest,
    ) -> Result<ListApplicationsResponse, ProjectError> {
        Self::admin(caller)?;
        let project_id = wire_id(req.project_id.as_ref(), "project_id")?;
        // A negative size asks for the default, as an absent one does.
        let limit = page_limit(u32::try_from(req.page_size).unwrap_or(0));
        let offset = page_offset(&req.page_token)?;

        let apps = self
            .storage
            .list_applications_by_project(project_id, offset, limit)
            .await?;

        let mut applications = Vec::with_capacity(apps.len());
        for app in &apps {
            applications.push(self.application_view(app).await?);
        }
        Ok(ListApplicationsResponse {
            applications,
            next_page_token: next_page(offset, limit, apps.len()),
        })
    }

    pub async fn update_application(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: UpdateApplicationRequest,
    ) -> Result<Application, ProjectError> {
        Self::admin(caller)?;
        // A retry of a completed edit returns the application as that edit
        // left it, and never renames it again over a later edit.
        let command = KeyedCommand::of::<keyed::UpdateApplication>(
            format!("profile:{}", caller.profile_id),
            operation,
            &req,
        );
        command
            .execute(&*self.storage, || async {
                let mut app = self.load_application("id", req.id.as_ref()).await?;
                if let Some(name) = req.name.clone() {
                    if name.is_empty() {
                        return Err(ProjectError::MissingField("name").into());
                    }
                    app.name = name;
                }
                if let Some(operated) = req.operated_by_organization
                    && operated != app.operated_by_organization
                {
                    if app.system.is_some() {
                        return Err(ProjectError::SystemManaged {
                            application: app.id,
                            what: "who operates it follows the deployment",
                        }
                        .into());
                    }
                    if operated
                        && self
                            .storage
                            .oauth2_client_of_application(app.id)
                            .await?
                            .is_some_and(|client| client.participant_admission.is_some())
                    {
                        return Err(site_operated_elsewhere("operated_by_organization").into());
                    }
                    app.operated_by_organization = operated;
                }
                if let Some(requested) = &req.pages {
                    if app.system.is_some() {
                        return Err(ProjectError::SystemManaged {
                            application: app.id,
                            what: "its pages follow the deployment",
                        }
                        .into());
                    }
                    let pages = self.registered_pages(requested, app.pages.as_ref()).await?;
                    if pages.is_some()
                        && self
                            .storage
                            .oauth2_client_of_application(app.id)
                            .await?
                            .is_some_and(|client| client.participant_admission.is_some())
                    {
                        return Err(pages::site_has_no_pages().into());
                    }
                    app.pages = pages;
                }
                if req.end_previous_pages {
                    app.pages = app.pages.map(model::ApplicationPages::end_previous);
                }
                app.updated_at = jiff::Timestamp::now();
                // The application as this edit leaves it: the store applies
                // the edit only to the revision it was read at.
                let mut left = app.clone();
                left.revision += 1;
                let view = self.application_view(&left).await?;
                let ctx = MutationContext::from(
                    AuditEntry::admin(
                        caller.profile_id.to_string(),
                        "application.update",
                        app.id.to_string(),
                    )
                    .with_metadata(pages::audited(&app)),
                )
                .with_operation(command.completion(view.encode_to_vec()));
                if !self.storage.update_application(&app, ctx).await? {
                    // Deleted meanwhile, or changed since it was read.
                    return Err(match self.storage.get_application(app.id).await {
                        Ok(None) => ProjectError::ApplicationNotFound(app.id),
                        Ok(Some(_)) => ProjectError::ChangedConcurrently,
                        Err(e) => ProjectError::Store(e),
                    }
                    .into());
                }
                Ok(view)
            })
            .await
            .map_err(CommandError::refusal)
    }

    pub async fn update_client_role(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: UpdateClientRoleRequest,
    ) -> Result<Application, ProjectError> {
        Self::admin(caller)?;
        // A retry of a completed edit answers with the application as that
        // edit left it, and never applies the edit again over a later one.
        let command =
            KeyedCommand::by_profile::<keyed::UpdateClientRole>(caller.profile_id, operation, &req);
        command
            .execute(&*self.storage, || {
                self.edit_client(caller, &command, req.clone())
            })
            .await
            .map_err(CommandError::refusal)
    }

    /// Replace the secret of a client that authenticates with one; the new
    /// secret is handed back beside the response, and the one before no
    /// longer authenticates the client from the commit on. Nothing else about
    /// the client changes. A retry answers with the application, without the
    /// secret, and rotates nothing: a secret lost with its answer is replaced
    /// by a new rotation.
    pub async fn rotate_client_secret(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: RotateClientSecretRequest,
    ) -> Result<Issued<CreateApplicationResponse>, ProjectError> {
        Self::admin(caller)?;
        let command = KeyedCommand::by_profile::<keyed::RotateClientSecret>(
            caller.profile_id,
            operation,
            &req,
        );
        let mut issued = None;
        let response = command
            .execute(&*self.storage, || async {
                let mut client = self.load_client(&req.client_id).await?;
                if self.is_system(client.application_id).await? {
                    return Err(ProjectError::SystemManaged {
                        application: client.application_id,
                        what: "only its client's activity may change",
                    }
                    .into());
                }
                if !client.authenticates_with_secret() {
                    return Err(ProjectError::ClientHoldsNoSecret(client.client_id).into());
                }
                let secret = generate_client_secret();
                client.client_secret_hash = Some(hash_secret(secret.expose_secret())?.into_bytes());
                client.client_secret_expires_at = None;
                let recorded = CreateApplicationResponse {
                    application: Some(self.application_after_edit(&client).await?),
                    client_secret: String::new(),
                };
                let ctx = admin_ctx(caller, "client.rotate_secret", client.client_id.clone())
                    .with_operation(command.completion(recorded.encode_to_vec()));
                if !self.storage.update_oauth2_client(&client, ctx).await? {
                    return Err(self.client_update_refused(&client.client_id).await.into());
                }
                info!("Replaced the secret of client {}", client.client_id);
                issued = Some(secret);
                Ok(recorded)
            })
            .await?;
        Ok(Issued {
            response,
            client_secret: issued,
        })
    }

    pub async fn delete_application(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: DeleteApplicationRequest,
    ) -> Result<(), ProjectError> {
        Self::admin(caller)?;
        let id: ApplicationId = wire_id(req.id.as_ref(), "id")?;
        // Deleting it would only bring it back, with new identifiers, at the
        // next start; an integration is disabled instead.
        if self
            .storage
            .get_application(id)
            .await?
            .is_some_and(|app| app.system.is_some())
        {
            return Err(ProjectError::SystemManaged {
                application: id,
                what: "it cannot be deleted",
            });
        }
        // A retry of a completed deletion answers as the deletion did.
        let command = KeyedCommand::by_profile::<keyed::DeleteApplication>(
            caller.profile_id,
            operation,
            &req,
        );
        command
            .execute(&*self.storage, || async {
                let ctx = admin_ctx(caller, "application.delete", id.to_string())
                    .with_operation(command.completion(().encode_to_vec()));
                // Its sessions end with it: each owes its client's logout and
                // the revocation that stops its tokens in every process.
                let end = sid_core::models::SessionEnd::new(
                    sid_core::models::RevocationReason::Admin,
                    caller.profile_id.to_string(),
                );
                let Some(ended) = self.storage.delete_application(id, &end, ctx).await? else {
                    return Err(ProjectError::ApplicationNotFound(id).into());
                };
                info!("Deleted application {} ending {} sessions", id, ended.len());
                Ok(())
            })
            .await
            .map_err(CommandError::refusal)
    }

    /// Add a client role to an application; its secret, if one is issued, is
    /// handed back beside the response. A retry answers with the application
    /// and its client, without the secret: SID keeps only its hash, and a
    /// retry issues nothing new.
    pub async fn add_client_role(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: AddClientRoleRequest,
    ) -> Result<Issued<CreateApplicationResponse>, ProjectError> {
        Self::admin(caller)?;
        let command =
            KeyedCommand::by_profile::<keyed::AddClientRole>(caller.profile_id, operation, &req);
        let mut issued = None;
        let response = command
            .execute(&*self.storage, || async {
                let app = self
                    .load_application("application_id", req.application_id.as_ref())
                    .await?;
                let settings = req
                    .settings
                    .clone()
                    .ok_or(ProjectError::MissingField("settings"))?;
                if app.operated_by_organization && settings.participant_admission.is_some() {
                    return Err(site_operated_elsewhere("settings.participant_admission").into());
                }
                if app.pages.is_some() && settings.participant_admission.is_some() {
                    return Err(pages::site_has_no_pages().into());
                }
                let site = self.site_client(&settings, None).await?;
                // A federation site's application is its client alone: its
                // resources live at its own installation, not here.
                if site.is_some()
                    && self
                        .storage
                        .protected_resource_of_application(app.id)
                        .await?
                        .is_some()
                {
                    return Err(invalid_field(
                        "settings.participant_admission",
                        "a federation site's application has no resource role here",
                    )
                    .into());
                }
                let (client, client_secret) = self.new_client(&app, settings, site)?;
                self.agreed_algorithm_signed(&client).await?;
                // The application as this addition leaves it: its stored
                // roles and the new client.
                let mut view = self.application_view(&app).await?;
                view.client = Some(self.client_view(&client).await?);
                let recorded = CreateApplicationResponse {
                    application: Some(view),
                    client_secret: String::new(),
                };
                let ctx = admin_ctx(caller, "client.create", client.client_id.clone())
                    .with_operation(command.completion(recorded.encode_to_vec()));
                self.storage
                    .create_oauth2_client(&client, ctx)
                    .await
                    .map_err(|e| match e {
                        // The client id is freshly generated: the role is taken.
                        SidError::Conflict(_) => Effect::from(ProjectError::RoleExists {
                            application: app.id,
                            role: "client",
                        }),
                        e => Effect::from(e),
                    })?;
                info!(
                    "Added client role {} to application {}",
                    client.client_id, app.id
                );
                issued = client_secret;
                Ok(recorded)
            })
            .await?;
        Ok(Issued {
            response,
            client_secret: issued,
        })
    }

    pub async fn add_resource_role(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: AddResourceRoleRequest,
    ) -> Result<Application, ProjectError> {
        Self::admin(caller)?;
        // A retry of a completed addition answers with the application as it
        // left it, and never adds a second resource.
        let command =
            KeyedCommand::by_profile::<keyed::AddResourceRole>(caller.profile_id, operation, &req);
        command
            .execute(&*self.storage, || async {
                let app = self
                    .load_application("application_id", req.application_id.as_ref())
                    .await?;
                let settings = req
                    .settings
                    .clone()
                    .ok_or(ProjectError::MissingField("settings"))?;
                let resource = self.new_resource(&app, ADD_RESOURCE_FIELDS, settings)?;
                let mut view = self.application_view(&app).await?;
                view.resource = Some(self.resource_view(&resource).await?);
                let ctx = admin_ctx(caller, "resource.create", resource.id.to_string())
                    .with_operation(command.completion(view.encode_to_vec()));
                if let Err(e) = self.storage.create_protected_resource(&resource, ctx).await {
                    return Err(match e {
                        SidError::Conflict(_) => self
                            .resource_conflict(app.id, &resource.indicator)
                            .await
                            .into(),
                        e => e.into(),
                    });
                }
                info!(
                    "Added resource role {} ({}) to application {}",
                    resource.id, resource.indicator, app.id
                );
                Ok(view)
            })
            .await
            .map_err(CommandError::refusal)
    }

    pub async fn update_resource_role(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: UpdateResourceRoleRequest,
    ) -> Result<v1::ProtectedResource, ProjectError> {
        Self::admin(caller)?;
        // A retry of a completed edit answers with the resource as that edit
        // left it, and never applies it again over a later edit.
        let command = KeyedCommand::by_profile::<keyed::UpdateResourceRole>(
            caller.profile_id,
            operation,
            &req,
        );
        command
            .execute(&*self.storage, || {
                self.edit_resource(caller, &command, req.clone())
            })
            .await
            .map_err(CommandError::refusal)
    }

    pub async fn set_resource_access(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: SetResourceAccessRequest,
    ) -> Result<v1::ResourceAccess, ProjectError> {
        Self::admin(caller)?;
        // A retry of a completed grant answers with the access it set, and
        // never sets those scopes again over a later change.
        let command = KeyedCommand::by_profile::<keyed::SetResourceAccess>(
            caller.profile_id,
            operation,
            &req,
        );
        command
            .execute(&*self.storage, || {
                self.grant_access(caller, &command, req.clone())
            })
            .await
            .map_err(CommandError::refusal)
    }

    pub async fn remove_resource_access(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: RemoveResourceAccessRequest,
    ) -> Result<(), ProjectError> {
        Self::admin(caller)?;
        if req.client_id.is_empty() {
            return Err(ProjectError::MissingField("client_id"));
        }
        let resource: ResourceId = wire_id(req.resource_id.as_ref(), "resource_id")?;
        if let Some(app) = self.system_client(&req.client_id).await? {
            return Err(ProjectError::SystemManaged {
                application: app,
                what: "its client's access follows the integration",
            });
        }
        // A retry of a completed removal never removes a grant made after it.
        let command = KeyedCommand::by_profile::<keyed::RemoveResourceAccess>(
            caller.profile_id,
            operation,
            &req,
        );
        command
            .execute(&*self.storage, || async {
                let ctx = admin_ctx(
                    caller,
                    "resource_access.remove",
                    format!("{}:{}", req.client_id, resource),
                )
                .with_operation(command.completion(().encode_to_vec()));
                // Removing access the client does not have leaves the state
                // asked for.
                self.storage
                    .remove_resource_access(&req.client_id, resource, ctx)
                    .await?;
                Ok(())
            })
            .await
            .map_err(CommandError::refusal)
    }

    pub async fn list_resource_access(
        &self,
        caller: &Caller,
        req: ListResourceAccessRequest,
    ) -> Result<ListResourceAccessResponse, ProjectError> {
        use sid_proto::sid::v1::list_resource_access_request::Subject;
        Self::admin(caller)?;
        let access = match req.subject {
            Some(Subject::ClientId(client_id)) if !client_id.is_empty() => {
                self.storage
                    .list_resource_access_by_client(&client_id)
                    .await?
            }
            Some(Subject::ResourceId(id)) => {
                let resource: ResourceId = wire_id(Some(&id), "resource_id")?;
                self.storage
                    .list_resource_access_by_resource(resource)
                    .await?
            }
            _ => return Err(ProjectError::SubjectRequired),
        };
        Ok(ListResourceAccessResponse {
            access: access.iter().map(access_to_proto).collect(),
        })
    }

    // ── Role management ─────────────────────────────────────────────

    pub async fn add_role(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: AddRoleRequest,
    ) -> Result<v1::Role, ProjectError> {
        Self::admin(caller)?;
        let project_id = wire_id(req.project_id.as_ref(), "project_id")?;

        if req.key.is_empty() {
            return Err(ProjectError::MissingField("key"));
        }
        if req.display_name.is_empty() {
            return Err(ProjectError::MissingField("display_name"));
        }

        // A retry of a completed addition answers with the role it added,
        // never as a conflict with that role.
        let command =
            KeyedCommand::by_profile::<keyed::AddRole>(caller.profile_id, operation, &req);
        command
            .execute(&*self.storage, || async {
                self.storage
                    .get_project(project_id)
                    .await?
                    .ok_or(ProjectError::ProjectNotFound(project_id))?;

                let mut role = Role::new(project_id, &req.key, &req.display_name);
                role.description = req.description.clone();
                role.group = req.group.clone();
                role.permissions = req.permissions.clone();
                let view = role_to_proto(&role);
                let ctx = admin_ctx(caller, "role.create", role.id.to_string())
                    .with_operation(command.completion(view.encode_to_vec()));

                // The store rejects a second role with this key or display name.
                self.storage
                    .create_role(&role, ctx)
                    .await
                    .map_err(|e| match e {
                        SidError::Conflict(_) => {
                            Effect::from(ProjectError::RoleTaken(req.key.clone()))
                        }
                        other => Effect::from(other),
                    })?;
                info!("Added role '{}' to project {project_id}", role.key);
                Ok(view)
            })
            .await
            .map_err(CommandError::refusal)
    }

    pub async fn remove_role(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: RemoveRoleRequest,
    ) -> Result<(), ProjectError> {
        Self::admin(caller)?;
        let role_id: RoleId = wire_id(req.role_id.as_ref(), "role_id")?;
        // An absent project leaves the role's own project; a named one must be it.
        let project_id: Option<ProjectId> = req
            .project_id
            .as_ref()
            .map(|id| wire_id(Some(id), "project_id"))
            .transpose()?;

        // A retry of a completed removal answers as the removal did.
        let command =
            KeyedCommand::by_profile::<keyed::RemoveRole>(caller.profile_id, operation, &req);
        command
            .execute(&*self.storage, || async {
                // Verify role exists and belongs to the specified project
                let role = self
                    .storage
                    .get_role(role_id)
                    .await?
                    .ok_or(ProjectError::RoleNotFound(role_id))?;
                if project_id.is_some_and(|project| project != role.project_id) {
                    return Err(ProjectError::RoleNotFound(role_id).into());
                }
                let ctx = admin_ctx(caller, "role.delete", role_id.to_string())
                    .with_operation(command.completion(().encode_to_vec()));
                self.storage.delete_role(role_id, ctx).await?;
                info!("Removed role {} from project {}", role_id, role.project_id);
                Ok(())
            })
            .await
            .map_err(CommandError::refusal)
    }

    // ── Dynamic Client Registration (RFC 7591) ──────────────────────

    /// Whether clients register here under the issuer `handle` names: a
    /// transport checks this before it reads the registrant's token, so an
    /// unknown issuer is refused as such.
    pub fn check_registration_issuer(&self, handle: &str) -> Result<(), ProjectError> {
        self.registering_issuer(handle).map(|_| ())
    }

    /// Register a client with the initial access token `iat_token` its
    /// registrant presents.
    pub async fn register_client(
        &self,
        iat_token: &str,
        mut req: RegisterClientRequest,
    ) -> Result<RegisterClientResponse, ProjectError> {
        let issuer = self.registering_issuer(&req.issuer_handle)?.clone();
        let iat_hash = sha256_hash(iat_token.as_bytes());

        let iat = self
            .storage
            .get_initial_access_token_by_hash(&iat_hash)
            .await?
            .ok_or(ProjectError::IatUnusable)?;

        dcr::apply_metadata_defaults(&mut req.grant_types, &mut req.response_types);

        let app_type = proto_to_app_type(req.application_type);
        let dcr_req = dcr::ClientRegistrationRequest {
            client_name: req.client_name.clone(),
            redirect_uris: req.redirect_uris.clone(),
            grant_types: req.grant_types.clone(),
            response_types: req.response_types.clone(),
            token_endpoint_auth_method: requested_auth_method(req.token_endpoint_auth_method)?,
            application_type: app_type,
            subject_type: requested_subject_type(req.subject_type)?,
            sector_identifier_uri: req.sector_identifier_uri.clone(),
            contacts: req.contacts.clone(),
            scope: req.scope.clone(),
            post_logout_redirect_uris: req.post_logout_redirect_uris.clone(),
        };

        // Validate request structure; incompatible subject metadata is refused
        // before any credential is generated or anything is written.
        dcr::validate_registration_request(&dcr_req)
            .map_err(|e| dcr_refusal(e, RegistrationCheck::Metadata))?;
        let id_token_signed_response_alg =
            requested_id_token_algorithm(req.id_token_signed_response_alg)?;

        // Validate IAT constraints
        dcr::validate_iat_constraints(&iat, &dcr_req)
            .map_err(|e| dcr_refusal(e, RegistrationCheck::TokenPolicy))?;

        // The whole UUIDv7: its random part is what makes the identifier unique.
        let client_id = format!("dyn_{}", uuid::Uuid::now_v7().simple());
        let needs_secret = matches!(
            dcr_req.token_endpoint_auth_method,
            model::TokenEndpointAuthMethod::ClientSecretPost
                | model::TokenEndpointAuthMethod::ClientSecretBasic
        );
        let (client_secret, secret_hash) = if needs_secret {
            let secret = generate_client_secret();
            let hash = hash_secret(secret.expose_secret())?;
            (Some(secret), Some(hash.into_bytes()))
        } else {
            (None, None)
        };

        // Generate Registration Access Token (RFC 7592)
        let rat = generate_client_secret();
        let rat_hash = sha256_hash(rat.expose_secret().as_bytes());

        let now = jiff::Timestamp::now();
        // Enforce registration policy: AdminApproval = client created inactive.
        let policy = model::RegistrationPolicy::default(); // CE default.
        let client_active = match policy {
            model::RegistrationPolicy::AdminApproval => false,
            model::RegistrationPolicy::Authenticated => true,
        };

        // A registration creates a client role of a new application, never a
        // resource or access to one.
        let app = model::Application {
            id: ApplicationId::generate(),
            project_id: iat.project_id,
            name: req.client_name.clone(),
            system: None,
            operated_by_organization: false,
            pages: None,
            revision: 0,
            created_at: now,
            updated_at: now,
        };
        let client = OAuth2Client {
            client_id: client_id.clone(),
            project_id: iat.project_id,
            application_id: app.id,
            default_resource: None,
            application_type: app_type,
            client_secret_hash: secret_hash,
            jwks: requested_jwks(req.jwks.as_deref())?,
            // Dynamic registration (RFC 7591) never registers another
            // organization's federation site: that is the administrator's.
            participant_admission: None,
            redirect_uris: req.redirect_uris,
            allowed_scopes: req.scope,
            grant_types: req.grant_types,
            client_name: req.client_name,
            logo_uri: None,
            active: client_active,
            token_endpoint_auth_method: dcr_req.token_endpoint_auth_method,
            response_types: req.response_types,
            subject_type: dcr_req.subject_type,
            id_token_signed_response_alg,
            sector_identifier_uri: req.sector_identifier_uri,
            contacts: req.contacts,
            client_id_issued_at: now,
            client_secret_expires_at: None,
            registration_iat: Some(iat.id),
            registration_access_token_hash: Some(rat_hash),
            required_acr: None,
            required_amr: vec![],
            enforcement_mode: model::EnforcementMode::Audit,
            min_device_assurance: None,
            require_verified_email: None,
            require_verified_phone: None,
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            backchannel_logout_retries: sid_core::models::LogoutRetries::DEFAULT,
            post_logout_redirect_uris: req.post_logout_redirect_uris,
            // The issuer's default settings, and what the client declares for
            // itself (RFC 9449 §5.2): true requires a proof of it, absent or
            // false requires none.
            dpop: model::DpopPolicy {
                client_bound: req.dpop_bound_access_tokens.unwrap_or(false),
                ..model::DpopPolicy::default()
            },
            claim_mappings: vec![],
            claim_requests: vec![],
            login_strategy: LoginStrategy::LocalFirst,
            show_federation_button: true,
            federation_timeout_ms: 500,
            unified_input: false,
            // The organization the issuer serves: its registration access
            // token manages it only under this issuer.
            org_id: Some(issuer.recipient_org),
            revision: 0,
            created_at: now,
        };
        // A client that could never authenticate by the method it names is
        // not registered (RFC 7591 §2: `private_key_jwt` needs `jwks`).
        if let Some(problem) = client.credential_problem() {
            return Err(metadata_refusal("token_endpoint_auth_method", problem));
        }
        // An OpenID client's algorithm left out is RS256 all the same: an
        // issuer that signs none refuses the registration rather than agree
        // another (OIDC Registration 1.0 §2).
        self.issuer_signs(&self.issuer, &client).await?;

        // One transaction: the token's use is counted under a lock and the
        // client inserted, so concurrent registrations cannot exceed the limit
        // and a failure leaves neither.
        self.storage
            .register_dynamic_client(
                &app,
                &client,
                iat.id,
                // The actor is the holder of the initial access token, not
                // the administrator who created it.
                AuditEntry::machine(
                    format!("iat:{}", iat.id),
                    "dcr.register",
                    client.client_id.clone(),
                )
                .into(),
            )
            .await
            .map_err(|e| match e {
                // Used up, or revoked or expired between the check above and
                // the lock: the token no longer registers clients.
                SidError::InvalidState(_)
                | SidError::Revoked(_)
                | SidError::Expired(_)
                | SidError::NotFound(_) => ProjectError::IatUnusable,
                e => ProjectError::Store(e),
            })?;

        info!("DCR: registered client '{}' via IAT {}", client_id, iat.id);

        Ok(RegisterClientResponse {
            client: Some(self.client_view(&client).await?),
            client_secret: client_secret.map(|s| s.expose_secret().clone()),
            registration_access_token: rat.expose_secret().clone(),
        })
    }

    /// The client its registration access token `rat` manages.
    pub async fn get_registered_client(
        &self,
        rat: &str,
        req: GetRegisteredClientRequest,
    ) -> Result<OAuthClient, ProjectError> {
        let managed = self
            .verify_registration_access_token(rat, &req.client_id, &req.issuer_handle)
            .await?;
        self.client_view(managed.client()).await
    }

    /// Replace the metadata of the client its registration access token
    /// `rat` manages (RFC 7592 §2.2), the one update every entry shares: the
    /// client at the address (`req.client_id`) is loaded under its issuer and
    /// its token verified; then the shared admission decides the client ID
    /// the request carries (`client_id`: the single ID of
    /// `UpdateRegisteredClientRequest`, or the separate metadata ID of
    /// `RegistrationRequest`, absent or not) and a secret sent back; then the new
    /// metadata is checked and committed.
    pub async fn update_registered_client(
        &self,
        rat: &str,
        req: UpdateRegisteredClientRequest,
        client_id: sid_authn::registered_client::UpdateClientId<'_>,
    ) -> Result<OAuthClient, ProjectError> {
        let managed = self
            .verify_registration_access_token(rat, &req.client_id, &req.issuer_handle)
            .await?;
        let sent_secret = req
            .client_secret
            .as_deref()
            .map(secrecy::SecretString::from);
        managed
            .admit_update(client_id, sent_secret.as_ref())
            .map_err(|refusal| match refusal {
                sid_authn::registered_client::UpdateRefusal::OtherClient => {
                    metadata_refusal("client_id", refusal.to_string())
                }
                sid_authn::registered_client::UpdateRefusal::SecretMismatch => {
                    metadata_refusal("client_secret", refusal.to_string())
                }
            })?;
        let current = managed.into_client();

        // Subject metadata the request sets is checked first: an incompatible
        // value refuses the whole update (RFC 7592 §2.2), valid edits included.
        let requested_subject = req.subject_type.map(requested_subject_type).transpose()?;
        dcr::check_subject_metadata(
            requested_subject.unwrap_or(model::SubjectType::Public),
            req.sector_identifier_uri.as_deref(),
        )
        .map_err(|e| dcr_refusal(e, RegistrationCheck::Metadata))?;
        if requested_subject.is_some_and(|requested| requested != current.subject_type) {
            return Err(ProjectError::SubjectMigrationRequired(
                current.client_id.clone(),
            ));
        }

        // RFC 7592 §2.2: the request carries the client's whole metadata and
        // a field left out is removed, so every field is replaced; an absent
        // authentication method is the RFC 7591 §2 default.
        let mut client = current.clone();
        client.client_name = req.client_name.unwrap_or_default();
        client.redirect_uris = req.redirect_uris;
        client.grant_types = req.grant_types;
        client.response_types = req.response_types;
        dcr::apply_metadata_defaults(&mut client.grant_types, &mut client.response_types);
        client.token_endpoint_auth_method =
            requested_auth_method(req.token_endpoint_auth_method.unwrap_or_default())?;
        // A client that becomes public keeps no secret it could be asked for.
        if client.is_public() {
            client.client_secret_hash = None;
        }
        client.jwks = requested_jwks(req.jwks.as_deref())?;
        client.contacts = req.contacts;
        client.allowed_scopes = req.scope;
        client.post_logout_redirect_uris = req.post_logout_redirect_uris;
        // Replaced like the rest: left out, the client agrees RS256.
        client.id_token_signed_response_alg =
            requested_id_token_algorithm(req.id_token_signed_response_alg)?;
        self.agreed_algorithm_signed(&client).await?;
        // The client's own DPoP declaration is replaced like any metadata it
        // sends (left out: none); the issuer's mode and proof age limit are
        // not the client's to edit and stay. Declaring itself bound while the
        // issuer turned DPoP off refuses the whole update (RFC 7592 §2.2).
        client
            .dpop
            .declare(req.dpop_bound_access_tokens.unwrap_or(false))
            .map_err(|e| metadata_refusal("dpop_bound_access_tokens", e.to_string()))?;

        self.check_client_update(&current, &client).await?;

        // The client manages itself with its registration access token.
        let ctx = AuditEntry::machine(
            client.client_id.clone(),
            "dcr.update",
            client.client_id.clone(),
        )
        .into();
        // What an administrator stated of the application was about where it
        // was delivered then. A client sending its users or tokens anywhere
        // new ends that statement; an administrator makes it again.
        let updated = if delivers_elsewhere(&current, &client) {
            self.storage
                .update_client_ending_own_operation(&client, ctx)
                .await?
        } else {
            self.storage.update_oauth2_client(&client, ctx).await?
        };
        if !updated {
            return Err(self.client_update_refused(&client.client_id).await);
        }
        client.revision += 1;

        self.client_view(&client).await
    }

    /// Delete the client its registration access token `rat` manages.
    pub async fn delete_registered_client(
        &self,
        rat: &str,
        req: DeleteRegisteredClientRequest,
    ) -> Result<(), ProjectError> {
        let client = self
            .verify_registration_access_token(rat, &req.client_id, &req.issuer_handle)
            .await?
            .into_client();

        self.storage
            .delete_oauth2_client(
                &client.client_id,
                // The client manages itself with its registration access token.
                AuditEntry::machine(
                    client.client_id.clone(),
                    "dcr.delete",
                    client.client_id.clone(),
                )
                .into(),
            )
            .await?;

        info!("DCR: deleted client '{}'", client.client_id);
        Ok(())
    }

    // ── Initial Access Token management ──────────────────────────────

    /// Create an initial access token; its value is handed back beside the
    /// recorded response. A retry answers with the token it created, without
    /// its value: SID keeps only its hash, and a retry creates no second
    /// token.
    pub async fn create_initial_access_token(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: CreateInitialAccessTokenRequest,
    ) -> Result<CreateInitialAccessTokenResponse, ProjectError> {
        Self::admin(caller)?;
        let project_id = wire_id(req.project_id.as_ref(), "project_id")?;

        let command = KeyedCommand::by_profile::<keyed::CreateInitialAccessToken>(
            caller.profile_id,
            operation,
            &req,
        );
        let mut issued = None;
        let mut response = command
            .execute(&*self.storage, || async {
                self.storage
                    .get_project(project_id)
                    .await?
                    .ok_or(ProjectError::ProjectNotFound(project_id))?;

                let expires_in = if req.expires_in_seconds > 0 {
                    jiff::SignedDuration::from_secs(req.expires_in_seconds)
                } else {
                    jiff::SignedDuration::from_hours(24) // default 24h
                };
                let token_value = generate_client_secret();
                let token_hash = sha256_hash(token_value.expose_secret().as_bytes());
                let now = jiff::Timestamp::now();
                let expires_at = now
                    .checked_add(expires_in)
                    .map_err(|_| invalid_field("expires_in_seconds", "too far in the future"))?;
                let token = InitialAccessToken {
                    id: InitialAccessTokenId::generate(),
                    token_hash,
                    project_id,
                    max_clients: req.max_clients,
                    clients_registered: 0,
                    allowed_scopes: req.allowed_scopes.clone(),
                    allowed_grant_types: req.allowed_grant_types.clone(),
                    allowed_redirect_patterns: req.allowed_redirect_patterns.clone(),
                    expires_at,
                    created_at: now,
                    created_by: caller.profile_id,
                    revoked: false,
                };
                let recorded = CreateInitialAccessTokenResponse {
                    token: Some(iat_to_proto(&token)),
                    token_value: String::new(),
                };
                let ctx = admin_ctx(caller, "iat.create", token.id.to_string())
                    .with_operation(command.completion(recorded.encode_to_vec()));
                self.storage
                    .create_initial_access_token(&token, ctx)
                    .await?;
                info!(
                    "Created IAT {} for project {} (max_clients: {}, expires: {})",
                    token.id, project_id, token.max_clients, token.expires_at
                );
                issued = Some(token_value);
                Ok(recorded)
            })
            .await?;
        if let Some(value) = issued {
            response.token_value = value.expose_secret().clone();
        }
        Ok(response)
    }

    pub async fn list_initial_access_tokens(
        &self,
        caller: &Caller,
        req: ListInitialAccessTokensRequest,
    ) -> Result<ListInitialAccessTokensResponse, ProjectError> {
        Self::admin(caller)?;
        let project_id = wire_id(req.project_id.as_ref(), "project_id")?;

        let tokens = self
            .storage
            .list_initial_access_tokens_by_project(project_id)
            .await?;

        Ok(ListInitialAccessTokensResponse {
            tokens: tokens.iter().map(iat_to_proto).collect(),
        })
    }

    pub async fn revoke_initial_access_token(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: RevokeInitialAccessTokenRequest,
    ) -> Result<(), ProjectError> {
        Self::admin(caller)?;
        let token_id: InitialAccessTokenId = wire_id(req.id.as_ref(), "id")?;

        // A retry of a completed revocation answers as the revocation did.
        let command = KeyedCommand::by_profile::<keyed::RevokeInitialAccessToken>(
            caller.profile_id,
            operation,
            &req,
        );
        command
            .execute(&*self.storage, || async {
                self.storage
                    .get_initial_access_token(token_id)
                    .await?
                    .ok_or(ProjectError::IatNotFound(token_id))?;
                let ctx = admin_ctx(caller, "iat.revoke", token_id.to_string())
                    .with_operation(command.completion(().encode_to_vec()));
                self.storage
                    .revoke_initial_access_token(token_id, ctx)
                    .await?;
                info!("Revoked IAT {}", token_id);
                Ok(())
            })
            .await
            .map_err(CommandError::refusal)
    }

    // ── The bodies of keyed commands, run once under their keys ─────

    /// Create the application CreateApplication describes, recording it
    /// without its client secret; the secret is returned beside the record.
    async fn new_application(
        &self,
        caller: &Caller,
        command: &KeyedCommand,
        req: CreateApplicationRequest,
    ) -> Result<(CreateApplicationResponse, Option<SecretBox<String>>), Effect<ProjectError>> {
        let project_id = wire_id(req.project_id.as_ref(), "project_id")?;
        self.storage
            .get_project(project_id)
            .await?
            .ok_or(ProjectError::ProjectNotFound(project_id))?;

        let requested_org: Option<model::OrgId> = req
            .org_id
            .as_ref()
            .map(|id| wire_id(Some(id), "org_id"))
            .transpose()?;
        if req.name.is_empty() {
            return Err(ProjectError::MissingField("name").into());
        }
        // An application is a client, a protected resource, or both.
        if req.client.is_none() && req.resource.is_none() {
            return Err(ProjectError::RoleRequired.into());
        }
        let site = match &req.client {
            Some(settings) => self.site_client(settings, requested_org).await?,
            None => None,
        };
        // Every other application belongs to the installation's organization;
        // a request naming another one names an organization that is not here.
        if site.is_none()
            && let Some(requested) = requested_org
            && requested != self.org
        {
            return Err(invalid_field(
                "org_id",
                format!("organization {requested} is not this installation's"),
            )
            .into());
        }
        // A federation site's application is its client alone: its resources
        // live at its own installation.
        if site.is_some() && req.resource.is_some() {
            return Err(invalid_field(
                "resource",
                "a federation site's application has no resource role here",
            )
            .into());
        }
        if site.is_some() && req.operated_by_organization {
            return Err(site_operated_elsewhere("operated_by_organization").into());
        }
        let pages = match &req.pages {
            Some(requested) => self.registered_pages(requested, None).await?,
            None => None,
        };
        if site.is_some() && pages.is_some() {
            return Err(pages::site_has_no_pages().into());
        }

        let now = jiff::Timestamp::now();
        let app = model::Application {
            id: ApplicationId::generate(),
            project_id,
            name: req.name,
            system: None,
            operated_by_organization: req.operated_by_organization,
            pages,
            revision: 0,
            created_at: now,
            updated_at: now,
        };
        let resource = req
            .resource
            .map(|settings| self.new_resource(&app, CREATE_RESOURCE_FIELDS, settings))
            .transpose()?;
        let (client, client_secret) = match req.client {
            Some(settings) => {
                let (client, secret) = self.new_client(&app, settings, site)?;
                self.agreed_algorithm_signed(&client).await?;
                (Some(client), secret)
            }
            None => (None, None),
        };

        let recorded = CreateApplicationResponse {
            application: Some(
                self.application_with(&app, client.as_ref(), resource.as_ref())
                    .await?,
            ),
            client_secret: String::new(),
        };
        let ctx = MutationContext::from(
            AuditEntry::admin(
                caller.profile_id.to_string(),
                "application.create",
                app.id.to_string(),
            )
            .with_metadata(pages::audited(&app)),
        )
        .with_operation(command.completion(recorded.encode_to_vec()));
        self.storage
            .create_application(&app, client.as_ref(), resource.as_ref(), ctx)
            .await
            .map_err(|e| match (e, &resource) {
                // Every other key is freshly generated: the indicator is taken.
                (SidError::Conflict(_), Some(resource)) => {
                    Effect::from(ProjectError::IndicatorTaken(resource.indicator.clone()))
                }
                (e, _) => Effect::from(e),
            })?;

        info!("Created application {} in project {project_id}", app.id);
        Ok((recorded, client_secret))
    }

    /// Apply an UpdateClientRole edit to the revision it read, recording the
    /// application as the edit leaves it.
    async fn edit_client(
        &self,
        caller: &Caller,
        command: &KeyedCommand,
        req: UpdateClientRoleRequest,
    ) -> Result<Application, Effect<ProjectError>> {
        let mut client = self.load_client(&req.client_id).await?;
        // Only the activity of an integration's client is the administrator's.
        let edits_settings = req.default_resource.is_some()
            || req.name.is_some()
            || !req.redirect_uris.is_empty()
            || !req.allowed_scopes.is_empty()
            || !req.grant_types.is_empty()
            || req.subject_type.is_some()
            || req.post_logout_redirect_uris.is_some()
            || req.claim_requests.is_some()
            || req.claim_mappings.is_some()
            || req.backchannel_logout_retries.is_some()
            || req.backchannel_logout.is_some()
            || req.participant_admission.is_some();
        if edits_settings && self.is_system(client.application_id).await? {
            return Err(ProjectError::SystemManaged {
                application: client.application_id,
                what: "only its client's activity may change",
            }
            .into());
        }

        // A default target is one this client already has access to: a
        // default never grants access by itself.
        if let Some(requested) = &req.default_resource {
            client.default_resource = match &requested.resource_id {
                None => None,
                Some(id) => {
                    let resource = self
                        .load_resource("default_resource.resource_id", Some(id))
                        .await?;
                    let access = self
                        .storage
                        .resource_access(&client.client_id, resource.id)
                        .await?;
                    if access.is_none() {
                        return Err(invalid_field(
                            "default_resource",
                            "the client has no access to this resource",
                        )
                        .into());
                    }
                    Some(resource.id)
                }
            };
        }

        if let Some(name) = req.name {
            client.client_name = name;
        }
        if !req.redirect_uris.is_empty() {
            // A federation site's one callback is its admitted mount's: it is
            // never retyped, or a real organization could be paired with
            // another callback.
            if client.participant_admission.is_some() {
                return Err(invalid_field(
                    "redirect_uris",
                    "a federation site's callback comes from its admission",
                )
                .into());
            }
            client.redirect_uris = req.redirect_uris;
        }
        // Newer evidence of the same site, such as after its participant
        // certificate was replaced: who the client is does not change.
        if let Some(statement) = req.participant_admission {
            self.admission_of_registered_site(&client, &statement)
                .await?;
            client.participant_admission = Some(statement);
        }
        if !req.allowed_scopes.is_empty() {
            client.allowed_scopes = req.allowed_scopes;
        }
        if !req.grant_types.is_empty() {
            client.grant_types = req.grant_types;
        }
        if let Some(active) = req.active {
            client.active = active;
        }
        if let Some(list) = req.post_logout_redirect_uris {
            dcr::validate_post_logout_redirect_uris(&list.uris, client.application_type)
                .map_err(|e| invalid_field("post_logout_redirect_uris", e.to_string()))?;
            client.post_logout_redirect_uris = list.uris;
        }
        if let Some(list) = req.claim_requests {
            client.claim_requests = crate::oauth::consent::claim_requests_from_wire(list.requests)
                .map_err(|e| invalid_field("claim_requests", e))?;
        }
        // Replaced as a whole when given; a refused list changes nothing.
        if let Some(list) = req.claim_mappings {
            client.claim_mappings = mappings::claim_mappings_from_wire(list.mappings)
                .map_err(|e| invalid_field("claim_mappings", e))?;
        }
        // New deliveries take the budget from here on; one already owed keeps
        // the budget it was owed with.
        if let Some(retries) = req.backchannel_logout_retries {
            client.backchannel_logout_retries =
                logout_retries(Some(retries), "backchannel_logout_retries")?;
        }
        // The endpoint, replaced as a whole when given; an empty URI removes
        // it. A delivery reads the endpoint when it is attempted, so one
        // already owed is not sent after a removal.
        if let Some(endpoint) = req.backchannel_logout {
            let endpoint = LogoutEndpoint::from_wire(Some(endpoint), "backchannel_logout.uri")?;
            client.backchannel_logout_uri = endpoint.uri;
            client.backchannel_logout_session_required = endpoint.session_required;
        }
        // The issuer's DPoP settings, replaced as a whole when given. What
        // the client registered for itself is its own and is not edited
        // here. While the client declares that it always sends a proof, DPoP
        // cannot be turned off for it: that would drop the client's own
        // requirement and let its next request through without a proof. Off
        // is available once the client withdrew its declaration. Tokens
        // already bound keep their key whatever the mode becomes.
        if let Some(settings) = req.dpop {
            let (mode, proof_max_age) =
                issuer_dpop(Some(settings), "dpop.mode", "dpop.proof_max_age_seconds")?;
            if mode == model::DpopMode::Off && client.dpop.client_bound {
                return Err(invalid_field(
                    "dpop.mode",
                    "the client registered that it always sends a DPoP proof",
                )
                .into());
            }
            client.dpop.mode = mode;
            client.dpop.proof_max_age = proof_max_age;
        }
        // Registration metadata A: only `public` is a supported value, and a
        // settings edit never changes an application's subjects; that is an
        // explicit identity migration (pairwise-binding.md, migration path).
        if let Some(ref requested) = req.subject_type {
            use sid_core::models::oauth2_client::SubjectType;
            if requested != "public" {
                return Err(metadata_refusal(
                    "subject_type",
                    "subject_type is not supported by this issuer. Supported value: 'public'.",
                )
                .into());
            }
            if client.subject_type != SubjectType::Public {
                return Err(
                    ProjectError::SubjectMigrationRequired(client.client_id.clone()).into(),
                );
            }
        }

        // An edit of the registered metadata leaves a client a registration
        // would accept; a change of activity alone is not held to it.
        if edits_settings {
            check_registered_metadata(&client)?;
            // Allowing `openid` makes it a client of ID tokens in its
            // agreed algorithm, which its issuer must sign.
            self.agreed_algorithm_signed(&client).await?;
        }

        let view = self.application_after_edit(&client).await?;
        let ctx = admin_ctx(caller, "client.update", client.client_id.clone())
            .with_operation(command.completion(view.encode_to_vec()));
        if !self.storage.update_oauth2_client(&client, ctx).await? {
            return Err(self.client_update_refused(&client.client_id).await.into());
        }
        Ok(view)
    }

    /// The application of the edited `client` as the edit leaves it: the
    /// store applies the edit only to the revision it was read at.
    async fn application_after_edit(
        &self,
        client: &OAuth2Client,
    ) -> Result<Application, ProjectError> {
        let app = self
            .storage
            .get_application(client.application_id)
            .await?
            .ok_or(ProjectError::ApplicationNotFound(client.application_id))?;
        let mut left = client.clone();
        left.revision += 1;
        let mut view = self.application_view(&app).await?;
        view.client = Some(self.client_view(&left).await?);
        Ok(view)
    }

    /// Apply an UpdateResourceRole edit to the revision it read, recording
    /// the resource as the edit leaves it.
    async fn edit_resource(
        &self,
        caller: &Caller,
        command: &KeyedCommand,
        req: UpdateResourceRoleRequest,
    ) -> Result<v1::ProtectedResource, Effect<ProjectError>> {
        let mut resource = self
            .load_resource("resource_id", req.resource_id.as_ref())
            .await?;
        if resource.state == ResourceState::Retired {
            return Err(ProjectError::ResourceRetired(resource.id).into());
        }
        // An integration's API is deactivated, never reshaped by hand.
        if req.scopes.is_some()
            && let Some(app) = resource.application_id
            && self.is_system(app).await?
        {
            return Err(ProjectError::SystemManaged {
                application: app,
                what: "only its resource's state may change",
            }
            .into());
        }
        if let Some(list) = req.scopes {
            resource.scopes =
                model::scope_list(&list.scopes).map_err(|e| invalid_field("scopes", e))?;
        }
        if let Some(state) = req.state {
            resource.state = match v1::ResourceState::try_from(state) {
                Ok(v1::ResourceState::Active) => ResourceState::Active,
                Ok(v1::ResourceState::Inactive) => ResourceState::Inactive,
                // A resource is retired only by removing its application.
                Ok(v1::ResourceState::Retired) => {
                    return Err(ProjectError::RetireByRemoval(resource.id).into());
                }
                _ => {
                    return Err(invalid_field("state", "state must be ACTIVE or INACTIVE").into());
                }
            };
        }
        resource.updated_at = jiff::Timestamp::now();
        // The resource as this edit leaves it: the store applies the edit
        // only to the revision it was read at.
        let mut left = resource.clone();
        left.revision += 1;
        let view = self.resource_view(&left).await?;
        let ctx = admin_ctx(caller, "resource.update", resource.id.to_string())
            .with_operation(command.completion(view.encode_to_vec()));
        if !self
            .storage
            .update_protected_resource(&resource, ctx)
            .await?
        {
            // Retired or changed since it was read.
            return Err(
                match self.storage.get_protected_resource(resource.id).await {
                    Ok(Some(stored)) if stored.state == ResourceState::Retired => {
                        ProjectError::ResourceRetired(stored.id)
                    }
                    Ok(_) => ProjectError::ChangedConcurrently,
                    Err(e) => ProjectError::Store(e),
                }
                .into(),
            );
        }
        Ok(view)
    }

    /// Set a SetResourceAccess grant, recording the access as it is stored.
    async fn grant_access(
        &self,
        caller: &Caller,
        command: &KeyedCommand,
        req: SetResourceAccessRequest,
    ) -> Result<v1::ResourceAccess, Effect<ProjectError>> {
        if let Some(app) = self.system_client(&req.client_id).await? {
            return Err(ProjectError::SystemManaged {
                application: app,
                what: "its client's access follows the integration",
            }
            .into());
        }
        let requester = self.requester_issuer(&req.client_id).await?;
        let resource = self
            .load_resource("resource_id", req.resource_id.as_ref())
            .await?;
        if resource.state == ResourceState::Retired {
            return Err(ProjectError::ResourceRetired(resource.id).into());
        }
        // Access never bridges issuers: the client's tokens come from the
        // issuer whose tokens the resource accepts.
        if requester != Some(resource.issuer_id) {
            return Err(ProjectError::IssuerMismatch(resource.id).into());
        }
        let scopes = model::scope_list(&req.scopes).map_err(|e| invalid_field("scopes", e))?;
        if let Some(unknown) = scopes.iter().find(|s| !resource.scopes.contains(s)) {
            return Err(invalid_field(
                "scopes",
                format!("{unknown:?} is not a scope of the resource"),
            )
            .into());
        }
        // The stored access keeps its first creation time.
        let first = self
            .storage
            .resource_access(&req.client_id, resource.id)
            .await?
            .map(|existing| existing.created_at);
        let access = model::ResourceAccess {
            client_id: req.client_id.clone(),
            resource_id: resource.id,
            scopes,
            created_at: first.unwrap_or_else(jiff::Timestamp::now),
        };
        let view = access_to_proto(&access);
        let ctx = admin_ctx(
            caller,
            "resource_access.set",
            format!("{}:{}", access.client_id, access.resource_id),
        )
        .with_operation(command.completion(view.encode_to_vec()));
        self.storage
            .set_resource_access(&access, ctx)
            .await
            .map_err(|e| match e {
                // Retired or gone between the check above and the write.
                SidError::InvalidState(_) => ProjectError::ResourceRetired(resource.id).into(),
                SidError::NotFound(_) => ProjectError::ResourceNotFound(resource.id).into(),
                e => Effect::from(e),
            })?;
        Ok(view)
    }

    /// Validate a client's self-service update (RFC 7592 §2.2) as a new
    /// registration would be: request rules and the constraints of the initial
    /// access token it was registered with. Subject metadata is checked by
    /// the caller on the fields the request sets; the stored subject type and
    /// organization never change here, since either would change every
    /// user's `sub` at the client.
    async fn check_client_update(
        &self,
        current: &OAuth2Client,
        updated: &OAuth2Client,
    ) -> Result<(), ProjectError> {
        if updated.subject_type != current.subject_type
            || updated.sector_identifier_uri != current.sector_identifier_uri
            || updated.org_id != current.org_id
        {
            return Err(ProjectError::SubjectMigrationRequired(
                current.client_id.clone(),
            ));
        }
        if let Some(problem) = updated.credential_problem() {
            return Err(metadata_refusal("token_endpoint_auth_method", problem));
        }

        let request = registration_of(updated);
        dcr::validate_client_metadata(&request)
            .map_err(|e| dcr_refusal(e, RegistrationCheck::Metadata))?;

        let iat_id = updated
            .registration_iat
            .ok_or_else(|| ProjectError::NotRegisteredDynamically(updated.client_id.clone()))?;
        let iat = self
            .storage
            .get_initial_access_token(iat_id)
            .await?
            .ok_or(ProjectError::IatDeleted(iat_id))?;
        dcr::validate_iat_policy(&iat, &request)
            .map_err(|e| dcr_refusal(e, RegistrationCheck::TokenPolicy))
    }

    /// Why an update of `client_id` did not apply: the client was deleted
    /// meanwhile, or it was changed (the caller retries).
    async fn client_update_refused(&self, client_id: &str) -> ProjectError {
        match self.storage.get_oauth2_client(client_id).await {
            Ok(Some(_)) => ProjectError::ChangedConcurrently,
            Ok(None) => ProjectError::ClientGone(client_id.to_owned()),
            Err(e) => ProjectError::Store(e),
        }
    }

    /// The client `rat` manages under the issuer `issuer_handle`. An unknown
    /// client, one without a registration access token (created by an
    /// administrator), one of an organization this issuer does not serve and
    /// a wrong token are refused alike, so the answer does not reveal which
    /// clients exist (RFC 7592 §2.1).
    async fn verify_registration_access_token(
        &self,
        rat: &str,
        client_id: &str,
        issuer_handle: &str,
    ) -> Result<sid_authn::registered_client::VerifiedRegistration, ProjectError> {
        let issuer = self.registering_issuer(issuer_handle)?;
        if client_id.is_empty() {
            return Err(ProjectError::MissingField("client_id"));
        }

        let client = self
            .storage
            .get_oauth2_client(client_id)
            .await?
            .filter(|client| issuer.serves(client.org_id));
        sid_authn::registered_client::verify_registration_access_token(client, rat)
            .ok_or(ProjectError::RatInvalid)
    }
}

// ── Helpers ─────────────────────────────────────────────────────────

/// `client`'s metadata as the registration request the shared validator
/// reads: every registration path checks the same rules on it.
fn registration_of(client: &OAuth2Client) -> dcr::ClientRegistrationRequest {
    dcr::ClientRegistrationRequest {
        client_name: client.client_name.clone(),
        redirect_uris: client.redirect_uris.clone(),
        grant_types: client.grant_types.clone(),
        response_types: client.response_types.clone(),
        token_endpoint_auth_method: client.token_endpoint_auth_method,
        application_type: client.application_type,
        subject_type: client.subject_type,
        sector_identifier_uri: client.sector_identifier_uri.clone(),
        contacts: client.contacts.clone(),
        scope: client.allowed_scopes.clone(),
        post_logout_redirect_uris: client.post_logout_redirect_uris.clone(),
    }
}

/// The metadata rules of a registration, applied to a client an
/// administrator creates or edits.
fn check_registered_metadata(client: &OAuth2Client) -> Result<(), ProjectError> {
    dcr::validate_client_metadata(&registration_of(client))
        .map_err(|e| dcr_refusal(e, RegistrationCheck::Metadata))
}

/// The audit of `caller`'s administrative `action` on `target`.
fn admin_ctx(caller: &Caller, action: &str, target: String) -> MutationContext {
    AuditEntry::admin(caller.profile_id.to_string(), action, target).into()
}

/// The project a completed CreateProject recorded as its result.
fn decode_result(result: &[u8]) -> Result<v1::Project, ProjectError> {
    v1::Project::decode(result).map_err(|e| {
        warn!("recorded CreateProject result unreadable: {}", e);
        ProjectError::Internal
    })
}

/// The refusal of a registration or self-service update that the dynamic
/// registration rules refused, by the check that refused it.
fn dcr_refusal(error: dcr::DcrError, check: RegistrationCheck) -> ProjectError {
    match error {
        _ if error.metadata_error().is_some() => ProjectError::Registration { error, check },
        dcr::DcrError::IatExpired | dcr::DcrError::IatRevoked => ProjectError::IatEnded,
        // A used-up token no longer registers clients, as the registration
        // transaction answers when a concurrent one took its last use.
        dcr::DcrError::IatClientLimitReached { .. } => ProjectError::IatUnusable,
        other => {
            warn!(error = %other, "registration refused");
            ProjectError::Internal
        }
    }
}

/// The client authentication method a registration asks for. Unset is
/// `client_secret_basic` (RFC 7591 §2: "If unspecified or omitted, the default
/// is client_secret_basic"); a value the issuer does not know is refused, not
/// coerced.
fn requested_auth_method(proto: i32) -> Result<model::TokenEndpointAuthMethod, ProjectError> {
    use model::TokenEndpointAuthMethod as Method;
    use v1::TokenEndpointAuthMethod as Proto;
    match Proto::try_from(proto) {
        Ok(Proto::Unspecified | Proto::ClientSecretBasic) => Ok(Method::ClientSecretBasic),
        Ok(Proto::ClientSecretPost) => Ok(Method::ClientSecretPost),
        Ok(Proto::None) => Ok(Method::None),
        Ok(Proto::PrivateKeyJwt) => Ok(Method::PrivateKeyJwt),
        Err(_) => Err(metadata_refusal(
            "token_endpoint_auth_method",
            "token_endpoint_auth_method is not a known value",
        )),
    }
}

/// The subject type a registration asks for. Unset (proto3 `UNSPECIFIED`) is
/// the documented `public`; a value outside the enum is malformed and refused,
/// never read as the default (authentication-flow.md, registration metadata A).
fn requested_subject_type(proto: i32) -> Result<model::SubjectType, ProjectError> {
    use v1::SubjectType as Proto;
    match Proto::try_from(proto) {
        Ok(Proto::Unspecified | Proto::Public) => Ok(model::SubjectType::Public),
        Ok(Proto::Pairwise) => Ok(model::SubjectType::Pairwise),
        Err(_) => Err(metadata_refusal(
            "subject_type",
            "subject_type is not a known value. Supported value: 'public'.",
        )),
    }
}

/// The ID token algorithm a registration asks for (OIDC Registration 1.0 §2
/// `id_token_signed_response_alg`): unspecified is that section's default,
/// RS256; a value outside the enum is refused, never read as the default.
fn requested_id_token_algorithm(proto: i32) -> Result<model::SigningAlgorithm, ProjectError> {
    sid_authn::registered_client::requested_id_token_algorithm(proto)
        .map_err(|e| metadata_refusal("id_token_signed_response_alg", e.to_string()))
}

/// The issuer's DPoP settings an administrator sends for a client, set as a
/// whole: an absent block or an unspecified mode is the default mode, an
/// absent age limit the issuer's own window. `prefix` names the block in a
/// refusal (`client.dpop` on creation, `dpop` on update). A mode the wire
/// does not define and an age limit outside the issuer's window are refused.
fn issuer_dpop(
    settings: Option<v1::DpopSettings>,
    mode_field: &'static str,
    age_field: &'static str,
) -> Result<(model::DpopMode, Option<model::ProofMaxAge>), ProjectError> {
    let Some(settings) = settings else {
        return Ok((model::DpopMode::default(), None));
    };
    let mode = match v1::DpopMode::try_from(settings.mode) {
        Ok(v1::DpopMode::Unspecified) => model::DpopMode::default(),
        Ok(v1::DpopMode::Off) => model::DpopMode::Off,
        Ok(v1::DpopMode::Accepted) => model::DpopMode::Accepted,
        Ok(v1::DpopMode::Required) => model::DpopMode::Required,
        Err(_) => return Err(invalid_field(mode_field, "not a DPoP mode")),
    };
    let proof_max_age = settings
        .proof_max_age_seconds
        .map(|seconds| {
            model::ProofMaxAge::try_from(seconds)
                .map_err(|e| invalid_field(age_field, e.to_string()))
        })
        .transpose()?;
    Ok((mode, proof_max_age))
}

/// The back-channel logout retry budget an administrator sends for a client:
/// absent is the default, a budget above the largest is refused on `field`.
fn logout_retries(
    retries: Option<u32>,
    field: &'static str,
) -> Result<sid_core::models::LogoutRetries, ProjectError> {
    retries.map_or(Ok(sid_core::models::LogoutRetries::DEFAULT), |retries| {
        sid_core::models::LogoutRetries::try_from(retries)
            .map_err(|e| invalid_field(field, e.to_string()))
    })
}

/// A client's back-channel logout endpoint as its manager sets it.
struct LogoutEndpoint {
    uri: Option<String>,
    session_required: bool,
}

impl LogoutEndpoint {
    /// The endpoint `wire` asks for: none when absent or its URI is empty,
    /// else a URI that passes [`dcr::validate_backchannel_logout_uri`],
    /// refused on `field` otherwise.
    fn from_wire(
        wire: Option<v1::BackchannelLogout>,
        field: &'static str,
    ) -> Result<Self, ProjectError> {
        let Some(wire) = wire else {
            return Ok(Self {
                uri: None,
                session_required: false,
            });
        };
        let uri = match wire.uri.trim() {
            "" => None,
            uri => {
                dcr::validate_backchannel_logout_uri(uri)
                    .map_err(|e| invalid_field(field, e.to_string()))?;
                Some(uri.to_owned())
            }
        };
        // Without an endpoint there is no token whose session it could name.
        Ok(Self {
            session_required: uri.is_some() && wire.session_required,
            uri,
        })
    }
}

/// The key set a registration sends in `jwks` (RFC 7591 §2); left out, none.
fn requested_jwks(jwks: Option<&str>) -> Result<Option<model::ClientKeySet>, ProjectError> {
    jwks.map(|text| model::ClientKeySet::from_json(text).map_err(|e| metadata_refusal("jwks", e)))
        .transpose()
}

fn proto_to_app_type(proto: i32) -> ApplicationType {
    match v1::ApplicationType::try_from(proto) {
        Ok(v1::ApplicationType::Web) => ApplicationType::Web,
        Ok(v1::ApplicationType::Native) => ApplicationType::Native,
        Ok(v1::ApplicationType::Api) => ApplicationType::Api,
        Ok(v1::ApplicationType::Spa) => ApplicationType::Spa,
        _ => ApplicationType::Web, // default
    }
}

fn generate_client_secret() -> SecretBox<String> {
    let mut bytes = [0u8; 32];
    rand::TryRng::try_fill_bytes(&mut rand::rngs::SysRng, &mut bytes)
        .expect("the operating system random source is available");
    let hex: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
    SecretBox::new(Box::new(hex))
}

/// The stored hash of a client secret, as the token endpoint's verifier
/// reads it ([`sid_authn::oauth2::OAuth2Server::hash_client_secret`]).
fn hash_secret(secret: &str) -> Result<String, ProjectError> {
    sid_authn::oauth2::OAuth2Server::hash_client_secret(secret)
        .map_err(|e| internal("hash client secret", e))
}

fn sha256_hash(data: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).to_vec()
}

#[cfg(test)]
mod secret_tests;
#[cfg(test)]
mod site_tests;
#[cfg(test)]
mod tests;
