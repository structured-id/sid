// SPDX-License-Identifier: AGPL-3.0-only
//! The installation's account integration (auth/session-management.md,
//! system account integration): SID's own account UI is an application of the
//! installation, provisioned automatically in the ordinary Application
//! registry. Its confidential web client (`private_key_jwt`, keys held by the
//! account BFF) obtains tokens for the account API, a registered resource,
//! through explicit access; nothing about it bypasses the normal flow.

use sid_core::models::{
    Application, ApplicationId, ApplicationType, AuditEntry, ClientKeySet, DpopPolicy,
    EnforcementMode, LoginStrategy, OAuth2Client, OidcIssuer, ProjectId, ProtectedResource,
    ResourceAccess, ResourceId, ResourceIndicator, ResourceState, SigningAlgorithm, SubjectType,
    SystemIntegration, TokenEndpointAuthMethod,
};
use sid_core::{Error as SidError, Result as SidResult};
use sid_plugin::storage::StorageBackend;

/// Scopes the account API understands, as its methods declare them: reading
/// the user's own account and changing it. Its access grants exactly these.
/// The integration is registered with them once; a store registered with
/// another set is not this schema's and is recreated, never converted.
pub const ACCOUNT_SCOPES: [&str; 2] = ["account.read", "account.write"];

/// Scopes the account web client signs users in with (OIDC Core 1.0
/// §3.1.2.1, §5.4): its pages show the user's name and email.
pub const SIGN_IN_SCOPES: [&str; 3] = ["openid", "profile", "email"];

/// Scopes the account web client may request: sign-in and the account API.
const CLIENT_SCOPES: [&str; 5] = [
    "openid",
    "profile",
    "email",
    "account.read",
    "account.write",
];

/// The path on the account URL's origin the UI host receives authorization
/// responses at.
pub const CALLBACK_PATH: &str = "/auth/callback";

/// The path on the account URL's origin the UI host receives the issuer's
/// back-channel logouts at (Back-Channel Logout 1.0 §2.2).
pub const BACKCHANNEL_LOGOUT_PATH: &str = "/auth/backchannel-logout";

/// The path under the account URL of the account UI's sign-in page.
pub const SIGN_IN_PATH: &str = "/login";

/// The path under the account URL of the page an emailed sign-in link opens.
pub const MAGIC_LINK_PATH: &str = "/verify";

/// The path under the account URL of the page an emailed reset link opens.
pub const PASSWORD_RESET_PATH: &str = "/reset/new";

/// The path under the account URL of the registration page.
pub const REGISTRATION_PATH: &str = "/register";

/// Attempts at storing a changed client before giving up to a concurrent
/// writer that keeps changing it.
const UPDATE_ATTEMPTS: usize = 3;

/// Where the deployment serves the shared account pages (sign-in, emailed
/// links), from trusted configuration: the pages alone, with or without an
/// account cabinet client of the deployment.
#[derive(Debug, Clone)]
pub struct AccountPages {
    account_url: url::Url,
}

impl AccountPages {
    /// The pages of an account UI served at `account_url`. The URL is
    /// `https` (or `http` on a loopback host, for development), with no
    /// credentials, query or fragment: pages and callbacks derive from it,
    /// never from a request's Host.
    pub fn new(account_url: &str) -> Result<Self, String> {
        Ok(Self {
            account_url: trusted_url("account URL", account_url)?,
        })
    }

    /// The account UI's sign-in route, where the issuer sends a user who
    /// must sign in.
    pub fn sign_in_page(&self) -> url::Url {
        self.page(SIGN_IN_PATH)
    }

    /// The URL the pages are served at.
    pub fn url(&self) -> &url::Url {
        &self.account_url
    }

    /// The account UI's page an emailed sign-in link opens, on the same
    /// trusted URL as the sign-in page, never a request's Host.
    pub fn magic_link_page(&self) -> url::Url {
        self.page(MAGIC_LINK_PATH)
    }

    /// The account UI's page an emailed password reset link opens.
    pub fn password_reset_page(&self) -> url::Url {
        self.page(PASSWORD_RESET_PATH)
    }

    /// The account UI's registration page, which an invite link opens too.
    pub fn registration_page(&self) -> url::Url {
        self.page(REGISTRATION_PATH)
    }

    fn page(&self, path: &str) -> url::Url {
        let mut page = self.account_url.clone();
        let path = format!("{}{path}", page.path().trim_end_matches('/'));
        page.set_path(&path);
        page
    }
}

/// `value` as a URL from trusted configuration: `https` (or `http` on a
/// loopback host, for development), with no credentials, query or fragment,
/// so pages and endpoints derive from it, never from a request's Host.
fn trusted_url(what: &str, value: &str) -> Result<url::Url, String> {
    let url = url::Url::parse(value).map_err(|e| format!("{what} {value:?} is not a URL: {e}"))?;
    let loopback = matches!(
        url.host(),
        Some(url::Host::Domain("localhost"))
            | Some(url::Host::Ipv4(std::net::Ipv4Addr::LOCALHOST))
            | Some(url::Host::Ipv6(std::net::Ipv6Addr::LOCALHOST))
    );
    match url.scheme() {
        "https" => {}
        "http" if loopback => {}
        _ => return Err(format!("{what} {value:?} must use https")),
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(format!(
            "{what} {value:?} must have no credentials, query or fragment"
        ));
    }
    Ok(url)
}

/// The deployment's account integration settings, from trusted configuration:
/// its pages, where its account cabinet client is served (the application
/// URL its sign-in endpoints are mounted under) and the public keys that
/// client's UI host signs with.
#[derive(Debug, Clone)]
pub struct AccountSettings {
    pages: AccountPages,
    application: url::Url,
    keys: ClientKeySet,
    /// The algorithm the cabinet client's ID tokens are agreed in when it is
    /// registered: RS256, the registration default, unless the host agrees
    /// another ([`Self::with_id_token_algorithm`]).
    id_token_algorithm: SigningAlgorithm,
}

impl AccountSettings {
    /// Settings for an account UI served at `account_url` (see
    /// [`AccountPages::new`]), whose UI host signs with `keys` and serves its
    /// sign-in endpoints at the root of the pages' origin, whatever mount the
    /// pages are served under.
    pub fn new(account_url: &str, keys: ClientKeySet) -> Result<Self, String> {
        let pages = AccountPages::new(account_url)?;
        let mut application = pages.account_url.clone();
        application.set_path("/");
        Ok(Self {
            pages,
            application,
            keys,
            id_token_algorithm: SigningAlgorithm::default(),
        })
    }

    /// The same settings, the cabinet client agreeing `algorithm` for its ID
    /// tokens at registration, as a host whose JWT provider signs no RS256
    /// agrees EdDSA. A client registered before keeps its agreement.
    #[must_use]
    pub fn with_id_token_algorithm(mut self, algorithm: SigningAlgorithm) -> Self {
        self.id_token_algorithm = algorithm;
        self
    }

    /// The algorithm a client registered from these settings agrees for its
    /// ID tokens, which its BFF then verifies.
    pub fn id_token_algorithm(&self) -> SigningAlgorithm {
        self.id_token_algorithm
    }

    /// Settings whose account cabinet client is served apart from the pages
    /// at `account_url`: by a UI host at `application_url`, under whose path
    /// its sign-in endpoints are mounted, signing with `keys`. The pages stay
    /// where they are; only the client's endpoints move.
    pub fn apart(
        account_url: &str,
        application_url: &str,
        keys: ClientKeySet,
    ) -> Result<Self, String> {
        Ok(Self {
            pages: AccountPages::new(account_url)?,
            application: trusted_url("account client URL", application_url)?,
            keys,
            id_token_algorithm: SigningAlgorithm::default(),
        })
    }

    /// The account pages.
    pub fn pages(&self) -> &AccountPages {
        &self.pages
    }

    /// The registered redirect URI of the account web client, under the
    /// application URL its UI host mounts its sign-in endpoints at.
    pub fn callback(&self) -> String {
        self.endpoint(CALLBACK_PATH)
    }

    /// The registered back-channel logout URI of the account web client,
    /// under the same mount as the callback.
    pub fn backchannel_logout(&self) -> String {
        self.endpoint(BACKCHANNEL_LOGOUT_PATH)
    }

    /// `path` under the application URL.
    fn endpoint(&self, path: &str) -> String {
        format!(
            "{}{}{path}",
            self.application.origin().ascii_serialization(),
            self.application.path().trim_end_matches('/')
        )
    }

    /// The account UI's sign-in route (see [`AccountPages::sign_in_page`]).
    pub fn sign_in_page(&self) -> url::Url {
        self.pages.sign_in_page()
    }

    /// The page an emailed sign-in link opens.
    pub fn magic_link_page(&self) -> url::Url {
        self.pages.magic_link_page()
    }

    /// The page an emailed password reset link opens.
    pub fn password_reset_page(&self) -> url::Url {
        self.pages.password_reset_page()
    }

    /// The account UI host's public keys.
    pub fn keys(&self) -> &ClientKeySet {
        &self.keys
    }
}

/// The account API's resource indicator at the installation served at
/// `installation_url` (RFC 8707 §2: an absolute URI naming the API).
pub fn account_api_indicator(installation_url: &str) -> SidResult<ResourceIndicator> {
    ResourceIndicator::parse(&format!(
        "{}/account",
        installation_url.trim_end_matches('/')
    ))
    .map_err(|e| SidError::Validation(format!("account API indicator: {e}")))
}

/// The stored account integration.
#[derive(Debug, Clone)]
pub struct AccountIntegration {
    pub application: Application,
    pub client: OAuth2Client,
    pub resource: ProtectedResource,
    /// The client's access to the account API; `None` until it is granted.
    pub access: Option<ResourceAccess>,
}

impl AccountIntegration {
    /// Whether the integration can serve sign-ins now: its client is active,
    /// the account API accepts tokens and the client may obtain them. An
    /// integration an administrator disabled stays disabled.
    pub fn is_ready(&self) -> bool {
        self.client.active && self.resource.is_target() && self.access.is_some()
    }
}

/// The installation's account integration as stored, if it was provisioned.
/// A provisioned integration missing its client or resource role is an
/// error: its roles are never removed separately.
pub async fn account_integration(
    storage: &dyn StorageBackend,
) -> SidResult<Option<AccountIntegration>> {
    let Some(application) = storage
        .system_application(SystemIntegration::Account)
        .await?
    else {
        return Ok(None);
    };
    let incomplete =
        |role: &str| SidError::InvalidState(format!("the account integration has no {role}"));
    let client = storage
        .oauth2_client_of_application(application.id)
        .await?
        .ok_or_else(|| incomplete("client role"))?;
    let resource = storage
        .protected_resource_of_application(application.id)
        .await?
        .ok_or_else(|| incomplete("resource role"))?;
    let access = storage
        .resource_access(&client.client_id, resource.id)
        .await?;
    Ok(Some(AccountIntegration {
        application,
        client,
        resource,
        access,
    }))
}

/// Provision the account integration under `issuer`, the installation
/// organization's local issuer, for the installation served at
/// `installation_url`: once, whatever replicas start together, and kept
/// matching `settings` (callback and keys) on every start. Its identifiers
/// never change, and an administrator's disabling of its client is kept.
pub async fn ensure_account_integration(
    storage: &dyn StorageBackend,
    issuer: &OidcIssuer,
    installation_url: &str,
    settings: &AccountSettings,
) -> SidResult<AccountIntegration> {
    storage
        .ensure_system_project(AuditEntry::system("project.ensure", "system").into())
        .await?;
    if storage
        .system_application(SystemIntegration::Account)
        .await?
        .is_none()
    {
        let (app, client, resource) = new_integration(issuer, installation_url, settings)?;
        // Replicas starting together race here: the first registration is
        // kept and every one of them reads that one back below.
        match storage
            .create_application(
                &app,
                Some(&client),
                Some(&resource),
                AuditEntry::system("account_integration.created", app.id.to_string()).into(),
            )
            .await
        {
            Ok(()) | Err(SidError::Conflict(_)) => {}
            Err(e) => return Err(e),
        }
    }
    let mut integration = account_integration(storage).await?.ok_or_else(|| {
        SidError::Storage("account integration missing right after it was stored".into())
    })?;
    integration.client = keep_client_current(storage, integration.client, settings).await?;
    if integration.access.is_none() {
        let access = ResourceAccess {
            client_id: integration.client.client_id.clone(),
            resource_id: integration.resource.id,
            scopes: ACCOUNT_SCOPES.iter().map(|s| (*s).to_owned()).collect(),
            created_at: jiff::Timestamp::now(),
        };
        storage
            .set_resource_access(
                &access,
                AuditEntry::system(
                    "account_integration.access",
                    integration.client.client_id.clone(),
                )
                .into(),
            )
            .await?;
        integration.access = Some(access);
    }
    Ok(integration)
}

/// A new account integration: its application, web client and account API.
fn new_integration(
    issuer: &OidcIssuer,
    installation_url: &str,
    settings: &AccountSettings,
) -> SidResult<(Application, OAuth2Client, ProtectedResource)> {
    let now = jiff::Timestamp::now();
    let app = Application {
        id: ApplicationId::generate(),
        project_id: ProjectId::SYSTEM,
        name: "Account".to_owned(),
        system: Some(SystemIntegration::Account),
        // The installation's own account pages and API.
        operated_by_organization: true,
        pages: None,
        revision: 0,
        created_at: now,
        updated_at: now,
    };
    let resource = ProtectedResource {
        id: ResourceId::generate(),
        application_id: Some(app.id),
        issuer_id: issuer.id,
        indicator: account_api_indicator(installation_url)?,
        scopes: ACCOUNT_SCOPES.iter().map(|s| (*s).to_owned()).collect(),
        state: ResourceState::Active,
        revision: 0,
        created_at: now,
        updated_at: now,
    };
    let client = ui_web_client(
        issuer,
        &app,
        settings,
        UiClientTerms {
            resource: resource.id,
            scopes: CLIENT_SCOPES.iter().map(|s| (*s).to_owned()).collect(),
            show_federation_button: true,
        },
    );
    Ok((app, client, resource))
}

/// What a host registers for one of its own UIs beside the settings its UI
/// host serves under.
pub struct UiClientTerms {
    /// The API the UI calls, the client's default resource.
    pub resource: ResourceId,
    /// Every scope the client may request: sign-in and its API's.
    pub scopes: Vec<String>,
    /// Whether its sign-in page presents the federated entry beside the
    /// local sign-in.
    pub show_federation_button: bool,
}

/// The confidential web client of a host's own UI `application` under
/// `issuer`, as `settings` serve it: `private_key_jwt` with the UI host's
/// keys, its callback and back-channel logout, ID tokens in the agreed
/// algorithm, under `terms`.
pub fn ui_web_client(
    issuer: &OidcIssuer,
    application: &Application,
    settings: &AccountSettings,
    terms: UiClientTerms,
) -> OAuth2Client {
    let now = jiff::Timestamp::now();
    OAuth2Client {
        // The whole UUIDv7, as every registered client id.
        client_id: format!("sid_{}", uuid::Uuid::now_v7().simple()),
        project_id: application.project_id,
        application_id: application.id,
        default_resource: Some(terms.resource),
        application_type: ApplicationType::Web,
        client_secret_hash: None,
        jwks: Some(settings.keys.clone()),
        // The installation's own UI: no other organization's site.
        participant_admission: None,
        redirect_uris: vec![settings.callback()],
        allowed_scopes: terms.scopes,
        grant_types: vec!["authorization_code".into(), "refresh_token".into()],
        client_name: application.name.clone(),
        logo_uri: None,
        active: true,
        // A browser UI's BFF is still a confidential client
        // (RFC 10017 §6.1.3.1); its key never leaves the BFF.
        token_endpoint_auth_method: TokenEndpointAuthMethod::PrivateKeyJwt,
        response_types: vec!["code".into()],
        subject_type: SubjectType::Public,
        // As the host agrees it; the BFF's connection verifies exactly this.
        id_token_signed_response_alg: settings.id_token_algorithm(),
        sector_identifier_uri: None,
        contacts: vec![],
        client_id_issued_at: now,
        client_secret_expires_at: None,
        registration_iat: None,
        registration_access_token_hash: None,
        required_acr: None,
        required_amr: vec![],
        enforcement_mode: EnforcementMode::Audit,
        min_device_assurance: None,
        require_verified_email: None,
        require_verified_phone: None,
        // Its sessions end with the issuer sessions they were issued under.
        backchannel_logout_uri: Some(settings.backchannel_logout()),
        backchannel_logout_session_required: true,
        backchannel_logout_retries: sid_core::models::LogoutRetries::DEFAULT,
        post_logout_redirect_uris: vec![],
        // As any client that states nothing: a proof is accepted, none
        // required. An administrator may change it; provisioning keeps it.
        dpop: DpopPolicy::default(),
        claim_mappings: vec![],
        claim_requests: vec![],
        login_strategy: LoginStrategy::LocalFirst,
        show_federation_button: terms.show_federation_button,
        federation_timeout_ms: 500,
        unified_input: false,
        org_id: Some(issuer.recipient_org),
        revision: 0,
        created_at: now,
    }
}

/// Which callback a host's UI client keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallbackUpkeep {
    /// The callback the current settings name: the UI moves with them.
    FollowSettings,
    /// The callback it was registered with; its registration fixes it.
    KeepRegistered,
}

/// Whether a host's UI client presents the federated entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FederationButtonUpkeep {
    /// As stored: an administrator may change it.
    KeepStored,
    /// Always as the host's UI states it.
    Hold(bool),
}

/// The host's own part of keeping its UI client current; the keys and
/// back-channel logout of the settings are always kept.
#[derive(Debug, Clone, Copy)]
pub struct UiClientUpkeep {
    pub callback: CallbackUpkeep,
    pub federation_button: FederationButtonUpkeep,
}

/// Bring `client` to `settings` under `upkeep`: the keys and back-channel
/// logout always, the callback and federated entry as `upkeep` states. True
/// when anything changed; identity, activity and the rest stay.
fn bring_current(
    client: &mut OAuth2Client,
    settings: &AccountSettings,
    upkeep: UiClientUpkeep,
) -> bool {
    let keys = Some(settings.keys.clone());
    let logout = Some(settings.backchannel_logout());
    let mut changed = client.jwks != keys
        || client.backchannel_logout_uri != logout
        || !client.backchannel_logout_session_required;
    client.jwks = keys;
    client.backchannel_logout_uri = logout;
    client.backchannel_logout_session_required = true;
    if upkeep.callback == CallbackUpkeep::FollowSettings {
        let callback = vec![settings.callback()];
        changed |= client.redirect_uris != callback;
        client.redirect_uris = callback;
    }
    if let FederationButtonUpkeep::Hold(shown) = upkeep.federation_button {
        changed |= client.show_federation_button != shown;
        client.show_federation_button = shown;
    }
    changed
}

/// The stored client `client_id` brought current to `settings` under
/// `upkeep`, stored only when anything differs, under `audit`'s action. A
/// concurrent writer is read again and the client brought current over its
/// version. `None` when the client is gone: it is not recreated. An error
/// when it keeps changing.
pub async fn keep_ui_client_current(
    storage: &dyn StorageBackend,
    client_id: &str,
    settings: &AccountSettings,
    upkeep: UiClientUpkeep,
    audit: &'static str,
) -> SidResult<Option<OAuth2Client>> {
    for _ in 0..UPDATE_ATTEMPTS {
        let Some(mut client) = storage.get_oauth2_client(client_id).await? else {
            return Ok(None);
        };
        if !bring_current(&mut client, settings, upkeep) {
            return Ok(Some(client));
        }
        if storage
            .update_oauth2_client(&client, AuditEntry::system(audit, client_id).into())
            .await?
        {
            client.revision += 1;
            return Ok(Some(client));
        }
    }
    Err(SidError::Conflict(format!(
        "the client {client_id} keeps changing concurrently"
    )))
}

/// The account client with the callback, keys and back-channel logout
/// `settings` name, stored when they differ; its federated entry stays as an
/// administrator set it.
async fn keep_client_current(
    storage: &dyn StorageBackend,
    client: OAuth2Client,
    settings: &AccountSettings,
) -> SidResult<OAuth2Client> {
    keep_ui_client_current(
        storage,
        &client.client_id,
        settings,
        UiClientUpkeep {
            callback: CallbackUpkeep::FollowSettings,
            federation_button: FederationButtonUpkeep::KeepStored,
        },
        "account_integration.updated",
    )
    .await?
    .ok_or_else(|| SidError::InvalidState("the account integration's client was removed".into()))
}

#[cfg(test)]
mod tests;
