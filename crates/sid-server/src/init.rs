// SPDX-License-Identifier: AGPL-3.0-only
//! CE server initialization.
//!
//! Reusable initialization logic: a binary calls [`init_ce`] to set up all
//! core components, then adds its own services.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context;
use sid::action_pages::{ActionPages, OwnPages};
use sid_authn::account_closure::AccountClosureService;
use sid_authn::data_export::DataExportService;
use sid_authn::geoip::chain_over_database;
use sid_authn::ip_intelligence::{
    AllowlistProvider, IpIntelligenceAggregator, IpIntelligenceProvider,
    SelfLearnedReputationProvider,
};
use sid_authn::jwt::{JwtService, TokenIssuance, TokenVerifier};
use sid_authn::magic_link::MagicLinkService;
use sid_authn::oauth2::OAuth2Server;
use sid_authn::opaque::OpaqueRouter;
use sid_authn::otp::OtpService;
use sid_authn::revocation_cache::RevocationCache;
use sid_authn::revocation_cascade::RevocationCascadeService;
use sid_authn::webauthn::WebAuthnServer;
use sid_authn::work_runner::RunnerConfig;
use sid_core::models::AuditEntry;
use sid_infra::peer::Peers;
use sid_plugin::cache::CacheBackend;
use sid_plugin::event_bus::EventBus;
use sid_plugin::storage::StorageBackend;
use tracing::info;
use url::Url;

use crate::feature_flags::{FeatureFlagConfig, FeatureFlagService};
use crate::grpc::{
    admin_service::AdminServiceImpl, auth_service::AuthServiceImpl,
    identity_service::IdentityServiceImpl, project_service::ProjectServiceImpl,
};
use crate::state::AppState;

use crate::grpc::authz_service::AuthzServiceImpl;
use sid_authn::opaque_zkpp::ZkppOpaqueServer;
use sid_authz::cedar::CedarService;

/// Audit retention from `SID_AUDIT_RETENTION_DAYS` (default 365, 1 to 36500)
/// and `SID_AUDIT_RETENTION_ACTION` (`archive`, the default, or `delete`);
/// anything else, including a setting `get` cannot read, is an error, never a
/// silent default.
pub fn audit_retention_from_lookup(
    get: impl Fn(&str) -> anyhow::Result<Option<String>>,
) -> anyhow::Result<sid::AuditRetention> {
    use sid::RetentionAction;
    let days = match get("SID_AUDIT_RETENTION_DAYS")? {
        None => sid::AuditRetention::default().days,
        Some(v) => v
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|d| (1..=36500).contains(d))
            .ok_or_else(|| {
                anyhow::anyhow!("SID_AUDIT_RETENTION_DAYS must be 1 to 36500 days, got {v:?}")
            })?,
    };
    let action = match get("SID_AUDIT_RETENTION_ACTION")?.as_deref().map(str::trim) {
        None | Some("archive") => RetentionAction::Archive,
        Some("delete") => RetentionAction::Delete,
        Some(other) => {
            anyhow::bail!("SID_AUDIT_RETENTION_ACTION must be archive or delete, got {other:?}")
        }
    };
    Ok(sid::AuditRetention { days, action })
}

/// The ZKPP server, swapped in once its keys are ready.
type ZkppServer = Arc<arc_swap::ArcSwap<Option<Arc<ZkppOpaqueServer>>>>;

/// Tasks an installation runs for as long as it lives: ended when its
/// components are released, so a host removing it leaves none running.
#[derive(Default)]
pub(crate) struct OwnedTasks(Vec<tokio::task::AbortHandle>);

impl OwnedTasks {
    pub(crate) fn hold(&mut self, task: &tokio::task::JoinHandle<()>) {
        self.0.push(task.abort_handle());
    }
}

impl Drop for OwnedTasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// The installation's federation site over `c`, entered where its host
/// serves it: one construction for every part of the composition.
pub fn federation_site(c: &CeComponents) -> sid::federation_site::FederationSite {
    entered_at(
        sid::federation_site::FederationSite::new(
            c.storage.clone(),
            c.key_manager.clone(),
            c.identities.clone(),
            c.organization.id,
        ),
        c.shared_entry.as_ref(),
    )
}

/// `site` where its host serves it: on the shared host `shared`, or at its
/// issuers' own URLs.
fn entered_at(
    site: sid::federation_site::FederationSite,
    shared: Option<&sid::federation_site::SharedHost>,
) -> sid::federation_site::FederationSite {
    match shared {
        Some(host) => site.served_on(host.clone()),
        None => site,
    }
}

/// All initialized CE components and gRPC services.
pub struct CeComponents {
    /// Its tasks for its whole life, ended with it.
    pub(crate) _tasks: OwnedTasks,
    /// The process-wide parts it runs with; their feed refresh lives while
    /// any installation holds them.
    pub(crate) _shared: SharedParts,
    pub storage: Arc<dyn StorageBackend>,
    /// The handlers of the work the host makes the installation owe, run
    /// by its engine with its own.
    pub(crate) work_handlers: Vec<Arc<dyn sid_authn::work_runner::WorkHandler>>,
    /// The installation's own bearer-token signer; none in a host whose
    /// sign-ins end in browser sessions only.
    pub jwt: Option<Arc<JwtService>>,
    /// What the services that only accept tokens verify them with.
    pub tokens: Arc<TokenVerifier>,
    pub oauth2: Arc<OAuth2Server>,
    pub opaque_router: Arc<OpaqueRouter>,
    pub opaque_zkpp: Arc<arc_swap::ArcSwap<Option<Arc<ZkppOpaqueServer>>>>,
    /// When `opaque_zkpp` can serve password operations, reported on the
    /// health service under their own name.
    pub zkpp_ready: sid_authn::opaque_zkpp::setup::ZkppReady,
    pub revocation_cache: Arc<RevocationCache>,
    /// Receives the other replicas' revocations into `revocation_cache`; it
    /// stops when dropped, so it lives as long as the components.
    pub revocation_listener: Arc<sid_authn::revocation_cache::RevocationListener>,
    pub feature_flags: FeatureFlagService,
    pub event_bus: Arc<dyn EventBus>,
    /// The bundled `nats-server` behind `event_bus` in embedded mode; it is
    /// stopped when dropped, so it lives as long as the components.
    pub embedded_nats: Option<Arc<crate::embedded_nats::EmbeddedNats>>,
    /// Over SQLite, this process's bus lock on the file (exclusive with the
    /// in-process bus, shared otherwise), held as long as the components live.
    pub database_lock: Option<Arc<std::fs::File>>,
    /// The receivers every committed fact of their types is owed to, whether
    /// or not they are running (`SID_EVENT_RECEIVERS`).
    pub required_receivers: Vec<sid_core::models::RequiredReceiver>,
    pub cache_backend: Arc<dyn CacheBackend>,
    pub app_state: AppState,
    pub issuer: String,
    /// The installation's browser-facing settings (public URL, console
    /// address, session cookie scope): changed by RealmService, applied by
    /// the cookie issuer and the UI host.
    pub web_settings: Arc<sid::web_settings::WebSettingsAdmin>,
    /// The installation's site summary, served by SiteService.
    pub site: Arc<sid::site::Site>,
    pub grpc_addr: SocketAddr,
    /// Field encryption for stored secrets every service seals.
    pub key_manager: Arc<dyn sid_keys::KeyManager>,
    /// Ends sessions, tokens and PATs of a profile (shared by every service
    /// that suspends or revokes one).
    pub cascade_service: Arc<RevocationCascadeService>,
    /// Executes account closures whose grace period has ended.
    pub closure_service: Arc<AccountClosureService>,
    /// Who keeps the audit storage's partitions: the installation under its
    /// retention, or the host that opened its store.
    pub audit_storage: sid::AuditStorage,
    /// Days a profile has to finish its password migration.
    pub migration_deadline_days: i64,
    /// The installation's OIDC issuers and their signers.
    pub issuers: Arc<sid_authn::issuer::IssuerRegistry>,
    /// The sign-in page the authorization endpoint sends users to: the
    /// account UI's, or, set by the host before serving, a source naming the
    /// entry of the interactive branch it serves for the issuer once that
    /// branch is open.
    pub sign_in_page: Arc<dyn crate::grpc::oidc_provider_service::SignInPage>,
    /// The account UI's sign-in page, whose origin runs the browser
    /// ceremonies: the auth service admits them from it and the HTTP form
    /// allows it credentialed CORS. A host's interactive branch replaces
    /// only [`sign_in_page`](Self::sign_in_page), never this.
    pub ceremony_page: Option<url::Url>,
    /// The pages applications registered, whose frontends run ceremonies too.
    pub action_pages: Arc<ActionPages>,
    /// The signing key of the account pages' web client this process
    /// serves itself (see [`CeHost::served_account`]); none without them.
    pub account_client_key: Option<sid_authn::client_key::ClientKey>,
    /// The one authorization evaluator of this process.
    pub authz_engine: Arc<sid_authz::CeAuthzEngine<dyn sid_plugin::StorageBackend>>,
    /// The installation's organization.
    pub organization: sid_core::models::Organization,
    /// The registered connections federated sign-ins arrive through.
    pub entry_connections: Arc<sid::entry_connections::EntryConnections>,
    /// The shared host the installation is served on, when its host serves
    /// it there.
    pub shared_entry: Option<sid::federation_site::SharedHost>,
    /// The connections to other installations: the issuers sign-ins arrive
    /// from, the platform and the organizations' publications.
    pub peers: Peers,
    /// Accepts the Binding Passport and presentation of an identity signed
    /// in through a connection: the classical recipient over the
    /// installation's store, or, set by the host before serving, the one
    /// with the signature checks its edition adds.
    pub identities: Arc<dyn sid_fed::recipient::PresentedIdentities>,
    /// The mail settings in force, as the administrator manages them.
    pub mail_settings: sid::email_provider::MailSettings,
    /// Emails requested sign-in links, when magic links are enabled.
    pub magic_link_mail: Option<Arc<sid::auth_mail::MagicLinkMail>>,
    /// Emails requested sign-in codes.
    pub code_mail: Arc<sid_authn::auth_mail::CodeMail>,
    /// Emails requested password reset links, when an account UI opens them.
    pub reset_mail: Option<Arc<sid::auth_mail::ResetMail>>,
    /// Delivers invitations to whom their inviter names.
    pub invitation_delivery: Arc<sid::invitation_delivery::InvitationDelivery>,
    /// The directory the SCIM endpoint serves.
    #[cfg(feature = "scim")]
    pub scim_directory: sid_scim::grpc::ScimDirectory,
    /// Its protected resource registration.
    #[cfg(feature = "scim")]
    pub scim_resource: sid_core::models::ProtectedResource,
    /// The issuer whose tokens the SCIM resource accepts.
    #[cfg(feature = "scim")]
    pub scim_issuer: sid_core::models::OidcIssuer,

    // CE gRPC service implementations
    pub identity_svc: Arc<IdentityServiceImpl>,
    pub auth_svc: Arc<AuthServiceImpl>,
    pub project_svc: Arc<ProjectServiceImpl>,
    pub authz_svc: Arc<AuthzServiceImpl>,
    pub admin_svc: Arc<AdminServiceImpl>,
    pub branding_svc: Arc<crate::grpc::branding_service::BrandingServiceImpl>,
    pub flow_config_svc: Arc<crate::grpc::flow_service::FlowConfigServiceImpl>,
    pub flow_action_svc: Arc<crate::grpc::flow_service::FlowActionServiceImpl>,
    pub delivery_svc: Arc<crate::grpc::delivery_service::DeliveryManagementServiceImpl>,
    pub enrollment_svc: Arc<crate::grpc::enrollment_service::EnrollmentServiceImpl>,
    pub key_svc: Arc<crate::grpc::key_service::KeyServiceImpl>,
    /// The installation's public UI settings, in memory: what the pages
    /// follow before anyone signs in.
    pub public_settings: Arc<sid::public_settings::PublicSettings>,
    /// Where the installation's account pages are served; `None` when it has
    /// none.
    pub account_pages: Option<sid_authn::system_integration::AccountPages>,
    /// Where passkey ceremonies run; `None` without a relying party.
    pub passkey_addresses: Option<Arc<sid::public_settings::PasskeyAddresses>>,
    pub security_svc: Arc<crate::grpc::security_service::SecurityServiceImpl>,
    pub account_svc: Arc<crate::grpc::account_service::AccountServiceImpl>,
    pub upstream_svc: Arc<crate::grpc::upstream_service::UpstreamServiceImpl>,
}

/// The WebAuthn relying party: the ID (`SID_RP_ID`) and origin
/// (`SID_RP_ORIGIN`) the deployment names, or none when it names neither: the
/// installation then serves no passkeys, as one reached only at an IP address,
/// which is no RP ID. One without the other is refused, and nothing is derived
/// for it: the issuer and the login origin are separate settings. An empty
/// value, as a Compose file passes an unset variable, names nothing. The
/// origin must be exactly an origin, not a URL trimmed to one. Whether the
/// origin's host is on the RP ID is checked by the relying party itself
/// (WebAuthn Level 3 §5.1.4.1).
pub fn webauthn_relying_party(
    rp_id: Option<String>,
    rp_origin: Option<String>,
) -> anyhow::Result<Option<(String, Url)>> {
    let named = |value: Option<String>| value.filter(|value| !value.is_empty());
    let (rp_id, origin) = match (named(rp_id), named(rp_origin)) {
        (None, None) => return Ok(None),
        (Some(rp_id), Some(origin)) => (rp_id, origin),
        (None, Some(_)) => anyhow::bail!("SID_RP_ID is required when SID_RP_ORIGIN is set"),
        (Some(_), None) => anyhow::bail!("SID_RP_ORIGIN is required when SID_RP_ID is set"),
    };
    // The same checks a stored pair passes.
    let pair = sid_core::models::PasskeySignIn::new(&rp_id, &origin)
        .context("SID_RP_ID and SID_RP_ORIGIN")?;
    Ok(Some((pair.rp_id().to_owned(), pair.main_origin().clone())))
}

/// The WebAuthn relying party ID and origin the installation's preparation
/// stored in its web settings. None stored refuses the installation: on a
/// shared host the process settings, deployment files and host-supplied
/// values never stand in for an installation's own passkey sign-in.
pub async fn stored_relying_party(storage: &dyn StorageBackend) -> anyhow::Result<(String, Url)> {
    let pair = storage
        .web_settings()
        .await
        .context("the installation's web settings")?
        .and_then(|web| web.passkey_sign_in)
        .context("the installation has no stored passkey sign-in")?;
    Ok((pair.rp_id().to_owned(), pair.main_origin().clone()))
}

/// Whether magic links are enabled, from the `SID_MAGIC_LINKS_ENABLED` value.
///
/// Off unless set to `true`. Any other value is a configuration error, and so is
/// enabling them on a site whose policy requires more than basic assurance: a
/// magic link proves only weak possession of the mailbox.
pub fn magic_links_enabled(
    value: Option<&str>,
    policy: &sid_core::models::SecurityPolicy,
) -> anyhow::Result<bool> {
    let enabled = match value {
        None | Some("false") => false,
        Some("true") => true,
        Some(other) => {
            anyhow::bail!("SID_MAGIC_LINKS_ENABLED must be true or false, got {other:?}")
        }
    };
    if enabled && !policy.permits_magic_links() {
        anyhow::bail!(
            "magic links require basic assurance; the site policy requires {:?}",
            policy.auth.min_acr
        );
    }
    Ok(enabled)
}

/// The mail of requested sign-in links when `links` are enabled, each to the
/// page `pages` bound it to. An installation whose own account pages open no
/// emailed link (`own` is `None`) enables them by a configuration error: a
/// sign-in of its own would be owed a mail that can never name a page.
pub fn magic_link_mail(
    links: Option<&Arc<MagicLinkService>>,
    own: Option<&OwnPages>,
    pages: &Arc<ActionPages>,
    mail: &sid::email_provider::MailSettings,
) -> anyhow::Result<Option<Arc<sid::auth_mail::MagicLinkMail>>> {
    let Some(links) = links else {
        return Ok(None);
    };
    if own.is_none() {
        anyhow::bail!(
            "SID_MAGIC_LINKS_ENABLED needs account pages that open the links, served beside \
             the account cabinet: set SID_ACCOUNT_URL"
        );
    }
    Ok(Some(Arc::new(sid::auth_mail::MagicLinkMail::new(
        links.clone(),
        pages.clone(),
        standard_mail(mail),
    ))))
}

/// The channel to the browsers of the installation's accounts, as `settings`
/// configure it (`SID_VAPID_*`, `SID_WEB_PUSH_REACH`); none of them set sends
/// no Web Push.
fn web_push(
    settings: &Settings,
) -> anyhow::Result<Option<Arc<dyn sid_plugin::notification::WebPushSender>>> {
    use sid_notify::config::{vapid, web_push_reach};
    let Some(vapid) = vapid(|name| settings.get(name))? else {
        return Ok(None);
    };
    let reach = web_push_reach(settings.get("SID_WEB_PUSH_REACH")?.as_deref())?;
    let channel =
        sid_notify::channels::web_push::WebPushChannel::new(vapid, reach).context("SID_VAPID_*")?;
    Ok(Some(Arc::new(channel)))
}

/// The standard authentication mail, sent with the installation's mail
/// settings in force.
pub fn standard_mail(
    mail: &sid::email_provider::MailSettings,
) -> Arc<dyn sid_authn::auth_mail::AuthMailDelivery> {
    Arc::new(crate::auth_mail::standard_mail(mail))
}

/// Password resets and the mail of their links, each to the page `pages`
/// binds it to: the installation's own, or the one the application it is
/// requested for registered.
pub fn password_resets(
    pages: &Arc<ActionPages>,
    storage: &Arc<dyn StorageBackend>,
    keys: &Arc<dyn sid_keys::KeyManager>,
    mail: &sid::email_provider::MailSettings,
) -> (sid::password::ResetLinks, Arc<sid::auth_mail::ResetMail>) {
    let sessions = Arc::new(sid_authn::password_reset::PasswordResetService::new(
        storage.clone(),
        keys.clone(),
    ));
    let delivery = Arc::new(sid::auth_mail::ResetMail::new(
        sessions.clone(),
        pages.clone(),
        standard_mail(mail),
    ));
    let links = sid::password::ResetLinks {
        sessions,
        pages: pages.clone(),
        mail: mail.clone(),
    };
    (links, delivery)
}

/// The root a self-provisioning installation is served at: `SID_ISSUER`, as
/// `value` holds it, required and a URL. Only an installation the host did
/// not register reads it.
fn root_issuer(value: Option<String>) -> anyhow::Result<(sid::IssuerSelection, Option<String>)> {
    let issuer = value
        .filter(|issuer| !issuer.is_empty())
        .context("SID_ISSUER is required")?;
    let url = Url::parse(&issuer).context("SID_ISSUER is not a URL")?;
    Ok((
        sid::IssuerSelection::ProvisionAtRoot { issuer: url },
        Some(issuer),
    ))
}

/// The sign-in page the authorization endpoint sends a user who must sign in
/// to: the sign-in route of the account UI the deployment serves, `None`
/// without one (the client then gets `login_required`). A host serving
/// another interactive branch for its issuer replaces it on the components.
/// An account UI on another site than both hosts its ceremonies reach, the
/// issuer's and the one of `public_url`, is a configuration error: they set
/// the IdP session cookie there, which a response to a cross-site request
/// cannot do.
pub fn sign_in_page(
    pages: Option<&sid_authn::system_integration::AccountPages>,
    issuer: &str,
    public_url: &url::Url,
) -> anyhow::Result<Option<url::Url>> {
    let Some(pages) = pages else {
        return Ok(None);
    };
    let page = pages.sign_in_page();
    let issuer_url =
        url::Url::parse(issuer).with_context(|| format!("SID_ISSUER {issuer:?} is not a URL"))?;
    if ![&issuer_url, public_url]
        .into_iter()
        .any(|host| sid_authn::browser_session::same_site(&page, host))
    {
        anyhow::bail!(
            "the account UI's sign-in page {page} is not on the same site as SID_ISSUER \
             {issuer:?} or the public URL {public_url}: it must share the scheme and \
             registrable domain of one of them"
        );
    }
    Ok(Some(page))
}

/// Where the composition serves its account cabinet client: the UI host
/// signing users into account management as the installation's account web
/// client.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AccountClient {
    /// Beside the account pages: `SID_ACCOUNT_URL` and
    /// `SID_ACCOUNT_CLIENT_JWKS` go together, and the pages also open the
    /// emailed sign-in and password reset links.
    #[default]
    Delivered,
    /// Apart from the pages, by a closed host at `SID_ACCOUNT_CLIENT_URL`:
    /// that URL and `SID_ACCOUNT_CLIENT_JWKS` go together, and
    /// `SID_ACCOUNT_URL` alone names the shared ceremony pages. The public
    /// pages open no emailed link: a mailed reset or sign-in link would let a
    /// public page change an account whose management is the closed host's.
    Apart,
}

/// What the account settings configure: the shared account pages, where the
/// account cabinet client is served, and the pages emailed links open.
#[derive(Debug, Clone, Default)]
pub struct Account {
    /// The pages the issuer sends users who must sign in to.
    pub pages: Option<sid_authn::system_integration::AccountPages>,
    /// The account cabinet client's integration, where one is delivered.
    pub integration: Option<sid_authn::system_integration::AccountSettings>,
    /// The pages emailed sign-in and password reset links open: only those
    /// served beside the account cabinet.
    pub mailed: Option<OwnPages>,
}

/// The account settings of an account cabinet this process serves itself at
/// `url`, its client signing with the installation's own `keys`. Alone, its
/// pages are the account pages and open the emailed links. Beside the shared
/// sign-in pages `host` names without a client of their own (a site reached
/// through its issuer path on a shared host), the cabinet is apart from them:
/// its endpoints under its own mount, the pages staying the host's and
/// opening no emailed link, as for a cabinet any closed host serves.
pub fn served_account_settings(
    url: &str,
    keys: sid_core::models::ClientKeySet,
    host: Option<&Account>,
) -> anyhow::Result<Account> {
    let shared = host
        .filter(|account| account.integration.is_none())
        .and_then(|account| account.pages.as_ref());
    let Some(shared) = shared else {
        let integration = sid_authn::system_integration::AccountSettings::new(url, keys)
            .map_err(|e| anyhow::anyhow!("account pages {url}: {e}"))?;
        return Ok(Account {
            pages: Some(integration.pages().clone()),
            // Served by this process wherever its public URL is.
            mailed: Some(OwnPages::Installation {
                mount: integration.pages().url().path().to_owned(),
            }),
            integration: Some(integration),
        });
    };
    let integration =
        sid_authn::system_integration::AccountSettings::apart(shared.url().as_str(), url, keys)
            .map_err(|e| anyhow::anyhow!("account cabinet {url}: {e}"))?;
    Ok(Account {
        pages: Some(integration.pages().clone()),
        integration: Some(integration),
        mailed: None,
    })
}

/// The account configuration from `SID_ACCOUNT_URL` (the account pages'
/// public URL, with their mount), `SID_ACCOUNT_CLIENT_URL` (where a closed
/// host serves the account cabinet client, under that URL's path) and
/// `SID_ACCOUNT_CLIENT_JWKS` (a file holding that client's UI host's public
/// JWK Set), as `client` says the composition serves its cabinet. Nothing set
/// means no account UI; a combination the composition does not serve is a
/// configuration error. An unreadable key file or an invalid value is a
/// configuration error, never an integration with invented settings.
pub fn account_settings(
    url: Option<&str>,
    client_url: Option<&str>,
    jwks_file: Option<&str>,
    client: AccountClient,
) -> anyhow::Result<Account> {
    let some = |value: Option<&str>| value.filter(|v| !v.is_empty()).map(str::to_owned);
    let (url, client_url, jwks_file) = (some(url), some(client_url), some(jwks_file));
    let keys = |file: &str| -> anyhow::Result<sid_core::models::ClientKeySet> {
        let text = std::fs::read_to_string(file)
            .with_context(|| format!("SID_ACCOUNT_CLIENT_JWKS {file:?} cannot be read"))?;
        sid_core::models::ClientKeySet::from_json(&text)
            .map_err(|e| anyhow::anyhow!("SID_ACCOUNT_CLIENT_JWKS {file:?}: {e}"))
    };
    match (client, url, client_url, jwks_file) {
        (_, None, None, None) => Ok(Account::default()),
        (AccountClient::Delivered, _, Some(_), _) => anyhow::bail!(
            "SID_ACCOUNT_CLIENT_URL is set, but this composition serves its account cabinet \
             beside the pages of SID_ACCOUNT_URL"
        ),
        (AccountClient::Delivered, Some(url), None, Some(file)) => {
            let integration =
                sid_authn::system_integration::AccountSettings::new(&url, keys(&file)?)
                    .map_err(|e| anyhow::anyhow!("SID_ACCOUNT_URL: {e}"))?;
            Ok(Account {
                pages: Some(integration.pages().clone()),
                mailed: Some(OwnPages::Placed(integration.pages().clone())),
                integration: Some(integration),
            })
        }
        (AccountClient::Delivered, _, None, _) => anyhow::bail!(
            "SID_ACCOUNT_URL and SID_ACCOUNT_CLIENT_JWKS are set together: the account \
             integration needs its URL and its UI host's public keys"
        ),
        (AccountClient::Apart, Some(url), None, None) => Ok(Account {
            pages: Some(
                sid_authn::system_integration::AccountPages::new(&url)
                    .map_err(|e| anyhow::anyhow!("SID_ACCOUNT_URL: {e}"))?,
            ),
            integration: None,
            mailed: None,
        }),
        (AccountClient::Apart, Some(url), Some(client_url), Some(file)) => {
            let integration = sid_authn::system_integration::AccountSettings::apart(
                &url,
                &client_url,
                keys(&file)?,
            )
            .map_err(|e| anyhow::anyhow!("SID_ACCOUNT_URL / SID_ACCOUNT_CLIENT_URL: {e}"))?;
            Ok(Account {
                pages: Some(integration.pages().clone()),
                integration: Some(integration),
                mailed: None,
            })
        }
        (AccountClient::Apart, _, _, _) => anyhow::bail!(
            "SID_ACCOUNT_URL names the shared pages; SID_ACCOUNT_CLIENT_URL and \
             SID_ACCOUNT_CLIENT_JWKS, set together beside it, name the account cabinet \
             client its closed host serves"
        ),
    }
}

/// The setting `name` as `read` from the environment: unset is `None`, a
/// value that is no text stops the start like any other invalid value,
/// never read as unset.
pub(crate) fn setting(
    name: &str,
    read: Result<String, std::env::VarError>,
) -> anyhow::Result<Option<String>> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => anyhow::bail!("{name} is not valid Unicode"),
    }
}

/// The address intelligence providers `settings` enable
/// (`SID_IPINTEL_PROVIDERS`, comma-separated: tor, cloud, firehol,
/// self_learned, allowlist): all of them when unset, none for an empty list
/// or `none`. Air-gapped deployments name `self_learned,allowlist`.
pub(crate) fn enabled_ip_providers(settings: &Settings) -> anyhow::Result<Vec<String>> {
    Ok(sid_authn::ip_intelligence::enabled_providers(
        settings.get("SID_IPINTEL_PROVIDERS")?.as_deref(),
    ))
}

/// The environment setting `name`, as [`setting`] reads it.
pub fn env_setting(name: &str) -> anyhow::Result<Option<String>> {
    setting(name, std::env::var(name))
}

/// Where an installation's own settings are read from: the process
/// environment, or the values a host composing several installations in one
/// process gives each of them. Settings of the process itself (its listener,
/// telemetry, providers it shares) stay in its environment.
#[derive(Clone)]
pub struct Settings(Arc<SettingSource>);

/// Reads one setting by name: unset is `None`.
type SettingSource = dyn Fn(&str) -> anyhow::Result<Option<String>> + Send + Sync;

impl Settings {
    /// The process environment.
    pub fn environment() -> Self {
        Self(Arc::new(env_setting))
    }

    /// Exactly `values`: a setting not named there is unset.
    pub fn of(values: std::collections::HashMap<String, String>) -> Self {
        Self(Arc::new(move |name| Ok(values.get(name).cloned())))
    }

    /// The setting `name`.
    pub fn get(&self, name: &str) -> anyhow::Result<Option<String>> {
        (self.0)(name)
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self::environment()
    }
}

/// The installation's management from `SID_INSTALLATION_MANAGEMENT`:
/// `central` or `self`; unset keeps whatever is recorded. Any other value
/// stops the start.
pub(crate) fn management_setting(setting: Option<&str>) -> anyhow::Result<Option<sid::Management>> {
    match setting {
        Some("central") => Ok(Some(sid::Management::Central)),
        Some("self") => Ok(Some(sid::Management::SelfManaged)),
        None => Ok(None),
        Some(other) => {
            anyhow::bail!("SID_INSTALLATION_MANAGEMENT {other:?}: expected `central` or `self`")
        }
    }
}

/// What an empty installation is set up with as a site of an existing
/// organization: the settings below.
#[derive(Debug, Default, Clone, Copy)]
struct SiteSetupSettings<'a> {
    /// `SID_SITE_SETUP`: `new` adds a site to the organization, `recover`
    /// resumes a registered one that lost its store. Unset, an empty
    /// installation starts as an organization of its own.
    mode: Option<&'a str>,
    /// `SID_SITE_SETUP_ORGANIZATION`: the organization's identifier as the
    /// platform holds it.
    organization: Option<&'a str>,
    /// `SID_SITE_SETUP_SITE`: the identifier of the site to recover. A new
    /// site has none: the platform assigns it with the certificate.
    site: Option<&'a str>,
    /// `SID_SITE_SETUP_MOUNTS`: the addresses the site is entered at,
    /// separated by commas; for `recover` exactly as the platform's
    /// registration records them.
    mounts: Option<&'a str>,
    /// `SID_SITE_SETUP_CERTIFICATE`: a file with the participant
    /// certificate (DER) the platform issued for the new key, once the
    /// manager obtained it.
    certificate: Option<&'a str>,
    /// `SID_SITE_SETUP_ADMISSIONS`: for `recover`, a file with the
    /// platform's record of what it last accepted at each entry of the site
    /// (`sid.v1.federation.SiteAdmissionReference`, binary), as the manager
    /// read it; compared before the administrator confirms the settings.
    admissions: Option<&'a str>,
}

/// The platform's record of a site, read from its binary
/// `SiteAdmissionReference`.
fn recorded_admissions(bytes: &[u8]) -> anyhow::Result<sid::site_setup::RecordedAdmissions> {
    use prost::Message;
    let reference = sid_proto::sid::v1::federation::SiteAdmissionReference::decode(bytes)
        .context("not a site admission record")?;
    crate::grpc::federation_site_service::recorded_admissions(reference).map_err(anyhow::Error::msg)
}

/// Whether an empty installation is set up as a site of an existing
/// organization, which one, and the certificate for its new key when given.
/// A setting the chosen setup does not use is refused: it would be silently
/// unused.
fn site_setup(
    settings: SiteSetupSettings<'_>,
    participants: &Arc<dyn sid_fed::recipient::PresentedIdentities>,
) -> anyhow::Result<Option<sid::site_setup::SiteSetup>> {
    use sid::site_setup::SetupSite;
    let SiteSetupSettings {
        mode,
        organization,
        site,
        mounts,
        certificate,
        admissions,
    } = settings;
    let site = match mode {
        None => {
            if organization.is_some()
                || site.is_some()
                || mounts.is_some()
                || certificate.is_some()
                || admissions.is_some()
            {
                anyhow::bail!(
                    "SID_SITE_SETUP_ORGANIZATION, SID_SITE_SETUP_SITE, \
                     SID_SITE_SETUP_MOUNTS, SID_SITE_SETUP_CERTIFICATE and \
                     SID_SITE_SETUP_ADMISSIONS apply only with SID_SITE_SETUP"
                );
            }
            return Ok(None);
        }
        Some("new") => {
            if site.is_some() || admissions.is_some() {
                anyhow::bail!(
                    "SID_SITE_SETUP_SITE and SID_SITE_SETUP_ADMISSIONS apply only with \
                     SID_SITE_SETUP=recover: the platform assigns a new site's identifier \
                     and holds no record of it"
                );
            }
            SetupSite::New
        }
        Some("recover") => {
            let site = site.context("SID_SITE_SETUP_SITE: the site to recover is required")?;
            SetupSite::Registered {
                site: uuid::Uuid::parse_str(site)
                    .ok()
                    .and_then(|uuid| sid_core::models::SiteId::from_uuid(uuid).ok())
                    .with_context(|| {
                        format!("SID_SITE_SETUP_SITE {site:?}: not a site identifier")
                    })?,
                admissions: admissions
                    .map(|path| {
                        let bytes = std::fs::read(path)
                            .with_context(|| format!("read SID_SITE_SETUP_ADMISSIONS {path}"))?;
                        recorded_admissions(&bytes)
                            .with_context(|| format!("SID_SITE_SETUP_ADMISSIONS {path}"))
                    })
                    .transpose()?,
            }
        }
        Some(other) => anyhow::bail!("SID_SITE_SETUP {other:?}: expected `new` or `recover`"),
    };
    let organization =
        organization.context("SID_SITE_SETUP_ORGANIZATION: the organization is required")?;
    let organization = uuid::Uuid::parse_str(organization)
        .ok()
        .and_then(|uuid| sid_core::models::OrgId::from_uuid(uuid).ok())
        .with_context(|| {
            format!("SID_SITE_SETUP_ORGANIZATION {organization:?}: not an organization identifier")
        })?;
    let mounts = mounts
        .context("SID_SITE_SETUP_MOUNTS: the site's entries are required")?
        .split(',')
        .map(|entry| {
            sid_fed::participant::Mount::parse(entry.trim()).with_context(|| {
                format!("SID_SITE_SETUP_MOUNTS {entry:?}: not an address a site is entered at")
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let certificate = certificate
        .map(|path| {
            std::fs::read(path)
                .with_context(|| format!("read SID_SITE_SETUP_CERTIFICATE {path}"))
                .map(|certificate| sid::site_setup::SiteCertificate {
                    certificate,
                    // The build carries the platform's intermediates: the
                    // certificate is verified on a path to them.
                    chain: Vec::new(),
                })
        })
        .transpose()?;
    Ok(Some(sid::site_setup::SiteSetup {
        participants: participants.clone(),
        organization,
        site,
        mounts,
        certificate,
    }))
}

/// Builds, over the installation's store, the recipient side its edition
/// verifies other installations' certificates with: the verdict its
/// delivery requires over the platform set the build carries.
pub type RecipientSource = Arc<
    dyn Fn(
            Arc<dyn StorageBackend>,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = anyhow::Result<Arc<dyn sid_fed::recipient::PresentedIdentities>>,
                    > + Send,
            >,
        > + Send
        + Sync,
>;

/// What a host binary supplies to the CE components it composes.
#[derive(Default)]
pub struct CeHost {
    /// The recipient side the installation verifies other installations'
    /// certificates with, as its edition requires, built before any part
    /// that verifies them (a site client's admission at registration and at
    /// use); none is the classical recipient of a CE installation.
    pub recipient: Option<RecipientSource>,
    /// Where the login requirements come from; none keeps the installation's
    /// fixed security policy.
    pub login_policy: Option<Arc<dyn sid_authn::login_policy::LoginPolicySource>>,
    /// Makes the proofs of this installation's own Profiles for sign-ins at
    /// other organizations; none issues the Binding subject without a proof.
    pub own_presentations: Option<Arc<dyn sid::oauth::OwnPresentations>>,
    /// The invitations other installations sent to the accounts here, which
    /// the host takes and their holders see beside this installation's own;
    /// none for a host that takes no notices.
    pub noticed_invitations: Option<Arc<dyn sid::account::NoticedInvitations>>,
    /// Whether this composition delivers an account cabinet client.
    pub account_client: AccountClient,
    /// The account settings the host itself provides; none reads them from
    /// the environment.
    pub account: Option<Account>,
    /// The URL (with its mount) of account pages this process serves itself:
    /// their web client is provisioned with the installation's own key,
    /// shared by every replica, in place of any other account settings.
    pub served_account: Option<String>,
    /// What the host says of its build and installation in the site
    /// summary; none is this server's own version and edition, with the
    /// administrator contact read from `SID_ADMIN_CONTACT`.
    pub site: Option<sid::site::SiteBuild>,
    /// Where the installation's own settings are read from; the process
    /// environment by default.
    pub settings: Settings,
    /// The installation's store as the host already opened it, its schema in
    /// place; none opens and migrates the store the settings name.
    pub store: Option<HostStore>,
    /// The cache the installation's one-time codes, replay and rate state
    /// live in, scoped to it by the host; none opens the shared cache the
    /// process environment names.
    pub cache: Option<Arc<dyn CacheBackend>>,
    /// Address intelligence, GeoIP and metrics the application already
    /// runs; none builds them for this installation.
    pub shared: Option<SharedParts>,
    /// Whether the installation issues bearer tokens of its own.
    pub own_tokens: OwnTokens,
    /// Whether the host assigns the installation's administrative account
    /// and lets its holder enroll a first password through enrollment
    /// contexts it opens and authorizes in the installation's own ceremony
    /// store, under the installation's key manager.
    pub first_factor_enrollments: bool,
    /// Whether a page may take the installation's local sign-in, decided by
    /// the host for each page origin (a hosted site's routing owner); none
    /// admits it on the installation's own sign-in page only.
    pub local_sign_in: Option<Arc<dyn sid_authn::login_policy::LocalSignInAdmission>>,
    /// The shared host the host serves the installation on, from the
    /// platform's approved references: its issuers are entered at their
    /// addressed mounts there, and the domains assigned to it are its host's
    /// to say. None for an installation entered at its issuers' own URLs.
    pub shared_entry: Option<sid::federation_site::SharedHost>,
    /// Where the host addresses the issuers the installation keeps for other
    /// organizations' federation sites; none for an installation whose
    /// issuers are served wherever it is reached.
    pub issuer_addressing: Option<Arc<dyn sid::projects::IssuerAddressing>>,
    /// What the creation of the installation's administrative Work also
    /// owes for its holder, committed with it; none owes nothing beyond the
    /// installation.
    pub installation_work: Option<Arc<dyn sid::admin::InstallationWorkObligations>>,
    /// The handlers of the work the host makes the installation owe, run by
    /// the installation's engine with its own.
    pub work_handlers: Vec<Arc<dyn sid_authn::work_runner::WorkHandler>>,
    /// Pages of the host composition at each issuer that a sign-in may return
    /// to, besides an application's authorization and the console: none in
    /// CE.
    pub entry_continuations: Vec<crate::grpc::federated_entry_service::HostContinuation>,
    /// The issuer the host registered for this installation when it
    /// prepared it: the open serves that stored issuer and its organization
    /// only, and refuses rather than create one. None provisions the base
    /// issuer at the configured root on the first start.
    pub registered_issuer: Option<sid_core::models::oidc_issuer::IssuerHandle>,
    /// Where the installation's main passkey sign-in comes from.
    pub passkey_sign_in: PasskeySignInSource,
    /// The connections to other installations, which the host's own parts
    /// calling them (its [`recipient`](Self::recipient)) share by a clone.
    pub peers: Peers,
}

/// Where an installation's main passkey sign-in (RP ID and main origin)
/// comes from: its own settings when it is served alone, what its
/// preparation stored when it shares a host.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PasskeySignInSource {
    /// `SID_RP_ID` and `SID_RP_ORIGIN` in the settings: a standalone or
    /// embedded installation. With neither set it serves no passkeys.
    #[default]
    Settings,
    /// The pair the installation's preparation stored in its web settings:
    /// one of many installations on a shared host. The settings name none,
    /// and a missing or invalid stored pair refuses the installation.
    Stored,
}

/// Whether an installation issues bearer tokens of its own.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OwnTokens {
    /// Its sign-ins may end in its own session tokens, signed with the key
    /// pair its settings name.
    #[default]
    Issued,
    /// Its sign-ins end in browser sessions only: it holds no key pair,
    /// accepts no session token and offers no token exchange.
    BrowserOnly,
}

/// A store the host opened for the installation, with its schema already in
/// place (the engine's tables and the history evaluator's): it is used as
/// given, nothing is migrated.
pub enum HostStore {
    /// A PostgreSQL store, its connections bound to the installation's role
    /// and schema.
    #[cfg(feature = "storage-pg")]
    Postgres(sid_storage::PostgresBackend),
}

impl HostStore {
    /// The store as the installation runs over it: its audit log and the
    /// history evaluator's store over the same connections.
    fn opened(self) -> OpenedStore {
        match self {
            #[cfg(feature = "storage-pg")]
            Self::Postgres(backend) => OpenedStore {
                audit_log: Arc::new(sid_storage::audit_log::PostgresAuditLog::new(
                    backend.pool().clone(),
                )),
                local_history_keys: LocalHistoryKeys::HostPostgres(
                    sid_storage::PgHistoryKeyStore::new(backend.pool().clone()),
                ),
                storage: Arc::new(backend),
                sqlite_file: None,
            },
        }
    }
}

/// The public address intelligence feeds, refreshed in the background, the
/// GeoIP chain and the metrics: built for the installation when the
/// application supplies none, or supplied by an application that already
/// runs them and decides itself what it reuses them for. The installation's
/// own address data (its learned reputation, its allowlist) stays its own.
#[derive(Clone)]
pub struct SharedParts {
    pub ip_feeds: Vec<Arc<dyn IpIntelligenceProvider>>,
    pub geoip: Arc<sid_authn::geoip::GeoIpChain>,
    #[cfg(feature = "telemetry")]
    pub metrics: Arc<crate::metrics::SidMetrics>,
    /// The feeds' refresh, ended when the last holder is dropped.
    _refresh: Arc<OwnedTasks>,
}

impl SharedParts {
    /// The parts a process builds once over its `cache`: the public feeds
    /// `settings` enable (`SID_IPINTEL_PROVIDERS`: tor, cloud, firehol;
    /// `SID_IPINTEL_AZURE_URL`), started from what the replicas already
    /// published and refreshed hourly, the GeoIP chain over the database
    /// `SID_GEOIP_MMDB_PATH` names and the metrics.
    pub async fn build(settings: &Settings, cache: Arc<dyn CacheBackend>) -> anyhow::Result<Self> {
        let ip_feeds = sid_authn::ip_intelligence::public_feeds(
            &enabled_ip_providers(settings)?,
            settings.get("SID_IPINTEL_AZURE_URL")?,
            &cache,
        )?;
        let mut refresh = OwnedTasks::default();
        if !ip_feeds.is_empty() {
            let refresher = Arc::new(IpIntelligenceAggregator::new(
                ip_feeds.clone(),
                cache.clone(),
                std::time::Duration::from_secs(300),
            ));
            // Failures are logged and the refresh task tries again.
            refresher.reload_all().await;
            // Refreshed under a lease named by these feeds, apart from the
            // lease of an installation's own providers over the same cache.
            refresh.hold(&sid_authn::ip_intelligence::spawn_refresh_task(
                refresher,
                std::time::Duration::from_secs(3600),
                cache,
            ));
        }
        let database = settings.get("SID_GEOIP_MMDB_PATH")?;
        let geoip = Arc::new(
            chain_over_database(database.as_deref().map(std::path::Path::new))
                .context("SID_GEOIP_MMDB_PATH")?,
        );
        #[cfg(feature = "telemetry")]
        let metrics = {
            let registry = prometheus::Registry::new();
            let exporter = opentelemetry_prometheus::exporter()
                .with_registry(registry)
                .build()
                .context("Prometheus exporter setup")?;
            let provider = opentelemetry_sdk::metrics::SdkMeterProvider::builder()
                .with_reader(exporter)
                .build();
            opentelemetry::global::set_meter_provider(provider);
            info!("Telemetry: Prometheus metrics enabled at /metrics");
            Arc::new(crate::metrics::SidMetrics::init())
        };
        Ok(Self {
            ip_feeds,
            geoip,
            #[cfg(feature = "telemetry")]
            metrics,
            _refresh: Arc::new(refresh),
        })
    }
}

/// The edition this server's own build reports in the site summary.
pub const CE_EDITION: &str = "CE";

/// The store an installation runs over.
struct OpenedStore {
    storage: Arc<dyn StorageBackend>,
    audit_log: Arc<dyn sid_plugin::audit::AuditLog>,
    /// The history evaluator's own store over the same database, for a
    /// standalone installation that runs the evaluator in process; its
    /// tables are created only when it does.
    local_history_keys: LocalHistoryKeys,
    /// The SQLite file this process serves, if any: every server on it holds
    /// its bus lock (see `hold_database`).
    sqlite_file: Option<std::path::PathBuf>,
}

/// The store `SID_STORAGE_BACKEND` selects among those this build carries:
/// PostgreSQL (`postgresql`), a separately running CoordiNode server
/// (`coordinode`), the SQLite file of an embedded build without PostgreSQL
/// (`sqlite`). Unset, it is PostgreSQL, or that SQLite file; a build carrying
/// only CoordiNode has no default store, so the setting must name it.
#[cfg(any(
    feature = "storage-pg",
    feature = "storage-coordinode",
    feature = "embedded-dev"
))]
async fn open_store(settings: &Settings) -> anyhow::Result<OpenedStore> {
    match settings.get("SID_STORAGE_BACKEND")?.as_deref() {
        #[cfg(feature = "storage-pg")]
        None | Some("postgresql") => open_postgres(settings).await,
        // The embedded image names it (`Dockerfile.embedded`).
        #[cfg(all(feature = "embedded-dev", not(feature = "storage-pg")))]
        None | Some("sqlite") => open_sqlite(settings).await,
        #[cfg(feature = "storage-coordinode")]
        Some("coordinode") => open_coordinode(settings).await,
        #[cfg(not(any(feature = "storage-pg", feature = "embedded-dev")))]
        None => anyhow::bail!("SID_STORAGE_BACKEND must name the store this server opens"),
        Some(other) => {
            anyhow::bail!("SID_STORAGE_BACKEND {other:?} is not a store this server opens")
        }
    }
}

/// The CoordiNode server and namespace the storage settings name, its
/// schema in force.
#[cfg(feature = "storage-coordinode")]
async fn open_coordinode(settings: &Settings) -> anyhow::Result<OpenedStore> {
    let endpoint = settings
        .get("SID_STORAGE_COORDINODE_ENDPOINT")?
        .context("SID_STORAGE_COORDINODE_ENDPOINT must be set")?;
    // No default: the namespace holds the installation's records, so a
    // guessed one would serve another installation's or an empty store.
    let namespace = settings
        .get("SID_STORAGE_COORDINODE_NAMESPACE")?
        .filter(|namespace| !namespace.is_empty())
        .context("SID_STORAGE_COORDINODE_NAMESPACE must be set")?;
    let backend = sid_storage::coordinode::CoordinodeBackend::connect(&endpoint, &namespace)
        .await
        .context("connect to the CoordiNode server")?;
    info!("Storage: CoordiNode at {endpoint}, namespace '{namespace}'");
    Ok(OpenedStore {
        audit_log: Arc::new(backend.clone()),
        local_history_keys: LocalHistoryKeys::Coordinode(backend.history_keys()),
        storage: Arc::new(backend),
        sqlite_file: None,
    })
}

/// The PostgreSQL database the storage settings name, migrated.
#[cfg(feature = "storage-pg")]
async fn open_postgres(settings: &Settings) -> anyhow::Result<OpenedStore> {
    let database_url = settings
        .get("SID_DATABASE_URL")?
        .context("SID_DATABASE_URL must be set")?;
    let schema = settings.get("SID_STORAGE_POSTGRESQL_SCHEMA")?;
    if let Some(ref s) = schema {
        info!(
            "Schema isolation enabled: tables will be created in schema '{}'",
            s
        );
    }
    let max_connections = settings
        .get("SID_DATABASE_MAX_CONNECTIONS")?
        .map(|n| {
            n.parse::<u32>()
                .context("SID_DATABASE_MAX_CONNECTIONS must be a whole number")
        })
        .transpose()?;
    let backend =
        sid_storage::PostgresBackend::connect(&database_url, schema.clone(), max_connections)
            .await
            .context("connect to the database")?;

    let audit_log: Arc<dyn sid_plugin::audit::AuditLog> = Arc::new(
        sid_storage::audit_log::PostgresAuditLog::new(backend.pool().clone()),
    );

    // A refused migration changed nothing; its reason is the error's cause.
    sid_storage::migrator::run_migrations(backend.pool(), schema.as_deref())
        .await
        .context("database migrations")?;

    let local_history_keys =
        LocalHistoryKeys::Postgres(sid_storage::PgHistoryKeyStore::new(backend.pool().clone()));
    Ok(OpenedStore {
        storage: Arc::new(backend),
        audit_log,
        local_history_keys,
        sqlite_file: None,
    })
}

/// The SQLite file the storage setting names, migrated.
#[cfg(all(feature = "embedded-dev", not(feature = "storage-pg")))]
async fn open_sqlite(settings: &Settings) -> anyhow::Result<OpenedStore> {
    let sqlite_setting = settings
        .get("SID_STORAGE_SQLITE_PATH")?
        .unwrap_or_else(|| "/var/lib/sid/auth.db".to_string());
    let backend = sid_storage::sqlite::SqliteBackend::new(&sqlite_setting)
        .await
        .context("SQLite storage and its migrations")?;
    let audit_log: Arc<dyn sid_plugin::audit::AuditLog> = Arc::new(
        sid_storage::sqlite::SqliteAuditLog::new(backend.writer().clone()),
    );
    let local_history_keys = LocalHistoryKeys::Sqlite(backend.history_keys());
    let sqlite_file = Some(
        sid_storage::sqlite::SqliteBackend::database_file(&sqlite_setting)
            .context("the SQLite file")?,
    );
    Ok(OpenedStore {
        storage: Arc::new(backend),
        audit_log,
        local_history_keys,
        sqlite_file,
    })
}

/// Initialize all CE components: storage, crypto, auth, and gRPC services.
///
/// Does NOT start the server — caller assembles the tonic server and serves.
pub async fn init_ce() -> anyhow::Result<CeComponents> {
    init_ce_with(CeHost::default()).await
}

/// Initialize the CE components with what `host` supplies.
pub async fn init_ce_with(host: CeHost) -> anyhow::Result<CeComponents> {
    // The process's own listener; everything the installation owns is read
    // from the settings the host gives it.
    let grpc_addr: SocketAddr = env_setting("SID_GRPC_BIND")?
        .unwrap_or_else(|| "127.0.0.1:50051".to_string())
        .parse()?;
    let settings = host.settings.clone();
    let setting = |name: &str| settings.get(name);
    // The same settings as an environment variable read reports them, for
    // readers that take one: a setting the source cannot read is refused, as
    // a value that is no text is, never read as unset.
    let var = |name: &str| match setting(name) {
        Ok(Some(value)) => Ok(value),
        Ok(None) => Err(std::env::VarError::NotPresent),
        Err(_) => Err(std::env::VarError::NotUnicode(std::ffi::OsString::new())),
    };

    // ── Storage backend ──

    refuse_renamed_setting(setting("SID_SQLITE_PATH")?.as_deref())?;

    // A store the host opened keeps its tables as the host prepared them:
    // the host also keeps the audit storage's partitions.
    let store_of_host = host.store.is_some();
    let OpenedStore {
        storage,
        audit_log,
        local_history_keys,
        sqlite_file,
    } = match host.store {
        Some(store) => store.opened(),
        None => open_store(&settings).await?,
    };

    // ── JWT keys ──
    let data_dir = setting("SID_DATA_DIR")?.unwrap_or_else(|| "/var/lib/sid".into());
    // A self-provisioning installation is served at SID_ISSUER, with no
    // default: the issuer names every token, so a guessed one would be
    // wrong everywhere. A
    // registered one uses the issuer its preparation stored, and no
    // process value stands in for it.
    // The recipient side verifies what other installations present, and
    // the admissions their sites were registered on as clients here.
    // Its edition's verdict, when the host states one, so every part
    // verifies as the delivery requires from the start, a site setup's
    // certificate included.
    let identities: Arc<dyn sid_fed::recipient::PresentedIdentities> = match &host.recipient {
        Some(source) => source(storage.clone()).await?,
        None => {
            let recipient = classical_recipient(storage.clone(), &host.peers)?;
            hold_build_platform_cas(&recipient).await?;
            Arc::new(recipient)
        }
    };
    let (issuer_selection, root_issuer) = match host.registered_issuer.clone() {
        Some(handle) => (sid::IssuerSelection::Registered(handle), None),
        None => {
            let (selection, root) = root_issuer(setting("SID_ISSUER")?)?;
            let (mode, organization, site, mounts, certificate, admissions) = (
                setting("SID_SITE_SETUP")?,
                setting("SID_SITE_SETUP_ORGANIZATION")?,
                setting("SID_SITE_SETUP_SITE")?,
                setting("SID_SITE_SETUP_MOUNTS")?,
                setting("SID_SITE_SETUP_CERTIFICATE")?,
                setting("SID_SITE_SETUP_ADMISSIONS")?,
            );
            let setup = site_setup(
                SiteSetupSettings {
                    mode: mode.as_deref(),
                    organization: organization.as_deref(),
                    site: site.as_deref(),
                    mounts: mounts.as_deref(),
                    certificate: certificate.as_deref(),
                    admissions: admissions.as_deref(),
                },
                &identities,
            )?;
            match (selection, setup) {
                (sid::IssuerSelection::ProvisionAtRoot { issuer }, Some(setup)) => (
                    sid::IssuerSelection::ExistingOrganizationAtRoot { issuer, setup },
                    root,
                ),
                (selection, _) => (selection, root),
            }
        }
    };

    let own_key = match host.own_tokens {
        OwnTokens::Issued => {
            let jwt_private_key_path = setting("SID_JWT_PRIVATE_KEY_PATH")?
                .unwrap_or_else(|| format!("{}/jwt_private.pem", data_dir));
            let jwt_public_key_path = setting("SID_JWT_PUBLIC_KEY_PATH")?
                .unwrap_or_else(|| format!("{}/jwt_public.pem", data_dir));
            if ensure_jwt_key_pair(&jwt_private_key_path, &jwt_public_key_path)? {
                info!("Generated JWT key pair at '{}'", data_dir);
                tracing::warn!("Set SID_JWT_PRIVATE_KEY_PATH for production use");
            }
            let private_pem = std::fs::read(&jwt_private_key_path)
                .with_context(|| format!("read the JWT private key {jwt_private_key_path}"))?;
            let public_pem = std::fs::read(&jwt_public_key_path)
                .with_context(|| format!("read the JWT public key {jwt_public_key_path}"))?;
            Some((zeroize::Zeroizing::new(private_pem), public_pem))
        }
        OwnTokens::BrowserOnly => None,
    };

    // A set but malformed or out-of-range lifetime stops startup rather than
    // silently falling back to a default.
    let access_token_ttl = match setting("SID_ACCESS_TOKEN_TTL_MINUTES")? {
        Some(v) => v
            .parse::<u32>()
            .map_err(|e| format!("SID_ACCESS_TOKEN_TTL_MINUTES: {e}"))
            .and_then(|m| {
                sid_authn::jwt::AccessTokenTtl::from_minutes(m)
                    .map_err(|e| format!("SID_ACCESS_TOKEN_TTL_MINUTES: {e}"))
            })
            .unwrap_or_else(|e| panic!("{e}")),
        None => sid_authn::jwt::AccessTokenTtl::default(),
    };
    let refresh_token_ttl_days: i64 = match setting("SID_REFRESH_TOKEN_TTL_DAYS")? {
        Some(v) => v
            .parse()
            .unwrap_or_else(|e| panic!("SID_REFRESH_TOKEN_TTL_DAYS: {e}")),
        None => 30,
    };
    let refresh_token_ttl = refresh_token_ttl_days
        .checked_mul(24)
        .and_then(jiff::SignedDuration::try_from_hours)
        .unwrap_or_else(|| {
            panic!("SID_REFRESH_TOKEN_TTL_DAYS: {refresh_token_ttl_days} days is out of range")
        });

    // ── Shared cache: one-time codes, replay and rate state ──
    let cache_backend: Arc<dyn CacheBackend> = match host.cache {
        Some(cache) => cache,
        None => sid_infra::shared_cache(sid_infra::cache_url_from_env().as_deref())
            .await
            .context("shared cache")?,
    };

    // ── The installation: keys, organization, issuer and their resources ──
    // The master key lives outside the database; the key versions inside.
    let master_key_path =
        setting("SID_MASTER_KEY_FILE")?.unwrap_or_else(|| format!("{}/master.key", data_dir));
    let installation_settings = sid::InstallationSettings {
        master_key: master_key_path.clone().into(),
        crypto: Arc::new(sid_crypto::AwsLcPrimitives::new()),
        cache: cache_backend.clone(),
        access_token_ttl,
        management: management_setting(setting("SID_INSTALLATION_MANAGEMENT")?.as_deref())?,
        sod_warnings: crate::config::installation_config(setting("SID_CONFIG_FILE")?.as_deref())?
            .governance
            .sod_warnings,
        issuer_selection,
    };
    // With SID_KEK_SOURCE=env|file the installation DEK is wrapped under the
    // deployment's rotatable Cluster KEK, apart from the field keys; a
    // selected source that cannot be read stops the start. Without it the DEK
    // stays under the field keys, as an embedding host keeps it.
    // The KEK material itself is the deployment's, read from the process.
    let installation = if setting("SID_KEK_SOURCE")?.is_some() {
        let cluster_kek = sid_authn::field_keys::KekKeyManager::open(
            sid_authn::field_keys::kek_source_from_env().context("Cluster KEK source")?,
            Arc::new(sid_crypto::AwsLcPrimitives::new()),
        )
        .await
        .context("Cluster KEK source")?;
        sid::Installation::open_with_dek_keys(
            storage.clone(),
            installation_settings,
            Arc::new(cluster_kek),
        )
        .await
    } else {
        sid::Installation::open(storage.clone(), installation_settings).await
    }
    .context("installation")?;
    if let Some(token) = installation.admin_claim().await? {
        tracing::warn!(
            "No administrator yet. Register and enter this claim token to become the \
             first administrator: {}",
            secrecy::ExposeSecret::expose_secret(&token)
        );
    }
    let sid::Installation {
        key_manager,
        organization,
        issuer: local_issuer,
        authorization_api,
        enrollment_api,
        signing_key_api,
        issuers,
        opaque_router,
        revocation_cache,
        captcha_pow_key,
        sod_warnings,
        revocation_listener,
        ..
    } = installation;
    // The issuer every token, discovery and account integration names: the
    // root the deployment named, or the registered issuer's own URL.
    let issuer = root_issuer.unwrap_or_else(|| local_issuer.canonical_url.clone());
    let issuer_base = Url::parse(&issuer).context("the installation's issuer is not a URL")?;

    // ── WebAuthn ──
    // The relying party is the login origin the deployment names, or the
    // one the installation's preparation stored, never derived from the
    // issuer. A deployment that names none runs without passkeys.
    let relying_party = match host.passkey_sign_in {
        PasskeySignInSource::Settings => {
            webauthn_relying_party(setting("SID_RP_ID")?, setting("SID_RP_ORIGIN")?)?
        }
        PasskeySignInSource::Stored => Some(stored_relying_party(storage.as_ref()).await?),
    };
    let webauthn = match relying_party {
        Some((rp_id, origin)) => Some(Arc::new(WebAuthnServer::new(
            &rp_id,
            &origin,
            storage.clone(),
            key_manager.clone(),
        )?)),
        None => {
            info!("SID_RP_ID and SID_RP_ORIGIN are not set: passkeys are off");
            None
        }
    };
    let serves_passkeys = webauthn.is_some();

    // ── ZKPP ──
    let zkpp_cache_dir = setting("SID_DATA_DIR")?.unwrap_or_else(|| ".sid-data".to_string());
    let (opaque_zkpp, zkpp_ready) = init_zkpp(var, &opaque_router, &zkpp_cache_dir)?;

    // ── Feature flags ──
    let feature_flags = init_feature_flags()?;

    // ── Process-wide parts ──
    // The public address feeds, GeoIP chain and metrics: the host's, built
    // once for every installation it composes, or built here.
    let shared = match host.shared.clone() {
        Some(shared) => shared,
        None => SharedParts::build(&settings, cache_backend.clone()).await?,
    };
    #[cfg(feature = "telemetry")]
    let sid_metrics = shared.metrics.clone();

    // The SCIM directory resource: provisioning connectors hold their roles
    // on it and their tokens target it.
    #[cfg(feature = "scim")]
    let scim_resource = sid_authn::issuer::ensure_scim_resource(storage.as_ref(), &local_issuer)
        .await
        .context("installation SCIM directory resource")?;
    #[cfg(feature = "scim")]
    let scim_directory = sid_scim::grpc::ScimDirectory {
        org: organization.id,
        resource: scim_resource.id,
    };
    #[cfg(feature = "scim")]
    let scim_issuer = local_issuer.clone();
    // SID's own account UI, when the deployment serves one: its web client,
    // the account API and the access between them.
    // Account pages served in process sign in with the installation's own
    // client key, created once and read back by every replica.
    let account_client_key = match &host.served_account {
        Some(_) => Some(
            sid_authn::client_key::ClientKey::installation_ed25519(
                storage.as_ref(),
                key_manager.as_ref(),
                sid_core::models::InstanceSecret::AccountClientKey,
            )
            .await
            .context("account client key")?,
        ),
        None => None,
    };
    let served = match (&host.served_account, &account_client_key) {
        (Some(url), Some(key)) => {
            let jwks = key
                .public_jwks()
                .context("the account client key has no public half")?;
            let keys = sid_core::models::ClientKeySet::from_json(&jwks.to_string())
                .map_err(|e| anyhow::anyhow!("account client key: {e}"))?;
            Some(served_account_settings(url, keys, host.account.as_ref())?)
        }
        _ => None,
    };
    let Account {
        pages: account_pages,
        integration: account,
        mailed: mailed_pages,
    } = match served.or(host.account) {
        Some(account) => account,
        None => account_settings(
            setting("SID_ACCOUNT_URL")?.as_deref(),
            setting("SID_ACCOUNT_CLIENT_URL")?.as_deref(),
            setting("SID_ACCOUNT_CLIENT_JWKS")?.as_deref(),
            host.account_client,
        )?,
    };
    if let Some(account) = &account {
        let integration = sid_authn::system_integration::ensure_account_integration(
            storage.as_ref(),
            &local_issuer,
            &issuer,
            account,
        )
        .await
        .context("account integration")?;
        if integration.is_ready() {
            info!(client_id = %integration.client.client_id, "account integration");
        } else {
            tracing::warn!(
                client_id = %integration.client.client_id,
                "account integration is disabled; the account UI cannot sign in"
            );
        }
    }
    info!(issuer = %local_issuer.canonical_url, "installation OIDC issuer");

    // The services accept the installation's own tokens and the account
    // API's, issued by its local issuer for the account resource.
    let account_api = sid_authn::account_api::AccountApiVerifier::new(
        issuers.clone(),
        local_issuer.clone(),
        sid_authn::system_integration::account_api_indicator(&issuer)
            .context("account API indicator")?,
        storage.clone(),
    )
    .await
    .context("account API verifier")?;
    let account_api = Arc::new(account_api);
    let (jwt, tokens) = match own_key {
        Some((private_pem, public_pem)) => {
            let jwt = Arc::new(
                JwtService::new(&private_pem, &public_pem, issuer.clone())?
                    .with_access_token_ttl(access_token_ttl)
                    .with_account_api(account_api),
            );
            let tokens = jwt.shared_verifier();
            (Some(jwt), tokens)
        }
        None => (
            None,
            Arc::new(TokenVerifier::account_api_only(issuer.clone(), account_api)),
        ),
    };

    // ── OAuth2 ──
    let oauth2 = Arc::new(
        OAuth2Server::new(TokenIssuance::default().with_access_token_ttl(access_token_ttl))
            .with_refresh_token_ttl(refresh_token_ttl),
    );

    let app_state = AppState {
        storage: storage.clone(),
        oauth2: oauth2.clone(),
        tokens: tokens.clone(),
        opaque_router: opaque_router.clone(),
        opaque_zkpp: opaque_zkpp.clone(),
        revocation_cache: revocation_cache.clone(),
        feature_flags: feature_flags.clone(),
        issuer: issuer.clone(),
        #[cfg(feature = "telemetry")]
        metrics: sid_metrics,
    };

    // ── CE gRPC services ──

    let cascade_service = Arc::new(RevocationCascadeService::new(
        storage.clone(),
        revocation_cache.clone(),
    ));

    let closure_service = Arc::new(AccountClosureService::new(
        storage.clone(),
        cascade_service.clone(),
    ));

    let magic_link = magic_links_enabled(
        setting("SID_MAGIC_LINKS_ENABLED")?.as_deref(),
        &sid_core::models::SecurityPolicy::ce_default(),
    )?
    .then(|| Arc::new(MagicLinkService::new(storage.clone(), key_manager.clone())));
    let mail_settings = crate::auth_mail::open(&settings, &storage, &key_manager).await?;
    // Where the installation's pages are placed: the public URL and the
    // console, as its settings hold them.
    let web_settings = Arc::new(sid::web_settings::WebSettingsAdmin::new(
        storage.clone(),
        &issuer_base,
    ));
    // A closed host manages the accounts: no page this server knows may
    // change them through an emailed link.
    let closed_cabinet = account_pages.is_some() && mailed_pages.is_none();
    let action_pages = Arc::new(ActionPages::new(
        storage.clone(),
        web_settings.clone(),
        mailed_pages.clone(),
    ));
    let magic_link_mail = magic_link_mail(
        magic_link.as_ref(),
        mailed_pages.as_ref(),
        &action_pages,
        &mail_settings,
    )?;

    // Prepared exports are kept with their jobs in the installation's store.
    let data_export = Arc::new(DataExportService::new(storage.clone()));

    // Event bus: SID_NATS_URL unset / `embedded` bundles nats-server with
    // JetStream under the data directory, a nats:// or tls:// URL connects to
    // an external cluster, `in-process` runs without a broker. The in-process
    // bus is never a fallback: a bus that cannot start stops startup, and
    // committed work waits in the database.
    let nats_setting = setting("SID_NATS_URL")?;
    let nats_mode = crate::embedded_nats::EventBusMode::from_setting(nats_setting.as_deref())?;
    // This server is the installation's bootstrap, so it owns the event
    // topology unless the deployment names another owner.
    let crate::embedded_nats::ConnectedBus {
        bus: event_bus,
        embedded: embedded_nats,
    } = crate::embedded_nats::connect_event_bus(
        &nats_mode,
        std::path::Path::new(&data_dir),
        sid_infra::Topology::from_env()?,
        sid_infra::TopologyRole::from_env(sid_infra::TopologyRole::Own)?,
    )
    .await?;
    // Without a broker, replicas sharing PostgreSQL claim committed work from
    // that database under fenced leases; the in-process bus only wakes their
    // workers and feeds this process's live views, which may miss facts
    // another replica handled. A SQLite file serves one engine process, so
    // the in-process bus locks it. Either way it takes over no addressed work
    // it could never hand on.
    let in_process = nats_mode == crate::embedded_nats::EventBusMode::InProcess;
    // The file lock comes first, so no process on another bus can address
    // work between the check and the lock.
    let database_lock = match sqlite_file.as_deref() {
        Some(database) => Some(Arc::new(hold_database(database, in_process)?)),
        None => None,
    };
    if in_process {
        refuse_addressed_history(storage.as_ref()).await?;
    }
    let required_receivers =
        required_receivers(&nats_mode, setting("SID_EVENT_RECEIVERS")?.as_deref())?;

    let identity_svc = IdentityServiceImpl::new(
        storage.clone(),
        tokens.clone(),
        revocation_cache.clone(),
        feature_flags.clone(),
        cascade_service.clone(),
        closure_service.clone(),
        data_export,
    )
    .serving_passkeys(serves_passkeys);
    // The passkey prompt follows the login policy the sign-ins follow.
    let identity_svc = Arc::new(match host.login_policy.clone() {
        Some(source) => identity_svc.with_login_policy(source),
        None => identity_svc,
    });

    let otp_service = Arc::new(OtpService::new(
        storage.clone(),
        sid_authn::otp::CodeDelivery {
            keys: key_manager.clone(),
        },
    ));
    let code_mail = Arc::new(sid_authn::auth_mail::CodeMail::new(
        otp_service.clone(),
        standard_mail(&mail_settings),
    ));
    let account_push = web_push(&settings)?.map(|channel| {
        Arc::new(sid::account_push::AccountPush::new(
            storage.clone(),
            key_manager.clone(),
            channel,
        ))
    });
    let invitation_delivery = Arc::new(
        sid::invitation_delivery::InvitationDelivery::new(
            storage.clone(),
            key_manager.clone(),
            action_pages.clone(),
            Arc::new(crate::auth_mail::standard_mail(&mail_settings)),
        )
        .with_push(account_push.clone()),
    );

    // ── IP Intelligence: configurable provider chain ──
    let enabled_providers = enabled_ip_providers(&settings)?;

    // The public feeds come refreshed with the process-wide parts.
    let feeds = shared.ip_feeds.clone();
    // The installation's own address data, read from its store.
    let mut own_providers: Vec<Arc<dyn IpIntelligenceProvider>> = Vec::new();

    if enabled_providers.iter().any(|p| p == "self_learned") {
        let threshold: f32 = match setting("SID_IPINTEL_REPUTATION_THRESHOLD")? {
            None => 0.7,
            Some(v) => v
                .parse()
                .ok()
                .filter(|t: &f32| (0.0..=1.0).contains(t))
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "SID_IPINTEL_REPUTATION_THRESHOLD must be a number from 0 to 1, got {v:?}"
                    )
                })?,
        };
        let self_learned_provider = Arc::new(SelfLearnedReputationProvider::new(
            storage.clone(),
            threshold,
        ));
        own_providers.push(self_learned_provider);
        info!("IP intelligence: Self-learned reputation provider enabled (threshold={threshold})");
    }

    if enabled_providers.iter().any(|p| p == "allowlist") {
        let allowlist_provider = Arc::new(AllowlistProvider::new(storage.clone()));
        own_providers.push(allowlist_provider);
        info!("IP intelligence: Admin allowlist provider enabled");
    }

    // What this installation refreshes: its own providers; the public feeds
    // are refreshed with the process-wide parts.
    let refreshed = own_providers.clone();
    let ip_intel_providers: Vec<Arc<dyn IpIntelligenceProvider>> =
        feeds.into_iter().chain(own_providers).collect();
    if ip_intel_providers.is_empty() {
        info!("IP intelligence: no providers enabled (SID_IPINTEL_PROVIDERS=none)");
    }

    let ip_intelligence = Arc::new(IpIntelligenceAggregator::new(
        ip_intel_providers,
        cache_backend.clone(),
        std::time::Duration::from_secs(300), // 5 min cache for aggregated results
    ));
    // Background refresh: the learned reputation and allowlist from the
    // store, hourly.
    let mut tasks = OwnedTasks::default();
    if !refreshed.is_empty() {
        let refresher = Arc::new(IpIntelligenceAggregator::new(
            refreshed,
            cache_backend.clone(),
            std::time::Duration::from_secs(300),
        ));
        // Start from what the replicas already published; failures are
        // logged and the refresh task tries again.
        refresher.reload_all().await;
        tasks.hold(&sid_authn::ip_intelligence::spawn_refresh_task(
            refresher,
            std::time::Duration::from_secs(3600), // 1 hour
            cache_backend.clone(),
        ));
    }

    // ── GeoIP resolution ──
    let geoip = shared.geoip.clone();

    // A provider that was asked for and cannot run stops startup.
    let captcha_provider =
        sid_authn::captcha::captcha_provider_from(|name| var(name).ok(), &captcha_pow_key)
            .map_err(|e| anyhow::anyhow!("CAPTCHA: {e}"))?;

    // One authorization evaluator for every service of this process.
    let authz_engine = Arc::new(sid_authz::CeAuthzEngine::new(storage.clone()));

    let public_url = web_settings
        .in_force()
        .await
        .context("the installation's web settings")?
        .public_url;
    let ceremony_page = sign_in_page(account_pages.as_ref(), &issuer, &public_url)?;
    // Named after the installation's issuer, which shares its host with other
    // issuers: never configured, so a rebuilt installation's issuer names its
    // own.
    let browser_cookie =
        sid_authn::browser_session::BrowserCookie::for_issuer(&local_issuer.handle);

    let history_authority = password_history_authority(
        var,
        storage.as_ref(),
        || local_history_keys.open(),
        std::path::Path::new(&master_key_path),
    )
    .await
    .context("password history configuration")?;
    bus_carries_history_evaluator(
        &nats_mode,
        matches!(
            history_authority,
            sid_authn::password_operation::PasswordHistoryAuthority::Remote(_)
        ),
    )?;
    let passkey_addresses = webauthn.clone().map(|relying_party| {
        Arc::new(sid::public_settings::PasskeyAddresses::new(
            relying_party,
            account_pages.as_ref(),
        ))
    });
    let auth_svc = AuthServiceImpl::new(
        storage.clone(),
        oauth2.clone(),
        webauthn,
        jwt.clone(),
        tokens.clone(),
        opaque_router.clone(),
        opaque_zkpp.clone(),
        revocation_cache.clone(),
        feature_flags.clone(),
        magic_link,
        otp_service.clone(),
        issuers.clone(),
        organization.id,
        issuer.clone(),
        captcha_provider,
        cache_backend.clone(),
        ip_intelligence,
        geoip,
        key_manager.clone(),
        cascade_service.clone(),
        authz_engine.clone(),
        history_authority,
    )
    .with_browser_cookie(browser_cookie);
    let auth_svc = match host.login_policy.clone() {
        Some(source) => auth_svc.with_login_policy(source),
        None => auth_svc,
    };
    let auth_svc = match host.own_presentations {
        Some(presentations) => auth_svc.with_own_presentations(presentations),
        None => auth_svc,
    };
    let auth_svc = auth_svc.with_action_pages(action_pages.clone());
    let auth_svc = if host.first_factor_enrollments {
        auth_svc.with_first_factor_enrollments(
            sid::first_factor::FirstFactorEnrollments::new(storage.clone(), key_manager.clone()),
            Arc::new(crate::serve::ConsolePage(web_settings.clone())),
        )
    } else {
        auth_svc
    };
    let auth_svc = auth_svc.with_site_evidence(identities.clone());
    let auth_svc = match host.noticed_invitations.clone() {
        Some(noticed) => {
            let site = sid::federation_site::FederationSite::new(
                storage.clone(),
                key_manager.clone(),
                identities.clone(),
                organization.id,
            );
            auth_svc.with_delivered_invitations(sid::federation_site::DeliveredInvitations::new(
                noticed,
                entered_at(site, host.shared_entry.as_ref()),
            ))
        }
        None => auth_svc,
    };
    let auth_svc = match &ceremony_page {
        Some(page) => auth_svc.with_sign_in_page(page),
        None => auth_svc,
    };
    let resets = (!closed_cabinet)
        .then(|| password_resets(&action_pages, &storage, &key_manager, &mail_settings));
    // What the installation's own pages follow before anyone signs in: read
    // once here, then kept current by the policy's own commits and a
    // periodic read.
    let password_reset = mailed_pages.is_some();
    let public_settings = sid::public_settings::PublicSettings::open(
        storage.clone(),
        sid::public_settings::Served {
            registration: feature_flags.is_registration_enabled().await,
            password_reset,
            passkeys: serves_passkeys,
        },
    )
    .await
    .context("the installation's public UI settings")?;
    tokio::spawn(sid::public_settings::follow_while_held(
        Arc::downgrade(&public_settings),
        sid::public_settings::DEFAULT_FOLLOW_INTERVAL,
    ));
    // The registration switch is a feature flag the registration API reads
    // at each request: the pages follow it too, until the settings are gone.
    {
        let settings = Arc::downgrade(&public_settings);
        let flags = feature_flags.clone();
        tokio::spawn(async move {
            let mut turns = tokio::time::interval(std::time::Duration::from_secs(5));
            loop {
                turns.tick().await;
                let Some(settings) = settings.upgrade() else {
                    return;
                };
                settings.serve(sid::public_settings::Served {
                    registration: flags.is_registration_enabled().await,
                    password_reset,
                    passkeys: serves_passkeys,
                });
            }
        });
    }
    let (auth_svc, reset_mail) = match resets {
        Some((resets, mail)) => (auth_svc.with_password_resets(resets), Some(mail)),
        None => (auth_svc, None),
    };
    // Platform sign-in goes through the registration at the platform this
    // build was made for, never another environment's.
    let build_platform =
        sid_infra::platform_ca::build_platform().context("the build's platform")?;
    let entry_connections = sid::entry_connections::EntryConnections::new(
        storage.clone(),
        key_manager.clone(),
        issuers.clone(),
        sid::entry_connections::PlatformScope::new(
            build_platform.as_ref(),
            &sid_infra::platform_ca::PLATFORMS,
        ),
    );
    let entry_connections = Arc::new(match host.shared_entry.clone() {
        Some(shared) => entry_connections.served_on(shared.origin),
        None => entry_connections,
    });
    // A sign-in page is offered an issuer's federated entry while its
    // provisioned connection is live, and its local sign-in where the host
    // admits it for the page. A page of the installation's console signs in
    // there directly and is returned to.
    let auth_svc = auth_svc
        .with_entry_connections(entry_connections.clone())
        .with_console(web_settings.clone())
        .with_host_continuations(host.entry_continuations);
    let auth_svc = match host.local_sign_in {
        Some(admission) => auth_svc.with_local_sign_in_admission(admission),
        None => auth_svc,
    };
    let auth_svc = Arc::new(auth_svc);
    // Sign-in through upstream providers completes as the other ceremonies
    // do: the same sign-in page, cookie, security rules and session policy.
    let upstream_svc = Arc::new(crate::grpc::upstream_service::UpstreamServiceImpl::new(
        storage.clone(),
        key_manager.clone(),
        tokens.clone(),
        revocation_cache.clone(),
        auth_svc.clone(),
    ));

    let project_svc = ProjectServiceImpl::new(
        storage.clone(),
        tokens.clone(),
        revocation_cache.clone(),
        local_issuer.clone(),
        issuers.clone(),
        Some(sid::projects::SiteRegistrar {
            identities: identities.clone(),
            keys: key_manager.clone(),
            // A recipient's issuer sits beside the installation's own one,
            // not below its path.
            base: sid_authn::issuer::issuer_location(&local_issuer)
                .context("the installation's issuer location")?,
            addressing: host.issuer_addressing.clone(),
        }),
    );
    let project_svc = Arc::new(project_svc.with_action_pages(action_pages.clone()));

    let cedar = CedarService::new();
    // The deployment names the services it trusts to confirm checks of
    // original requests; without the setting nobody is trusted.
    let request_verifiers = match setting("SID_AUTHZ_REQUEST_VERIFIERS_FILE")? {
        Some(path) => {
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("read SID_AUTHZ_REQUEST_VERIFIERS_FILE {path}"))?;
            sid_authz::request_verifier::RequestVerifiers::from_json(&text)
                .with_context(|| format!("SID_AUTHZ_REQUEST_VERIFIERS_FILE {path}"))?
        }
        None => Default::default(),
    };
    // Permission checkers authenticate with their own tokens for the
    // authorization API.
    let checker_tokens = Arc::new(
        sid_authn::resource_token::ResourceTokenVerifier::new(
            issuers.clone(),
            local_issuer.clone(),
            authorization_api.indicator.clone(),
        )
        .await
        .context("authorization API token verifier")?,
    );
    let authz_svc = Arc::new(
        AuthzServiceImpl::new(
            authz_engine.clone(),
            storage.clone(),
            cedar,
            tokens.clone(),
            revocation_cache.clone(),
            audit_log.clone(),
        )
        .with_service_tokens(checker_tokens, organization.id)
        .with_request_verifiers(request_verifiers)
        .with_sod_warnings(sod_warnings),
    );

    let admin_svc = Arc::new(
        AdminServiceImpl::new(
            storage.clone(),
            tokens.clone(),
            revocation_cache.clone(),
            cascade_service.clone(),
            auth_svc.clone(),
        )
        .with_installation_work(host.installation_work),
    );
    let branding_svc = Arc::new(crate::grpc::branding_service::BrandingServiceImpl::new(
        storage.clone(),
        tokens.clone(),
        revocation_cache.clone(),
    ));
    let flow_config_svc = Arc::new(crate::grpc::flow_service::FlowConfigServiceImpl::new(
        storage.clone(),
        tokens.clone(),
        revocation_cache.clone(),
    ));
    let flow_action_svc = Arc::new(crate::grpc::flow_service::FlowActionServiceImpl::new(
        storage.clone(),
        tokens.clone(),
        revocation_cache.clone(),
    ));
    let delivery_svc = Arc::new(
        crate::grpc::delivery_service::DeliveryManagementServiceImpl::new(
            storage.clone(),
            tokens.clone(),
            revocation_cache.clone(),
        ),
    );
    // Invite-issuing services authenticate with their own tokens for the
    // enrollment API.
    let invite_services = crate::grpc::enrollment_service::InviteServices {
        engine: authz_engine.clone(),
        tokens: Arc::new(
            sid_authn::resource_token::ResourceTokenVerifier::new(
                issuers.clone(),
                local_issuer.clone(),
                enrollment_api.indicator.clone(),
            )
            .await
            .context("enrollment API token verifier")?,
        ),
        resource: enrollment_api.id,
    };
    let enrollment_svc = Arc::new(
        crate::grpc::enrollment_service::EnrollmentServiceImpl::new(
            storage.clone(),
            tokens.clone(),
            revocation_cache.clone(),
        )
        .with_invite_services(invite_services)
        .with_action_pages(action_pages.clone())
        .with_mail(key_manager.clone(), mail_settings.clone())
        .projected_to(public_settings.clone()),
    );
    // A managing service administers the base issuer's signing keys with its
    // own token for that issuer's signing-key API.
    let key_services = crate::grpc::key_service::KeyServices {
        engine: authz_engine.clone(),
        tokens: Arc::new(
            sid_authn::resource_token::ResourceTokenVerifier::new(
                issuers.clone(),
                local_issuer.clone(),
                signing_key_api.indicator.clone(),
            )
            .await
            .context("signing key API token verifier")?,
        ),
        resource: signing_key_api.id,
        issuer: local_issuer.id,
    };
    let key_svc = Arc::new(
        crate::grpc::key_service::KeyServiceImpl::new(
            storage.clone(),
            issuers.clone(),
            tokens.clone(),
            revocation_cache.clone(),
        )
        .with_key_services(key_services),
    );
    let security_svc = Arc::new(crate::grpc::security_service::SecurityServiceImpl::new(
        storage.clone(),
        tokens.clone(),
        revocation_cache.clone(),
        audit_log.clone(),
        cache_backend.clone(),
    ));
    let account_svc = crate::grpc::account_service::AccountServiceImpl::new(
        storage.clone(),
        otp_service.clone(),
        tokens.clone(),
        revocation_cache.clone(),
    )
    .with_action_pages(action_pages.clone())
    .with_push(account_push)
    .with_noticed_invitations(host.noticed_invitations);
    // A contact change is authorized at the assurance the sign-ins judge.
    let account_svc = Arc::new(match host.login_policy.clone() {
        Some(source) => account_svc.with_login_policy(source),
        None => account_svc,
    });

    let audit_storage = if store_of_host {
        sid::AuditStorage::Host
    } else {
        sid::AuditStorage::Kept(audit_retention_from_lookup(setting)?)
    };
    let migration_deadline_days = match setting("SID_MIGRATION_DEADLINE_DAYS")? {
        Some(v) => v
            .parse()
            .with_context(|| format!("SID_MIGRATION_DEADLINE_DAYS {v:?}"))?,
        None => sid::maintenance::DEFAULT_MIGRATION_DEADLINE_DAYS,
    };

    // The site summary: what the host says of its build, else this server's
    // own, and the administrator contact the installation's configuration
    // names, if any.
    let site = Arc::new(sid::site::Site::new(
        storage.clone(),
        web_settings.clone(),
        match host.site {
            Some(build) => build,
            None => sid::site::SiteBuild {
                version: env!("CARGO_PKG_VERSION").to_string(),
                edition: CE_EDITION.to_string(),
                admin_contact: setting("SID_ADMIN_CONTACT")?,
            },
        },
    ));

    Ok(CeComponents {
        mail_settings,
        magic_link_mail,
        code_mail,
        reset_mail,
        invitation_delivery,
        audit_storage,
        migration_deadline_days,
        issuers,
        sign_in_page: Arc::new(ceremony_page.clone()),
        ceremony_page,
        action_pages,
        account_client_key,
        authz_engine,
        organization,
        #[cfg(feature = "scim")]
        scim_directory,
        #[cfg(feature = "scim")]
        scim_resource,
        #[cfg(feature = "scim")]
        scim_issuer,
        _tasks: tasks,
        _shared: shared,
        storage,
        work_handlers: host.work_handlers,
        jwt,
        tokens,
        oauth2,
        opaque_router,
        opaque_zkpp,
        zkpp_ready,
        revocation_cache,
        revocation_listener: Arc::new(revocation_listener),
        feature_flags,
        event_bus,
        embedded_nats: embedded_nats.map(Arc::new),
        database_lock,
        required_receivers,
        cache_backend,
        app_state,
        web_settings,
        site,
        issuer,
        grpc_addr,
        key_manager,
        cascade_service,
        closure_service,
        identity_svc,
        auth_svc,
        project_svc,
        authz_svc,
        admin_svc,
        branding_svc,
        flow_config_svc,
        flow_action_svc,
        delivery_svc,
        enrollment_svc,
        key_svc,
        public_settings,
        account_pages,
        passkey_addresses,
        security_svc,
        account_svc,
        upstream_svc,
        entry_connections,
        shared_entry: host.shared_entry.clone(),
        peers: host.peers,
        identities,
    })
}

/// `recipient` refreshing its platform CA set from the publication of the
/// platform this build was made for. The platform is a constant of the
/// build, never a setting of the installation: an operator does not choose
/// whose certificates it trusts. The publication is only the quick way to a
/// newer set between two builds: what the installation already holds keeps
/// deciding without it, and a build made for no platform asks nobody. The
/// platform's discovery records are read beside the publication; without a
/// usable resolver the publication alone refreshes, asked over `peers`.
pub fn of_build_platform<V: sid_fed::recipient::Verdict>(
    recipient: sid_fed::recipient::Recipient<V>,
    peers: &Peers,
) -> anyhow::Result<sid_fed::recipient::Recipient<V>> {
    use sid_infra::platform_ca::PublishedPlatformCas;
    use sid_infra::platform_ca::discovery::DiscoveryResolver;
    let Some(publication) =
        sid_infra::platform_ca::build_publication().context("the build's platform")?
    else {
        info!("this build names no platform: its platform CA set is refreshed from nowhere");
        return Ok(recipient);
    };
    let mut source = PublishedPlatformCas::new(peers);
    match DiscoveryResolver::new() {
        Ok(discovery) => source = source.with_discovery(Arc::new(discovery)),
        Err(reason) => tracing::warn!(
            %reason,
            "no DNS resolver for the platform CA discovery records; the publication alone refreshes the set"
        ),
    }
    info!(%publication, "platform CA publication");
    recipient
        .with_source(publication, Arc::new(source))
        .map_err(|e| anyhow::anyhow!("the build's platform CA publication: {e}"))
}

/// Hold the platform CA set this build carries, so the installation
/// verifies under its platform's certificates from the first start with no
/// network. It is applied as any received set is: one older than the set
/// already held changes nothing, and a generation a newer held set withdrew
/// stays withdrawn. A carried set that cannot be held stops the start: the
/// delivery is broken, and serving without it would refuse every identity
/// without saying why.
pub async fn hold_build_platform_cas<V: sid_fed::recipient::Verdict>(
    recipient: &sid_fed::recipient::Recipient<V>,
) -> anyhow::Result<()> {
    let Some(set) =
        sid_infra::platform_ca::build_platform_cas().context("the build's platform CA set")?
    else {
        info!("this build carries no platform CA set");
        return Ok(());
    };
    let applied = recipient
        .record_platform_cas(&set)
        .await
        .map_err(|e| anyhow::anyhow!("hold the build's platform CA set: {e}"))?;
    info!(
        revision = set.revision,
        ?applied,
        "the build's platform CA set"
    );
    Ok(())
}

/// The recipient a self-managed installation verifies presented identities
/// with: classical signature checks, under the platform CA set held in
/// `storage`, asking other installations over `peers`.
pub fn classical_recipient(
    storage: Arc<dyn StorageBackend>,
    peers: &Peers,
) -> anyhow::Result<sid_fed::recipient::Recipient> {
    // An organization's list missing or past its time is read where the
    // installation is connected to that organization.
    let publications = Arc::new(
        crate::organization_publications::ConnectedPublications::new(storage.clone(), peers),
    );
    of_build_platform(
        sid_fed::recipient::Recipient::new(storage, sid_fed::recipient::ClassicalVerdict)
            .with_organization_publications(publications),
        peers,
    )
}

/// Make the installation's JWT key pair if neither file exists; `true` when
/// it was made. A pair found whole is kept. Half a pair (one file without
/// the other) is refused before anything is written: generating the
/// missing half would pair it with an unrelated key.
pub(crate) fn ensure_jwt_key_pair(private_path: &str, public_path: &str) -> anyhow::Result<bool> {
    let private = std::path::Path::new(private_path).exists();
    let public = std::path::Path::new(public_path).exists();
    match (private, public) {
        (true, true) => Ok(false),
        (false, false) => {
            tracing::warn!(
                "JWT keys not found at '{private_path}': generating an Ed25519 key pair for development"
            );
            for path in [private_path, public_path] {
                if let Some(dir) = std::path::Path::new(path).parent() {
                    std::fs::create_dir_all(dir)
                        .with_context(|| format!("create key directory {}", dir.display()))?;
                }
            }
            let (private_pem, public_pem) =
                sid_authn::jwt::generate_signing_key_pem().context("generate the JWT key pair")?;
            write_new_key_file(private_path, private_pem.as_bytes(), true)?;
            write_new_key_file(public_path, public_pem.as_bytes(), false)?;
            Ok(true)
        }
        _ => anyhow::bail!(
            "half a JWT key pair: {private_path} {} but {public_path} {}; restore both files, or remove the remaining one to generate a new pair",
            if private { "exists" } else { "is missing" },
            if public { "exists" } else { "is missing" },
        ),
    }
}

/// Write a generated key to a new file at `path`, never over an existing
/// one. A private key is readable by its owner only, so another account on
/// the host cannot read it.
pub(crate) fn write_new_key_file(path: &str, contents: &[u8], private: bool) -> anyhow::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut file = options
        .open(path)
        .with_context(|| format!("create key file {path}"))?;
    file.write_all(contents)
        .and_then(|()| file.sync_all())
        .with_context(|| format!("write key file {path}"))
}

/// The work and maintenance engine of these components: the CE work the
/// engine assembles ([`sid::work::CeWork`]) over this server's parts and
/// mail delivery. Facts are owed to the deployment's required receivers and
/// to `also_required` (receivers this server runs). Every replica runs one;
/// leases keep an attempt on a single replica, job locks a maintenance run on
/// one instance.
pub fn engine(
    c: &CeComponents,
    also_required: &[sid_core::models::RequiredReceiver],
) -> anyhow::Result<sid::Engine> {
    // Built here, after a host has set the recipient side its site verifies
    // with.
    let site = Arc::new(federation_site(c));
    if let Some(notices) = invitation_notices(&c.peers, site.clone())? {
        c.invitation_delivery.notice_through(notices);
    }
    let sid::work::CeWork {
        mut handlers,
        maintenance,
    } = sid::work::CeWork::assemble(sid::work::CeWorkParts {
        storage: c.storage.clone(),
        issuers: c.issuers.clone(),
        revocation: c.revocation_cache.clone(),
        event_bus: c.event_bus.clone(),
        required_receivers: c
            .required_receivers
            .iter()
            .chain(also_required)
            .cloned()
            .collect(),
        history_evaluation: c.auth_svc.history_evaluation(),
        issuer: c.issuer.clone(),
        closures: c.closure_service.clone(),
        mail: Some(sid::work::CeMail {
            codes: c.code_mail.clone(),
            magic_links: c.magic_link_mail.clone(),
            resets: c.reset_mail.clone(),
            invitations: Some(c.invitation_delivery.clone()),
        }),
        site_admissions: Some(Arc::new(sid::federation_site::AdmissionPublications::new(
            site,
            build_platform_admissions(&c.peers)?,
        ))),
        audit_storage: c.audit_storage,
        migration_deadline_days: c.migration_deadline_days,
        source: "sid-server".into(),
    })?;
    handlers.extend(c.work_handlers.iter().cloned());
    sid::Engine::new(sid::EngineParts {
        storage: c.storage.clone(),
        worker: format!("sid-server-{}-{}", std::process::id(), uuid::Uuid::now_v7()),
        handlers,
        runner: RunnerConfig::default(),
        maintenance,
    })
    .map_err(|e| anyhow::anyhow!("{e}"))
}

/// The transport of the site's admission statements to the platform this
/// build was made for; none for a build made for no platform.
fn build_platform_admissions(
    peers: &Peers,
) -> anyhow::Result<Option<Arc<dyn sid_plugin::site_admission::AdmissionPublisher>>> {
    Ok(
        sid_infra::platform_ca::site_admission::PlatformAdmissions::of_build(peers)
            .context("the build's platform")?
            .map(|platform| {
                Arc::new(platform) as Arc<dyn sid_plugin::site_admission::AdmissionPublisher>
            }),
    )
}

/// The transport of the site's registration invitations to the platform
/// this build was made for; none for a build made for no platform.
pub(crate) fn build_platform_invitations(
    peers: &Peers,
) -> anyhow::Result<Option<Arc<dyn sid_plugin::registration_invitation::InvitationTransport>>> {
    Ok(
        sid_infra::platform_ca::registration_invitation::PlatformInvitations::of_build(peers)
            .context("the build's platform")?
            .map(|platform| {
                Arc::new(platform)
                    as Arc<dyn sid_plugin::registration_invitation::InvitationTransport>
            }),
    )
}

/// What notices the invitations of the installation `site` stands for to the
/// platform this build was made for and to the sites of other domains; none
/// for a build made for no platform. Without a usable DNS resolver the
/// platform alone is reached.
pub(crate) fn invitation_notices(
    peers: &Peers,
    site: Arc<sid::federation_site::FederationSite>,
) -> anyhow::Result<Option<Arc<sid::invitation_notice::InvitationNotices>>> {
    use sid::invitation_notice::InvitationNotices;
    use sid_infra::platform_ca::federated_sites::DiscoveredSites;
    use sid_infra::platform_ca::invitation_notice::PlatformNotices;
    use sid_infra::platform_ca::site_discovery::SiteResolver;
    let Some(platform) = PlatformNotices::of_build(peers).context("the build's platform")? else {
        return Ok(None);
    };
    let mut notices = InvitationNotices::new(site, Arc::new(platform));
    match SiteResolver::new() {
        Ok(resolver) => {
            notices = notices.with_sites(Arc::new(DiscoveredSites::new(peers, resolver)));
        }
        Err(reason) => tracing::warn!(
            %reason,
            "no DNS resolver for the sites of other domains; their usernames cannot be invited"
        ),
    }
    Ok(Some(Arc::new(notices)))
}

/// The receivers `SID_EVENT_RECEIVERS` names (comma-separated; `none` for a
/// deployment without any), each owed every fact: its own routing decides
/// what it acts on. On the bundled bus (the single-binary installation, which
/// runs no separate receiver) unset names none; on an external bus the
/// deployment must name them, so a missing setting is not read as "none".
/// The in-process bus keeps no addressed work, so it takes none: a named
/// receiver would be owed facts nothing could hand over.
pub(crate) fn required_receivers(
    mode: &crate::embedded_nats::EventBusMode,
    setting: Option<&str>,
) -> anyhow::Result<Vec<sid_core::models::RequiredReceiver>> {
    use crate::embedded_nats::EventBusMode;
    let receivers = match (setting.map(str::trim), mode) {
        (None | Some(""), EventBusMode::Embedded | EventBusMode::InProcess) => Vec::new(),
        (None | Some(""), EventBusMode::External(_)) => anyhow::bail!(
            "SID_EVENT_RECEIVERS is required with an external bus: name the receivers (e.g. sid-notify) or `none`"
        ),
        (Some(list), _) => sid_core::models::RequiredReceiver::parse_list(list)
            .map_err(|e| anyhow::anyhow!("SID_EVENT_RECEIVERS: {e}"))?,
    };
    if *mode == EventBusMode::InProcess && !receivers.is_empty() {
        anyhow::bail!(
            "SID_EVENT_RECEIVERS names receivers, but the in-process bus keeps no addressed work: \
             set SID_NATS_URL to `embedded` or a NATS URL, or SID_EVENT_RECEIVERS to `none`"
        );
    }
    Ok(receivers)
}

/// An installation that ever addressed work to a receiver cannot move to the
/// in-process bus: a delivery recorded done may still wait in the durable
/// bus that accepted it, and the in-process bus never reaches that bus.
pub(crate) async fn refuse_addressed_history(
    work: &dyn sid_plugin::WorkStore,
) -> anyhow::Result<()> {
    use sid_core::models::event::{EVENT_ADDRESSED_KIND, EVENT_DELIVERY_KIND};
    // Facts owed to receivers leave a mark; work a producer addressed itself
    // is its own record.
    for kind in [EVENT_ADDRESSED_KIND, EVENT_DELIVERY_KIND] {
        let kind = sid_core::models::WorkKind::new(kind).expect("an event work kind is valid");
        if work
            .has_work_of_kind(&kind)
            .await
            .context("read the stored work before using the in-process bus")?
        {
            anyhow::bail!(
                "this installation has addressed work to receivers, which only a durable bus \
                 hands over (some may still wait there): keep SID_NATS_URL `embedded` or a NATS URL"
            );
        }
    }
    Ok(())
}

/// Lock the SQLite file `database` for this process, held while the returned
/// file lives: shared for a server on a durable bus (several may share the
/// file), exclusive for the in-process bus, which reaches its own process
/// only. Either kind excludes the other, so the in-process bus never runs
/// beside another process on the same file, whatever bus that one uses.
pub(crate) fn hold_database(
    database: &std::path::Path,
    exclusive: bool,
) -> anyhow::Result<std::fs::File> {
    let mut path = database.as_os_str().to_owned();
    path.push(".bus.lock");
    let path = std::path::PathBuf::from(path);
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .with_context(|| format!("open {}", path.display()))?;
    let locked = if exclusive {
        file.try_lock()
    } else {
        file.try_lock_shared()
    };
    match locked {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) if exclusive => anyhow::bail!(
            "another process serves {}: the in-process bus serves one process, so set \
             SID_NATS_URL to `embedded` or a NATS URL to run several",
            database.display()
        ),
        Err(std::fs::TryLockError::WouldBlock) => anyhow::bail!(
            "a process with the in-process bus serves {}: it serves that process alone",
            database.display()
        ),
        Err(std::fs::TryLockError::Error(e)) => {
            Err(anyhow::Error::new(e).context(format!("lock {}", path.display())))
        }
    }
}

/// The SQLite file is named by `SID_STORAGE_SQLITE_PATH`. A set old name
/// `SID_SQLITE_PATH` stops startup in every build, not ignored: ignoring it
/// would open the default file instead of the one it names and start that
/// deployment as a new installation.
pub(crate) fn refuse_renamed_setting(old_sqlite_path: Option<&str>) -> anyhow::Result<()> {
    if old_sqlite_path.is_some() {
        anyhow::bail!(
            "SID_SQLITE_PATH is not read: name the SQLite file in SID_STORAGE_SQLITE_PATH"
        );
    }
    Ok(())
}

/// A separate history evaluator (`remote_evaluator`) reports its cleanup
/// settlements to this server as addressed work, which the in-process bus
/// cannot keep: that pairing stops startup instead of leaving the consumer
/// retrying forever and the relayed cleanup owed.
pub(crate) fn bus_carries_history_evaluator(
    mode: &crate::embedded_nats::EventBusMode,
    remote_evaluator: bool,
) -> anyhow::Result<()> {
    if remote_evaluator && *mode == crate::embedded_nats::EventBusMode::InProcess {
        anyhow::bail!(
            "SID_PASSWORD_HISTORY_EVALUATOR needs a bus that keeps addressed work: \
             set SID_NATS_URL to `embedded` or a NATS URL, or run the evaluator in this process"
        );
    }
    Ok(())
}

/// With a separate history evaluator, consume the cleanup settlements it
/// reports, so the cleanup this server relays stops being owed once settled;
/// runs until `shutdown` resolves. Nothing to consume with the evaluator in
/// process.
pub fn spawn_cleanup_settlements(
    c: &CeComponents,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Option<tokio::task::JoinHandle<()>> {
    let authority = c.auth_svc.cleanup_settlement_authority()?;
    let (bus, storage) = (c.event_bus.clone(), c.storage.clone());
    Some(tokio::spawn(async move {
        let consume = async {
            // The bus reopens a consumer it already has; one it cannot open
            // (the bus unreachable at start) is tried again here. Meanwhile
            // the relayed cleanup stays owed and is relayed again.
            loop {
                match sid_authn::password_operation::consume_cleanup_settlements(
                    bus.as_ref(),
                    storage.clone(),
                    &authority,
                )
                .await
                {
                    Ok(()) => break,
                    Err(e) => {
                        tracing::error!("cleanup settlements are not consumed: {e}");
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    }
                }
            }
        };
        tokio::select! {
            () = consume => {}
            () = shutdown => {}
        }
    }))
}

/// The history evaluator's store in this installation's own database, used
/// only when the evaluator runs in this process: its tables are created then,
/// unless the host prepared them with the rest of the store.
pub(crate) enum LocalHistoryKeys {
    #[cfg(feature = "storage-pg")]
    Postgres(sid_storage::PgHistoryKeyStore),
    /// In a store the host opened: its tables are in place and its role may
    /// create none.
    #[cfg(feature = "storage-pg")]
    HostPostgres(sid_storage::PgHistoryKeyStore),
    #[cfg(all(feature = "embedded-dev", not(feature = "storage-pg")))]
    Sqlite(sid_storage::sqlite::SqliteHistoryKeyStore),
    /// On the CoordiNode server: its schema was declared when the store was
    /// opened.
    #[cfg(feature = "storage-coordinode")]
    Coordinode(sid_storage::coordinode::CoordinodeHistoryKeyStore),
}

impl LocalHistoryKeys {
    /// The store, its tables created first.
    async fn open(self) -> anyhow::Result<Arc<dyn sid_plugin::history_keys::HistoryKeyStore>> {
        Ok(match self {
            #[cfg(feature = "storage-pg")]
            Self::Postgres(store) => {
                store
                    .migrate()
                    .await
                    .context("history evaluator migrations")?;
                Arc::new(store)
            }
            #[cfg(feature = "storage-pg")]
            Self::HostPostgres(store) => Arc::new(store),
            #[cfg(all(feature = "embedded-dev", not(feature = "storage-pg")))]
            Self::Sqlite(store) => Arc::new(store),
            #[cfg(feature = "storage-coordinode")]
            Self::Coordinode(store) => Arc::new(store),
        })
    }
}

/// Where this server's password history evaluator runs. Without
/// `SID_PASSWORD_HISTORY_EVALUATOR` it runs here, over the store `local`
/// opens, sealing history keys under the installation's master secret
/// (`master_key_path`) and the key versions that store records: the
/// evaluator's custody stays its own, so its store moves with its keys. With it, this server
/// calls the separate evaluator's internal listener at that gRPC address,
/// over the deployment's protected internal transport; it then opens no
/// evaluator store and holds no history key.
///
/// The history write cutoff `SID_PASSWORD_HISTORY_EPOCH_NOT_BEFORE` is an
/// input to the durable cutoff of each store, raised before anything is
/// served: first this server's own (`storage`), which fences its history
/// commits whether or not the evaluator is reachable, then the in-process
/// evaluator's. An older or unset setting lowers neither; a raise that
/// cannot be committed stops the start. A remote evaluator applies the
/// setting from its own deployment.
async fn password_history_authority<Local>(
    var: impl Fn(&str) -> Result<String, std::env::VarError>,
    storage: &dyn sid_plugin::StorageBackend,
    local: impl FnOnce() -> Local,
    master_key_path: &std::path::Path,
) -> anyhow::Result<sid_authn::password_operation::PasswordHistoryAuthority>
where
    Local: std::future::Future<
            Output = anyhow::Result<Arc<dyn sid_plugin::history_keys::HistoryKeyStore>>,
        >,
{
    use sid_authn::password_operation::PasswordHistoryAuthority;
    use sid_infra::authn::password_operation::RemoteHistoryEvaluator;
    // A setting that is present but unreadable is refused, never read as
    // unset: that would quietly give this server the history keys.
    let optional = |name: &str| setting(name, var(name));
    let cutoff = history_epoch_cutoff(var("SID_PASSWORD_HISTORY_EPOCH_NOT_BEFORE"))?;
    let audit = || AuditEntry::system("password_history.write_cutoff", "password_history");
    if let Some(cutoff) = cutoff {
        let in_force = storage
            .raise_history_write_cutoff(cutoff, audit().into())
            .await
            .context("SID_PASSWORD_HISTORY_EPOCH_NOT_BEFORE: credential history cutoff")?;
        info!(%in_force, "password history write cutoff in force for history commits");
    }
    let Some(evaluator) = optional("SID_PASSWORD_HISTORY_EVALUATOR")? else {
        return PasswordHistoryAuthority::in_process(
            local().await?,
            master_key_path,
            Arc::new(sid_crypto::AwsLcPrimitives::new()),
            cutoff,
        )
        .await
        .context("the in-process password history evaluator");
    };
    // The evaluator's internal listener, which the deployment keeps reachable
    // by this server alone over its protected internal transport.
    let channel = tonic::transport::Endpoint::from_shared(evaluator.clone())
        .with_context(|| format!("SID_PASSWORD_HISTORY_EVALUATOR: gRPC address {evaluator}"))?
        .connect_lazy();
    Ok(PasswordHistoryAuthority::Remote(Arc::new(
        RemoteHistoryEvaluator::new(channel),
    )))
}

/// The cutoff before which password-history epochs are replaced, an RFC 3339
/// instant. Unset means none; a malformed or future value stops startup.
fn history_epoch_cutoff(
    input: Result<String, std::env::VarError>,
) -> anyhow::Result<Option<jiff::Timestamp>> {
    const NAME: &str = "SID_PASSWORD_HISTORY_EPOCH_NOT_BEFORE";
    let Some(value) = setting(NAME, input)? else {
        return Ok(None);
    };
    let cutoff =
        sid_authn::password_operation::parse_history_write_cutoff(&value, jiff::Timestamp::now())
            .context(NAME)?;
    Ok(Some(cutoff))
}

/// Parse explicit proof settings without treating invalid input as absence.
fn zkpp_settings(
    enabled: Result<String, std::env::VarError>,
    skip: Result<String, std::env::VarError>,
    version: Result<String, std::env::VarError>,
) -> anyhow::Result<sid_authn::opaque_zkpp::setup::ZkppSettings> {
    Ok(sid_authn::opaque_zkpp::setup::ZkppSettings::parse(
        setting("SID_ZKPP_ENABLED", enabled)?.as_deref(),
        setting("SID_ZKPP_SKIP_PROOF", skip)?.as_deref(),
        setting("SID_ZKPP_POLICY_VERSION", version)?.as_deref(),
    )?)
}

/// Initialize ZKPP with async keygen on the router's server setup.
/// Password operations return UNAVAILABLE until the verifier is ready.
/// Proofs are mandatory by default; optional setup still verifies every proof.
/// The SRS is cached under `cache_dir`.
fn init_zkpp(
    var: impl Fn(&str) -> Result<String, std::env::VarError>,
    router: &Arc<OpaqueRouter>,
    cache_dir: &str,
) -> anyhow::Result<(ZkppServer, sid_authn::opaque_zkpp::setup::ZkppReady)> {
    let settings = zkpp_settings(
        var("SID_ZKPP_ENABLED"),
        var("SID_ZKPP_SKIP_PROOF"),
        var("SID_ZKPP_POLICY_VERSION"),
    )
    .map_err(|e| anyhow::anyhow!("ZKPP configuration: {e}"))?;
    // Registration, change and reset run their OPAQUE on this server whether
    // or not proofs are verified; a router this server cannot serve is a
    // deployment error found here at start when proofs are verified.
    sid_authn::opaque_zkpp::setup::spawn_zkpp_server(
        router,
        &settings,
        std::path::Path::new(cache_dir),
    )
    .map_err(|e| anyhow::anyhow!("ZKPP: {e}"))
}

/// Initialize feature flag service from env vars; a set but unreadable or
/// malformed setting stops the start.
fn init_feature_flags() -> anyhow::Result<FeatureFlagService> {
    if env_setting("SID_FEATURE_FLAGS_ENABLED")?.is_some_and(|v| v == "true" || v == "1") {
        let config = FeatureFlagConfig {
            api_url: env_setting("SID_FEATURE_FLAGS_URL")?
                .context("SID_FEATURE_FLAGS_URL must be set when feature flags enabled")?,
            instance_id: env_setting("SID_FEATURE_FLAGS_INSTANCE_ID")?
                .context("SID_FEATURE_FLAGS_INSTANCE_ID must be set when feature flags enabled")?,
            app_name: env_setting("SID_FEATURE_FLAGS_APP_NAME")?
                .unwrap_or_else(|| "production".into()),
            poll_interval_secs: match env_setting("SID_FEATURE_FLAGS_POLL_INTERVAL")? {
                Some(v) => v
                    .parse()
                    .with_context(|| format!("SID_FEATURE_FLAGS_POLL_INTERVAL {v:?}"))?,
                None => 15,
            },
        };
        info!(
            "Feature flags enabled (url={}, interval={}s)",
            config.api_url, config.poll_interval_secs
        );
        let svc = FeatureFlagService::new(config);
        svc.start_polling()?;
        Ok(svc)
    } else {
        Ok(FeatureFlagService::disabled())
    }
}

#[cfg(test)]
mod tests;
