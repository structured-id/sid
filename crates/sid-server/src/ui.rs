// SPDX-License-Identifier: AGPL-3.0-only
//! The installation's own web UI, served by this process on its HTTP port:
//!
//! - the account pages at `/account/`, with their browser adapter: sign-in
//!   start under `/account/auth/`, its callback and back-channel logout at
//!   the origin's root, the account API under `/account/api/`, as the system
//!   account integration's web client;
//! - the administration console where the installation settings place it
//!   (`/admin/` by default, another prefix, or a sibling host on the same
//!   site), followed from the next request on. The console acts in the
//!   installation's own browser session against its API at `/api`.
//!
//! The compiled bundles (`account/`, `admin/`) are in [`DEFAULT_UI_DIR`],
//! where a delivery places them, unless `SID_UI_DIR` names another
//! directory. A server built with the UI does not start without the entry
//! page of both. The account client's key is the installation's own, created
//! once in its store and read by every replica, so the image needs no
//! configuration of its own.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use sid_authn::bff_session::BffSessionStore;
use sid_authn::issuer_directory::IssuerDirectory;
use sid_infra::issuer_client::RpClient;
use sid_infra::issuer_registry::GrpcIssuerSource;
use sid_ui_host::UiBundle;
use sid_ui_host::application_session::ApplicationSessions;
use sid_ui_host::host::HostUpstream;
use structured_proxy::hooks::{ExtraRoute, ExtraRouteHandler, RouteRequest, RouteResponse};
use tokio::sync::Mutex;
use tonic::codegen::http;
use tower::{Layer as _, ServiceExt as _};

use crate::init::CeComponents;
use crate::serve::{MountFactory, MountedService};

/// Where the account pages are served: the account application's mount of
/// the issuer route contract.
pub const ACCOUNT_MOUNT: &str = sid_infra::route::ACCOUNT_MOUNT;

/// The account pages' session cookie: host-only, apart from the
/// installation's own session cookie.
const ACCOUNT_COOKIE: &str = "__Host-sid_account";

/// A session lasts at most this long, however active.
const SESSION_MAX_AGE: Duration = Duration::from_secs(24 * 3600);
/// A session ends after this long unused.
const SESSION_IDLE: Duration = Duration::from_secs(3600);
/// A started sign-in waits this long for its callback.
const SIGN_IN_TTL: Duration = Duration::from_secs(300);

/// The UI prepared before the components start: its bundles and the
/// account client's key.
pub struct Prepared {
    account_dir: PathBuf,
    console_dir: PathBuf,
    account_url: String,
}

/// Where a delivery places the bundles.
pub const DEFAULT_UI_DIR: &str = "/usr/share/sid/ui";

/// The directory of the bundles: `named` (`SID_UI_DIR`) when set, the
/// delivery's own otherwise.
fn bundle_dir(named: Option<String>) -> PathBuf {
    named.map_or_else(|| PathBuf::from(DEFAULT_UI_DIR), PathBuf::from)
}

/// The installation's UI from its bundle directory, its account pages under
/// the issuer's origin. A bundle that cannot be served is an error.
pub fn prepare(issuer: &str) -> anyhow::Result<Prepared> {
    Prepared::at(bundle_dir(crate::init::env_setting("SID_UI_DIR")?), issuer)
}

impl Prepared {
    /// The UI whose bundles are under `dir`. Both applications' entry pages
    /// are read here, before anything is served: a delivery without one does
    /// not start as if it had no UI.
    fn at(dir: PathBuf, issuer: &str) -> anyhow::Result<Self> {
        let issuer = url::Url::parse(issuer).context("SID_ISSUER is not a URL")?;
        let prepared = Self {
            account_dir: dir.join("account"),
            console_dir: dir.join("admin"),
            account_url: format!("{}{ACCOUNT_MOUNT}", issuer.origin().ascii_serialization()),
        };
        // The console's mount follows the installation's settings; its entry
        // page is the same file wherever it is mounted.
        for (application, bundle, mount) in [
            ("account pages", &prepared.account_dir, ACCOUNT_MOUNT),
            ("administration console", &prepared.console_dir, "/admin/"),
        ] {
            UiBundle::new(bundle, mount, &bundle_config(serde_json::json!({}))).with_context(
                || {
                    format!(
                        "the web UI's {application} in {}: set SID_UI_DIR to the directory \
                         holding the built `account` and `admin` bundles",
                        bundle.display()
                    )
                },
            )?;
        }
        Ok(prepared)
    }

    /// Where the account pages are served: their web client's URL.
    pub fn account_url(&self) -> &str {
        &self.account_url
    }
}

/// The deployment's public configuration of a bundle.
fn bundle_config(extra: serde_json::Value) -> Vec<u8> {
    let mut config = serde_json::json!({
        "environment": "standalone",
        "release": env!("CARGO_PKG_VERSION"),
    });
    if let (Some(config), serde_json::Value::Object(extra)) = (config.as_object_mut(), extra) {
        config.extend(extra);
    }
    serde_json::to_vec(&config).expect("a JSON object encodes")
}

/// The installation's own gRPC services, as the account adapter calls them
/// in process: its web client's token calls and issuer lookups go to the
/// same services a caller on the gRPC port reaches, with no listener between
/// them. The adapter is one of those services, so it is built first and the
/// services are placed here once they all exist; a call before that is
/// answered UNAVAILABLE, as a server still starting answers.
#[derive(Clone, Default)]
pub struct OwnServices(Arc<std::sync::OnceLock<MountedService>>);

impl OwnServices {
    /// Place the installation's `services`, behind the operation context
    /// every call to them carries. The first placement stays.
    fn place(&self, services: tonic::service::Routes) {
        let services = tower::ServiceBuilder::new()
            .layer(sid_infra::authn::operation::OperationContextLayer)
            .service(services);
        match self.0.set(MountedService::new(services)) {
            Ok(()) => {}
            // A second placement would be the same services of the same
            // server: the first, already called, stays.
            Err(_same_services) => {}
        }
    }
}

impl tower::Service<http::Request<tonic::body::Body>> for OwnServices {
    type Response = http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future = tonic::codegen::BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        // The placed services are cloned per call and polled there.
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<tonic::body::Body>) -> Self::Future {
        match self.0.get() {
            Some(services) => Box::pin(services.clone().oneshot(request)),
            None => Box::pin(async {
                Ok(
                    tonic::Status::unavailable("the installation's services are starting")
                        .into_http(),
                )
            }),
        }
    }
}

/// The account adapter's web client and issuer registry over
/// [`OwnServices`].
type OwnClient = RpClient<sid_infra::deadline::Deadline<OwnServices>>;

/// What the UI adds to the server.
pub struct Started {
    /// The HTTP port's routes: the bundles and the sign-in start.
    pub routes: Vec<ExtraRoute>,
    /// The account adapter's service, served among the server's own so its
    /// sign-in callback and back-channel logout at the origin's root reach
    /// it in process.
    pub adapter: Arc<ApplicationSessions<OwnClient>>,
    /// The account pages' calls (`/account/api/...`), served in process with
    /// the session's bearer.
    pub account_api: MountFactory,
}

/// Set up the account adapter and return what the server serves of the UI.
pub async fn start(c: &CeComponents, prepared: Prepared) -> anyhow::Result<Started> {
    // The installation provisioned the pages' web client with its own key.
    let key = c
        .account_client_key
        .clone()
        .context("the installation provisioned no account client key")?;
    // The client calls the installation's services in this process: no port
    // of its own carries them.
    let own = OwnServices::default();
    let channel = sid_infra::deadline::in_process(own.clone());
    let client = RpClient::new(key, c.issuer.clone(), channel.clone())?;
    // The account sessions live in the installation's own store, in its
    // schema: replicas sharing the store share them, and the installation's
    // maintenance removes the expired ones.
    let store: Arc<dyn sid_plugin::CeremonyStateStore> = c.storage.clone();
    let sessions = Arc::new(ApplicationSessions::new(
        Arc::new(client),
        Arc::new(IssuerDirectory::new(Arc::new(GrpcIssuerSource::new(
            channel,
        )))),
        Arc::new(BffSessionStore::new(
            store,
            SESSION_MAX_AGE,
            SESSION_IDLE,
            SIGN_IN_TTL,
        )),
        c.revocation_cache.clone(),
        ACCOUNT_COOKIE.to_owned(),
    ));
    // The page speaks gRPC-Web; the host answers the adapter itself and
    // calls the installation's own services, in process, with the session's
    // bearer.
    let host_sessions = sessions.clone();
    let account_api: MountFactory = Box::new(move |routes| {
        own.place(routes.clone());
        let api = tower::ServiceBuilder::new()
            .layer(sid_infra::authn::operation::OperationContextLayer)
            .service(routes);
        MountedService::new(
            tonic_web::GrpcWebLayer::new().layer(HostUpstream::new(host_sessions, Some(api))),
        )
    });

    // The account pages follow the installation's public settings: served
    // with their configuration, in process, from the engine's projection.
    let (account, settings) = UiBundle::live(
        &prepared.account_dir,
        ACCOUNT_MOUNT,
        &bundle_config(serde_json::json!({})),
    )?;
    serve_settings(settings, c.public_settings.subscribe())?;
    let account: Arc<dyn ExtraRouteHandler> = Arc::new(AccountPages {
        bundle: sid_ui_host::router(account),
    });
    let console: Arc<dyn ExtraRouteHandler> = Arc::new(Console {
        dir: prepared.console_dir,
        web: c.web_settings.clone(),
        reach: Reach::Own,
        served: Mutex::new(None),
    });
    let mut routes = Vec::new();
    // The mount itself too: a catch-all matches only a non-empty rest.
    for path in ["/account", "/account/", "/account/{*path}"] {
        routes.push(ExtraRoute::new(http::Method::GET, path, account.clone()));
    }
    for path in ["/", "/{*path}"] {
        routes.push(ExtraRoute::new(http::Method::GET, path, console.clone()));
    }
    Ok(Started {
        routes,
        adapter: sessions,
        account_api,
    })
}

/// Serve `projections` through `sink`: the current one before this returns,
/// so the bundle's configuration is complete from its first request, and
/// each newer one as the engine commits it, until the bundle is gone or the
/// engine's settings are.
fn serve_settings(
    sink: sid_ui_host::SettingsSink,
    mut projections: tokio::sync::watch::Receiver<sid_proto::sid::v1::ui::PublicUiSettings>,
) -> anyhow::Result<()> {
    let current = projections.borrow_and_update().clone();
    sink.stream()
        .apply(&current)
        .map_err(|e| anyhow::anyhow!("the installation's public UI settings: {e}"))?;
    tokio::spawn(async move {
        // A new stream: the projection applied above is its starting point.
        let mut stream = sink.stream();
        let mut served = current.revision;
        while projections.changed().await.is_ok() {
            if sink.is_closed() {
                return;
            }
            let next = projections.borrow_and_update().clone();
            if next.revision <= served {
                continue;
            }
            match stream.apply(&next) {
                Ok(()) => served = next.revision,
                Err(e) => tracing::warn!("public UI settings not served to the pages: {e}"),
            }
        }
    });
    Ok(())
}

/// The account pages: the bundle, and the adapter's sign-in start sent to
/// where the adapter answers it, at the origin's root.
struct AccountPages {
    bundle: axum::Router,
}

#[async_trait::async_trait]
impl ExtraRouteHandler for AccountPages {
    async fn handle(&self, request: RouteRequest) -> RouteResponse {
        let rest = request
            .uri
            .path()
            .strip_prefix("/account")
            .unwrap_or_default();
        if rest.starts_with("/auth/") {
            // The pages start sign-in under their mount; the adapter's
            // sign-in routes are the origin's (RFC 9110 §15.4.8).
            let query = request
                .uri
                .query()
                .map(|q| format!("?{q}"))
                .unwrap_or_default();
            let mut response = RouteResponse::new(http::StatusCode::TEMPORARY_REDIRECT, "");
            match http::HeaderValue::try_from(format!("{rest}{query}")) {
                Ok(location) => {
                    response.headers.insert(http::header::LOCATION, location);
                    response.headers.insert(
                        http::header::CACHE_CONTROL,
                        http::HeaderValue::from_static("no-store"),
                    );
                    return response;
                }
                Err(_) => return RouteResponse::new(http::StatusCode::BAD_REQUEST, ""),
            }
        }
        serve_router(&self.bundle, request).await
    }
}

/// `request` answered by `router`, read whole: a bundle's files are a few
/// megabytes.
async fn serve_router(router: &axum::Router, request: RouteRequest) -> RouteResponse {
    use http_body_util::BodyExt as _;
    let mut forwarded = http::Request::new(axum::body::Body::from(request.body));
    *forwarded.method_mut() = request.method;
    *forwarded.uri_mut() = request.uri;
    *forwarded.headers_mut() = request.headers;
    let answer = match router.clone().oneshot(forwarded).await {
        Ok(answer) => answer,
        Err(never) => match never {},
    };
    let (parts, body) = answer.into_parts();
    let body = match body.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(e) => {
            tracing::error!(error = %e, "cannot read a bundle answer");
            return RouteResponse::new(http::StatusCode::INTERNAL_SERVER_ERROR, "");
        }
    };
    let mut response = RouteResponse::new(parts.status, body);
    response.headers = parts.headers;
    response
}

/// The console where the settings place it now.
struct Console {
    dir: PathBuf,
    web: Arc<sid::web_settings::WebSettingsAdmin>,
    reach: Reach,
    /// The placement served last and the bundle router built for it.
    served: Mutex<Option<Served>>,
}

/// How browsers reach the installation the console administers.
enum Reach {
    /// At its own public URL: the console calls its API there and a
    /// signed-out user signs in at its account pages.
    Own,
    /// Only through its issuer path on a host it shares with other sites
    /// (a hosted site): the console calls the API under `installation` and a
    /// signed-out user starts the sign-in the site's policy offers at its
    /// base `issuer`, the one the console administers. The shared host's
    /// dispatch chose the site by its path, so the request's `Host` names the
    /// dispatcher's upstream, not the browser's host.
    Addressed {
        installation: url::Url,
        issuer: sid_core::models::OidcIssuer,
        sign_in: Arc<dyn crate::grpc::oidc_provider_service::SignInPage>,
    },
}

/// How long a hosted console reuses the sign-in start it read: the site's
/// policy decides it, and a change reaches the next page loads within this.
const SIGN_IN_RECENT: Duration = Duration::from_secs(1);

struct Served {
    revision: u64,
    host: String,
    mount: String,
    installation: String,
    sign_in: Option<String>,
    read: std::time::Instant,
    router: axum::Router,
}

impl Console {
    /// The console of an installation reached through its issuer path:
    /// where `web` places it, its bundle in `dir`, administering the
    /// installation at `installation` (its base `issuer`'s mount), its
    /// signed-out users starting the ordinary sign-in `sign_in` names for
    /// that issuer.
    fn addressed(
        dir: PathBuf,
        web: Arc<sid::web_settings::WebSettingsAdmin>,
        installation: url::Url,
        issuer: sid_core::models::OidcIssuer,
        sign_in: Arc<dyn crate::grpc::oidc_provider_service::SignInPage>,
    ) -> Self {
        Self {
            dir,
            web,
            reach: Reach::Addressed {
                installation,
                issuer,
                sign_in,
            },
            served: Mutex::new(None),
        }
    }

    /// Where a signed-out user of an addressed console starts signing in
    /// now, as the site's policy offers it, and when that was read: reused
    /// from `last` within [`SIGN_IN_RECENT`]. `None` for a console of an
    /// installation on its own URL, whose account pages sign in.
    async fn sign_in(
        &self,
        last: Option<&Served>,
    ) -> Result<(Option<String>, std::time::Instant), ()> {
        let now = std::time::Instant::now();
        let Reach::Addressed {
            issuer, sign_in, ..
        } = &self.reach
        else {
            return Ok((None, now));
        };
        if let Some(last) = last.filter(|s| s.read.elapsed() < SIGN_IN_RECENT) {
            return Ok((last.sign_in.clone(), last.read));
        }
        match sign_in
            .sign_in_page(
                issuer,
                crate::grpc::oidc_provider_service::SignInChoice::Ordinary,
            )
            .await
        {
            Ok(page) => Ok((page.map(String::from), now)),
            Err(e) => {
                tracing::warn!(error = %e, "console sign-in start unreadable");
                Err(())
            }
        }
    }

    /// The router of the console's current placement, rebuilt when the
    /// settings or the sign-in start changed; none when they cannot be read
    /// or the bundle cannot be served there.
    async fn placed(&self) -> Option<(String, String, axum::Router)> {
        let placed = match self.web.recent().await {
            Ok(placed) => placed,
            Err(e) => {
                tracing::warn!(error = %e, "console placement unreadable");
                return None;
            }
        };
        let host = placed.console_url.host_str().unwrap_or_default().to_owned();
        let mount = placed.console_url.path().to_owned();
        let installation = match &self.reach {
            Reach::Own => placed.public_url.to_string(),
            Reach::Addressed { installation, .. } => installation.to_string(),
        };
        let mut served = self.served.lock().await;
        let (sign_in, read) = self.sign_in(served.as_ref()).await.ok()?;
        let reuse = served
            .as_ref()
            .filter(|s| {
                s.revision == placed.revision
                    && s.mount == mount
                    && s.host == host
                    && s.installation == installation
                    && s.sign_in == sign_in
            })
            .map(|s| s.router.clone());
        let router = match reuse {
            Some(router) => router,
            None => {
                let mut extra = serde_json::json!({ "installationUrl": installation });
                // An addressed console always names its sign-in: `null` when
                // the site offers none now, which is not the account pages
                // an installation on its own URL signs in at.
                if matches!(self.reach, Reach::Addressed { .. }) {
                    extra["signInUrl"] = sign_in
                        .as_deref()
                        .map_or(serde_json::Value::Null, serde_json::Value::from);
                }
                match UiBundle::new(&self.dir, &mount, &bundle_config(extra)) {
                    Ok(bundle) => sid_ui_host::router(bundle),
                    Err(e) => {
                        tracing::error!(error = %e, %mount, "console bundle cannot be served");
                        return None;
                    }
                }
            }
        };
        *served = Some(Served {
            revision: placed.revision,
            host: host.clone(),
            mount: mount.clone(),
            installation,
            sign_in,
            read,
            router: router.clone(),
        });
        Some((host, mount, router))
    }
}

#[async_trait::async_trait]
impl ExtraRouteHandler for Console {
    async fn handle(&self, request: RouteRequest) -> RouteResponse {
        let not_found = || RouteResponse::new(http::StatusCode::NOT_FOUND, "");
        let Some((host, mount, router)) = self.placed().await else {
            return not_found();
        };
        let path = request.uri.path();
        let under = path.starts_with(&mount) || format!("{path}/") == mount;
        // The host the browser asked for, without its port; the console's
        // own host only. An addressed console was chosen by its path.
        let own_host = match self.reach {
            Reach::Own => request
                .headers
                .get(http::header::HOST)
                .and_then(|h| h.to_str().ok())
                .map(host_name)
                .is_some_and(|asked| asked.eq_ignore_ascii_case(&host)),
            Reach::Addressed { .. } => true,
        };
        if !own_host || !under {
            return not_found();
        }
        serve_router(&router, request).await
    }
}

/// The administration console of an installation reached only through its
/// issuer path on a shared host (a hosted site), served by the site's own
/// HTTP form: where its settings place it, its bundle in `dir`, calling the
/// installation's API under `installation` (its base `issuer`'s mount) and
/// sending a signed-out user to the ordinary sign-in the site's policy offers
/// for that issuer.
pub fn addressed_console(
    c: &CeComponents,
    dir: PathBuf,
    installation: url::Url,
    issuer: sid_core::models::OidcIssuer,
) -> Vec<ExtraRoute> {
    let console: Arc<dyn ExtraRouteHandler> = Arc::new(Console::addressed(
        dir,
        c.web_settings.clone(),
        installation,
        issuer,
        c.sign_in_page.clone(),
    ));
    ["/", "/{*path}"]
        .into_iter()
        .map(|path| ExtraRoute::new(http::Method::GET, path, console.clone()))
        .collect()
}

/// The account application of an installation reached only through its
/// issuer path on a shared host (a hosted site), served by the site's own
/// HTTP form under `{issuer path}/account/`: the routes of its pages and of
/// its adapter's sign-in navigations, and the mount its other calls reach
/// (the back-channel logout, the page's adapter and account API calls).
pub struct AddressedAccount {
    /// The cabinet's `GET` routes: its pages, and the adapter's sign-in start
    /// and callback, ahead of the console's catch-all.
    pub routes: Vec<ExtraRoute>,
    /// The cabinet's mount without its trailing `/`, the prefix of
    /// [`Self::service`].
    pub mount: String,
    /// Its calls under the mount: the adapter's annotated routes and the
    /// page's gRPC-Web calls, the account API with the session's bearer.
    pub service: MountFactory,
}

/// The account application of the installation at `installation` (its
/// issuer's URL on the shared host), its bundle in `dir`: served under that
/// URL's path at `account/`, the base its pages read their installation's
/// path from. Its adapter signs in as the installation's account client with
/// the installation's own key ([`crate::init::served_account_settings`]
/// registers its endpoints under the mount) and keeps its sessions in the
/// installation's store; its cookie is named for the site, since every site
/// shares the host.
pub fn addressed_account(
    c: &CeComponents,
    dir: PathBuf,
    installation: &url::Url,
) -> anyhow::Result<AddressedAccount> {
    let key = c
        .account_client_key
        .clone()
        .context("the installation provisioned no account client key")?;
    let site = installation.path().trim_matches('/');
    let mount = format!("/{site}{ACCOUNT_MOUNT}");
    // Named by the issuer route contract, which the edge in front of the
    // shared host reads to forward this application's cookies.
    let handle = site
        .strip_prefix("i/")
        .filter(|handle| !handle.is_empty() && !handle.contains('/'))
        .with_context(|| format!("{installation} is no issuer path on the shared host"))?;
    let cookie = sid_infra::route::account_cookie(handle);
    let own = OwnServices::default();
    let channel = sid_infra::deadline::in_process(own.clone());
    let client = RpClient::new(key, c.issuer.clone(), channel.clone())?;
    let store: Arc<dyn sid_plugin::CeremonyStateStore> = c.storage.clone();
    let sessions = Arc::new(ApplicationSessions::new(
        Arc::new(client),
        Arc::new(IssuerDirectory::new(Arc::new(GrpcIssuerSource::new(
            channel,
        )))),
        Arc::new(BffSessionStore::new(
            store,
            SESSION_MAX_AGE,
            SESSION_IDLE,
            SIGN_IN_TTL,
        )),
        c.revocation_cache.clone(),
        cookie,
    ));
    // The adapter's annotated routes and the page's gRPC-Web calls, as a UI
    // host serves them on a listener of its own; the account API is the
    // installation's own services, in process, placed once they exist.
    let proxy = sid_infra::http::embedded_transcoder(
        &sid_infra::http::listening_on("127.0.0.1:0"),
        &sid_ui_host::application_session::FORWARDED_HEADERS,
        |file| file == sid_ui_host::host::ADAPTER_PROTO,
    )?
    .with_grpc_web_translation(true);
    let calls = proxy.service(HostUpstream::new(sessions, Some(own.clone())))?;
    let calls = MountedService::new(
        <_ as tower::ServiceExt<http::Request<tonic::body::Body>>>::map_response(
            calls,
            |response: http::Response<_>| response.map(tonic::body::Body::new),
        ),
    );

    let (bundle, settings) = UiBundle::live(&dir, &mount, &bundle_config(serde_json::json!({})))?;
    serve_settings(settings, c.public_settings.subscribe())?;
    let pages: Arc<dyn ExtraRouteHandler> = Arc::new(AddressedAccountPages {
        mount: mount.clone(),
        bundle: sid_ui_host::router(bundle),
        calls: calls.clone(),
    });
    let routes = addressed_paths(&mount)
        .into_iter()
        .map(|(method, path)| ExtraRoute::new(method, path, pages.clone()))
        .collect();
    Ok(AddressedAccount {
        routes,
        mount: mount.trim_end_matches('/').to_owned(),
        service: Box::new(move |routes| {
            own.place(routes);
            calls
        }),
    })
}

/// The routes of an addressed account application under `mount`: its pages
/// and the adapter's sign-in navigations (`GET`), and the issuer's
/// back-channel logout, a form `POST` the outer transcoder forwards only
/// through a route of its own (OpenID Connect Back-Channel Logout 1.0 §2.5).
fn addressed_paths(mount: &str) -> Vec<(http::Method, String)> {
    let bare = mount.trim_end_matches('/').to_owned();
    let mut paths: Vec<_> = [bare, mount.to_owned(), format!("{mount}{{*path}}")]
        .into_iter()
        .map(|path| (http::Method::GET, path))
        .collect();
    paths.push((
        http::Method::POST,
        format!("{mount}auth/backchannel-logout"),
    ));
    paths
}

/// The pages of an addressed account application, and its adapter's sign-in
/// navigations under the same mount, answered by its calls with the mount
/// removed, as a UI host on a listener of its own receives them.
struct AddressedAccountPages {
    mount: String,
    bundle: axum::Router,
    calls: MountedService,
}

#[async_trait::async_trait]
impl ExtraRouteHandler for AddressedAccountPages {
    async fn handle(&self, request: RouteRequest) -> RouteResponse {
        let Some(navigation) = request
            .uri
            .path()
            .strip_prefix(&self.mount)
            .filter(|rest| rest.starts_with("auth/"))
            .map(|rest| format!("/{rest}"))
        else {
            return serve_router(&self.bundle, request).await;
        };
        let query = request
            .uri
            .query()
            .map(|q| format!("?{q}"))
            .unwrap_or_default();
        let Ok(uri) = http::Uri::try_from(format!("{navigation}{query}")) else {
            return RouteResponse::new(http::StatusCode::BAD_REQUEST, "");
        };
        let mut forwarded = http::Request::new(tonic::body::Body::new(http_body_util::Full::new(
            request.body,
        )));
        *forwarded.method_mut() = request.method;
        *forwarded.uri_mut() = uri;
        *forwarded.headers_mut() = request.headers;
        serve_service(self.calls.clone(), forwarded).await
    }
}

/// `request` answered by `service`, read whole: the adapter's navigations
/// answer with a redirect and no body worth streaming.
async fn serve_service(
    service: MountedService,
    request: http::Request<tonic::body::Body>,
) -> RouteResponse {
    use http_body_util::BodyExt as _;
    let answer = match service.oneshot(request).await {
        Ok(answer) => answer,
        Err(never) => match never {},
    };
    let (parts, body) = answer.into_parts();
    let body = match body.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(e) => {
            tracing::error!(error = %e, "cannot read an adapter answer");
            return RouteResponse::new(http::StatusCode::INTERNAL_SERVER_ERROR, "");
        }
    };
    let mut response = RouteResponse::new(parts.status, body);
    response.headers = parts.headers;
    response
}

/// The console bundle's directory (`admin` under `SID_UI_DIR` or the
/// delivery's own UI directory), once its entry page can be served: a
/// composition serving the console does not start without it.
pub fn console_bundle() -> anyhow::Result<PathBuf> {
    let dir = bundle_dir(crate::init::env_setting("SID_UI_DIR")?).join("admin");
    UiBundle::new(&dir, "/admin/", &bundle_config(serde_json::json!({})))
        .with_context(|| format!("the administration console in {}", dir.display()))?;
    Ok(dir)
}

/// The directory of the account application a host serves under its sites'
/// issuer paths (`profile` under `SID_UI_DIR` or the delivery's own UI
/// directory), once its entry page can be served: a composition serving it
/// does not start without it.
pub fn profile_bundle() -> anyhow::Result<PathBuf> {
    let dir = bundle_dir(crate::init::env_setting("SID_UI_DIR")?).join("profile");
    UiBundle::new(&dir, ACCOUNT_MOUNT, &bundle_config(serde_json::json!({})))
        .with_context(|| format!("the account application in {}", dir.display()))?;
    Ok(dir)
}

/// The host name of a `Host` header value, without its port; an IPv6
/// literal keeps its brackets, as a URL's host string does (RFC 9110 §7.2).
fn host_name(value: &str) -> &str {
    if value.starts_with('[') {
        return value.find(']').map_or(value, |end| &value[..=end]);
    }
    value.rsplit_once(':').map_or(value, |(name, _)| name)
}

#[cfg(test)]
mod tests;
