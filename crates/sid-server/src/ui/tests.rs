// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use sid_core::models::{AuditEntry, WebSettings};
use sid_plugin::StorageBackend;

/// A host name without its port, an IPv6 literal with its brackets.
#[test]
fn host_name_drops_the_port() {
    assert_eq!(host_name("sid.example.com"), "sid.example.com");
    assert_eq!(host_name("sid.example.com:8080"), "sid.example.com");
    assert_eq!(host_name("[::1]:8080"), "[::1]");
    assert_eq!(host_name("[::1]"), "[::1]");
}

/// A directory holding the entry pages of the applications named.
fn bundles(applications: &[&str]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for application in applications {
        let at = dir.path().join(application);
        std::fs::create_dir(&at).unwrap();
        std::fs::write(at.join("index.html"), "<!doctype html><html></html>").unwrap();
    }
    dir
}

/// An installed server finds its bundles without being told where: the
/// default directory is the one a delivery places them in, and a setting
/// names another.
#[test]
fn the_bundles_are_at_the_default_path_unless_another_is_named() {
    assert_eq!(bundle_dir(None), PathBuf::from("/usr/share/sid/ui"));
    assert_eq!(
        bundle_dir(Some("/opt/sid/ui".into())),
        PathBuf::from("/opt/sid/ui")
    );
}

/// Bug prevented: a delivery whose bundles are missing starting as if it had
/// no UI. Both applications' entry pages are checked before anything is
/// served, and a missing one stops the start, naming where it was looked for.
#[test]
fn a_missing_entry_page_stops_the_start() {
    let issuer = "https://sid.example.com";
    let whole = bundles(&["account", "admin"]);
    let prepared = Prepared::at(whole.path().to_owned(), issuer).unwrap();
    assert_eq!(prepared.account_url(), "https://sid.example.com/account/");

    for (present, missing) in [("account", "admin"), ("admin", "account")] {
        let partial = bundles(&[present]);
        let refused = Prepared::at(partial.path().to_owned(), issuer)
            .err()
            .unwrap_or_else(|| panic!("started without {missing}"))
            .to_string();
        let looked_for = partial.path().join(missing);
        assert!(
            refused.contains(&looked_for.display().to_string()),
            "{refused}"
        );
    }
    let none = tempfile::tempdir().unwrap();
    assert!(Prepared::at(none.path().join("absent"), issuer).is_err());
}

/// The account adapter calls the installation's services in this process,
/// through a generated client, with no listener: before the services are
/// placed a call is answered UNAVAILABLE, as a starting server answers, and
/// afterwards it reaches them. The first placement stays.
/// Bug prevented: an adapter that needs the gRPC port to be bound and
/// reachable from its own process, which a host with one listener of its own
/// does not have.
#[tokio::test]
async fn the_adapter_calls_the_installations_services_in_process() {
    use tonic_health::pb::health_check_response::ServingStatus;
    use tonic_health::pb::health_client::HealthClient;
    use tonic_health::pb::{HealthCheckRequest, health_server::HealthServer};

    let own = OwnServices::default();
    let mut client = HealthClient::new(sid_infra::deadline::in_process(own.clone()));
    let check = HealthCheckRequest {
        service: String::new(),
    };

    let starting = client.check(check.clone()).await.unwrap_err();
    assert_eq!(starting.code(), tonic::Code::Unavailable);

    let (reporter, health) = tonic_health::server::health_reporter();
    let _: &HealthServer<_> = &health;
    own.place(tonic::service::Routes::new(health));
    let answered = client.check(check.clone()).await.unwrap().into_inner();
    assert_eq!(answered.status(), ServingStatus::Serving);

    // Another placement does not replace the services already called.
    own.place(tonic::service::Routes::default());
    assert!(client.check(check).await.is_ok());
    drop(reporter);
}

/// A console over a store whose settings are `stored`, with a bundle in a
/// temporary directory.
async fn console(stored: Option<WebSettings>) -> (Console, tempfile::TempDir) {
    let (web, dir) = web_settings(stored).await;
    (
        Console {
            dir: dir.path().to_owned(),
            web,
            reach: Reach::Own,
            served: Mutex::new(None),
        },
        dir,
    )
}

/// The settings of an installation at `https://sid.example.com` over a
/// store holding `stored`, beside a console bundle in a temporary directory.
async fn web_settings(
    stored: Option<WebSettings>,
) -> (Arc<sid::web_settings::WebSettingsAdmin>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("index.html"),
        "<!doctype html><html><head><title>console</title></head></html>",
    )
    .unwrap();
    let storage: Arc<dyn StorageBackend> = Arc::new(
        sid_storage::sqlite::SqliteBackend::new(dir.path().join("sid.db").to_str().unwrap())
            .await
            .unwrap(),
    );
    if let Some(stored) = stored {
        storage
            .set_web_settings(
                &stored,
                None,
                None,
                AuditEntry::system("test", "web_settings").into(),
            )
            .await
            .unwrap();
    }
    let web = Arc::new(sid::web_settings::WebSettingsAdmin::new(
        storage,
        &url::Url::parse("https://sid.example.com").unwrap(),
    ));
    (web, dir)
}

/// A site's sign-in start that a test can change. It answers only for the
/// site's own issuer `0`: a console asking for another issuer gets no start.
struct SignInStart(
    sid_core::models::IssuerHandle,
    std::sync::Mutex<Option<url::Url>>,
);

#[async_trait::async_trait]
impl crate::grpc::oidc_provider_service::SignInPage for SignInStart {
    async fn sign_in_page(
        &self,
        issuer: &sid_core::models::OidcIssuer,
        _: crate::grpc::oidc_provider_service::SignInChoice,
    ) -> Result<Option<url::Url>, tonic::Status> {
        if issuer.handle != self.0 {
            return Ok(None);
        }
        Ok(self.1.lock().unwrap().clone())
    }

    async fn consent_page(
        &self,
        _: &sid_core::models::OidcIssuer,
    ) -> Result<Option<url::Url>, tonic::Status> {
        Ok(None)
    }
}

/// The base issuer of the site at `site`, its handle the URL's last segment.
fn site_issuer(site: &str) -> sid_core::models::OidcIssuer {
    let handle = site.rsplit('/').next().unwrap();
    sid_core::models::OidcIssuer {
        id: sid_core::models::IssuerId::generate(),
        handle: sid_core::models::IssuerHandle::parse(handle).unwrap(),
        canonical_url: site.to_owned(),
        authority: sid_core::models::IssuerAuthority::Local,
        recipient_org: sid_core::models::OrgId::generate(),
        created_at: jiff::Timestamp::now(),
    }
}

/// The served `config.json` of `console` at `path`, as JSON.
async fn config_of(console: &Console, host: &str, path: &str) -> serde_json::Value {
    let response = console.handle(get(host, path)).await;
    assert_eq!(response.status, http::StatusCode::OK, "{path}");
    serde_json::from_slice(&response.body).unwrap()
}

/// A hosted site's console, placed under its issuer path on a host it
/// shares, is answered by path whatever `Host` the shared host's dispatch
/// sends, and only under its mount. Its configuration names the site's
/// issuer as the installation, not the shared origin, and the sign-in start
/// the site's policy offers; a changed start reaches the next page load.
/// Bug prevented: a hosted console calling the shared origin's `/api`, or
/// sending its signed-out user to account pages the site does not have.
#[tokio::test]
async fn a_hosted_console_serves_its_site() {
    const SITE: &str = "https://sid.example.com/i/c33049901234268c3b5523658a5fb92b";
    let (web, dir) = web_settings(Some(WebSettings {
        console_url: Some(format!("{SITE}/admin/")),
        revision: 1,
        ..WebSettings::default()
    }))
    .await;
    let issuer = site_issuer(SITE);
    let start = Arc::new(SignInStart(
        issuer.handle.clone(),
        std::sync::Mutex::new(Some(
            url::Url::parse(&format!("{SITE}/auth/federation/start")).unwrap(),
        )),
    ));
    let console = Console::addressed(
        dir.path().to_owned(),
        web,
        url::Url::parse(SITE).unwrap(),
        issuer,
        start.clone(),
    );
    let mount = "/i/c33049901234268c3b5523658a5fb92b/admin/";
    shell_of(
        &console
            .handle(get(
                "runtime.internal:8080",
                &format!("{mount}applications"),
            ))
            .await,
        mount,
    );
    let config = config_of(
        &console,
        "runtime.internal:8080",
        &format!("{mount}config.json"),
    )
    .await;
    assert_eq!(config["installationUrl"], SITE);
    assert_eq!(config["signInUrl"], format!("{SITE}/auth/federation/start"));
    for path in [
        "/admin/",
        "/i/00000000000000000000000000000000/admin/",
        "/i/c33049901234268c3b5523658a5fb92b/",
    ] {
        assert_eq!(
            console.handle(get("sid.example.com", path)).await.status,
            http::StatusCode::NOT_FOUND,
            "{path}"
        );
    }

    // The site's policy now offers its own page with a choice of branches.
    let page = url::Url::parse("https://sid.example.com/account/login?federated=1").unwrap();
    *start.1.lock().unwrap() = Some(page.clone());
    tokio::time::sleep(SIGN_IN_RECENT).await;
    let config = config_of(
        &console,
        "runtime.internal:8080",
        &format!("{mount}config.json"),
    )
    .await;
    assert_eq!(config["signInUrl"], page.as_str());

    // The site offers no sign-in now: the console is told so (null), never
    // left to fall back to account pages the site does not have.
    *start.1.lock().unwrap() = None;
    tokio::time::sleep(SIGN_IN_RECENT).await;
    let config = config_of(
        &console,
        "runtime.internal:8080",
        &format!("{mount}config.json"),
    )
    .await;
    assert_eq!(config.get("signInUrl"), Some(&serde_json::Value::Null));
}

/// The calls of an addressed account application as a test sees them: the
/// path and query each call reached them with.
fn recording_calls() -> (MountedService, Arc<std::sync::Mutex<Vec<String>>>) {
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let record = seen.clone();
    let calls = MountedService::new(tower::service_fn(
        move |request: http::Request<tonic::body::Body>| {
            let record = record.clone();
            async move {
                record
                    .lock()
                    .unwrap()
                    .push(request.uri().path_and_query().unwrap().to_string());
                let mut answer = http::Response::new(tonic::body::Body::empty());
                *answer.status_mut() = http::StatusCode::FOUND;
                Ok::<_, std::convert::Infallible>(answer)
            }
        },
    ));
    (calls, seen)
}

/// A hosted site's account application under its issuer path: its pages are
/// the bundle's shell, naming the whole mount as their base (the pages read
/// their installation's path there), and the adapter's sign-in start and
/// callback under the same mount reach its calls with the mount removed, as
/// a UI host on a listener of its own receives them, query kept.
/// Bug prevented: a site's sign-in start or callback answered by the shell
/// or by the console's catch-all, so a signed-out holder never signs in to
/// the site's cabinet; or pages calling the shared origin's root API.
#[tokio::test]
async fn a_hosted_account_routes_its_pages_and_its_adapter() {
    const MOUNT: &str = "/i/c33049901234268c3b5523658a5fb92b/account/";
    let dir = bundles(&["profile"]);
    let (bundle, _settings) = UiBundle::live(
        &dir.path().join("profile"),
        MOUNT,
        &bundle_config(serde_json::json!({})),
    )
    .unwrap();
    let (calls, seen) = recording_calls();
    let pages = AddressedAccountPages {
        mount: MOUNT.to_owned(),
        bundle: sid_ui_host::router(bundle),
        calls,
    };

    for path in [MOUNT.to_owned(), format!("{MOUNT}security")] {
        shell_of(
            &pages.handle(get("runtime.internal:8080", &path)).await,
            MOUNT,
        );
    }
    assert!(seen.lock().unwrap().is_empty());

    let started = pages
        .handle(get(
            "runtime.internal:8080",
            &format!(
                "{MOUNT}auth/login?rd=%2Fi%2Fc33049901234268c3b5523658a5fb92b%2Faccount%2Fsecurity"
            ),
        ))
        .await;
    assert_eq!(started.status, http::StatusCode::FOUND);
    pages
        .handle(get(
            "runtime.internal:8080",
            &format!("{MOUNT}auth/callback?state=s&code=c"),
        ))
        .await;
    assert_eq!(
        *seen.lock().unwrap(),
        [
            "/auth/login?rd=%2Fi%2Fc33049901234268c3b5523658a5fb92b%2Faccount%2Fsecurity",
            "/auth/callback?state=s&code=c",
        ]
    );
}

/// The issuer's back-channel logout reaches a hosted site's cabinet under its
/// mount: a form POST, which the outer transcoder forwards only through a
/// route of its own, answered by the adapter with the mount removed, its
/// method and form kept. Bug prevented: a site's holder signing out at the
/// issuer while the cabinet's session stays open, its logout answered 404.
#[tokio::test]
async fn a_hosted_account_receives_its_back_channel_logout() {
    const MOUNT: &str = "/i/c33049901234268c3b5523658a5fb92b/account/";
    let posted = Arc::new(std::sync::Mutex::new(Vec::new()));
    let record = posted.clone();
    let calls = MountedService::new(tower::service_fn(
        move |request: http::Request<tonic::body::Body>| {
            let record = record.clone();
            async move {
                let method = request.method().clone();
                let path = request.uri().path().to_owned();
                let form = http_body_util::BodyExt::collect(request.into_body())
                    .await
                    .unwrap()
                    .to_bytes();
                record.lock().unwrap().push((method, path, form));
                Ok::<_, std::convert::Infallible>(http::Response::new(tonic::body::Body::empty()))
            }
        },
    ));
    let logout = format!("{MOUNT}auth/backchannel-logout");
    assert!(
        addressed_paths(MOUNT).contains(&(http::Method::POST, logout.clone())),
        "no POST route for the back-channel logout"
    );
    let pages = AddressedAccountPages {
        mount: MOUNT.to_owned(),
        bundle: axum::Router::new(),
        calls,
    };
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        "application/x-www-form-urlencoded".parse().unwrap(),
    );
    pages
        .handle(RouteRequest::new(
            http::Method::POST,
            logout.parse().unwrap(),
            headers,
            axum::body::Bytes::from_static(b"logout_token=t"),
            structured_proxy::ClientAddress::from_peer(None),
        ))
        .await;
    assert_eq!(
        *posted.lock().unwrap(),
        [(
            http::Method::POST,
            "/auth/backchannel-logout".to_owned(),
            axum::body::Bytes::from_static(b"logout_token=t")
        )]
    );
}

/// An installation on its own URL keeps its contract: the console names its
/// public URL and no sign-in start, so its account pages sign in.
#[tokio::test]
async fn an_own_console_names_its_public_url() {
    let (console, _dir) = console(None).await;
    let config = config_of(&console, "sid.example.com", "/admin/config.json").await;
    assert_eq!(config["installationUrl"], "https://sid.example.com/");
    assert!(config.get("signInUrl").is_none());
}

/// A GET of `path` on `host`.
fn get(host: &str, path: &str) -> RouteRequest {
    let mut headers = http::HeaderMap::new();
    headers.insert(http::header::HOST, host.parse().unwrap());
    RouteRequest::new(
        http::Method::GET,
        path.parse().unwrap(),
        headers,
        axum::body::Bytes::new(),
        structured_proxy::ClientAddress::from_peer(None),
    )
}

/// The shell served under `mount` names it as its base.
fn shell_of(response: &RouteResponse, mount: &str) {
    assert_eq!(response.status, http::StatusCode::OK);
    let body = std::str::from_utf8(&response.body).unwrap();
    assert!(body.contains(&format!("<base href=\"{mount}\">")), "{body}");
}

/// A fresh installation serves the console at /admin/ on its own host, deep
/// links included; nothing else of the origin is the console's.
#[tokio::test]
async fn console_defaults_to_admin_on_the_installation_host() {
    let (console, _dir) = console(None).await;
    for path in ["/admin/", "/admin", "/admin/users/42"] {
        shell_of(
            &console.handle(get("sid.example.com", path)).await,
            "/admin/",
        );
    }
    for (host, path) in [
        ("sid.example.com", "/"),
        ("sid.example.com", "/administrator/"),
        ("other.example.com", "/admin/"),
    ] {
        assert_eq!(
            console.handle(get(host, path)).await.status,
            http::StatusCode::NOT_FOUND,
            "{host}{path}"
        );
    }
}

/// Moved to another prefix, the console is served there and no longer at
/// /admin/; moved to the root of a sibling host, only that host serves it.
#[tokio::test]
async fn console_follows_its_placement() {
    let (moved, _a) = console(Some(WebSettings {
        console_url: Some("https://sid.example.com/console/".into()),
        revision: 1,
        ..WebSettings::default()
    }))
    .await;
    shell_of(
        &moved.handle(get("sid.example.com", "/console/roles")).await,
        "/console/",
    );
    assert_eq!(
        moved.handle(get("sid.example.com", "/admin/")).await.status,
        http::StatusCode::NOT_FOUND
    );

    let (sibling, _b) = console(Some(WebSettings {
        console_url: Some("https://admin.example.com/".into()),
        revision: 1,
        ..WebSettings::default()
    }))
    .await;
    shell_of(
        &sibling.handle(get("admin.example.com:443", "/users")).await,
        "/",
    );
    assert_eq!(
        sibling.handle(get("sid.example.com", "/")).await.status,
        http::StatusCode::NOT_FOUND
    );
}
