// SPDX-License-Identifier: AGPL-3.0-only
//! The installation's own browser session as its pages use it through the
//! access guard: the session read with its CSRF token from an admitted
//! origin, and signing out of it.

use crate::common;

use std::sync::Arc;

use common::TestServices;
use common::mock_storage::MockStorage;
use sid_authn::browser_session::{BrowserCookie, BrowserCsrf, BrowserSecret};
use sid_core::models::{AuditEntry, ProfileId, Session};
use sid_proto::sid::v1::authn::auth_service_client::AuthServiceClient;
use sid_proto::sid::v1::authn::auth_service_server::AuthServiceServer;
use tonic::Code;

const PAGE: &str = "https://sid.example.com";

/// The installation's own pages: its public origin only.
struct OwnPages;

#[async_trait::async_trait]
impl sid_infra::authn::access::AdmittedOrigins for OwnPages {
    async fn admits(&self, origin: &str) -> bool {
        origin == PAGE
    }
}

/// The auth service behind the guard as the server runs it, with browser
/// sessions admitted from the installation's own pages.
fn guarded(
    svc: &TestServices,
) -> sid_infra::authn::access::Guarded<
    AuthServiceServer<sid_server::grpc::auth_service::AuthServiceImpl>,
> {
    use sid_infra::authn::access::{Access, AccessRules, BrowserSessions};
    let rules = AccessRules::from_descriptors(sid_proto::FILE_DESCRIPTOR_SET).unwrap();
    let access = Arc::new(
        Access::new(
            Arc::new(rules),
            svc.jwt.shared_verifier(),
            svc.revocation_cache.clone(),
            svc.storage.clone(),
            svc.revocation_cache.clone(),
        )
        .with_browser_sessions(BrowserSessions {
            cookie: svc.auth.browser_cookie().clone(),
            origins: Arc::new(OwnPages),
        }),
    );
    access
        .guard(AuthServiceServer::from_arc(svc.auth.clone()))
        .unwrap()
}

/// A gRPC client of the guarded auth service.
async fn served(svc: &TestServices) -> AuthServiceClient<tonic::transport::Channel> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(guarded(svc))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
    );
    AuthServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap()
}

/// The guarded auth service behind the server's HTTP transcoder, as a page
/// and any other site reach its annotated routes; the address it listens on.
async fn served_over_http(svc: &TestServices) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let proxy = sid_server::serve::http_transcoder(Some("127.0.0.1:0"), None, None)
        .unwrap()
        .expect("a bind address gives a transcoder");
    // The issuer paths in front of the guard, as the server mounts them.
    let routes = sid_server::serve::transcoder_upstream(
        tonic::service::Routes::new(guarded(svc)),
        svc.issuers.clone(),
        Vec::new(),
        Arc::new(sid_infra::route::BrowserSurface::builtin().clone()),
    );
    tokio::spawn(async move {
        sid_infra::http::serve_on(
            &proxy,
            routes,
            listener,
            std::future::pending(),
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap()
    });
    addr
}

// The session context is read with a POST from the admitted page; a GET of
// the same path, as a navigation or prefetch sends it with the cookie, reads
// nothing. Bug prevented: a cookie-authenticated read reachable by
// navigation, which leaves only the Origin check between it and any link
// (typed browser calls, protected context reads included, use POST).
#[tokio::test]
async fn the_session_context_is_read_with_a_post_only() {
    let svc = TestServices::new(MockStorage::new());
    let (_, secret, csrf) = signed_in(&svc).await;
    let addr = served_over_http(&svc).await;
    let http = common::crypto::with_tls(sid_plugin::client_builder)
        .build()
        .unwrap();
    let cookie = format!(
        "{}={}",
        svc.auth.browser_cookie().name(),
        secret.encode().as_str()
    );
    let url = format!("http://{addr}/v1/auth/browser-session");

    let navigated = http
        .get(&url)
        .header("cookie", &cookie)
        .header("origin", PAGE)
        .send()
        .await
        .unwrap();
    assert!(
        navigated.status().is_client_error(),
        "{}",
        navigated.status()
    );
    assert!(!navigated.text().await.unwrap().contains(&csrf));

    let read = http
        .post(&url)
        .header("cookie", &cookie)
        .header("origin", PAGE)
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(read.status(), 200);
    let body: serde_json::Value = read.json().await.unwrap();
    assert_eq!(body["csrfToken"], csrf);
}

// The installation's own page registers a passkey for its signed-in account
// with the session cookie, at both phases, through the guard: the account's
// session is the caller, nothing changes it, and a call without the page's
// CSRF token is refused. Bug prevented: the registration reading only a
// bearer token, so the console's own session, admitted by the guard, could
// not register a passkey.
#[tokio::test]
async fn the_own_page_registers_a_passkey_with_its_session_cookie() {
    use sid_authn::webauthn::soft_authenticator::SoftAuthenticator;
    use sid_proto::sid::v1::authn::{
        WebAuthnRegistrationFinishRequest, WebAuthnRegistrationStartRequest,
    };
    let svc = TestServices::new(MockStorage::new());
    let (session, secret, csrf) = signed_in(&svc).await;
    svc.storage
        .create_profile(
            &sid_core::models::Profile {
                id: session.profile_id,
                ..sid_core::models::Profile::new(Some("console_owner"))
            },
            AuditEntry::system("test", "profile").into(),
        )
        .await
        .unwrap();
    let mut client = served(&svc).await;
    let with_cookie = |csrf: Option<&str>| {
        let mut request = from_browser(&svc, &secret, Some(PAGE), csrf);
        std::mem::take(request.metadata_mut())
    };

    let mut refused = tonic::Request::new(WebAuthnRegistrationStartRequest::default());
    *refused.metadata_mut() = with_cookie(None);
    let refused = client
        .web_authn_registration_start(refused)
        .await
        .unwrap_err();
    assert_eq!(refused.code(), Code::PermissionDenied, "{refused:?}");

    let mut start = tonic::Request::new(WebAuthnRegistrationStartRequest::default());
    *start.metadata_mut() = with_cookie(Some(&csrf));
    let start = client
        .web_authn_registration_start(start)
        .await
        .expect("the own session starts the registration")
        .into_inner();
    let mut key = SoftAuthenticator::new(PAGE, "sid.example.com");
    let mut finish = tonic::Request::new(WebAuthnRegistrationFinishRequest {
        credential: key.register(&start.options),
        ..Default::default()
    });
    *finish.metadata_mut() = with_cookie(Some(&csrf));
    let finished = client
        .web_authn_registration_finish(finish)
        .await
        .expect("the own session finishes the registration");
    assert!(finished.metadata().get("set-cookie").is_none());
    let finished = finished.into_inner();
    assert!(finished.credential_id.is_some());
    assert!(finished.session_id.is_none(), "the session is left alone");
}

/// A browser signed in at the base issuer: its stored session, cookie secret
/// and CSRF token.
async fn signed_in(svc: &TestServices) -> (Session, BrowserSecret, String) {
    signed_in_with(svc, svc.auth.browser_cookie()).await
}

/// A browser signed in at the issuer whose session cookie is `cookie`.
async fn signed_in_with(
    svc: &TestServices,
    cookie: &BrowserCookie,
) -> (Session, BrowserSecret, String) {
    let secret = BrowserSecret::generate();
    let csrf = BrowserCsrf::generate();
    let mut session = Session::new(
        ProfileId::generate(),
        None,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    session.browser_secret_hash = Some(cookie.session_hash(&secret));
    session.browser_csrf = Some(csrf);
    svc.storage
        .create_session(&session, AuditEntry::system("test", "session").into())
        .await
        .unwrap();
    (session, secret, BrowserCsrf::encode(&csrf))
}

/// A call from the browser: its cookie, from `origin`, echoing `csrf`.
fn from_browser(
    svc: &TestServices,
    secret: &BrowserSecret,
    origin: Option<&str>,
    csrf: Option<&str>,
) -> tonic::Request<()> {
    let mut request = tonic::Request::new(());
    let cookie = format!(
        "{}={}",
        svc.auth.browser_cookie().name(),
        secret.encode().as_str()
    );
    let meta = request.metadata_mut();
    meta.insert("cookie", cookie.parse().unwrap());
    if let Some(origin) = origin {
        meta.insert("origin", origin.parse().unwrap());
    }
    if let Some(csrf) = csrf {
        meta.insert("x-csrf-token", csrf.parse().unwrap());
    }
    request
}

// The page reads its session with the cookie alone (a read changes nothing,
// so it needs no CSRF token yet) and gets the token its later calls echo; a
// page on another origin learns nothing. Bug prevented: a foreign page that
// reads the session's CSRF token and drives the console's API.
#[tokio::test]
async fn the_session_is_read_only_from_an_admitted_page() {
    let svc = TestServices::new(MockStorage::new());
    let (_, secret, csrf) = signed_in(&svc).await;
    let mut client = served(&svc).await;

    let read = client
        .get_browser_session(from_browser(&svc, &secret, Some(PAGE), None))
        .await
        .unwrap();
    assert_eq!(read.metadata().get("cache-control").unwrap(), "no-store");
    let session = read.into_inner();
    assert_eq!(session.csrf_token, csrf);
    assert!(!session.administrator);

    for origin in [Some("https://evil.example.net"), None] {
        let refused = client
            .get_browser_session(from_browser(&svc, &secret, origin, None))
            .await
            .unwrap_err();
        assert!(
            matches!(
                refused.code(),
                Code::Unauthenticated | Code::PermissionDenied
            ),
            "{origin:?}: {refused:?}"
        );
    }
}

// A request a plain HTML form can send (its three encodings, with a body or
// empty, as a form without fields sends it) does not reach a
// cookie-authenticated call, even with the page's Origin and CSRF token:
// only the typed JSON the annotation accepts does, and a request with no
// body and no type still reads the session. The session stays until the
// typed call ends it. Bug prevented: a forged form submission reaching a
// call whose request message is empty (browser request protection: simple
// form content types are refused where only typed JSON/protobuf is
// supported).
#[tokio::test]
async fn a_form_body_does_not_reach_a_session_call() {
    let svc = TestServices::new(MockStorage::new());
    let (session, secret, csrf) = signed_in(&svc).await;
    let addr = served_over_http(&svc).await;
    let http = common::crypto::with_tls(sid_plugin::client_builder)
        .build()
        .unwrap();
    let cookie = format!(
        "{}={}",
        svc.auth.browser_cookie().name(),
        secret.encode().as_str()
    );
    let end = |content_type: &'static str, body: &'static str| {
        http.post(format!("http://{addr}/v1/auth/browser-session/end"))
            .header("cookie", &cookie)
            .header("origin", PAGE)
            .header("x-csrf-token", &csrf)
            .header("content-type", content_type)
            .body(body)
            .send()
    };

    for content_type in [
        "text/plain",
        "application/x-www-form-urlencoded",
        "multipart/form-data; boundary=x",
    ] {
        for body in ["{}", ""] {
            let refused = end(content_type, body).await.unwrap();
            assert!(
                refused.status().is_client_error(),
                "{content_type} {body:?}: {}",
                refused.status()
            );
            assert!(
                refused.headers().get("set-cookie").is_none(),
                "{content_type} {body:?}"
            );
            assert!(
                svc.storage.get_session(session.id).await.unwrap().is_some(),
                "{content_type} {body:?} ended the session"
            );
        }
    }

    let read = http
        .post(format!("http://{addr}/v1/auth/browser-session"))
        .header("cookie", &cookie)
        .header("origin", PAGE)
        .send()
        .await
        .unwrap();
    assert_eq!(read.status(), 200, "an untyped empty read");

    let ended = end("application/json", "{}").await.unwrap();
    assert_eq!(ended.status(), 200);
    assert!(svc.storage.get_session(session.id).await.unwrap().is_none());
}

// Signing out ends the session the cookie names and clears the cookie; the
// next read finds no session. Without the session's CSRF token the call is
// refused and the session stays. Bug prevented: a console whose Sign out
// leaves the session alive, or a foreign page that signs the user out.
#[tokio::test]
async fn signing_out_ends_the_session_and_clears_its_cookie() {
    let svc = TestServices::new(MockStorage::new());
    let (session, secret, csrf) = signed_in(&svc).await;
    let mut client = served(&svc).await;

    let refused = client
        .end_browser_session(from_browser(&svc, &secret, Some(PAGE), None))
        .await
        .unwrap_err();
    assert!(
        matches!(
            refused.code(),
            Code::Unauthenticated | Code::PermissionDenied
        ),
        "{refused:?}"
    );
    assert!(svc.storage.get_session(session.id).await.unwrap().is_some());

    let ended = client
        .end_browser_session(from_browser(&svc, &secret, Some(PAGE), Some(&csrf)))
        .await
        .unwrap();
    assert_eq!(
        ended.metadata().get("set-cookie").unwrap(),
        svc.auth.browser_cookie().clear().as_str()
    );
    assert!(svc.storage.get_session(session.id).await.unwrap().is_none());

    let after = client
        .get_browser_session(from_browser(&svc, &secret, Some(PAGE), None))
        .await
        .unwrap_err();
    assert_eq!(after.code(), Code::Unauthenticated, "{after:?}");
}

// Under an issuer's path the guard reads, and signing out clears, only that
// issuer's cookie: the base issuer's cookie opens nothing there, and a
// session signed in at the issuer is found and ended by its own.
// Bug prevented: a hosted site's console that signed in under its own cookie
// and was answered as signed out, because the guard looked for the base
// issuer's cookie on every path.
#[tokio::test]
async fn an_issuers_path_reads_and_clears_that_issuers_cookie() {
    let base = BrowserCookie::new("__Host-sid_base").unwrap();
    let svc = TestServices::with_browser_cookie(MockStorage::new(), base.clone());
    let own = BrowserCookie::for_issuer(&svc.issuer.handle);
    let (session, secret, csrf) = signed_in_with(&svc, &own).await;
    let (base_session, base_secret, base_csrf) = signed_in(&svc).await;
    let addr = served_over_http(&svc).await;
    let http = common::crypto::with_tls(sid_plugin::client_builder)
        .build()
        .unwrap();
    let call = |method: &str, cookie: &BrowserCookie, secret: &BrowserSecret, csrf: &str| {
        http.post(format!(
            "http://{addr}/i/{}/api/sid.v1.authn.AuthService/{method}",
            svc.issuer.handle
        ))
        .header("content-type", "application/grpc-web+proto")
        .header("x-grpc-web", "1")
        .header("origin", PAGE)
        .header("x-csrf-token", csrf)
        .header(
            "cookie",
            format!("{}={}", cookie.name(), secret.encode().as_str()),
        )
        // An empty request message, framed.
        .body(vec![0u8, 0, 0, 0, 0])
        .send()
    };
    let holds = |body: &[u8], token: &str| body.windows(token.len()).any(|w| w == token.as_bytes());

    let read = call("GetBrowserSession", &own, &secret, &csrf)
        .await
        .unwrap();
    assert!(holds(&read.bytes().await.unwrap(), &csrf));

    // The base issuer's session, under its own name and under this issuer's.
    for cookie in [&base, &own] {
        let foreign = call("GetBrowserSession", cookie, &base_secret, &base_csrf)
            .await
            .unwrap();
        assert!(
            !holds(&foreign.bytes().await.unwrap(), &base_csrf),
            "{}",
            cookie.name()
        );
    }

    let ended = call("EndBrowserSession", &own, &secret, &csrf)
        .await
        .unwrap();
    let cleared: Vec<_> = ended
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect();
    assert_eq!(cleared, [own.clear()]);
    assert!(svc.storage.get_session(session.id).await.unwrap().is_none());
    assert!(
        svc.storage
            .get_session(base_session.id)
            .await
            .unwrap()
            .is_some()
    );
}
