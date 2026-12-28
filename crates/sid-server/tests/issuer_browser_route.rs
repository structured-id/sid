// SPDX-License-Identifier: AGPL-3.0-only
//! Browser calls addressed to an issuer on a shared origin
//! (`/i/{handle}/api/{package.Service}/{Method}`): a stored handle and a
//! sign-in method, or a method admitting the browser's own session, reach the
//! same service as the root path, with the issuer and the received path
//! attached; anything else under the prefix is refused there, and nothing
//! falls back to another issuer.

use crate::common;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::TestServices;
use common::mock_storage::MockStorage;
use sid_authn::issuer::AddressedIssuer;
use sid_infra::authn::resource::TranscodedRequest;
use sid_proto::sid::v1::auth_service_server::AuthServiceServer;
use sid_server::serve::browser_route::{BROWSER_METHODS, BrowserRoute, mark_browser_call};
use tonic::body::Body;
use tonic::codegen::{Service, http};

const LOGIN_START: &str = "/sid.v1.authn.AuthService/OpaqueLoginStart";

/// What the service behind the route received: its path, the addressed
/// issuer's handle and the received request.
type Seen = Arc<Mutex<Vec<(String, Option<String>, Option<TranscodedRequest>)>>>;

/// A service recording what reaches it and answering OK.
#[derive(Clone)]
struct Recording(Seen);

impl Service<http::Request<Body>> for Recording {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = std::future::Ready<Result<Self::Response, Infallible>>;

    fn poll_ready(
        &mut self,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Infallible>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<Body>) -> Self::Future {
        self.0.lock().unwrap().push((
            request.uri().path().to_owned(),
            request
                .extensions()
                .get::<AddressedIssuer>()
                .map(|issuer| issuer.0.handle.to_string()),
            request.extensions().get::<TranscodedRequest>().cloned(),
        ));
        std::future::ready(Ok(http::Response::new(Body::empty())))
    }
}

/// `path` POSTed as native gRPC through the route over `seen`; the answer's
/// gRPC status when the route refused it.
async fn through_route(svc: &TestServices, seen: &Seen, path: &str) -> Option<String> {
    through_route_as(svc, seen, path, "application/grpc").await
}

/// `path` POSTed with `content_type` through the route over `seen`, marked
/// the way the transcoder's upstream marks it; the answer's gRPC status when
/// the route refused it.
async fn through_route_as(
    svc: &TestServices,
    seen: &Seen,
    path: &str,
    content_type: &str,
) -> Option<String> {
    let mut route = BrowserRoute::new(
        Recording(seen.clone()),
        svc.issuers.clone(),
        Arc::new(sid_infra::route::BrowserSurface::builtin().clone()),
    );
    std::future::poll_fn(|cx| route.poll_ready(cx))
        .await
        .unwrap();
    let request = http::Request::post(path)
        .header("content-type", content_type)
        .body(Body::empty())
        .unwrap();
    let answer = route.call(mark_browser_call(request)).await.unwrap();
    answer
        .headers()
        .get("grpc-status")
        .map(|status| status.to_str().unwrap().to_owned())
}

/// A sign-in method under a stored handle reaches the service at its gRPC
/// path, carrying that issuer and the path and method it was received with.
#[tokio::test]
async fn sign_in_call_reaches_its_service_with_the_issuer() {
    let svc = TestServices::new(MockStorage::new());
    let seen = Seen::default();
    let handle = svc.issuer.handle.to_string();
    let received = format!("/i/{handle}/api{LOGIN_START}");

    assert_eq!(through_route(&svc, &seen, &received).await, None);

    let seen = seen.lock().unwrap();
    assert_eq!(
        *seen,
        [(
            LOGIN_START.to_owned(),
            Some(handle),
            Some(TranscodedRequest::new("POST", received)),
        )]
    );
}

/// A handle of no issuer here, well-formed or not, is NOT_FOUND and reaches
/// no service: no other issuer stands in.
#[tokio::test]
async fn unknown_handle_is_not_found() {
    let svc = TestServices::new(MockStorage::new());
    let seen = Seen::default();
    for handle in [
        sid_core::models::IssuerHandle::generate().to_string(),
        "not-a-handle".to_owned(),
    ] {
        let path = format!("/i/{handle}/api{LOGIN_START}");
        assert_eq!(
            through_route(&svc, &seen, &path).await.as_deref(),
            Some("5"),
            "{handle}"
        );
    }
    assert!(seen.lock().unwrap().is_empty());
}

/// A method admitting the browser's own session under a stored handle (a
/// hosted site's console: its session check and its administration) reaches
/// the service at its gRPC path with that issuer, as a sign-in call does;
/// the access guard behind it admits the call.
/// Bug prevented: a hosted site's console refused as UNIMPLEMENTED on every
/// call but sign-in.
#[tokio::test]
async fn an_own_session_call_reaches_its_service_with_the_issuer() {
    let svc = TestServices::new(MockStorage::new());
    let handle = svc.issuer.handle.to_string();
    for method in [
        "/sid.v1.authn.AuthService/GetBrowserSession",
        "/sid.v1.projects.ProjectService/CreateApplication",
    ] {
        let seen = Seen::default();
        let received = format!("/i/{handle}/api{method}");
        assert_eq!(
            through_route_as(&svc, &seen, &received, "application/grpc-web+proto").await,
            None,
            "{method}"
        );
        assert_eq!(
            *seen.lock().unwrap(),
            [(
                method.to_owned(),
                Some(handle.clone()),
                Some(TranscodedRequest::new("POST", received)),
            )]
        );
    }
}

/// Under the prefix nothing else exists: a method that admits no browser
/// session and is off the sign-in surface, a method the schema lacks, the
/// transport-named mount the API path replaced and a path that is no
/// addressed call are UNIMPLEMENTED there, even under a stored handle, and
/// reach nothing.
#[tokio::test]
async fn nothing_else_is_published_under_the_prefix() {
    let svc = TestServices::new(MockStorage::new());
    let seen = Seen::default();
    let handle = svc.issuer.handle.to_string();
    for path in [
        format!("/i/{handle}/api/sid.v1.authn.AuthService/OAuth2Introspect"),
        format!("/i/{handle}/api/sid.v1.admin.AdminService/ListProfiles"),
        format!("/i/{handle}/grpc{LOGIN_START}"),
        format!("/i/{handle}/apix{LOGIN_START}"),
        format!("/i/{handle}{LOGIN_START}"),
        format!("/i/{handle}"),
    ] {
        assert_eq!(
            through_route(&svc, &seen, &path).await.as_deref(),
            Some("12"),
            "{path}"
        );
    }
    assert!(seen.lock().unwrap().is_empty());
}

/// A native gRPC call outside `/i/` reaches the service as it came, with no
/// issuer attached.
#[tokio::test]
async fn root_calls_pass_unchanged() {
    let svc = TestServices::new(MockStorage::new());
    let seen = Seen::default();

    assert_eq!(through_route(&svc, &seen, LOGIN_START).await, None);

    assert_eq!(
        *seen.lock().unwrap(),
        [(LOGIN_START.to_owned(), None, None)]
    );
}

/// A browser call under the API mount reaches the service at its gRPC path,
/// carrying the path it was received on and no issuer; every gRPC-Web form
/// is a browser's.
#[tokio::test]
async fn browser_call_under_the_api_mount_reaches_its_service() {
    let svc = TestServices::new(MockStorage::new());
    let received = format!("/api{LOGIN_START}");
    for content_type in [
        "application/grpc-web",
        "application/grpc-web+proto",
        "application/grpc-web-text",
        "application/grpc-web-text+proto; charset=utf-8",
    ] {
        let seen = Seen::default();
        assert_eq!(
            through_route_as(&svc, &seen, &received, content_type).await,
            None,
            "{content_type}"
        );
        assert_eq!(
            *seen.lock().unwrap(),
            [(
                LOGIN_START.to_owned(),
                None,
                Some(TranscodedRequest::new("POST", received.clone())),
            )],
            "{content_type}"
        );
    }
}

/// A browser call outside the API mount is UNIMPLEMENTED and reaches
/// nothing: the root path, the transport-named mount the API path replaced,
/// a longer segment that only starts with `api`, the bare mount.
#[tokio::test]
async fn browser_call_outside_the_api_mount_is_refused() {
    let svc = TestServices::new(MockStorage::new());
    let seen = Seen::default();
    for path in [
        LOGIN_START.to_owned(),
        format!("/grpc{LOGIN_START}"),
        format!("/apix{LOGIN_START}"),
        "/api".to_owned(),
    ] {
        assert_eq!(
            through_route_as(&svc, &seen, &path, "application/grpc-web+proto")
                .await
                .as_deref(),
            Some("12"),
            "{path}"
        );
    }
    assert!(seen.lock().unwrap().is_empty());
}

/// An authorization addressed to one issuer by its path completes only that
/// issuer's requests: another issuer's handle in the request is a client
/// unknown at this endpoint, refused before the caller is looked at. The
/// handle of the addressed issuer passes on to the next check (sign-in).
#[tokio::test]
async fn authorization_is_bound_to_the_addressed_issuer() {
    use sid_proto::sid::v1::OAuth2AuthorizeRequest;
    use sid_proto::sid::v1::auth_service_server::AuthService;
    use tonic_types::StatusExt;

    let svc = TestServices::new(MockStorage::new().with_client(common::test_client()));
    let request = |addressed: &sid_core::models::OidcIssuer| {
        let mut request = tonic::Request::new(OAuth2AuthorizeRequest {
            client_id: "test-client".into(),
            redirect_uri: "https://app.sid.example.com/callback".into(),
            response_type: "code".into(),
            scope: Some("openid".into()),
            code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into()),
            code_challenge_method: Some("S256".into()),
            issuer_handle: svc.issuer.handle.to_string(),
            ..Default::default()
        });
        request
            .extensions_mut()
            .insert(AddressedIssuer(addressed.clone()));
        request
    };
    let mut other = svc.issuer.clone();
    other.handle = sid_core::models::IssuerHandle::generate();

    let refused = svc
        .auth
        .o_auth2_authorize(request(&other))
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::NotFound);
    assert_eq!(
        refused
            .get_details_error_info()
            .and_then(|info| info.metadata.get("field").cloned())
            .as_deref(),
        Some("client_id")
    );

    let same = svc
        .auth
        .o_auth2_authorize(request(&svc.issuer))
        .await
        .unwrap_err();
    assert_eq!(same.code(), tonic::Code::Unauthenticated);
}

/// Every published path names a method of the served protocol, so the
/// sign-in surface has no entry that could never be answered.
#[test]
fn browser_methods_exist_in_the_protocol() {
    let pool = prost_reflect::DescriptorPool::decode(sid_proto::FILE_DESCRIPTOR_SET).unwrap();
    for method in BROWSER_METHODS {
        let (service, name) = method[1..].split_once('/').unwrap();
        let service = pool
            .get_service_by_name(service)
            .unwrap_or_else(|| panic!("{method}: no such service"));
        assert!(
            service.methods().any(|m| m.name() == name),
            "{method}: no such method"
        );
    }
}

/// What another installation calls an issuer for reaches its service below
/// the issuer's path as native gRPC, with that issuer attached, and each
/// such request can name the issuer its path does.
/// Bug prevented: a method an installation asks its peer for unpublished at
/// the peer's address, or one whose message could not say which issuer of a
/// shared host is meant.
#[tokio::test]
async fn a_peers_calls_reach_the_addressed_issuer() {
    let pool = prost_reflect::DescriptorPool::decode(sid_proto::FILE_DESCRIPTOR_SET).unwrap();
    let svc = TestServices::new(MockStorage::new());
    let handle = svc.issuer.handle.to_string();
    for method in sid_infra::route::PEER_METHODS {
        let (service, name) = method[1..].split_once('/').unwrap();
        let names_issuer = pool
            .get_service_by_name(service)
            .and_then(|s| s.methods().find(|m| m.name() == name))
            .unwrap_or_else(|| panic!("{method}: no such method"))
            .input()
            .get_field_by_name("issuer_handle")
            .is_some_and(|field| matches!(field.kind(), prost_reflect::Kind::String));
        assert!(names_issuer, "{method} names no issuer");

        let seen = Seen::default();
        let received = format!("/i/{handle}/api{method}");
        assert_eq!(through_route(&svc, &seen, &received).await, None);
        assert_eq!(
            *seen.lock().unwrap(),
            [(
                (*method).to_owned(),
                Some(handle.clone()),
                Some(TranscodedRequest::new("POST", received)),
            )]
        );
    }
}

/// A code is redeemed only at the issuer its path addressed: a request
/// naming another is refused before the client or the code is looked at.
#[tokio::test]
async fn a_redemption_is_bound_to_the_addressed_issuer() {
    use sid_proto::sid::v1::OAuth2TokenRequest;
    use sid_proto::sid::v1::auth_service_server::AuthService;
    use tonic_types::StatusExt;

    let svc = TestServices::new(MockStorage::new());
    let mut other = svc.issuer.clone();
    other.handle = sid_core::models::IssuerHandle::generate();
    let reason = async |addressed: &sid_core::models::OidcIssuer| {
        let mut request = tonic::Request::new(OAuth2TokenRequest {
            grant_type: "authorization_code".into(),
            issuer_handle: svc.issuer.handle.to_string(),
            ..Default::default()
        });
        request
            .extensions_mut()
            .insert(AddressedIssuer(addressed.clone()));
        let refused = svc.auth.o_auth2_token(request).await.unwrap_err();
        refused.get_details_error_info().unwrap().reason
    };
    assert_eq!(reason(&other).await, "OIDC_ISSUER_NOT_FOUND");
    assert_ne!(reason(&svc.issuer).await, "OIDC_ISSUER_NOT_FOUND");
}

/// The gRPC status of a gRPC-Web answer: in its headers when it has no
/// body, else in its trailer frame (gRPC-Web protocol: a frame is a flag
/// byte, a 4-byte length and the payload; trailers carry flag 0x80).
async fn grpc_web_status(response: reqwest::Response) -> String {
    if let Some(status) = response.headers().get("grpc-status") {
        return status.to_str().unwrap().to_owned();
    }
    let body = response.bytes().await.unwrap();
    let mut rest = &body[..];
    while rest.len() >= 5 {
        let len = u32::from_be_bytes(rest[1..5].try_into().unwrap()) as usize;
        let (frame, next) = rest[5..].split_at(len);
        if rest[0] & 0x80 != 0 {
            for line in std::str::from_utf8(frame).unwrap().split("\r\n") {
                if let Some(status) = line.strip_prefix("grpc-status:") {
                    return status.trim().to_owned();
                }
            }
        }
        rest = next;
    }
    panic!("no grpc-status in {body:?}");
}

/// The transcoder serving the AuthService of `svc` on an ephemeral port: its
/// address.
async fn transcoder(svc: &TestServices) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let proxy = sid_server::serve::http_transcoder(Some("127.0.0.1:0"), None, None)
        .unwrap()
        .expect("a bind address gives a transcoder");
    let upstream = sid_server::serve::transcoder_upstream(
        tonic::service::Routes::new(AuthServiceServer::from_arc(svc.auth.clone())),
        svc.issuers.clone(),
        Vec::new(),
        Arc::new(sid_infra::route::BrowserSurface::builtin().clone()),
    );
    tokio::spawn(async move {
        sid_infra::http::serve_on(
            &proxy,
            upstream,
            listener,
            std::future::pending(),
            Duration::from_secs(1),
        )
        .await
        .unwrap()
    });
    addr
}

/// Over the transcoder, as a browser calls it with gRPC-Web: the sign-in call
/// under the issuer's API path gets the answer the same call gets under the
/// single-authority API path, while an unknown handle and a management method
/// are refused. gRPC-Web outside the API path, at the root or under the
/// transport-named mount it replaced, is refused too.
#[tokio::test]
async fn grpc_web_through_the_transcoder() {
    let svc = TestServices::new(MockStorage::new());
    let addr = transcoder(&svc).await;
    let client = common::crypto::with_tls(sid_plugin::client_builder)
        .build()
        .unwrap();
    // An empty request message, framed.
    let call = |path: String| {
        client
            .post(format!("http://{addr}{path}"))
            .header("content-type", "application/grpc-web+proto")
            .header("x-grpc-web", "1")
            .body(vec![0u8, 0, 0, 0, 0])
            .send()
    };
    let handle = svc.issuer.handle.to_string();

    let at_api = grpc_web_status(call(format!("/api{LOGIN_START}")).await.unwrap()).await;
    let addressed =
        grpc_web_status(call(format!("/i/{handle}/api{LOGIN_START}")).await.unwrap()).await;
    assert_eq!(addressed, at_api);
    assert!(!["5", "12"].contains(&at_api.as_str()), "{at_api}");

    let unknown = sid_core::models::IssuerHandle::generate();
    let refused = grpc_web_status(
        call(format!("/i/{unknown}/api{LOGIN_START}"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(refused, "5");
    for path in [
        format!("/i/{handle}/api/sid.v1.authn.AuthService/OAuth2Introspect"),
        LOGIN_START.to_owned(),
        format!("/grpc{LOGIN_START}"),
        format!("/i/{handle}/grpc{LOGIN_START}"),
    ] {
        let status = grpc_web_status(call(path.clone()).await.unwrap()).await;
        assert_eq!(status, "12", "{path}");
    }
}

/// A sign-in finish sent over the annotated HTTP binding through the
/// transcoder: its ProtoJSON body, from `origin`.
async fn http_finish(
    addr: SocketAddr,
    finish: &sid_proto::sid::v1::OpaqueLoginFinishRequest,
    origin: &str,
) -> reqwest::Response {
    use base64::Engine as _;
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    let body = serde_json::json!({
        "principal": finish.principal,
        "credentialFinalization": b64(&finish.credential_finalization),
        "loginId": { "value": b64(&finish.login_id.as_ref().unwrap().value) },
    });
    common::crypto::with_tls(sid_plugin::client_builder)
        .build()
        .unwrap()
        .post(format!("http://{addr}/v1/auth/opaque/login/finish"))
        .header("origin", origin)
        .json(&body)
        .send()
        .await
        .unwrap()
}

/// A sign-in completed over the annotated HTTP binding, as a browser page
/// calls it through the embedded transcoder, reaches the browser with its
/// session cookie as a response header (host-only, Secure, HttpOnly, Lax)
/// and no credential in the JSON body; the cookie's secret is the one the
/// stored session holds the hash of. From a foreign origin the same binding
/// sets no cookie (auth/session-management.md, cookie establishment).
#[tokio::test]
async fn an_http_sign_in_delivers_its_session_cookie() {
    use common::opaque_client::{register, start_login};

    const PASSWORD: &[u8] = b"transcoded-sign-in-password-2026";
    let svc = TestServices::new(MockStorage::new());
    register(&svc, &svc, "http@sid.example.com", PASSWORD).await;
    let addr = transcoder(&svc).await;

    let finish = start_login(&svc, "http@sid.example.com", PASSWORD).await;
    let answer = http_finish(addr, &finish, common::SIGN_IN_ORIGIN).await;
    assert_eq!(answer.status(), reqwest::StatusCode::OK);
    let cookies: Vec<String> = answer
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect();
    assert!(answer.headers().get("authorization").is_none());
    let body: serde_json::Value = answer.json().await.unwrap();
    assert_eq!(cookies.len(), 1, "{cookies:?}");
    let cookie = &cookies[0];
    let own = svc.auth.browser_cookie();
    assert!(cookie.starts_with(&format!("{}=", own.name())), "{cookie}");
    assert!(
        cookie.contains("; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age="),
        "{cookie}"
    );
    assert!(!cookie.contains("Domain"), "{cookie}");
    let pair = cookie.split(';').next().unwrap();
    let secret = pair.split_once('=').unwrap().1;
    assert!(
        !body.to_string().contains(secret),
        "the cookie's secret is in the body: {body}"
    );

    let session_id = body["sessionId"]["value"].as_str().unwrap();
    use base64::Engine as _;
    let id = sid_core::models::SessionId::from_slice(
        &base64::engine::general_purpose::STANDARD
            .decode(session_id)
            .unwrap(),
    )
    .unwrap();
    let session = svc.storage.get_session(id).await.unwrap().unwrap();
    assert!(session.browser_secret_hash.is_some());
    assert_eq!(session.browser_secret_hash, own.presented_session([pair]));

    let foreign = start_login(&svc, "http@sid.example.com", PASSWORD).await;
    let refused = http_finish(addr, &foreign, "https://evil.example.com").await;
    assert!(refused.headers().get("set-cookie").is_none());
    assert_ne!(refused.status(), reqwest::StatusCode::OK);
}

/// A sign-in addressed to an issuer sets that issuer's session cookie, and
/// its session is read only there: the same secret under another issuer's
/// cookie name names no session at that issuer.
/// Bug prevented: every issuer of an installation answering with the base
/// issuer's cookie, which an edge in front of several issuers drops, so the
/// browser is sent back to sign in for ever; or, without such an edge, one
/// issuer's session read at another.
#[tokio::test]
async fn an_addressed_sign_in_sets_and_reads_that_issuers_cookie() {
    use common::opaque_client::{register, start_login};
    use sid_authn::browser_session::{BrowserCookie, BrowserCsrf, CSRF_HEADER};
    use sid_proto::sid::v1::RequestStepUpRequest;
    use sid_proto::sid::v1::auth_service_server::AuthService;
    use tonic_types::StatusExt;

    const PASSWORD: &[u8] = b"addressed-sign-in-password-2026";
    let svc = TestServices::new(MockStorage::new());
    register(&svc, &svc, "addressed@sid.example.com", PASSWORD).await;
    let mut other = svc.issuer.clone();
    other.handle = sid_core::models::IssuerHandle::generate();
    let mut third = svc.issuer.clone();
    third.handle = sid_core::models::IssuerHandle::generate();

    let mut finish =
        tonic::Request::new(start_login(&svc, "addressed@sid.example.com", PASSWORD).await);
    finish
        .metadata_mut()
        .insert("origin", common::SIGN_IN_ORIGIN.parse().unwrap());
    finish
        .extensions_mut()
        .insert(AddressedIssuer(other.clone()));
    let answer = svc.auth.opaque_login_finish(finish).await.unwrap();
    let set = answer
        .metadata()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let (name, secret) = set.split(';').next().unwrap().split_once('=').unwrap();
    assert_eq!(name, BrowserCookie::for_issuer(&other.handle).name());

    let id =
        sid_core::models::SessionId::from_slice(&answer.into_inner().session_id.unwrap().value)
            .unwrap();
    let session = svc.storage.get_session(id).await.unwrap().unwrap();
    let csrf = BrowserCsrf::encode(session.browser_csrf.as_ref().unwrap());
    // Reading the session: a live one is asked for its second factor, which
    // this account does not have; none at all is an ended session.
    let step_up = |issuer: Option<&sid_core::models::OidcIssuer>, name: &str| {
        let mut request = tonic::Request::new(RequestStepUpRequest::default());
        let metadata = request.metadata_mut();
        metadata.insert("origin", common::SIGN_IN_ORIGIN.parse().unwrap());
        metadata.insert("cookie", format!("{name}={secret}").parse().unwrap());
        metadata.insert(CSRF_HEADER, csrf.parse().unwrap());
        if let Some(issuer) = issuer {
            request
                .extensions_mut()
                .insert(AddressedIssuer(issuer.clone()));
        }
        let auth = svc.auth.clone();
        async move {
            let refused = auth.request_step_up(request).await.unwrap_err();
            refused.get_details_error_info().unwrap().reason
        }
    };
    let live = step_up(Some(&other), name).await;
    assert_eq!(live, "MFA_REQUIRED");
    let base = svc.auth.browser_cookie().name();
    let third_name = BrowserCookie::for_issuer(&third.handle);
    for (issuer, name) in [
        (None, base),
        (None, name),
        (Some(&third), third_name.name()),
        (Some(&third), name),
    ] {
        assert_ne!(step_up(issuer, name).await, live, "{name}");
    }
}

/// Native gRPC keeps its own paths on the transcoder's port: the API path is
/// the browser's mount, not a rename of the services.
#[tokio::test]
async fn native_grpc_keeps_its_paths_on_the_transcoder() {
    use sid_proto::sid::v1::auth_service_client::AuthServiceClient;

    let svc = TestServices::new(MockStorage::new());
    let addr = transcoder(&svc).await;
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let answered = AuthServiceClient::new(channel)
        .opaque_login_start(sid_proto::sid::v1::OpaqueLoginStartRequest::default())
        .await;
    if let Err(status) = answered {
        assert_ne!(status.code(), tonic::Code::Unimplemented, "{status:?}");
    }
}
