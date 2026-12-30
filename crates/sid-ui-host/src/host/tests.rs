// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Mutex;

use crate::application_session::tests::{COOKIE, ORIGIN, fixture, memory, signed_in};
use sid_plugin::CeremonyStateStore;

use super::*;

/// What a fake API saw of each call: its path and headers.
type Seen = Arc<Mutex<Vec<(String, http::HeaderMap)>>>;

/// An API that records the path and headers of every call and answers OK.
fn recording_api() -> (
    impl tower::Service<
        http::Request<tonic::body::Body>,
        Response = Answer,
        Error = Infallible,
        Future = impl Send,
    > + Clone
    + Send
    + Sync
    + 'static,
    Seen,
) {
    let seen: Seen = Arc::default();
    let record = seen.clone();
    let api = tower::service_fn(move |request: http::Request<tonic::body::Body>| {
        record
            .lock()
            .unwrap()
            .push((request.uri().path().to_owned(), request.headers().clone()));
        async move {
            let mut answer = http::Response::new(tonic::body::Body::empty());
            answer
                .headers_mut()
                .insert("grpc-status", http::HeaderValue::from_static("0"));
            Ok::<_, Infallible>(answer)
        }
    });
    (api, seen)
}

/// A call of the application's page to `path` with `cookie` and `csrf`.
fn call(path: &str, cookie: Option<&str>, csrf: Option<&str>) -> http::Request<tonic::body::Body> {
    let mut request = http::Request::post(path)
        .header("content-type", "application/grpc")
        .header("origin", ORIGIN)
        .header("authorization", "Bearer forged-by-the-page")
        // One empty message: uncompressed flag and a zero length (gRPC
        // PROTOCOL-HTTP2, "Length-Prefixed-Message").
        .body(tonic::body::Body::new(http_body_util::Full::new(
            bytes::Bytes::from_static(&[0, 0, 0, 0, 0]),
        )))
        .unwrap();
    if let Some(cookie) = cookie {
        request
            .headers_mut()
            .insert("cookie", cookie.parse().unwrap());
    }
    if let Some(csrf) = csrf {
        request
            .headers_mut()
            .insert("x-csrf-token", csrf.parse().unwrap());
    }
    request
}

fn grpc_status(answer: &Answer) -> String {
    answer
        .headers()
        .get("grpc-status")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned()
}

/// A method of the hosted application's API; any path under the API mount
/// that is not the adapter's goes there.
const API_METHOD: &str = "/example.v1.OrderService/ListOrders";

/// [`API_METHOD`] as the page calls it, under the API mount.
fn api_path() -> String {
    format!("/api{API_METHOD}")
}

/// A call of the signed-in page reaches the API as the user, at its gRPC
/// path: with the session's access token and neither the session cookie, the
/// CSRF token nor an `authorization` the page sent.
#[tokio::test]
async fn a_signed_in_call_reaches_the_api_with_the_session_token() {
    let f = fixture(memory(), true);
    let (id, csrf) = signed_in(&f, false).await;
    let (api, seen) = recording_api();
    let host = HostUpstream::new(Arc::new(f.adapter), Some(api));
    let answer = host
        .oneshot(call(
            &api_path(),
            Some(&format!("{COOKIE}={id}")),
            Some(&csrf),
        ))
        .await
        .unwrap();
    assert_eq!(grpc_status(&answer), "0");
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    let (path, headers) = &seen[0];
    assert_eq!(path, API_METHOD);
    assert_eq!(headers["authorization"], "Bearer access");
    assert!(headers.get("cookie").is_none());
    assert!(headers.get(CSRF_HEADER).is_none());
}

/// A call of a service the API's resource serves in a process of its own
/// reaches that process, with the same session token: the resource is one,
/// its processes several. Any other call still reaches the API.
#[tokio::test]
async fn a_call_of_a_separately_served_service_reaches_its_own_process() {
    let f = fixture(memory(), true);
    let (id, csrf) = signed_in(&f, false).await;
    let (api, api_seen) = recording_api();
    let (templates, templates_seen) = recording_api();
    let host = HostUpstream::new(Arc::new(f.adapter), Some(api))
        .with_service("sid.v1.admin.NotificationTemplateService", templates);
    let cookie = format!("{COOKIE}={id}");
    for path in [
        "/api/sid.v1.admin.NotificationTemplateService/ListTemplates",
        &api_path(),
    ] {
        let answer = host
            .clone()
            .oneshot(call(path, Some(&cookie), Some(&csrf)))
            .await
            .unwrap();
        assert_eq!(grpc_status(&answer), "0", "{path}");
    }
    let templates_seen = templates_seen.lock().unwrap();
    assert_eq!(templates_seen.len(), 1);
    assert_eq!(
        templates_seen[0].0,
        "/sid.v1.admin.NotificationTemplateService/ListTemplates"
    );
    assert_eq!(templates_seen[0].1["authorization"], "Bearer access");
    assert!(templates_seen[0].1.get("cookie").is_none());
    let api_seen = api_seen.lock().unwrap();
    assert_eq!(api_seen.len(), 1);
    assert_eq!(api_seen[0].0, API_METHOD);
}

/// A call outside the API mount is UNIMPLEMENTED and reaches neither the
/// adapter nor the API, even signed in: the root path, the transport-named
/// mount the API path replaced, a longer segment that only starts with
/// `api`, the bare mount.
#[tokio::test]
async fn a_call_outside_the_api_mount_is_refused() {
    let f = fixture(memory(), true);
    let (id, csrf) = signed_in(&f, false).await;
    let (api, seen) = recording_api();
    let host = HostUpstream::new(Arc::new(f.adapter), Some(api));
    let cookie = format!("{COOKIE}={id}");
    for path in [
        API_METHOD.to_owned(),
        "/sid.v1.authn.ApplicationSessionService/GetApplicationSession".to_owned(),
        format!("/grpc{API_METHOD}"),
        format!("/apix{API_METHOD}"),
        "/api".to_owned(),
    ] {
        let answer = host
            .clone()
            .oneshot(call(&path, Some(&cookie), Some(&csrf)))
            .await
            .unwrap();
        assert_eq!(grpc_status(&answer), "12", "{path}");
    }
    assert!(seen.lock().unwrap().is_empty());
}

/// Without a session, or without its CSRF token, nothing reaches the API.
#[tokio::test]
async fn a_call_without_a_session_or_its_csrf_token_stays_here() {
    let f = fixture(memory(), true);
    let (id, csrf) = signed_in(&f, false).await;
    let (api, seen) = recording_api();
    let host = HostUpstream::new(Arc::new(f.adapter), Some(api));
    let cookie = format!("{COOKIE}={id}");
    let path = api_path();
    let mut foreign = call(&path, Some(&cookie), Some(&csrf));
    foreign.headers_mut().insert(
        "origin",
        http::HeaderValue::from_static("https://evil.example.com"),
    );
    for (request, code) in [
        (call(&path, None, None), "16"),
        (call(&path, Some(&cookie), None), "7"),
        (call(&path, Some(&cookie), Some("not-the-token")), "7"),
        (foreign, "7"),
    ] {
        let answer = host.clone().oneshot(request).await.unwrap();
        assert_eq!(grpc_status(&answer), code);
    }
    assert!(seen.lock().unwrap().is_empty());
}

/// The adapter's own service is answered here, never forwarded.
#[tokio::test]
async fn the_adapter_service_is_answered_in_process() {
    let f = fixture(memory(), true);
    let (api, seen) = recording_api();
    let host = HostUpstream::new(Arc::new(f.adapter), Some(api));
    let answer = host
        .oneshot(call(
            "/api/sid.v1.authn.ApplicationSessionService/GetApplicationSession",
            None,
            None,
        ))
        .await
        .unwrap();
    // No session: the adapter's own refusal, UNAUTHENTICATED.
    assert_eq!(grpc_status(&answer), "16");
    assert!(seen.lock().unwrap().is_empty());
}

/// An annotated route of the adapter reaches it transcoded at its RPC's gRPC
/// path; that path is no way around the mount for the page's own calls,
/// whose received request names another RPC or none.
#[tokio::test]
async fn a_transcoded_adapter_route_is_answered_at_its_rpc_path() {
    const ADAPTER_METHOD: &str = "/sid.v1.authn.ApplicationSessionService/GetApplicationSession";
    let f = fixture(memory(), true);
    let (api, seen) = recording_api();
    let host = HostUpstream::new(Arc::new(f.adapter), Some(api));
    let transcoded = |rpc: &'static str, path: &str| {
        let mut request = call(path, None, None);
        request
            .extensions_mut()
            .insert(structured_proxy::ReceivedRequest::new(
                http::Method::GET,
                http::uri::PathAndQuery::from_static("/auth/session"),
                http::uri::PathAndQuery::from_static(rpc),
            ));
        request
    };
    // No session: the adapter's own refusal, UNAUTHENTICATED.
    let answer = host
        .clone()
        .oneshot(transcoded(ADAPTER_METHOD, ADAPTER_METHOD))
        .await
        .unwrap();
    assert_eq!(grpc_status(&answer), "16");
    for request in [
        transcoded(API_METHOD, API_METHOD),
        transcoded(API_METHOD, ADAPTER_METHOD),
    ] {
        let answer = host.clone().oneshot(request).await.unwrap();
        assert_eq!(grpc_status(&answer), "12");
    }
    assert!(seen.lock().unwrap().is_empty());
}

/// A call to the issuer is bounded below the refresh claim's hold, so a
/// refresh never outlives its claim.
#[test]
fn an_issuer_call_ends_before_its_refresh_claim() {
    assert!(ISSUER_CALL_TIMEOUT < sid_authn::application_session::REFRESH_HOLD);
}

/// An issuer that accepts the connection and never answers fails the call at
/// the bound instead of holding it.
#[tokio::test]
async fn a_silent_issuer_fails_at_the_bound() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    // Accepts, reads nothing, answers nothing.
    let held = tokio::spawn(async move {
        let mut open = Vec::new();
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            open.push(socket);
        }
    });
    let channel = bounded_channel(&address, Duration::from_millis(300)).unwrap();
    let started = std::time::Instant::now();
    let answer =
        sid_proto::sid::v1::oidc_issuer_service_client::OidcIssuerServiceClient::new(channel)
            .get_oidc_issuer(sid_proto::sid::v1::GetOidcIssuerRequest {
                handle: "0123456789abcdef0123456789abcdef".into(),
            })
            .await;
    assert!(answer.is_err());
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    held.abort();
}

/// The `ErrorInfo.reason` the answer's `grpc-status-details-bin` carries.
fn reason(answer: &Answer) -> String {
    let status = tonic::Status::from_header_map(answer.headers()).expect("a gRPC status");
    sid_infra::grpc_error::extract_error_info(&status)
        .expect("a google.rpc.ErrorInfo")
        .0
}

/// An API that cannot be reached is an outage of a dependency, with its
/// reason and without the transport's own words.
#[tokio::test]
async fn an_unreachable_api_is_a_typed_outage() {
    let f = fixture(memory(), true);
    let (id, csrf) = signed_in(&f, false).await;
    let api = tower::service_fn(|_: http::Request<tonic::body::Body>| async {
        Err::<Answer, _>("connection refused by 10.0.0.7:50061")
    });
    let host = HostUpstream::new(Arc::new(f.adapter), Some(api));
    let answer = host
        .oneshot(call(
            &api_path(),
            Some(&format!("{COOKIE}={id}")),
            Some(&csrf),
        ))
        .await
        .unwrap();
    assert_eq!(grpc_status(&answer), "14");
    assert_eq!(reason(&answer), "DEPENDENCY_UNAVAILABLE");
    let message = answer.headers()["grpc-message"].to_str().unwrap();
    assert!(!message.contains("10.0.0.7"), "{message}");
}

/// An API that answers every call with gRPC status `code`, as Trailers-Only.
fn answering(
    code: &'static str,
) -> impl tower::Service<
    http::Request<tonic::body::Body>,
    Response = Answer,
    Error = Infallible,
    Future = impl Send,
> + Clone
+ Send
+ Sync
+ 'static {
    tower::service_fn(move |_: http::Request<tonic::body::Body>| async move {
        let mut answer = http::Response::new(tonic::body::Body::empty());
        answer
            .headers_mut()
            .insert("grpc-status", http::HeaderValue::from_static(code));
        Ok::<_, Infallible>(answer)
    })
}

/// The page's own session read with `cookie`, as its code after a refused
/// call asks it.
async fn session_read(
    adapter: &ApplicationSessions,
    cookie: &str,
) -> Result<tonic::Response<sid_proto::sid::v1::authn::ApplicationSession>, tonic::Status> {
    use sid_proto::sid::v1::authn::application_session_service_server::ApplicationSessionService;
    adapter
        .get_application_session(crate::application_session::tests::with_cookie(
            sid_proto::sid::v1::authn::GetApplicationSessionRequest {},
            cookie,
            None,
        ))
        .await
}

/// The issuer ended the sign-in and its back-channel logout has not reached
/// this host yet: the API refuses the call as unauthenticated, and the page's
/// next session read finds the session ended instead of still signed in, so
/// the page goes to sign-in rather than showing its data as unavailable. A
/// session without a refresh token has no other way to go on.
#[tokio::test]
async fn an_api_refusal_of_the_token_ends_a_session_without_refresh() {
    let f = fixture(memory(), true);
    let (id, csrf) = signed_in(&f, false).await;
    let adapter = Arc::new(f.adapter);
    let host = HostUpstream::new(adapter.clone(), Some(answering("16")));
    let cookie = format!("{COOKIE}={id}");
    assert!(session_read(&adapter, &cookie).await.is_ok());
    let answer = host
        .oneshot(call(&api_path(), Some(&cookie), Some(&csrf)))
        .await
        .unwrap();
    assert_eq!(grpc_status(&answer), "16");
    let read = session_read(&adapter, &cookie).await.unwrap_err();
    assert_eq!(read.code(), tonic::Code::Unauthenticated);
    assert!(f.sessions.get_session(&id).await.unwrap().is_none());
}

/// A session with a refresh token tries the refresh after the API refused its
/// token; an issuer that cannot answer leaves it an outage, not a sign-out:
/// the session stays for the next attempt.
#[tokio::test(start_paused = true)]
async fn a_refused_token_with_the_issuer_down_is_an_outage_not_a_sign_out() {
    let f = fixture(memory(), true);
    let (id, csrf) = signed_in(&f, true).await;
    let adapter = Arc::new(f.adapter);
    let host = HostUpstream::new(adapter.clone(), Some(answering("16")));
    let cookie = format!("{COOKIE}={id}");
    host.oneshot(call(&api_path(), Some(&cookie), Some(&csrf)))
        .await
        .unwrap();
    let read = session_read(&adapter, &cookie).await.unwrap_err();
    assert_eq!(read.code(), tonic::Code::Unavailable, "{read:?}");
    assert!(f.sessions.get_session(&id).await.unwrap().is_some());
}

/// A permission refusal and an outage of the API are the call's own answer:
/// the session stays signed in and nothing is refreshed.
#[tokio::test]
async fn a_permission_refusal_or_api_outage_keeps_the_session() {
    let f = fixture(memory(), true);
    let (id, csrf) = signed_in(&f, false).await;
    let adapter = Arc::new(f.adapter);
    let cookie = format!("{COOKIE}={id}");
    for code in ["7", "14"] {
        let host = HostUpstream::new(adapter.clone(), Some(answering(code)));
        let answer = host
            .oneshot(call(&api_path(), Some(&cookie), Some(&csrf)))
            .await
            .unwrap();
        assert_eq!(grpc_status(&answer), code);
        assert!(session_read(&adapter, &cookie).await.is_ok(), "{code}");
    }
}

/// An API that signals `reached` when a call arrives and holds its answer,
/// UNAUTHENTICATED, until `gate`: the answer of an earlier call arriving
/// after the session moved on.
fn held_back(
    reached: Arc<tokio::sync::Notify>,
    gate: Arc<tokio::sync::Notify>,
) -> impl tower::Service<
    http::Request<tonic::body::Body>,
    Response = Answer,
    Error = Infallible,
    Future = impl Send,
> + Clone
+ Send
+ Sync
+ 'static {
    tower::service_fn(move |_: http::Request<tonic::body::Body>| {
        let (reached, gate) = (reached.clone(), gate.clone());
        async move {
            reached.notify_one();
            gate.notified().await;
            let mut answer = http::Response::new(tonic::body::Body::empty());
            answer
                .headers_mut()
                .insert("grpc-status", http::HeaderValue::from_static("16"));
            Ok::<_, Infallible>(answer)
        }
    })
}

/// A call made with the session's first token whose refusal arrives only
/// after another replica refreshed the session: the late refusal concerns
/// the token it was made with, so the refreshed session stays signed in and
/// is not refreshed again.
#[tokio::test]
async fn a_late_refusal_after_a_refresh_keeps_the_session() {
    let f = fixture(memory(), true);
    let (id, csrf) = signed_in(&f, true).await;
    let adapter = Arc::new(f.adapter);
    let (reached, gate) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
    );
    let host = HostUpstream::new(
        adapter.clone(),
        Some(held_back(reached.clone(), gate.clone())),
    );
    let cookie = format!("{COOKIE}={id}");
    let in_flight = tokio::spawn(host.oneshot(call(&api_path(), Some(&cookie), Some(&csrf))));
    // The call holds the first token at the API before the session moves on.
    reached.notified().await;
    let before = f.sessions.get_session(&id).await.unwrap().unwrap();
    assert!(matches!(
        f.sessions
            .replace_tokens(
                &id,
                &"refresh".into(),
                "access-2".into(),
                Some("refresh-2".into()),
                before.claims,
            )
            .await
            .unwrap(),
        sid_authn::bff_session::TokenReplacement::Replaced
    ));
    gate.notify_one();
    assert_eq!(grpc_status(&in_flight.await.unwrap().unwrap()), "16");
    assert!(session_read(&adapter, &cookie).await.is_ok());
    let after = f.sessions.get_session(&id).await.unwrap().unwrap();
    assert!(!after.token_refused);
    assert_eq!(after.bearer(), "access-2");
}

/// A call of a session that was signed out, refused only after the browser
/// signed in anew: the refusal reaches the ended session only, the new one
/// stays signed in.
#[tokio::test]
async fn a_late_refusal_after_a_new_sign_in_keeps_the_new_session() {
    let f = fixture(memory(), true);
    let (first, csrf) = signed_in(&f, true).await;
    let adapter = Arc::new(f.adapter);
    let (reached, gate) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
    );
    let host = HostUpstream::new(
        adapter.clone(),
        Some(held_back(reached.clone(), gate.clone())),
    );
    let in_flight = tokio::spawn(host.oneshot(call(
        &api_path(),
        Some(&format!("{COOKIE}={first}")),
        Some(&csrf),
    )));
    reached.notified().await;
    let ended = f.sessions.get_session(&first).await.unwrap().unwrap();
    f.sessions.destroy_session(&first).await.unwrap();
    let (second, _) = f
        .sessions
        .create_session(
            "access-new".into(),
            Some("refresh-new".into()),
            ended.claims,
            &ended.connection,
        )
        .await
        .unwrap();
    gate.notify_one();
    assert_eq!(grpc_status(&in_flight.await.unwrap().unwrap()), "16");
    assert!(
        session_read(&adapter, &format!("{COOKIE}={second}"))
            .await
            .is_ok()
    );
    assert!(
        !f.sessions
            .get_session(&second)
            .await
            .unwrap()
            .unwrap()
            .token_refused
    );
}

/// The in-process store with its conditional writes failing, as an
/// application database refusing them does.
struct FailingWrites(Arc<dyn CeremonyStateStore>);

#[async_trait::async_trait]
impl sid_plugin::SingleUseAdmissions for FailingWrites {
    async fn admit_once(
        &self,
        ns: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        ttl: Duration,
    ) -> sid_core::Result<bool> {
        self.0.admit_once(ns, key, ttl).await
    }
    async fn admit_for(
        &self,
        ns: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        value: &[u8],
        ttl: Duration,
    ) -> sid_core::Result<bool> {
        self.0.admit_for(ns, key, value, ttl).await
    }
}

#[async_trait::async_trait]
impl CeremonyStateStore for FailingWrites {
    async fn put_ceremony_state(
        &self,
        ns: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        value: &[u8],
        ttl: Duration,
    ) -> sid_core::Result<()> {
        self.0.put_ceremony_state(ns, key, value, ttl).await
    }
    async fn take_ceremony_state(
        &self,
        ns: &str,
        key: &sid_core::models::CeremonyKey<'_>,
    ) -> sid_core::Result<Option<Vec<u8>>> {
        self.0.take_ceremony_state(ns, key).await
    }
    async fn read_ceremony_state(
        &self,
        ns: &str,
        key: &sid_core::models::CeremonyKey<'_>,
    ) -> sid_core::Result<Option<Vec<u8>>> {
        self.0.read_ceremony_state(ns, key).await
    }
    async fn replace_ceremony_state(
        &self,
        _: &str,
        _: &sid_core::models::CeremonyKey<'_>,
        _: &[u8],
        _: &[u8],
        _: Duration,
    ) -> sid_core::Result<bool> {
        Err(sid_core::Error::Storage("down".into()))
    }
    async fn count_event(
        &self,
        ns: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        window: Duration,
    ) -> sid_core::Result<sid_plugin::CountedEvent> {
        self.0.count_event(ns, key, window).await
    }
    async fn uncount_event(
        &self,
        ns: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        event: &sid_plugin::CountedEvent,
    ) -> sid_core::Result<()> {
        self.0.uncount_event(ns, key, event).await
    }
    async fn read_count(
        &self,
        ns: &str,
        key: &sid_core::models::CeremonyKey<'_>,
    ) -> sid_core::Result<u64> {
        self.0.read_count(ns, key).await
    }
    async fn clear_count(
        &self,
        ns: &str,
        key: &sid_core::models::CeremonyKey<'_>,
    ) -> sid_core::Result<()> {
        self.0.clear_count(ns, key).await
    }
    async fn purge_expired_ceremony_state(&self) -> sid_core::Result<u64> {
        self.0.purge_expired_ceremony_state().await
    }
}

/// A refusal the session store cannot record makes the call an outage of the
/// store, not a refusal the page would weigh against a session still read
/// as live.
#[tokio::test]
async fn a_refusal_the_store_cannot_record_is_an_outage() {
    let f = fixture(Arc::new(FailingWrites(memory())), true);
    let (id, csrf) = signed_in(&f, true).await;
    let host = HostUpstream::new(Arc::new(f.adapter), Some(answering("16")));
    let answer = host
        .oneshot(call(
            &api_path(),
            Some(&format!("{COOKIE}={id}")),
            Some(&csrf),
        ))
        .await
        .unwrap();
    assert_eq!(grpc_status(&answer), "14");
    assert_eq!(reason(&answer), "DEPENDENCY_UNAVAILABLE");
}

/// Without a hosted API, a call that is not the adapter's is unimplemented.
#[tokio::test]
async fn without_an_api_other_calls_are_unimplemented() {
    let f = fixture(memory(), true);
    let host: HostUpstream = HostUpstream::new(Arc::new(f.adapter), None);
    let answer = host.oneshot(call(&api_path(), None, None)).await.unwrap();
    assert_eq!(grpc_status(&answer), "12");
    assert_eq!(reason(&answer), "FEATURE_NOT_AVAILABLE");
}

/// A unary call's bound covers the whole answer, its message and final
/// status included, also after the peer sent successful response headers:
/// an issuer that stops mid-answer fails the call at the bound.
async fn assert_unary_response_is_bounded(frame: bytes::Bytes) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(tokio::sync::Notify::new());
    let called = seen.clone();
    let router = axum::Router::new().fallback(axum::routing::post(move || {
        let frame = frame.clone();
        let called = called.clone();
        async move {
            called.notify_one();
            let body = http_body_util::Full::new(frame).with_trailers(std::future::pending::<
                Option<Result<http::HeaderMap, Infallible>>,
            >());
            http::Response::builder()
                .header("content-type", "application/grpc")
                .body(axum::body::Body::new(body))
                .unwrap()
        }
    }));
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let channel = bounded_channel(&address, Duration::from_millis(300)).unwrap();
    let mut client =
        sid_proto::sid::v1::oidc_issuer_service_client::OidcIssuerServiceClient::new(channel);
    let outcome = tokio::time::timeout(
        Duration::from_secs(2),
        client.get_oidc_issuer(sid_proto::sid::v1::GetOidcIssuerRequest {
            handle: "0123456789abcdef0123456789abcdef".into(),
        }),
    )
    .await;
    // This outer limit bounds the test itself; reaching it is a failure,
    // never evidence that the call's bound worked.
    let reached = tokio::time::timeout(Duration::from_millis(100), seen.notified()).await;
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
    assert!(reached.is_ok(), "the request reached the issuer");
    let refused = outcome.expect("the call's bound covers the body and the trailers");
    assert_eq!(refused.unwrap_err().code(), tonic::Code::DeadlineExceeded);
}

/// Headers followed by an unfinished message.
#[tokio::test]
async fn the_bound_covers_an_unfinished_message() {
    assert_unary_response_is_bounded(bytes::Bytes::from_static(&[0, 0, 0, 0, 1])).await;
}

/// A whole message and no final status.
#[tokio::test]
async fn the_bound_covers_missing_trailers() {
    assert_unary_response_is_bounded(bytes::Bytes::from_static(&[0, 0, 0, 0, 0])).await;
}
