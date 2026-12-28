// SPDX-License-Identifier: AGPL-3.0-only
//! The account application end to end: the UI host with its browser adapter
//! and its own client key learns the account integration this server
//! provisioned, signs a user in with `private_key_jwt`, calls the account API
//! over gRPC-Web as that user, refreshes and signs out, all against this
//! server's services, every replica on a local port of its own. The
//! account integration this server provisions is the client the host signs
//! in as.

use crate::common;

use std::net::SocketAddr;
use std::sync::Arc;

use common::TestServices;
use common::mock_storage::MockStorage;
use prost::Message;
use secrecy::ExposeSecret;
use sid_authn::bff_session::BffSessionStore;
use sid_authn::client_key::ClientKey;
use sid_authn::issuer_directory::IssuerDirectory;
use sid_authn::system_integration::{AccountSettings, ensure_account_integration};
use sid_core::models::{ClientKeySet, Profile};
use sid_infra::issuer_client::RpClient;
use sid_infra::issuer_registry::GrpcIssuerSource;
use sid_proto::sid::v1::auth_service_server::{AuthService, AuthServiceServer};
use sid_proto::sid::v1::authn::{ApplicationSession, EndApplicationSessionResponse, GrantOutcome};
use sid_proto::sid::v1::identity_service_server::IdentityServiceServer;
use sid_proto::sid::v1::oidc_issuer_service_server::OidcIssuerServiceServer;
use sid_proto::sid::v1::system_integration_service_server::SystemIntegrationServiceServer;
use sid_proto::sid::v1::{GetProfileResponse, OAuth2AuthorizeRequest};
use sid_server::grpc::system_integration_service::SystemIntegrationServiceImpl;
use sid_ui_host::application_session::{ApplicationSessions, FORWARDED_HEADERS};
use sid_ui_host::host::{ADAPTER_PROTO, HostUpstream, asset_routes};

const ACCOUNT_URL: &str = "https://account.sid.example.com";
const COOKIE: &str = "__Host-sid-bff";
const ADAPTER: &str = "sid.v1.authn.ApplicationSessionService";

/// This server's services, and the adapter's view of them.
struct Deployment {
    svc: TestServices,
    profile: Profile,
    /// The installation URL, the base of its issuers.
    installation: String,
    /// This server's gRPC services themselves, as a host in the same process
    /// calls them.
    services: tonic::service::Routes,
    /// Where this server's gRPC answers.
    addr: SocketAddr,
    /// The adapter's private key, PKCS#8 PEM.
    key_pem: String,
    /// The account application's compiled bundle.
    bundle: tempfile::TempDir,
    /// The application's database the host's replicas share sessions and
    /// started sign-ins through: a real PostgreSQL, whose atomic operations
    /// those depend on.
    shared: Arc<dyn sid_plugin::CeremonyStateStore>,
}

/// The test PostgreSQL (docker-compose.test.yml) as the application's
/// database.
async fn shared_store() -> Arc<dyn sid_plugin::CeremonyStateStore> {
    let url = std::env::var("SID_TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://sid:sid_dev@localhost:54399/sid".to_owned());
    sid_storage::application_store::ceremony_store(&url)
        .await
        .expect("the test PostgreSQL is running")
}

/// Provision the account integration for a freshly generated client key and
/// serve the services the adapter talks to on a local port.
async fn deploy() -> Deployment {
    let profile = common::test_profile();
    let svc = TestServices::new(
        MockStorage::new()
            .with_system_project()
            .with_profile(profile.clone()),
    );
    let installation = svc
        .issuer
        .canonical_url
        .split("/i/")
        .next()
        .unwrap()
        .to_owned();
    let (key, key_pem) = ClientKey::generate_ed25519().unwrap();
    let key_pem = key_pem.expose_secret().to_owned();
    let keys = ClientKeySet::try_from(key.public_jwks().unwrap()).unwrap();
    let settings = AccountSettings::new(ACCOUNT_URL, keys).unwrap();
    ensure_account_integration(svc.storage.as_ref(), &svc.issuer, &installation, &settings)
        .await
        .unwrap();

    let integrations = SystemIntegrationServiceImpl::new(svc.storage.clone(), installation.clone());
    let registry = sid_server::grpc::oidc_issuer_service::OidcIssuerServiceImpl::new(
        svc.issuers.clone(),
        svc.storage.clone(),
        svc.authz.clone(),
    );
    let services = tonic::service::Routes::new(AuthServiceServer::from_arc(svc.auth.clone()))
        .add_service(SystemIntegrationServiceServer::new(integrations))
        .add_service(OidcIssuerServiceServer::new(registry))
        .add_service(IdentityServiceServer::from_arc(svc.identity.clone()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let served = services.clone();
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_routes(served)
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await
            .unwrap();
    });
    let bundle = tempfile::tempdir().unwrap();
    std::fs::write(bundle.path().join("index.html"), "<!doctype html>").unwrap();
    Deployment {
        svc,
        profile,
        installation,
        services,
        addr,
        key_pem,
        bundle,
        shared: shared_store().await,
    }
}

/// A replica of the account application's UI host, serving on a local port
/// of its own: its own process state, the application's database for
/// sessions and the deployment's cache for revocations. Its URL.
async fn replica(deployment: &Deployment) -> String {
    let channel = tonic::transport::Channel::from_shared(format!("http://{}", deployment.addr))
        .unwrap()
        .connect_lazy();
    hosted(
        deployment,
        sid_infra::deadline::issuer(channel.clone()),
        channel,
    )
    .await
}

/// A UI host in this server's own process: it calls the server's services
/// themselves, as its issuer and as its application's API, and connects to
/// no port of the server's.
async fn in_process_host(deployment: &Deployment) -> String {
    hosted(
        deployment,
        sid_infra::deadline::in_process(deployment.services.clone()),
        deployment.services.clone(),
    )
    .await
}

/// A UI host reaching its issuer through `issuer` and its application's API
/// through `api`, serving on a local port of its own. Its URL.
async fn hosted<I, A>(deployment: &Deployment, issuer: I, api: A) -> String
where
    I: sid_infra::deadline::IssuerService,
    A: tower::Service<
            tonic::codegen::http::Request<tonic::body::Body>,
            Response = tonic::codegen::http::Response<tonic::body::Body>,
        > + Clone
        + Send
        + Sync
        + 'static,
    A::Error: std::fmt::Display,
    A::Future: Send,
{
    let installation = deployment.installation.clone();
    let key =
        ClientKey::ed25519_from_pem(&secrecy::SecretString::from(deployment.key_pem.as_str()))
            .unwrap();
    let revocation =
        sid_authn::revocation_cache::RevocationCache::receiver_view(deployment.svc.cache.clone());
    let listening = revocation.listen().await;
    let adapter = ApplicationSessions::new(
        Arc::new(RpClient::new(key, installation.clone(), issuer.clone()).unwrap()),
        Arc::new(IssuerDirectory::new(Arc::new(GrpcIssuerSource::new(
            issuer,
        )))),
        Arc::new(sessions(deployment)),
        revocation,
        COOKIE.into(),
    );
    let bundle = sid_ui_host::UiBundle::new(
        deployment.bundle.path(),
        "/",
        br#"{"environment":"test","release":"e2e"}"#,
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let proxy = sid_infra::http::embedded_transcoder(
        &serde_json::json!({ "health": { "enabled": false } }),
        &FORWARDED_HEADERS,
        |file| file == ADAPTER_PROTO,
    )
    .unwrap()
    .with_grpc_web_translation(true)
    .with_extra_routes(asset_routes(sid_ui_host::standalone(bundle).unwrap()));
    let upstream = HostUpstream::new(Arc::new(adapter), Some(api));
    tokio::spawn(async move {
        // The replica receives revocations as long as it serves.
        let _listening = listening;
        sid_infra::http::serve_on(
            &proxy,
            upstream,
            listener,
            std::future::pending(),
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap();
    });
    url
}

/// The shared session store as any replica sees it.
fn sessions(deployment: &Deployment) -> BffSessionStore {
    BffSessionStore::new(
        deployment.shared.clone(),
        std::time::Duration::from_secs(86400),
        std::time::Duration::from_secs(3600),
        std::time::Duration::from_secs(300),
    )
}

/// An HTTP client that follows no redirect: the test reads each one.
fn http() -> reqwest::Client {
    common::crypto::with_tls(|| {
        Ok::<_, sid_plugin::http::HttpClientError>(
            sid_plugin::http::client_builder()?
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
        )
    })
}

fn query(url: &str) -> std::collections::HashMap<String, String> {
    url::Url::parse(url)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

/// The `name=value` of the cookie set under a name starting with `prefix`.
fn set_cookie(response: &reqwest::Response, prefix: &str) -> String {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter(|v| v.starts_with(prefix) && !v.contains("Max-Age=0"))
        .find_map(|v| v.split(';').next())
        .unwrap_or_else(|| panic!("no {prefix} cookie"))
        .to_owned()
}

/// A signed-in browser: its session cookie and CSRF token.
struct Browser {
    cookie: String,
    csrf: String,
}

/// One gRPC-Web call of the application's page to `path` with `message`.
async fn grpc_web(
    replica: &str,
    path: &str,
    message: Vec<u8>,
    cookie: Option<&str>,
    csrf: Option<&str>,
) -> (Option<Vec<u8>>, String) {
    grpc_web_from(replica, path, message, cookie, csrf, Some(ACCOUNT_URL)).await
}

/// [`grpc_web`] sent by a page of `origin`, or with no `Origin` at all.
async fn grpc_web_from(
    replica: &str,
    path: &str,
    message: Vec<u8>,
    cookie: Option<&str>,
    csrf: Option<&str>,
    origin: Option<&str>,
) -> (Option<Vec<u8>>, String) {
    let mut frame = vec![0u8];
    frame.extend_from_slice(&u32::try_from(message.len()).unwrap().to_be_bytes());
    frame.extend_from_slice(&message);
    // The page calls the gRPC path under the API mount.
    let mut request = http()
        .post(format!("{replica}/api{path}"))
        .header("content-type", "application/grpc-web+proto")
        .header("x-grpc-web", "1")
        .body(frame);
    if let Some(origin) = origin {
        request = request.header("origin", origin);
    }
    if let Some(cookie) = cookie {
        request = request.header("cookie", cookie);
    }
    if let Some(csrf) = csrf {
        request = request.header("x-csrf-token", csrf);
    }
    let response = request.send().await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    // A trailers-only answer carries its status in the headers.
    let header_status = response
        .headers()
        .get("grpc-status")
        .map(|v| v.to_str().unwrap().to_owned());
    let body = response.bytes().await.unwrap();
    let mut message = None;
    let mut rest = &body[..];
    let mut status = header_status.unwrap_or_default();
    while rest.len() >= 5 {
        let len = u32::from_be_bytes(rest[1..5].try_into().unwrap()) as usize;
        let payload = &rest[5..5 + len];
        if rest[0] & 0x80 == 0 {
            message = Some(payload.to_vec());
        } else {
            let trailers = String::from_utf8_lossy(payload);
            if let Some(code) = trailers
                .lines()
                .find_map(|line| line.trim().strip_prefix("grpc-status:"))
            {
                status = code.trim().to_owned();
            }
        }
        rest = &rest[5 + len..];
    }
    (message, status)
}

/// The session the browser's cookie names, as the page reads it.
async fn read_session(replica: &str, cookie: &str) -> (Option<ApplicationSession>, String) {
    let (message, status) = grpc_web(
        replica,
        &format!("/{ADAPTER}/GetApplicationSession"),
        Vec::new(),
        Some(cookie),
        None,
    )
    .await;
    (
        message.map(|m| ApplicationSession::decode(&m[..]).unwrap()),
        status,
    )
}

/// The browser's sign-in: `/auth/login`, the IdP's authorization with the
/// user's live IdP session (as the sign-in surface completes it), and the
/// callback the IdP redirects back to, with the sign-in's correlation cookie.
async fn sign_in(deployment: &Deployment, replica: &str) -> Browser {
    let login = start(replica, None).await;
    let correlation = set_cookie(&login, &format!("{COOKIE}-signin-"));
    let asked = query(login.headers()["location"].to_str().unwrap());
    let callback = complete(deployment, replica, &asked, &correlation).await;
    signed_in(replica, &callback).await
}

/// `/auth/login` of a browser sending `cookie`.
async fn start(replica: &str, cookie: Option<&str>) -> reqwest::Response {
    let mut request = http().get(format!("{replica}/auth/login?rd=/security"));
    if let Some(cookie) = cookie {
        request = request.header("cookie", cookie);
    }
    let login = request.send().await.unwrap();
    assert_eq!(login.status(), reqwest::StatusCode::FOUND);
    login
}

/// The session a successful callback opened, with its CSRF token.
async fn signed_in(replica: &str, callback: &reqwest::Response) -> Browser {
    assert_eq!(
        callback.status(),
        reqwest::StatusCode::FOUND,
        "{callback:?}"
    );
    assert_eq!(callback.headers()["location"], "/security");
    let cookie = set_cookie(callback, &format!("{COOKIE}="));
    // The session's CSRF token comes with the session read, where the page
    // takes it from; no cookie carries it.
    let (session, status) = read_session(replica, &cookie).await;
    assert_eq!(status, "0");
    let csrf = session.expect("the session").csrf_token;
    Browser { cookie, csrf }
}

/// The IdP's authorization of the sign-in `asked` describes, with the user's
/// live IdP session, and the callback a browser sending `cookie` makes with
/// its code.
async fn complete(
    deployment: &Deployment,
    replica: &str,
    asked: &std::collections::HashMap<String, String>,
    cookie: &str,
) -> reqwest::Response {
    assert_eq!(
        asked["redirect_uri"],
        format!("{ACCOUNT_URL}/auth/callback")
    );
    assert_eq!(
        asked["resource"],
        format!("{}/account", deployment.installation)
    );

    // The user approved the account integration once, as any client
    // (authz/consent-flow.md); these tests are about the BFF's sessions.
    common::consented(
        &*deployment.svc.storage,
        deployment.profile.id,
        &asked["client_id"],
    )
    .await;
    let idp_session = common::fresh_token(&deployment.svc, &deployment.profile).await;
    let mut request = tonic::Request::new(OAuth2AuthorizeRequest {
        client_id: asked["client_id"].clone(),
        redirect_uri: asked["redirect_uri"].clone(),
        response_type: "code".into(),
        scope: Some(asked["scope"].clone()),
        state: Some(asked["state"].clone()),
        nonce: Some(asked["nonce"].clone()),
        code_challenge: Some(asked["code_challenge"].clone()),
        code_challenge_method: Some("S256".into()),
        issuer_handle: deployment.svc.issuer.handle.to_string(),
        resource: vec![asked["resource"].clone()],
        ..Default::default()
    });
    request.metadata_mut().insert(
        "authorization",
        format!("Bearer {idp_session}").parse().unwrap(),
    );
    let code = match deployment
        .svc
        .auth
        .o_auth2_authorize(request)
        .await
        .unwrap()
        .into_inner()
        .result
    {
        Some(sid_proto::sid::v1::o_auth2_authorize_response::Result::AuthorizationCode(code)) => {
            code
        }
        other => panic!("expected a code, got {other:?}"),
    };

    let issuer: String =
        url::form_urlencoded::byte_serialize(deployment.svc.issuer.canonical_url.as_bytes())
            .collect();
    http()
        .get(format!(
            "{replica}/auth/callback?code={code}&state={}&iss={issuer}",
            asked["state"]
        ))
        .header("cookie", cookie)
        .send()
        .await
        .unwrap()
}

/// A browser's cookie jar, as RFC 6265bis §5.7 keeps it: one value per name,
/// a later `set-cookie` replacing an earlier one, `Max-Age=0` deleting it.
#[derive(Default)]
struct Jar(Vec<(String, String)>);

impl Jar {
    fn apply(&mut self, response: &reqwest::Response) {
        for set in response.headers().get_all("set-cookie") {
            let set = set.to_str().unwrap();
            let (name, value) = set.split(';').next().unwrap().split_once('=').unwrap();
            self.0.retain(|(held, _)| held != name);
            if !set.contains("Max-Age=0") {
                self.0.push((name.to_owned(), value.to_owned()));
            }
        }
    }

    fn holds(&self, prefix: &str) -> usize {
        self.0
            .iter()
            .filter(|(name, _)| name.starts_with(prefix))
            .count()
    }

    fn header(&self) -> String {
        self.0
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// `GetCurrentProfile` as the page's gRPC-Web transport sends it, with or
/// without the CSRF token: the profile id, and the gRPC status.
async fn current_profile(replica: &str, browser: &Browser, csrf: bool) -> (Option<String>, String) {
    let (message, status) = grpc_web(
        replica,
        &format!(
            "/{}/GetCurrentProfile",
            sid_proto::sid::v1::identity_service_server::SERVICE_NAME
        ),
        Vec::new(),
        Some(&browser.cookie),
        csrf.then_some(browser.csrf.as_str()),
    )
    .await;
    (
        message.map(|m| {
            let profile = GetProfileResponse::decode(&m[..]).unwrap().profile.unwrap();
            sid_ids_proto::required(profile.id.as_ref())
                .unwrap()
                .to_string()
        }),
        status,
    )
}

/// The issuer ends the session it issued to the application (a sign-out at
/// the issuer, an administrator's kill): the issuer's own delivery posts its
/// back-channel logout to the host over HTTP, the host answers 200 once the
/// end is recorded, and the browser's next read on any replica is
/// UNAUTHENTICATED, the page then sending the user to sign in.
#[tokio::test]
async fn the_issuers_back_channel_logout_signs_the_browser_out() {
    let deployment = deploy().await;
    let first = replica(&deployment).await;
    let second = replica(&deployment).await;
    let browser = sign_in(&deployment, &first).await;

    logouts_go_to(&deployment, &second).await;
    let owed = ended_at_the_issuer(&deployment, &browser).await;
    assert_delivered(&deliver(&deployment, &owed).await);

    // UNAUTHENTICATED on the replica the logout did not reach, too.
    let (session, status) = read_session(&first, &browser.cookie).await;
    assert_eq!(status, "16");
    assert!(session.is_none());
}

/// The account client receives its issuer's logouts at `replica`.
async fn logouts_go_to(deployment: &Deployment, replica: &str) {
    let storage = deployment.svc.storage.clone();
    let mut client = sid_authn::system_integration::account_integration(storage.as_ref())
        .await
        .unwrap()
        .unwrap()
        .client;
    client.backchannel_logout_uri = Some(format!("{replica}/auth/backchannel-logout"));
    client.backchannel_logout_session_required = true;
    assert!(
        storage
            .update_oauth2_client(
                &client,
                sid_core::models::AuditEntry::system("test", "logout uri").into()
            )
            .await
            .unwrap()
    );
}

/// The issuer ends the session it issued behind `browser`'s application
/// session (a sign-out at the issuer, an administrator's kill). Returns the
/// logout that end owes the client, as a worker claims it.
async fn ended_at_the_issuer(
    deployment: &Deployment,
    browser: &Browser,
) -> sid_core::models::ClaimedWork {
    use sid_core::models::{
        AuditEntry, ClaimedWork, LogoutDelivery, RevocationReason, SessionEnd, SessionId,
    };
    let storage = deployment.svc.storage.clone();
    let held = sessions(deployment)
        .get_session(browser.cookie.split_once('=').unwrap().1)
        .await
        .unwrap()
        .unwrap();
    let grant = SessionId::parse(&held.claims.sid).unwrap();
    let ended = storage.get_session(grant).await.unwrap().unwrap();
    storage
        .delete_session(
            grant,
            &SessionEnd::new(RevocationReason::UserRequested, "test"),
            AuditEntry::system("test", "sign out at the issuer").into(),
        )
        .await
        .unwrap();
    let work = LogoutDelivery::for_ended_session(&ended)
        .expect("a session issued to the client owes it a logout")
        .work(sid_core::models::LogoutRetries::DEFAULT);
    ClaimedWork {
        id: work.id,
        kind: work.kind,
        payload: work.payload,
        attempt: 1,
        max_attempts: work.max_attempts,
        generation: 1,
        expires_at: None,
        created_at: jiff::Timestamp::now(),
        due_at: jiff::Timestamp::now(),
    }
}

/// One attempt of the issuer's own delivery of `owed`: a freshly signed
/// logout token posted to the client's registered endpoint over HTTP.
async fn deliver(
    deployment: &Deployment,
    owed: &sid_core::models::ClaimedWork,
) -> sid_authn::work_runner::WorkOutcome {
    use sid_authn::work_runner::WorkHandler;
    common::crypto::with_tls(|| {
        sid_authn::backchannel_logout::BackChannelLogoutHandler::new(
            deployment.svc.issuers.clone(),
            deployment.svc.storage.clone(),
        )
    })
    .handle(owed)
    .await
}

/// The relying party confirmed the logout.
fn assert_delivered(outcome: &sid_authn::work_runner::WorkOutcome) {
    assert!(
        matches!(outcome, sid_authn::work_runner::WorkOutcome::Done(Some(r)) if r == "HTTP 200"),
        "{outcome:?}"
    );
}

/// A network path to `replica` that delivers each request and loses its
/// answer: the request reaches the replica whole, the replica answers, and
/// the caller's connection is closed without a byte. Its URL.
async fn losing_the_answer(replica: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let upstream = replica.trim_start_matches("http://").to_owned();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut caller, _)) = listener.accept().await {
            let upstream = upstream.clone();
            tokio::spawn(async move {
                // The whole request: its head and the body its length names.
                let mut request = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let n = caller.read(&mut chunk).await.unwrap();
                    assert!(n > 0, "the caller closed before its request ended");
                    request.extend_from_slice(&chunk[..n]);
                    let Some(head) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let length = String::from_utf8_lossy(&request[..head])
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    if request.len() >= head + 4 + length {
                        break;
                    }
                }
                let mut replica = tokio::net::TcpStream::connect(&upstream).await.unwrap();
                replica.write_all(&request).await.unwrap();
                // The replica answered: it has done what it does with the
                // request. The answer goes no further.
                let n = replica.read(&mut chunk).await.unwrap();
                assert!(
                    chunk[..n].starts_with(b"HTTP/1.1 200"),
                    "{}",
                    String::from_utf8_lossy(&chunk[..n])
                );
                drop(caller);
            });
        }
    });
    url
}

/// The relying party ends the session and its answer is lost on the way
/// back. The issuer cannot tell the logout was applied, so it stays owed:
/// the attempt is not recorded as delivered. The session is nevertheless
/// signed out already, a later session of the same user is not, and the next
/// attempt, a newly signed token for the same session, is confirmed without
/// changing either.
/// Bug prevented: a logout whose answer was lost recorded as delivered, or
/// its redelivery signing another session out.
#[tokio::test]
async fn a_logout_whose_answer_was_lost_is_delivered_again_and_changes_nothing() {
    use sid_authn::work_runner::WorkOutcome;

    let deployment = deploy().await;
    let first = replica(&deployment).await;
    let second = replica(&deployment).await;
    let earlier = sign_in(&deployment, &first).await;
    let later = sign_in(&deployment, &second).await;
    let lossy = losing_the_answer(&second).await;

    logouts_go_to(&deployment, &lossy).await;
    let owed = ended_at_the_issuer(&deployment, &earlier).await;
    let outcome = deliver(&deployment, &owed).await;
    // The request went out on an open connection and no answer came back:
    // what the relying party did is not known, which is neither a relying
    // party that was never reached nor a clean failure.
    let WorkOutcome::Ambiguous(recorded) = &outcome else {
        panic!("an attempt whose answer was lost is not an unknown outcome: {outcome:?}");
    };
    assert_eq!(
        sid_core::models::LogoutFailure::of(recorded),
        sid_core::models::LogoutFailure::AnswerLost,
        "{recorded}"
    );
    // The relying party applied it all the same.
    assert_eq!(read_session(&first, &earlier.cookie).await.1, "16");
    assert_eq!(read_session(&first, &later.cookie).await.1, "0");

    // The next attempt reaches the other replica and is confirmed.
    logouts_go_to(&deployment, &first).await;
    assert_delivered(&deliver(&deployment, &owed).await);
    for replica in [&first, &second] {
        assert_eq!(read_session(replica, &earlier.cookie).await.1, "16");
        assert_eq!(read_session(replica, &later.cookie).await.1, "0");
    }
}

/// One user signed in twice: the issuer ends the first session and the
/// second stays signed in on every replica. The logout names its own issuer
/// session, never the subject, so a later sign-in of the same user is not
/// touched: not by the first delivery, not by the same logout delivered
/// again with a newly signed token through the other replica (the answer to
/// the first was lost), and not on a replica started after all of it, which
/// knows the ended session from the application's store alone.
/// Bug prevented: a session-targeted logout, or its redelivery, signing out
/// a newer session of the same user; a replica without the logout in memory
/// serving the ended one.
#[tokio::test]
async fn an_earlier_sessions_logout_leaves_a_later_one_signed_in() {
    let deployment = deploy().await;
    let first = replica(&deployment).await;
    let second = replica(&deployment).await;
    let earlier = sign_in(&deployment, &first).await;
    let later = sign_in(&deployment, &second).await;

    let signed_in = |replica: String, browser: &Browser| {
        let cookie = browser.cookie.clone();
        async move { read_session(&replica, &cookie).await.1 }
    };

    logouts_go_to(&deployment, &second).await;
    let owed = ended_at_the_issuer(&deployment, &earlier).await;
    assert_delivered(&deliver(&deployment, &owed).await);
    for replica in [&first, &second] {
        assert_eq!(signed_in(replica.clone(), &earlier).await, "16");
        assert_eq!(signed_in(replica.clone(), &later).await, "0");
    }

    // The same logout again, signed anew, through the other replica.
    logouts_go_to(&deployment, &first).await;
    assert_delivered(&deliver(&deployment, &owed).await);
    for replica in [&first, &second] {
        assert_eq!(signed_in(replica.clone(), &earlier).await, "16");
        assert_eq!(signed_in(replica.clone(), &later).await, "0");
    }

    // A replica that starts afterwards holds nothing in memory.
    let started_later = replica(&deployment).await;
    assert_eq!(signed_in(started_later.clone(), &earlier).await, "16");
    assert_eq!(signed_in(started_later, &later).await, "0");

    // The later session's API calls still pass.
    let (profile, status) = current_profile(&first, &later, true).await;
    assert_eq!(status, "0");
    assert_eq!(profile, Some(deployment.profile.id.to_string()));
}

/// The session's access token, not yet expired by its claims, replaced by
/// one the account API refuses: the API's own UNAUTHENTICATED answer, which
/// the host cannot foresee. The session id.
async fn holding_a_token_the_api_refuses(deployment: &Deployment, browser: &Browser) -> String {
    let id = browser.cookie.split_once('=').unwrap().1.to_owned();
    let store = sessions(deployment);
    let before = store.get_session(&id).await.unwrap().unwrap();
    let held = before
        .refresh_token
        .clone()
        .expect("the sign-in granted a refresh token");
    assert!(before.claims.exp > jiff::Timestamp::now().as_second());
    assert!(matches!(
        store
            .replace_tokens(
                &id,
                &held,
                secrecy::SecretString::from("not-a-token-the-api-accepts"),
                before.refresh_token.clone(),
                before.claims.clone(),
            )
            .await
            .unwrap(),
        sid_authn::bff_session::TokenReplacement::Replaced
    ));
    id
}

/// The issuer ends the sign-in and its back-channel logout has not reached
/// the host: the account API refuses the page's call as unauthenticated, and
/// the page's next session read finds the session ended, because the
/// refresh the refusal forces is refused by the issuer (`invalid_grant`),
/// instead of answering it as still signed in.
#[tokio::test]
async fn a_session_the_api_refuses_before_its_logout_arrives_ends() {
    use sid_core::models::{AuditEntry, RevocationReason, SessionEnd, SessionId};

    let deployment = deploy().await;
    let replica = replica(&deployment).await;
    let browser = sign_in(&deployment, &replica).await;
    let id = holding_a_token_the_api_refuses(&deployment, &browser).await;
    let held = sessions(&deployment)
        .get_session(&id)
        .await
        .unwrap()
        .unwrap();
    deployment
        .svc
        .storage
        .delete_session(
            SessionId::parse(&held.claims.sid).unwrap(),
            &SessionEnd::new(RevocationReason::UserRequested, "test"),
            AuditEntry::system("test", "sign out at the issuer").into(),
        )
        .await
        .unwrap();

    let (_, refused) = current_profile(&replica, &browser, true).await;
    assert_eq!(refused, "16");
    let (session, status) = read_session(&replica, &browser.cookie).await;
    assert_eq!(status, "16");
    assert!(session.is_none());
    assert!(
        sessions(&deployment)
            .get_session(&id)
            .await
            .unwrap()
            .is_none()
    );
}

/// A token the API refused while the issuer still honours the grant: the
/// refused call is answered as refused, not retried; the next use refreshes,
/// goes through with the new token, and the one after it is not refreshed
/// again.
#[tokio::test]
async fn a_refused_token_is_refreshed_once_and_the_session_goes_on() {
    let deployment = deploy().await;
    let replica = replica(&deployment).await;
    let browser = sign_in(&deployment, &replica).await;
    let id = holding_a_token_the_api_refuses(&deployment, &browser).await;
    let store = sessions(&deployment);
    let before = store.get_session(&id).await.unwrap().unwrap();

    let (_, refused) = current_profile(&replica, &browser, true).await;
    assert_eq!(refused, "16");
    assert!(store.get_session(&id).await.unwrap().unwrap().token_refused);

    let (profile, status) = current_profile(&replica, &browser, true).await;
    assert_eq!(status, "0");
    assert_eq!(profile.unwrap(), deployment.profile.id.to_string());
    let refreshed = store.get_session(&id).await.unwrap().unwrap();
    assert_ne!(refreshed.bearer(), before.bearer());
    assert!(!refreshed.token_refused);

    let (_, again) = current_profile(&replica, &browser, true).await;
    assert_eq!(again, "0");
    let after = store.get_session(&id).await.unwrap().unwrap();
    assert_eq!(after.bearer(), refreshed.bearer(), "refreshed only once");
}

/// Sign-in through one replica, the account API through another: the user
/// sees their own profile, the page's request without the CSRF token is
/// refused, and the bundle is served on the same listener.
#[tokio::test]
async fn a_user_signs_in_and_reads_their_account() {
    let deployment = deploy().await;
    let first = replica(&deployment).await;
    let second = replica(&deployment).await;
    let browser = sign_in(&deployment, &first).await;

    let (session, status) = read_session(&second, &browser.cookie).await;
    assert_eq!(status, "0");
    assert_eq!(session.unwrap().sub, deployment.profile.id.to_string());

    let (id, status) = current_profile(&second, &browser, true).await;
    assert_eq!(status, "0");
    assert_eq!(id.unwrap(), deployment.profile.id.to_string());

    // PERMISSION_DENIED: the CSRF token is missing.
    let (_, refused) = current_profile(&second, &browser, false).await;
    assert_eq!(refused, "7");

    let page = http()
        .get(format!("{second}/security"))
        .send()
        .await
        .unwrap();
    assert_eq!(page.status(), reqwest::StatusCode::OK);
    // The host names its mount, here the root, as the shell's base.
    assert_eq!(
        page.text().await.unwrap(),
        "<!doctype html><base href=\"/\">"
    );
}

/// A host in the issuer's own process, with no port of the issuer's to
/// connect to, carries a whole session: the user signs in (the code redeemed
/// with the client's key assertion), reads their account, an expired token
/// is refreshed and rotated, and sign-out revokes the grant, which the
/// issuer then refuses over its port too.
/// Bug prevented: an adapter that works only through a TCP connection to
/// its own issuer, so a host with one listener cannot serve the account
/// pages at all.
#[tokio::test]
async fn a_host_in_the_issuers_process_carries_a_session_without_its_port() {
    let deployment = deploy().await;
    let host = in_process_host(&deployment).await;
    let browser = sign_in(&deployment, &host).await;

    let (id, status) = current_profile(&host, &browser, true).await;
    assert_eq!(status, "0");
    assert_eq!(id.unwrap(), deployment.profile.id.to_string());

    // Expired by its claims: the next call refreshes first.
    let session = browser.cookie.split_once('=').unwrap().1.to_owned();
    let store = sessions(&deployment);
    let before = store.get_session(&session).await.unwrap().unwrap();
    let mut expired = before.claims.clone();
    expired.exp = 0;
    let held = before.refresh_token.clone().expect("a refresh token");
    assert!(matches!(
        store
            .replace_tokens(
                &session,
                &held,
                before.access_token.clone(),
                before.refresh_token.clone(),
                expired,
            )
            .await
            .unwrap(),
        sid_authn::bff_session::TokenReplacement::Replaced
    ));
    let (id, status) = current_profile(&host, &browser, true).await;
    assert_eq!(status, "0");
    assert_eq!(id.unwrap(), deployment.profile.id.to_string());
    let after = store.get_session(&session).await.unwrap().unwrap();
    assert!(!after.holds_refresh_token(&held));
    let rotated = after
        .refresh_token
        .clone()
        .expect("a rotated refresh token");

    let (answer, status) = grpc_web(
        &host,
        &format!("/{ADAPTER}/EndApplicationSession"),
        Vec::new(),
        Some(&browser.cookie),
        Some(&browser.csrf),
    )
    .await;
    assert_eq!(status, "0");
    let ended = EndApplicationSessionResponse::decode(&answer.unwrap()[..]).unwrap();
    assert_eq!(ended.grant, GrantOutcome::Revoked as i32);
    let (_, signed_out) = current_profile(&host, &browser, true).await;
    assert_eq!(signed_out, "16");

    // The same issuer over its port: the grant is revoked there too.
    let link = RpClient::new(
        ClientKey::ed25519_from_pem(&secrecy::SecretString::from(deployment.key_pem.as_str()))
            .unwrap(),
        deployment.installation.clone(),
        sid_infra::deadline::issuer(
            tonic::transport::Channel::from_shared(format!("http://{}", deployment.addr))
                .unwrap()
                .connect_lazy(),
        ),
    )
    .unwrap();
    let connection = link.connection().await.unwrap();
    assert!(
        link.refresh(connection, rotated.expose_secret().to_owned())
            .await
            .is_err()
    );
}

/// Two first sign-ins of one browser, both started before either answer
/// arrived: the browser's one jar takes both answers' cookies, in either
/// order, and sends the whole jar with each callback. Both callbacks open a
/// session; completing the first clears only its own correlation cookie, so
/// the second still completes.
#[tokio::test]
async fn two_concurrent_sign_ins_of_one_browser_both_complete() {
    for a_first in [true, false] {
        let deployment = deploy().await;
        let replica = replica(&deployment).await;
        let (login_a, login_b) = tokio::join!(start(&replica, None), start(&replica, None));
        let mut jar = Jar::default();
        if a_first {
            jar.apply(&login_a);
            jar.apply(&login_b);
        } else {
            jar.apply(&login_b);
            jar.apply(&login_a);
        }
        let correlation = format!("{COOKIE}-signin-");
        assert_eq!(
            jar.holds(&correlation),
            2,
            "neither answer replaced the other"
        );
        let asked_a = query(login_a.headers()["location"].to_str().unwrap());
        let asked_b = query(login_b.headers()["location"].to_str().unwrap());

        let callback_a = complete(&deployment, &replica, &asked_a, &jar.header()).await;
        let session_a = signed_in(&replica, &callback_a).await;
        jar.apply(&callback_a);
        assert_eq!(
            jar.holds(&correlation),
            1,
            "only A's correlation is cleared"
        );

        let callback_b = complete(&deployment, &replica, &asked_b, &jar.header()).await;
        let session_b = signed_in(&replica, &callback_b).await;
        jar.apply(&callback_b);
        assert_eq!(jar.holds(&correlation), 0);
        assert_ne!(session_a.cookie, session_b.cookie);
        // The browser keeps the later session; it reads the account.
        let (id, status) = current_profile(&replica, &session_b, true).await;
        assert_eq!(status, "0");
        assert_eq!(id.unwrap(), deployment.profile.id.to_string());
    }
}

/// Every call that uses the session cookie answers only the application's
/// own page, by its exact `Origin`: reading the session (which hands out
/// the CSRF token), the account API and sign-out refuse a foreign, opaque,
/// missing or doubled origin with PERMISSION_DENIED, and the session stays.
#[tokio::test]
async fn cookie_calls_refuse_another_origin() {
    let deployment = deploy().await;
    let replica = replica(&deployment).await;
    let browser = sign_in(&deployment, &replica).await;
    let profile = format!(
        "/{}/GetCurrentProfile",
        sid_proto::sid::v1::identity_service_server::SERVICE_NAME
    );
    let calls = [
        (format!("/{ADAPTER}/GetApplicationSession"), None),
        (profile, Some(browser.csrf.as_str())),
        (
            format!("/{ADAPTER}/EndApplicationSession"),
            Some(browser.csrf.as_str()),
        ),
    ];
    for (path, csrf) in &calls {
        for origin in [Some("https://untrusted.example"), Some("null"), None] {
            let (_, status) = grpc_web_from(
                &replica,
                path,
                Vec::new(),
                Some(&browser.cookie),
                *csrf,
                origin,
            )
            .await;
            assert_eq!(status, "7", "{path} from {origin:?}");
        }
    }
    let (_, own) = read_session(&replica, &browser.cookie).await;
    assert_eq!(own, "0", "the session is still there");
}

/// An expired access token is refreshed with the key's assertion before the
/// call, the rotated refresh token replaces the old one, and the call goes
/// through as the same user.
#[tokio::test]
async fn an_expired_token_is_refreshed_before_the_call() {
    let deployment = deploy().await;
    let replica = replica(&deployment).await;
    let browser = sign_in(&deployment, &replica).await;
    let id = browser.cookie.split_once('=').unwrap().1.to_owned();
    let store = sessions(&deployment);
    let before = store.get_session(&id).await.unwrap().unwrap();
    let mut expired = before.claims.clone();
    expired.exp = 0;
    let held = before
        .refresh_token
        .clone()
        .expect("the sign-in granted a refresh token");
    assert!(matches!(
        store
            .replace_tokens(
                &id,
                &held,
                before.access_token.clone(),
                before.refresh_token.clone(),
                expired,
            )
            .await
            .unwrap(),
        sid_authn::bff_session::TokenReplacement::Replaced
    ));

    let (profile, status) = current_profile(&replica, &browser, true).await;
    assert_eq!(status, "0");
    assert_eq!(profile.unwrap(), deployment.profile.id.to_string());
    let after = store.get_session(&id).await.unwrap().unwrap();
    assert_ne!(after.bearer(), before.bearer());
    assert!(!after.holds_refresh_token(&held));
    assert!(after.claims.exp > jiff::Timestamp::now().as_second());
}

/// A refresh the issuer committed but whose answer never came back: the
/// session still holds the replaced refresh token, its access token expired.
/// `within_grace` says whether the next call comes inside the issuer's grace
/// window for a replaced token. The session id and the replaced token.
async fn after_a_lost_refresh(
    deployment: &Deployment,
    browser: &Browser,
    within_grace: bool,
) -> (String, secrecy::SecretString) {
    let id = browser.cookie.split_once('=').unwrap().1.to_owned();
    let store = sessions(deployment);
    let before = store.get_session(&id).await.unwrap().unwrap();
    let held = before
        .refresh_token
        .clone()
        .expect("the sign-in granted a refresh token");
    let mut expired = before.claims.clone();
    expired.exp = 0;
    assert!(matches!(
        store
            .replace_tokens(
                &id,
                &held,
                before.access_token.clone(),
                before.refresh_token.clone(),
                expired,
            )
            .await
            .unwrap(),
        sid_authn::bff_session::TokenReplacement::Replaced
    ));
    // The refresh the issuer commits; its answer is dropped, as one lost on
    // the way back would be.
    let link = RpClient::new(
        ClientKey::ed25519_from_pem(&secrecy::SecretString::from(deployment.key_pem.as_str()))
            .unwrap(),
        deployment.installation.clone(),
        sid_infra::deadline::issuer(
            tonic::transport::Channel::from_shared(format!("http://{}", deployment.addr))
                .unwrap()
                .connect_lazy(),
        ),
    )
    .unwrap();
    let connection = link.connection().await.unwrap();
    let _lost = link
        .refresh(connection, held.expose_secret().to_owned())
        .await
        .expect("the issuer commits the refresh");
    if !within_grace {
        deployment.svc.mock_storage.end_refresh_grace();
    }
    (id, held)
}

/// Inside the issuer's grace window the replaced token is accepted once
/// more: the next call refreshes with it and goes through as the same user,
/// and the session holds the newly rotated token.
#[tokio::test]
async fn a_lost_refresh_answer_is_recovered_within_the_grace_window() {
    let deployment = deploy().await;
    let replica = replica(&deployment).await;
    let browser = sign_in(&deployment, &replica).await;
    let (id, held) = after_a_lost_refresh(&deployment, &browser, true).await;

    let (profile, status) = current_profile(&replica, &browser, true).await;
    assert_eq!(status, "0");
    assert_eq!(profile.unwrap(), deployment.profile.id.to_string());
    let after = sessions(&deployment)
        .get_session(&id)
        .await
        .unwrap()
        .unwrap();
    assert!(!after.holds_refresh_token(&held));
    assert!(after.claims.exp > jiff::Timestamp::now().as_second());
}

/// After the grace window the replaced token reads as theft: the issuer ends
/// the grant, and the session ends with it (UNAUTHENTICATED) instead of
/// holding a token the issuer no longer honours.
#[tokio::test]
async fn a_lost_refresh_answer_after_the_grace_window_ends_the_session() {
    let deployment = deploy().await;
    let replica = replica(&deployment).await;
    let browser = sign_in(&deployment, &replica).await;
    let (id, _) = after_a_lost_refresh(&deployment, &browser, false).await;

    let (_, status) = current_profile(&replica, &browser, true).await;
    assert_eq!(status, "16");
    assert!(
        sessions(&deployment)
            .get_session(&id)
            .await
            .unwrap()
            .is_none()
    );
}

/// Sign-out ends the application session and revokes its grant at SID: the
/// cookie no longer opens anything, and the refresh token the session held
/// is dead.
#[tokio::test]
async fn sign_out_revokes_the_grant() {
    let deployment = deploy().await;
    let replica = replica(&deployment).await;
    let browser = sign_in(&deployment, &replica).await;
    let id = browser.cookie.split_once('=').unwrap().1.to_owned();
    let held = sessions(&deployment)
        .get_session(&id)
        .await
        .unwrap()
        .unwrap()
        .refresh_token
        .expect("the code flow grants a refresh token");

    let (answer, status) = grpc_web(
        &replica,
        &format!("/{ADAPTER}/EndApplicationSession"),
        Vec::new(),
        Some(&browser.cookie),
        Some(&browser.csrf),
    )
    .await;
    assert_eq!(status, "0");
    let ended = EndApplicationSessionResponse::decode(&answer.unwrap()[..]).unwrap();
    assert_eq!(ended.grant, GrantOutcome::Revoked as i32);
    // UNAUTHENTICATED: the session is gone.
    let (_, after) = current_profile(&replica, &browser, true).await;
    assert_eq!(after, "16");

    let link = RpClient::new(
        ClientKey::ed25519_from_pem(&secrecy::SecretString::from(deployment.key_pem.as_str()))
            .unwrap(),
        deployment.installation.clone(),
        sid_infra::deadline::issuer(
            tonic::transport::Channel::from_shared(format!("http://{}", deployment.addr))
                .unwrap()
                .connect_lazy(),
        ),
    )
    .unwrap();
    let connection = link.connection().await.unwrap();
    assert!(
        link.refresh(connection, held.expose_secret().to_owned())
            .await
            .is_err()
    );
}

/// Two replicas asked at once for the account with one expired session both
/// answer it: one refreshes, the other waits for that refresh; neither
/// replays the rotated token, so the grant lives on.
#[tokio::test]
async fn two_replicas_refresh_one_session_at_once() {
    let deployment = deploy().await;
    let first = replica(&deployment).await;
    let second = replica(&deployment).await;
    let browser = sign_in(&deployment, &first).await;
    let id = browser.cookie.split_once('=').unwrap().1;
    let store = sessions(&deployment);
    let before = store.get_session(id).await.unwrap().unwrap();
    let held = before.refresh_token.clone().unwrap();
    let mut expired = before.claims.clone();
    expired.exp = 0;
    assert!(matches!(
        store
            .replace_tokens(
                id,
                &held,
                before.access_token.clone(),
                before.refresh_token.clone(),
                expired
            )
            .await
            .unwrap(),
        sid_authn::bff_session::TokenReplacement::Replaced
    ));
    let (a, b) = tokio::join!(
        current_profile(&first, &browser, true),
        current_profile(&second, &browser, true),
    );
    for (profile, status) in [a, b] {
        assert_eq!(status, "0");
        assert_eq!(profile.unwrap(), deployment.profile.id.to_string());
    }
    let after = store.get_session(id).await.unwrap().unwrap();
    assert!(!after.holds_refresh_token(&held));
    assert!(after.claims.exp > jiff::Timestamp::now().as_second());
    assert_eq!(current_profile(&second, &browser, true).await.1, "0");
}

/// A used callback stays used on every replica: replayed through the first
/// and another replica at once, it is refused with no new cookie, and the
/// browser's session keeps working.
#[tokio::test]
async fn a_replayed_callback_is_refused_on_every_replica() {
    let deployment = deploy().await;
    let first = replica(&deployment).await;
    let second = replica(&deployment).await;
    let login = start(&first, None).await;
    let correlation = set_cookie(&login, &format!("{COOKIE}-signin-"));
    let asked = query(login.headers()["location"].to_str().unwrap());
    let callback = complete(&deployment, &first, &asked, &correlation).await;
    let browser = signed_in(&first, &callback).await;
    let path = format!(
        "{}?{}",
        callback.url().path(),
        callback.url().query().unwrap()
    );
    let a = http()
        .get(format!("{first}{path}"))
        .header("cookie", &correlation);
    let b = http()
        .get(format!("{second}{path}"))
        .header("cookie", &correlation);
    let (a, b) = tokio::join!(a.send(), b.send());
    for answer in [a.unwrap(), b.unwrap()] {
        assert_eq!(answer.status(), reqwest::StatusCode::BAD_REQUEST);
        assert!(!answer.headers().contains_key("set-cookie"));
    }
    let (profile, status) = current_profile(&second, &browser, true).await;
    assert_eq!(status, "0");
    assert_eq!(profile.unwrap(), deployment.profile.id.to_string());
}
