// SPDX-License-Identifier: AGPL-3.0-only
//! Integration tests for OIDC Back-Channel Logout.
//!
//! An ended session owes its client a logout; the storage commits that work
//! with the deletion and the durable work runner delivers it over real HTTP to
//! a mock RP.

mod common;

use common::mock_storage::MockStorage;
use sid_authn::backchannel_logout::BackChannelLogoutHandler;
use sid_authn::issuer::{IssuerRegistry, IssuerVerifier};
use sid_authn::revocation_cache::RevocationCache;
use sid_authn::revocation_cascade::RevocationCascadeService;
use sid_authn::work_runner::{RunnerConfig, WorkHandler, WorkOutcome, WorkRunner};
use sid_core::models::{
    AuditEntry, ClaimedWork, IssuedSubject, LogoutDelivery, LogoutRetries, OAuth2Client,
    OidcIssuer, ProfileId, RevocationReason, Session, SigningAlgorithm, SubjectType, WorkState,
};
use sid_plugin::{StorageBackend, WorkStore};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

// ── Mock RP HTTP Server ──

/// A mock Relying Party HTTP server that receives back-channel logout POSTs.
struct MockRp {
    listener: TcpListener,
}

impl MockRp {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        Self { listener }
    }

    fn url(&self) -> String {
        let port = self.listener.local_addr().unwrap().port();
        format!("http://127.0.0.1:{}/backchannel-logout", port)
    }

    /// Accept one HTTP connection and respond with the given status code.
    /// Returns the raw HTTP request (including body with logout_token).
    async fn accept_and_respond(&self, status: u16) -> String {
        let (mut stream, _) = self.listener.accept().await.unwrap();
        let mut buf = vec![0u8; 16384];
        let n = stream.read(&mut buf).await.unwrap();
        let request = String::from_utf8_lossy(&buf[..n]).to_string();

        let status_text = match status {
            200 => "OK",
            202 => "Accepted",
            204 => "No Content",
            400 => "Bad Request",
            500 => "Internal Server Error",
            503 => "Service Unavailable",
            _ => "Error",
        };
        let response = format!(
            "HTTP/1.1 {status} {status_text}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(response.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();

        request
    }
}

// ── Helpers ──

fn profile_id() -> ProfileId {
    ProfileId::parse("0192b1e0-7c3a-7f4e-8a5d-3c2b1a0f9e8d").unwrap()
}

/// A relying party with a back-channel logout endpoint at `url`.
fn rp(url: Option<&str>, subject_type: SubjectType) -> OAuth2Client {
    let mut client = common::test_client();
    client.client_id = "client-456".to_string();
    client.backchannel_logout_uri = url.map(str::to_string);
    client.subject_type = subject_type;
    client
}

async fn storage_with(client: &OAuth2Client) -> Arc<MockStorage> {
    let mut profile = sid_core::models::Profile::new(Some("logout-holder"));
    profile.id = profile_id();
    let storage = Arc::new(MockStorage::new().with_profile(profile));
    common::store_client(&*storage, client).await.unwrap();
    storage
}

/// The logout sender of an installation: its handler, the issuer its
/// sessions' tokens came from and the verifier that issuer's relying parties
/// use.
struct Sender {
    handler: BackChannelLogoutHandler,
    verifier: IssuerVerifier,
    issuer: OidcIssuer,
}

impl Sender {
    /// The logout owed for a session whose tokens this issuer signed for
    /// client-456, naming the user `subject()`.
    fn delivery(&self) -> LogoutDelivery {
        LogoutDelivery {
            client_id: "client-456".into(),
            issuer_id: self.issuer.id,
            sub: subject(),
            session_id: "0192b1e0-7c3a-7f4e-8a5d-3c2b1a0f9e8e".into(),
        }
    }

    /// One attempt at that logout.
    async fn attempt(&self) -> WorkOutcome {
        self.handler.handle(&claimed(&self.delivery())).await
    }
}

/// The sender over `storage`, whose installation issuer is provisioned as a
/// server start provisions it.
async fn sender(storage: Arc<MockStorage>) -> Sender {
    let keys = common::test_key_manager();
    let issuer = sid_authn::issuer::ensure_local_issuer(
        storage.as_ref(),
        keys.as_ref(),
        &url::Url::parse("https://sid.example.com").unwrap(),
        common::test_org(),
    )
    .await
    .unwrap();
    let issuers = Arc::new(IssuerRegistry::new(storage.clone(), keys));
    let verifier = issuers.verifier(&issuer).await.unwrap();
    Sender {
        handler: common::crypto::with_tls(|| BackChannelLogoutHandler::new(issuers, storage)),
        verifier,
        issuer,
    }
}

/// The subject the ended session's tokens carried: recorded at issuance, and
/// not the Profile's id, so a logout naming it took it from the record.
fn subject() -> uuid::Uuid {
    uuid::Uuid::parse_str("0192b1e0-7c3a-7f4e-8a5d-3c2b1a0f9e8f").unwrap()
}

/// The logout owed for a session of `profile_id()` at client-456, as claimed.
fn claimed(delivery: &LogoutDelivery) -> ClaimedWork {
    let work = delivery.work(LogoutRetries::DEFAULT);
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

/// The logout token the mock RP received, from its raw HTTP request.
fn logout_token(request: &str) -> String {
    let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
    let encoded = body
        .split('&')
        .find_map(|p| p.strip_prefix("logout_token="))
        .expect("logout_token not found in body");
    percent_decode(encoded)
}

// ── One delivery attempt ──

/// A logout token is signed in the algorithm its client agreed for ID tokens
/// (Back-Channel Logout 1.0 §2.6: validated as an ID token is), RS256 for
/// client-456, and validates only in that algorithm. Bug prevented: an RP
/// enforcing its registered RS256 refusing an EdDSA logout token, which the
/// delivery records as a permanent failure, leaving its session alive.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_logout_token_is_signed_in_the_clients_agreed_algorithm() {
    let mock = MockRp::start().await;
    let storage = storage_with(&rp(Some(&mock.url()), SubjectType::Public)).await;
    let server = tokio::spawn(async move { mock.accept_and_respond(200).await });

    let sender = sender(storage).await;
    let outcome = sender.attempt().await;
    assert!(matches!(&outcome, WorkOutcome::Done(_)), "{outcome:?}");

    let token = logout_token(&server.await.unwrap());
    assert_eq!(
        jsonwebtoken::decode_header(&token).unwrap().alg,
        jsonwebtoken::Algorithm::RS256
    );
    sender
        .verifier
        .validate_logout_token(&token, "client-456", SigningAlgorithm::Rs256)
        .expect("valid in the agreed algorithm");
    assert!(
        sender
            .verifier
            .validate_logout_token(&token, "client-456", SigningAlgorithm::EdDSA)
            .is_err(),
        "never in another algorithm"
    );
}

/// A delivered logout POSTs a logout token naming the ended session, signed
/// by the client's issuer, and the attempt is done.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_delivery_posts_logout_token_for_the_session() {
    let mock = MockRp::start().await;
    let storage = storage_with(&rp(Some(&mock.url()), SubjectType::Public)).await;
    let server = tokio::spawn(async move { mock.accept_and_respond(200).await });

    let sender = sender(storage).await;
    let outcome = sender.attempt().await;
    assert!(
        matches!(&outcome, WorkOutcome::Done(Some(r)) if r == "HTTP 200"),
        "{outcome:?}"
    );

    let request = server.await.unwrap();
    assert!(request.starts_with("POST"), "should be POST");
    let claims = sender
        .verifier
        .validate_logout_token(
            &logout_token(&request),
            "client-456",
            SigningAlgorithm::Rs256,
        )
        .unwrap();
    assert_eq!(claims.iss, sender.verifier.issuer());
    assert_eq!(claims.sub, subject().to_string());
    assert_eq!(claims.aud, "client-456");
    assert_eq!(
        claims.sid.as_deref(),
        Some(sender.delivery().session_id.as_str())
    );
    assert!(
        claims
            .events
            .get("http://schemas.openid.net/event/backchannel-logout")
            .is_some(),
        "must contain backchannel-logout event claim"
    );
}

/// A handler for endpoints registered by parties outside the service never
/// posts to a non-public address: a loopback endpoint receives nothing and
/// the logout ends cancelled, not done. (The installation handler delivers
/// to such an endpoint: the other tests here use one.)
/// Bug prevented: a hosted tenant registering an internal address made the
/// service post logout tokens into its own network.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_a_registered_endpoint_on_a_private_address_is_not_posted_to() {
    let mock = MockRp::start().await;
    let storage = storage_with(&rp(Some(&mock.url()), SubjectType::Public)).await;
    let keys = common::test_key_manager();
    let issuer = sid_authn::issuer::ensure_local_issuer(
        storage.as_ref(),
        keys.as_ref(),
        &url::Url::parse("https://sid.example.com").unwrap(),
        common::test_org(),
    )
    .await
    .unwrap();
    let issuers = Arc::new(IssuerRegistry::new(storage.clone(), keys));
    let registered = common::crypto::with_tls(|| {
        BackChannelLogoutHandler::for_registered_endpoints(issuers, storage.clone())
    });
    let delivery = LogoutDelivery {
        client_id: "client-456".into(),
        issuer_id: issuer.id,
        sub: subject(),
        session_id: "0192b1e0-7c3a-7f4e-8a5d-3c2b1a0f9e8e".into(),
    };

    let outcome = registered.handle(&claimed(&delivery)).await;

    assert!(
        matches!(&outcome, WorkOutcome::Cancelled(r) if r == "the endpoint is not a public address"),
        "{outcome:?}"
    );
    let posted = tokio::time::timeout(Duration::from_millis(300), mock.listener.accept()).await;
    assert!(posted.is_err(), "the private endpoint was posted to");
}

/// The logout names the subject the session's tokens carried, as recorded
/// when they were issued, in an explicitly typed, expiring logout token
/// (Back-Channel Logout 1.0 §2.4). Nothing is recomputed from today's
/// registration: the Profile has no binding to look up and the client's
/// metadata says pairwise, yet the recorded subject is sent and no binding is
/// allocated.
/// Bug prevented: the subject was resolved again at delivery, so a binding
/// removed since ended the logout as "client never saw this profile" and a
/// changed registration named another subject.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_logout_names_the_subject_the_session_was_issued() {
    let mock = MockRp::start().await;
    let client = rp(Some(&mock.url()), SubjectType::Pairwise);
    let storage = storage_with(&client).await;
    let server = tokio::spawn(async move { mock.accept_and_respond(200).await });

    let sender = sender(storage.clone()).await;
    sender.attempt().await;
    let token = logout_token(&server.await.unwrap());

    let claims = sender
        .verifier
        .validate_logout_token(&token, "client-456", SigningAlgorithm::Rs256)
        .unwrap();
    assert_eq!(claims.sub, subject().to_string());
    assert_ne!(claims.sub, profile_id().to_string());
    assert!(claims.exp > claims.iat, "logout token must expire");
    use base64::Engine;
    let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token.split('.').next().unwrap())
        .unwrap();
    let header: serde_json::Value = serde_json::from_slice(&header).unwrap();
    assert_eq!(header["typ"], "logout+jwt");
    assert!(
        storage
            .find_service_binding(
                profile_id(),
                &sid_authn::subject::binding_scope(&client).unwrap()
            )
            .await
            .unwrap()
            .is_none(),
        "the logout allocated a binding"
    );
}

/// Each attempt of one logout signs a token of its own: a later attempt is
/// never an earlier token sent again, so it is valid however long after the
/// first one it is made, and it names the same client, session and subject.
/// Bug prevented: a retry made past the first token's two minutes carrying
/// that expired token, which the relying party must refuse.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_every_attempt_signs_its_own_token_for_the_same_session() {
    let mock = MockRp::start().await;
    let storage = storage_with(&rp(Some(&mock.url()), SubjectType::Public)).await;
    let sender = sender(storage).await;

    let mut tokens = Vec::new();
    for _ in 0..2 {
        let (request, outcome) = tokio::join!(mock.accept_and_respond(200), sender.attempt());
        assert!(matches!(outcome, WorkOutcome::Done(_)), "{outcome:?}");
        tokens.push(logout_token(&request));
    }

    let claims: Vec<_> = tokens
        .iter()
        .map(|token| {
            sender
                .verifier
                .validate_logout_token(token, "client-456", SigningAlgorithm::Rs256)
                .unwrap()
        })
        .collect();
    assert_ne!(tokens[0], tokens[1]);
    assert_ne!(claims[0].jti, claims[1].jti);
    for claims in &claims {
        assert_eq!(claims.sub, subject().to_string());
        assert_eq!(
            claims.sid.as_deref(),
            Some(sender.delivery().session_id.as_str())
        );
        assert_eq!(claims.aud, "client-456");
    }
}

/// An RP answering with an error is retried: the logout is still owed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_rp_error_is_retried() {
    let mock = MockRp::start().await;
    let storage = storage_with(&rp(Some(&mock.url()), SubjectType::Public)).await;
    let server = tokio::spawn(async move { mock.accept_and_respond(503).await });

    let outcome = sender(storage).await.attempt().await;
    server.await.unwrap();
    assert!(
        matches!(&outcome, WorkOutcome::Retry(e) if e.contains("503")),
        "{outcome:?}"
    );
}

/// The attempt's outcome when the RP answers the logout with `status`.
async fn outcome_for(status: u16) -> WorkOutcome {
    let mock = MockRp::start().await;
    let storage = storage_with(&rp(Some(&mock.url()), SubjectType::Public)).await;
    let server = tokio::spawn(async move { mock.accept_and_respond(status).await });
    let outcome = sender(storage).await.attempt().await;
    server.await.unwrap();
    outcome
}

/// 204 confirms the logout like 200 (Back-Channel Logout 1.0 §2.8).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_no_content_confirms_the_logout() {
    let outcome = outcome_for(204).await;
    assert!(
        matches!(&outcome, WorkOutcome::Done(Some(r)) if r == "HTTP 204"),
        "{outcome:?}"
    );
}

/// 202 says the RP queued the request, not that the session ended: the
/// logout stays owed and is tried again.
/// Bug prevented: every 2xx was recorded as a delivered logout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_an_accepted_request_is_not_a_delivered_logout() {
    let outcome = outcome_for(202).await;
    assert!(
        matches!(&outcome, WorkOutcome::Retry(e) if e.contains("202")),
        "{outcome:?}"
    );
}

/// 400 is the RP refusing the request (Back-Channel Logout 1.0 §2.8): it is
/// recorded failed at once, with the refusal, and not tried again.
/// Bug prevented: a refusal was retried like an outage until attempts ran out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_a_refused_request_is_not_retried() {
    let outcome = outcome_for(400).await;
    assert!(
        matches!(&outcome, WorkOutcome::Permanent(e) if e.contains("400")),
        "{outcome:?}"
    );
}

/// An RP no connection reaches is retried as a clean failure: nothing was
/// sent, so its outcome is known. (An answer lost after the request went out
/// is the unknown outcome, in `account_bff_e2e`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_unreachable_rp_is_retried() {
    // Bound, then dropped: nothing listens on the port.
    let url = MockRp::start().await.url();
    let storage = storage_with(&rp(Some(&url), SubjectType::Public)).await;

    let outcome = sender(storage).await.attempt().await;
    let WorkOutcome::Retry(recorded) = &outcome else {
        panic!("a refused connection is not a clean failure: {outcome:?}");
    };
    assert_eq!(
        sid_core::models::LogoutFailure::of(recorded),
        sid_core::models::LogoutFailure::Unreachable,
        "{recorded}"
    );
}

/// A client whose back-channel endpoint was removed, or that was removed
/// itself, can no longer be sent the logout: the delivery is cancelled with
/// that reason. It is not recorded as done, since nothing tells that the
/// relying party's session ended.
/// Bug prevented: both cases were recorded as a completed delivery.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_a_removed_endpoint_or_client_cancels_the_logout() {
    let storage = storage_with(&rp(None, SubjectType::Public)).await;
    let outcome = sender(storage).await.attempt().await;
    assert!(
        matches!(&outcome, WorkOutcome::Cancelled(r) if r == "no back-channel logout endpoint"),
        "{outcome:?}"
    );

    let outcome = sender(Arc::new(MockStorage::new())).await.attempt().await;
    assert!(
        matches!(&outcome, WorkOutcome::Cancelled(r) if r == "client removed"),
        "{outcome:?}"
    );
}

/// The logout is signed by the issuer the session's tokens came from or not
/// at all. A client that moved to an organization without an issuer, and a
/// session whose issuer is not the one serving the client today, cancel the
/// logout: no request reaches the relying party, and nothing is signed with
/// another issuer's key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_a_client_no_longer_at_the_sessions_issuer_cancels_the_logout() {
    let cancelled = |outcome: &WorkOutcome| {
        matches!(outcome, WorkOutcome::Cancelled(r)
            if r == "the client is no longer registered at the session's issuer")
    };

    // The client's organization has no issuer.
    let mut moved = rp(
        Some("http://127.0.0.1:9/backchannel-logout"),
        SubjectType::Public,
    );
    moved.org_id = Some(sid_core::models::OrgId::generate());
    let outcome = sender(storage_with(&moved).await).await.attempt().await;
    assert!(cancelled(&outcome), "{outcome:?}");

    // The client's issuer today is not the one that issued the session.
    let mock = MockRp::start().await;
    let storage = storage_with(&rp(Some(&mock.url()), SubjectType::Public)).await;
    let sender = sender(storage).await;
    let mut delivery = sender.delivery();
    delivery.issuer_id = sid_core::models::IssuerId::generate();
    let outcome = sender.handler.handle(&claimed(&delivery)).await;
    assert!(cancelled(&outcome), "{outcome:?}");
    assert!(
        tokio::time::timeout(Duration::from_millis(200), mock.listener.accept())
            .await
            .is_err(),
        "a logout was sent for another issuer's session"
    );
}

/// A payload that is not a logout delivery can never succeed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_malformed_delivery_is_permanent() {
    let sender = sender(Arc::new(MockStorage::new())).await;
    let mut work = claimed(&sender.delivery());
    work.payload = b"not json".to_vec();
    let outcome = sender.handler.handle(&work).await;
    assert!(matches!(outcome, WorkOutcome::Permanent(_)), "{outcome:?}");
}

// ── Revocation to delivery ──

/// Ending a profile's sessions owes one logout to the client of each session
/// issued to one, stored with the deletion; the runner delivers it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_revoked_session_logout_is_owed_and_delivered() {
    let mock = MockRp::start().await;
    let storage = storage_with(&rp(Some(&mock.url()), SubjectType::Public)).await;
    let Sender {
        handler,
        verifier,
        issuer,
    } = sender(storage.clone()).await;

    let mut session = Session::new(
        profile_id(),
        None,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    session.client_id = Some("client-456".into());
    session.issued = Some(IssuedSubject {
        issuer_id: issuer.id,
        sub: subject(),
    });
    let first_party = Session::new(
        profile_id(),
        None,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    for s in [&session, &first_party] {
        storage
            .create_session(s, AuditEntry::system("test", "session").into())
            .await
            .unwrap();
    }

    let cascade = RevocationCascadeService::new(
        storage.clone(),
        Arc::new(RevocationCache::new(
            Duration::from_secs(900),
            Arc::new(sid_plugin::cache::InMemoryCacheBackend::new()),
        )),
    );
    cascade
        .revoke_sessions(
            profile_id(),
            RevocationReason::Admin,
            "admin",
            AuditEntry::system("test", "revoke all").into(),
        )
        .await
        .unwrap();

    // Owed before any delivery runs, and only for the client's session.
    let owed = LogoutDelivery::for_ended_session(&session)
        .unwrap()
        .work_id();
    let record = storage.get_work(owed).await.unwrap().expect("logout owed");
    assert_eq!(record.state, WorkState::Pending);
    assert_eq!(record.max_attempts, 6);
    assert!(LogoutDelivery::for_ended_session(&first_party).is_none());

    let server = tokio::spawn(async move { mock.accept_and_respond(200).await });
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let runner = WorkRunner::new(
        storage.clone(),
        "test-runner",
        vec![Arc::new(handler) as Arc<dyn WorkHandler>],
        RunnerConfig {
            concurrency: 2,
            lease: Duration::from_secs(30),
            scan_interval: Duration::from_millis(20),
        },
    )
    .unwrap();
    let running = tokio::spawn(runner.run(async move {
        stopped.await.unwrap_or(());
    }));

    let request = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("the RP is sent the logout")
        .unwrap();
    let claims = verifier
        .validate_logout_token(
            &logout_token(&request),
            "client-456",
            SigningAlgorithm::Rs256,
        )
        .unwrap();
    assert_eq!(claims.sid.as_deref(), Some(session.id.to_string().as_str()));
    assert_eq!(claims.sub, subject().to_string());

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let record = storage.get_work(owed).await.unwrap().unwrap();
        if record.state == WorkState::Completed {
            assert_eq!(record.result.as_deref(), Some("HTTP 200"));
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "delivery not recorded: {record:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    stop.send(()).unwrap();
    running.await.unwrap();
}

/// A logout the relying party refuses ends failed, and with that failure the
/// installation is owed its dead-letter fact: `sid.notify.dlq.v1` naming the
/// logout kind, the relying party, the attempts and the refusal, and neither
/// the user nor the session. A cancelled delivery (its client removed) fails
/// nothing and owes no such fact.
/// Bug prevented: a relying party left signed in with nothing telling the
/// installation, the failed work being the only trace.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_a_dead_logout_owes_the_installation_its_dead_letter_fact() {
    use sid_core::models::event::{Event, event_types};

    let mock = MockRp::start().await;
    let storage = storage_with(&rp(Some(&mock.url()), SubjectType::Public)).await;
    let sender = sender(storage.clone()).await;
    let delivery = sender.delivery();
    let owed = delivery.work(LogoutRetries::DEFAULT);
    storage.enqueue_work(&owed).await.unwrap();
    // A second logout, whose client is gone by the time it is delivered.
    let mut orphan = delivery.clone();
    orphan.client_id = "removed-client".into();
    orphan.session_id = "0192b1e0-7c3a-7f4e-8a5d-3c2b1a0f9e90".into();
    let orphaned = orphan.work(LogoutRetries::DEFAULT);
    storage.enqueue_work(&orphaned).await.unwrap();

    // An observer of the installation's published facts, and the shared
    // relay every owed fact is published through.
    let bus: Arc<dyn sid_plugin::event_bus::EventBus> =
        Arc::new(sid_plugin::event_bus::InProcessEventBus::new());
    let mut published = bus
        .subscribe(
            sid_core::models::event::EventFilter {
                event_types: vec![event_types::NOTIFY_DLQ.to_string()],
                attributes: Default::default(),
            },
            common::budget(),
        )
        .await
        .unwrap();

    let server = tokio::spawn(async move { mock.accept_and_respond(400).await });
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let runner = WorkRunner::new(
        storage.clone(),
        "test-runner",
        vec![
            Arc::new(sender.handler) as Arc<dyn WorkHandler>,
            Arc::new(sid_authn::event_relay::EventRelayHandler::new(
                storage.clone(),
                Vec::new(),
            )),
            Arc::new(sid_authn::event_relay::EventFanoutHandler::new(
                bus.clone(),
                storage.clone(),
            )),
        ],
        RunnerConfig {
            concurrency: 2,
            lease: Duration::from_secs(30),
            scan_interval: Duration::from_millis(20),
        },
    )
    .unwrap();
    let running = tokio::spawn(runner.run(async move {
        stopped.await.unwrap_or(());
    }));
    server.await.unwrap();

    let settled = |id| {
        let storage = storage.clone();
        async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            loop {
                let record = storage.get_work(id).await.unwrap().unwrap();
                if !matches!(record.state, WorkState::Pending | WorkState::Claimed) {
                    return record;
                }
                assert!(tokio::time::Instant::now() < deadline, "{record:?}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    };
    let failed = settled(owed.id).await;
    let cancelled = settled(orphaned.id).await;
    // The fact is published by the shared relay, to whoever observes the
    // installation's facts: once, for the failed logout alone.
    let observed = tokio::time::timeout(Duration::from_secs(10), published.recv())
        .await
        .expect("the dead logout's fact is published")
        .expect("the bus is open");
    assert_eq!(observed.event_type, event_types::NOTIFY_DLQ);
    assert_eq!(observed.data["client_id"], "client-456");
    assert_eq!(observed.data["work_id"], owed.id.to_string());
    assert!(
        tokio::time::timeout(Duration::from_millis(300), published.recv())
            .await
            .is_err(),
        "a second dead-letter fact was published"
    );
    stop.send(()).unwrap();
    running.await.unwrap();

    assert_eq!(failed.state, WorkState::Failed);
    assert_eq!(failed.attempts, 1);
    assert_eq!(cancelled.state, WorkState::Cancelled);

    let letter = LogoutDelivery::dead_letter(Some(&delivery), owed.id, 1, "");
    let stored = storage
        .export_work()
        .await
        .unwrap()
        .into_iter()
        .find(|w| w.record.id == letter.relay().id)
        .expect("the dead logout owes its fact");
    let event: Event = serde_json::from_slice(&stored.payload).unwrap();
    assert_eq!(event.event_type, event_types::NOTIFY_DLQ);
    assert_eq!(event.data["kind"], "logout.backchannel");
    assert_eq!(event.data["client_id"], "client-456");
    assert_eq!(event.data["attempts"], 1);
    assert!(
        event.data["error"].as_str().unwrap().contains("400"),
        "{}",
        event.data
    );
    let text = serde_json::to_string(&event).unwrap();
    assert!(!text.contains(&subject().to_string()), "{text}");
    assert!(!text.contains(&delivery.session_id), "{text}");

    let none = LogoutDelivery::dead_letter(Some(&orphan), orphaned.id, 1, "");
    assert!(
        storage.get_work(none.relay().id).await.unwrap().is_none(),
        "a cancelled logout raised a dead-letter fact"
    );
}

// ── Through a SQL store, an outage and a restart ──

/// What these scenarios ask of a store, whichever backend it is: the
/// installation's records, its issuers and its owed work.
trait Store: StorageBackend + sid_plugin::IssuerStore + WorkStore + 'static {}
impl<S: StorageBackend + sid_plugin::IssuerStore + WorkStore + 'static> Store for S {}

/// A logout runner over `storage`, with its installation issuer for `org`
/// sealed under `keys` (provisioned on the first start, found on a later
/// one), until the returned sender fires; and the verifier its relying
/// parties use.
async fn run_logouts<S: Store>(
    storage: Arc<S>,
    keys: Arc<dyn sid_keys::KeyManager>,
    org: sid_core::models::OrgId,
) -> (
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
    IssuerVerifier,
) {
    let issuer = sid_authn::issuer::ensure_local_issuer(
        storage.as_ref(),
        keys.as_ref(),
        &url::Url::parse("https://sid.example.com").unwrap(),
        org,
    )
    .await
    .unwrap();
    let issuers = Arc::new(IssuerRegistry::new(storage.clone(), keys));
    let verifier = issuers.verifier(&issuer).await.unwrap();
    let handler =
        common::crypto::with_tls(|| BackChannelLogoutHandler::new(issuers, storage.clone()));
    let runner = WorkRunner::new(
        storage,
        "logout-runner",
        vec![Arc::new(handler) as Arc<dyn WorkHandler>],
        RunnerConfig {
            concurrency: 2,
            lease: Duration::from_secs(30),
            scan_interval: Duration::from_millis(50),
        },
    )
    .unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let running = tokio::spawn(runner.run(async move {
        stopped.await.unwrap_or(());
    }));
    (stop, running, verifier)
}

/// The stored record of `id` once `done` holds for it, within ten seconds.
async fn record_when(
    storage: &Arc<impl Store>,
    id: sid_core::models::WorkId,
    done: impl Fn(&sid_core::models::WorkRecord) -> bool,
) -> sid_core::models::WorkRecord {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let record = storage.get_work(id).await.unwrap().expect("logout owed");
        if done(&record) {
            return record;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "not reached: {record:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A session of `profile_id()` at client-456, whose logout endpoint is `url`
/// and whose logouts are retried `retries` times, signed by the
/// installation's issuer and then ended by an administrator, in `storage`:
/// the session, the logout its end owes and the installation's organization.
async fn ended_session<S: Store>(
    storage: &Arc<S>,
    keys: &Arc<dyn sid_keys::KeyManager>,
    url: &str,
    retries: u32,
) -> (Session, sid_core::models::WorkId, sid_core::models::OrgId) {
    let org = sid_authn::instance_org::ensure(storage.as_ref(), "sid.example.com")
        .await
        .unwrap()
        .id;
    storage
        .ensure_system_project(AuditEntry::system("test", "system").into())
        .await
        .unwrap();
    let mut profile = sid_core::models::Profile::new(Some("logout-holder"));
    profile.id = profile_id();
    storage
        .create_profile(&profile, AuditEntry::system("test", "profile").into())
        .await
        .unwrap();
    let mut client = rp(Some(url), SubjectType::Public);
    client.org_id = Some(org);
    client.backchannel_logout_retries = LogoutRetries::try_from(retries).unwrap();
    common::store_client(storage.as_ref(), &client)
        .await
        .unwrap();
    let mut session = Session::new(
        profile_id(),
        None,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    session.client_id = Some("client-456".into());
    // The installation's issuer, provisioned as its first start does, signed
    // the session's tokens.
    let issuer = sid_authn::issuer::ensure_local_issuer(
        storage.as_ref(),
        keys.as_ref(),
        &url::Url::parse("https://sid.example.com").unwrap(),
        org,
    )
    .await
    .unwrap();
    session.issued = Some(IssuedSubject {
        issuer_id: issuer.id,
        sub: subject(),
    });
    storage
        .create_session(&session, AuditEntry::system("test", "session").into())
        .await
        .unwrap();
    RevocationCascadeService::new(
        storage.clone(),
        Arc::new(RevocationCache::new(
            Duration::from_secs(900),
            Arc::new(sid_plugin::cache::InMemoryCacheBackend::new()),
        )),
    )
    .revoke_sessions(
        profile_id(),
        RevocationReason::Admin,
        "admin",
        AuditEntry::system("test", "revoke all").into(),
    )
    .await
    .unwrap();
    let owed = LogoutDelivery::for_ended_session(&session)
        .unwrap()
        .work_id();
    (session, owed, org)
}

/// A dead logout is found and tried again through the delivery management
/// service, end to end: the relying party refuses the logout of an ended
/// session, the administrator sees the dead delivery and replays it, the
/// worker sends the same session's logout once more and it is refused
/// again; the same command retried after that schedules nothing; a new
/// command does, and this time the relying party confirms. A caller who is
/// not an administrator is served neither operation. Composes the real
/// SQLite store, the revocation cascade, the runner, the handler and the
/// gRPC service.
/// Bug prevented: a dead logout stayed dead with no way to see or retry it,
/// and a retried replay command re-ran a delivery that had failed again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_a_dead_logout_is_listed_and_replayed_by_an_administrator() {
    use sid_proto::sid::v1::admin::delivery_management_service_server::DeliveryManagementService;
    use sid_proto::sid::v1::admin::{
        DeliveryFailureReason, DeliveryKind, ListDlqRequest, ReplayDlqRequest,
    };
    use sid_server::grpc::delivery_service::DeliveryManagementServiceImpl;

    let dir = tempfile::tempdir().expect("data directory");
    let path = dir
        .path()
        .join("sid.db")
        .to_str()
        .expect("UTF-8 path")
        .to_owned();
    let storage = Arc::new(
        sid_storage::sqlite::SqliteBackend::new(&path)
            .await
            .expect("SQLite store"),
    );
    common::adopt_operation_period(storage.as_ref()).await;
    let keys = common::test_key_manager();
    let mock = Arc::new(MockRp::start().await);
    // No retries: the first refusal ends the delivery.
    let (session, owed, org) = ended_session(&storage, &keys, &mock.url(), 0).await;
    let (stop, running, verifier) = run_logouts(storage.clone(), keys, org).await;

    let jwt = common::test_jwt();
    let admin = common::issue_admin_token(&jwt, ProfileId::generate());
    let member = common::issue_token(
        &jwt,
        &sid_core::models::Profile::new(Some("member")),
        &["openid".to_string()],
    );
    let service = DeliveryManagementServiceImpl::new(
        storage.clone(),
        jwt.shared_verifier(),
        common::test_revocation(),
    );
    let authed = |token: &str| {
        let value: tonic::metadata::MetadataValue<_> = format!("Bearer {token}").parse().unwrap();
        move |req: &mut tonic::metadata::MetadataMap| {
            req.insert("authorization", value.clone());
        }
    };
    let list = |token: &str| {
        let mut req = tonic::Request::new(ListDlqRequest {
            kind: DeliveryKind::BackchannelLogout as i32,
            page_size: 0,
            page_token: String::new(),
        });
        authed(token)(req.metadata_mut());
        service.list_dlq_messages(req)
    };
    let replay = |token: &str, key: &str| {
        let mut req = tonic::Request::new(ReplayDlqRequest {
            delivery_id: owed.0.as_bytes().to_vec(),
        });
        authed(token)(req.metadata_mut());
        common::name_command(req.metadata_mut(), key);
        service.replay_dlq_message(req)
    };
    let refuse =
        |mock: Arc<MockRp>| tokio::spawn(async move { mock.accept_and_respond(400).await });
    let attempted = |server: tokio::task::JoinHandle<String>| async {
        tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("the RP is sent the logout")
            .unwrap()
    };

    // The RP refuses the logout: the delivery is dead after its one attempt.
    attempted(refuse(mock.clone())).await;
    let dead = record_when(&storage, owed, |r| r.state == WorkState::Failed).await;
    assert_eq!((dead.attempts, dead.max_attempts), (1, 1));

    // Not an administrator: neither operation, and nothing changes.
    assert_eq!(
        list(&member).await.unwrap_err().code(),
        tonic::Code::PermissionDenied
    );
    assert_eq!(
        replay(&member, "9d0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a01")
            .await
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );

    // The administrator sees it: the relying party and why, nothing else.
    let listed = list(&admin).await.unwrap().into_inner();
    assert_eq!(listed.messages.len(), 1);
    let message = &listed.messages[0];
    assert_eq!(message.delivery_id, owed.0.as_bytes());
    assert_eq!(message.client_id, "client-456");
    assert_eq!(message.attempts, 1);
    assert_eq!(
        message.reason,
        DeliveryFailureReason::RecipientRefused as i32
    );
    assert_eq!(message.http_status, 400);
    let shown = format!("{message:?}");
    assert!(
        !shown.contains(&session.id.to_string()) && !shown.contains(&subject().to_string()),
        "the listing names the session or the user: {shown}"
    );

    // Replayed: the worker sends the same session's logout once more, and
    // the RP refuses it again.
    let first = "9d0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a02";
    let server = refuse(mock.clone());
    replay(&admin, first).await.unwrap();
    let request = attempted(server).await;
    let claims = verifier
        .validate_logout_token(
            &logout_token(&request),
            "client-456",
            SigningAlgorithm::Rs256,
        )
        .unwrap();
    assert_eq!(claims.sid.as_deref(), Some(session.id.to_string().as_str()));
    assert_eq!(claims.sub, subject().to_string());
    let dead = record_when(&storage, owed, |r| {
        r.state == WorkState::Failed && r.attempts == 2
    })
    .await;
    assert_eq!(dead.max_attempts, 2);

    // The same command again, after its attempt failed: answered as the
    // first call was, and no attempt is scheduled.
    replay(&admin, first).await.unwrap();
    let still = storage.get_work(owed).await.unwrap().unwrap();
    assert_eq!(
        (still.state, still.attempts, still.max_attempts),
        (WorkState::Failed, 2, 2),
        "the retried command scheduled another attempt"
    );

    // A new command: one more attempt, and the RP confirms.
    let confirm = {
        let mock = mock.clone();
        tokio::spawn(async move { mock.accept_and_respond(200).await })
    };
    replay(&admin, "9d0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a03")
        .await
        .unwrap();
    attempted(confirm).await;
    let delivered = record_when(&storage, owed, |r| r.state == WorkState::Completed).await;
    assert_eq!(delivered.attempts, 3);
    assert_eq!(delivered.result.as_deref(), Some("HTTP 200"));
    assert!(list(&admin).await.unwrap().into_inner().messages.is_empty());

    // Delivered: nothing is left to replay.
    assert_eq!(
        replay(&admin, "9d0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a04")
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );
    stop.send(()).unwrap();
    running.await.unwrap();
}

/// An ended session's logout, owed in the same commit that ended it, is
/// still owed after its relying party could not be reached and the worker
/// that tried stopped; a worker started afresh on the same database delivers
/// it to the same ended session, under the same work, once. `open` connects
/// to that one database anew each time it is called. Composes a real store,
/// the revocation cascade, the runner and the handler; the store's own
/// durability is the backend conformance's.
async fn owed_logout_survives_an_unavailable_rp_and_a_worker_restart<S: Store>(
    open: impl AsyncFn() -> Arc<S>,
) {
    // The installation's key material outlives its processes.
    let keys = common::test_key_manager();
    // The RP's address, with nothing listening on it yet.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let url = format!("http://127.0.0.1:{port}/backchannel-logout");

    let storage = open().await;
    // The issuer set this client to three retries.
    let (session, owed, org) = ended_session(&storage, &keys, &url, 3).await;

    // The RP is down: the attempt fails and the logout stays owed.
    let (stop, running, _) = run_logouts(storage.clone(), keys.clone(), org).await;
    let failed = record_when(&storage, owed, |r| {
        r.attempts >= 1 && r.state == WorkState::Pending && r.last_error.is_some()
    })
    .await;
    // The first attempt and the client's three retries, fixed when the
    // session ended.
    assert_eq!(failed.max_attempts, 4);
    // The worker stops with the logout owed, and its store goes with it.
    stop.send(()).unwrap();
    running.await.unwrap();
    drop(storage);

    // The RP is back; a worker starts afresh on the same database.
    let mock = MockRp {
        listener: TcpListener::bind(("127.0.0.1", port)).await.unwrap(),
    };
    let server = tokio::spawn(async move { mock.accept_and_respond(200).await });
    let storage = open().await;
    let (stop, running, verifier) = run_logouts(storage.clone(), keys, org).await;
    let request = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("the RP is sent the logout after the restart")
        .unwrap();
    let claims = verifier
        .validate_logout_token(
            &logout_token(&request),
            "client-456",
            SigningAlgorithm::Rs256,
        )
        .unwrap();
    assert_eq!(claims.sid.as_deref(), Some(session.id.to_string().as_str()));
    assert_eq!(claims.sub, subject().to_string());

    let delivered = record_when(&storage, owed, |r| r.state == WorkState::Completed).await;
    assert_eq!(delivered.result.as_deref(), Some("HTTP 200"));
    assert_eq!(
        delivered.attempts,
        failed.attempts + 1,
        "the logout was delivered by more than one further attempt"
    );
    stop.send(()).unwrap();
    running.await.unwrap();
}

/// Over SQLite: one database file, opened again after the first worker and
/// its store are gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_owed_logout_survives_an_unavailable_rp_and_a_worker_restart() {
    let dir = tempfile::tempdir().expect("data directory");
    let path = dir
        .path()
        .join("sid.db")
        .to_str()
        .expect("UTF-8 path")
        .to_owned();
    owed_logout_survives_an_unavailable_rp_and_a_worker_restart(async || {
        Arc::new(
            sid_storage::sqlite::SqliteBackend::new(&path)
                .await
                .expect("SQLite store"),
        )
    })
    .await;
}

/// Over PostgreSQL: one installation of its own, reached through a new
/// connection pool after the first worker and its pool are gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_owed_logout_survives_an_unavailable_rp_and_a_worker_restart_on_postgres() {
    let installation = sid_storage::testing::IsolatedPostgres::new().await;
    let url = installation.url();
    owed_logout_survives_an_unavailable_rp_and_a_worker_restart(async || {
        Arc::new(
            sid_storage::postgres::PostgresBackend::new(&url, None)
                .await
                .expect("PostgreSQL store"),
        )
    })
    .await;
}

// ── Helpers ──

/// Simple percent-decoding for URL-encoded JWT tokens.
fn percent_decode(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            let hex: String = chars.by_ref().take(2).collect();
            if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                result.push(byte as char);
            }
        } else if c == '+' {
            result.push(' ');
        } else {
            result.push(c);
        }
    }
    result
}
