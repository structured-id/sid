// SPDX-License-Identifier: AGPL-3.0-only
//! The event stream's HTTP form as a gRPC-Web client reaches it: the
//! server's HTTP port, under the public API path, presenting an
//! installation session cookie and the installation's Origin, as the server
//! starts from its settings. A check of the transport and access guard, not
//! a browser run.
//! The test sets process settings, so it is the only test of its binary.
#![cfg(all(feature = "http", feature = "storage-pg"))]

use crate::common;

use prost::Message;
use sid_authn::browser_session::{BrowserCookie, BrowserCsrf, BrowserSecret};
use sid_core::models::event::{Event, event_types};
use sid_core::models::{AuditEntry, Profile, ProfileStatus, Session};
use sid_proto::sid::v1::events::{CloudEvent, SubscribeRequest};

const ISSUER: &str = "https://sid.example.com";

/// An address nothing listens on: bound once, then released.
fn free_address() -> std::net::SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

/// One gRPC-Web frame of a response body (gRPC-Web protocol: a flag byte,
/// a 4-byte length, the payload; flag 0x80 marks the trailers).
enum Frame {
    Message(CloudEvent),
    Trailers(String),
}

/// Reads frames off a response body as its chunks arrive.
struct Frames {
    body: reqwest::Response,
    buffer: Vec<u8>,
}

impl Frames {
    /// The next frame, or None once the body ended.
    async fn next(&mut self) -> Option<Frame> {
        loop {
            if self.buffer.len() >= 5 {
                let len = u32::from_be_bytes(self.buffer[1..5].try_into().unwrap()) as usize;
                if self.buffer.len() >= 5 + len {
                    let flag = self.buffer[0];
                    let payload = self.buffer[5..5 + len].to_vec();
                    self.buffer.drain(..5 + len);
                    return Some(if flag & 0x80 == 0 {
                        Frame::Message(CloudEvent::decode(payload.as_slice()).unwrap())
                    } else {
                        Frame::Trailers(String::from_utf8(payload).unwrap())
                    });
                }
            }
            match self.body.chunk().await.unwrap() {
                Some(chunk) => self.buffer.extend_from_slice(&chunk),
                None => return None,
            }
        }
    }

    /// The next frame within five seconds.
    async fn soon(&mut self) -> Option<Frame> {
        tokio::time::timeout(std::time::Duration::from_secs(5), self.next())
            .await
            .expect("the stream answers within its bound")
    }
}

/// A browser session of `profile` held in `cookie`, stored in `storage`; its
/// cookie secret.
async fn browser_session(
    storage: &dyn sid_plugin::StorageBackend,
    profile: &Profile,
    cookie: &BrowserCookie,
) -> (Session, BrowserSecret) {
    let secret = BrowserSecret::generate();
    let mut session = Session::new(
        profile.id,
        None,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    session.browser_secret_hash = Some(cookie.session_hash(&secret));
    session.browser_csrf = Some(BrowserCsrf::generate());
    storage
        .create_session(&session, AuditEntry::system("test", "session").into())
        .await
        .unwrap();
    (session, secret)
}

/// A gRPC-Web client presenting an administrator's session cookie
/// subscribes to the event stream and receives each event as it is
/// published, frame by frame before the stream ends (no whole-response
/// buffering). Once its session is revoked at the server, the next event is
/// withheld and the stream ends with status 16. A native client with its own
/// token follows the same bus on the gRPC listener. Streams still open when
/// the server stops end at once with status 14, and the native client opens
/// its stream again on the server started anew over the same store.
/// Bugs prevented: a gRPC-Web subscription that delivers only when the
/// response completes; a revoked session that keeps receiving events; a
/// native stream held open past the stop by a process that keeps running.
#[test]
fn a_grpc_web_client_follows_the_event_stream() {
    let data = tempfile::tempdir().unwrap();
    let http = free_address();
    let settings = [
        (
            "SID_DATABASE_URL",
            std::env::var("SID_TEST_DATABASE_URL")
                .unwrap_or_else(|_| "postgres://sid:sid_dev@localhost:54399/sid".into()),
        ),
        (
            "SID_STORAGE_POSTGRESQL_SCHEMA",
            format!("event_stream_{}", uuid::Uuid::new_v4().simple()),
        ),
        ("SID_DATA_DIR", data.path().to_str().unwrap().to_owned()),
        ("SID_ISSUER", ISSUER.to_owned()),
        ("SID_RP_ID", "sid.example.com".to_owned()),
        ("SID_RP_ORIGIN", ISSUER.to_owned()),
        ("SID_BIND", http.to_string()),
        ("SID_NATS_URL", "in-process".to_owned()),
        ("SID_KEK_SOURCE", "env".to_owned()),
        ("SID_CLUSTER_KEK", "07".repeat(32)),
        ("SID_CLUSTER_KEK_VERSION", "1".to_owned()),
    ];
    for (name, value) in settings {
        // SAFETY: the test's only thread so far; the runtime starts below.
        unsafe { std::env::set_var(name, value) };
    }
    sid_crypto::tls::aws_lc::provider()
        .install_default()
        .expect("no TLS provider is installed yet");
    sid_crypto::jwt::install_jwt_provider().unwrap();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let grpc = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let grpc_addr = grpc.local_addr().unwrap();
        let c = sid_server::init::init_ce_with(Default::default())
            .await
            .unwrap();
        let jwt = c.jwt.clone().expect("the installation issues tokens");
        let mut admin = Profile::new(Some("stream-admin"));
        admin.status = ProfileStatus::Active;
        c.storage
            .create_profile(&admin, AuditEntry::system("test", "profile").into())
            .await
            .unwrap();
        common::assign_administrator(c.storage.as_ref(), admin.id).await;
        let cookie = c.auth_svc.browser_cookie().clone();
        let (revoked, revoked_secret) = browser_session(c.storage.as_ref(), &admin, &cookie).await;
        let (_, kept_secret) = browser_session(c.storage.as_ref(), &admin, &cookie).await;
        let cookie_name = cookie.name().to_owned();
        let (bus, revocation) = (c.event_bus.clone(), c.revocation_cache.clone());

        let services = sid_server::serve::CeServices::new(&c, Default::default())
            .await
            .unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let serving = tokio::spawn(sid_server::serve::serve_on(grpc, c, services, async {
            stopped.await.ok();
        }));

        let client = reqwest::Client::new();
        let subscribe = |secret: &BrowserSecret| {
            let payload = SubscribeRequest {
                event_types: vec!["sid.user.*".to_owned()],
                filters: Default::default(),
            }
            .encode_to_vec();
            let mut framed = vec![0u8];
            framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            framed.extend_from_slice(&payload);
            client
                .post(format!(
                    "http://{http}/api/sid.v1.events.EventStreamService/Subscribe"
                ))
                .header("content-type", "application/grpc-web+proto")
                .header("x-grpc-web", "1")
                .header("origin", ISSUER)
                .header(
                    "cookie",
                    format!("{cookie_name}={}", secret.encode().as_str()),
                )
                .body(framed)
                .send()
        };
        let open = |response: reqwest::Response| {
            assert_eq!(response.status(), 200);
            Frames {
                body: response,
                buffer: Vec::new(),
            }
        };
        // The listener may still be starting.
        let mut tries = 0;
        let first = loop {
            match subscribe(&revoked_secret).await {
                Ok(response) => break response,
                Err(e) if e.is_connect() && tries < 100 => {
                    tries += 1;
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                Err(e) => panic!("subscribe: {e}"),
            }
        };
        let mut stream = open(first);
        let mut kept = open(subscribe(&kept_secret).await.unwrap());
        // A native client: gRPC on the gRPC listener, with its own token.
        let token = common::issue_admin_token(&jwt, admin.id);
        let mut native = native_subscribe(grpc_addr, &token).await;
        // Both subscriptions are registered on the bus before the first event.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;

        let publish = |subject: &'static str| {
            let bus = bus.clone();
            async move {
                bus.publish(
                    Event::new("test", event_types::USER_CREATED)
                        .with_subject(format!("profile/{subject}")),
                )
                .await
                .unwrap()
            }
        };
        // Each event arrives while the stream is open, before the next one
        // is even published.
        for subject in ["one", "two"] {
            publish(subject).await;
            match stream.soon().await {
                Some(Frame::Message(event)) => {
                    assert_eq!(event.subject, format!("profile/{subject}"))
                }
                Some(Frame::Trailers(t)) => panic!("the stream ended early: {t}"),
                None => panic!("the stream ended early"),
            }
        }

        revocation
            .revoke_session(revoked.id.to_string())
            .await
            .unwrap();
        publish("after").await;
        match stream.soon().await {
            Some(Frame::Message(event)) => {
                panic!("an event after the revocation: {}", event.subject)
            }
            Some(Frame::Trailers(trailers)) => {
                assert!(trailers.contains("grpc-status:16"), "{trailers}")
            }
            None => panic!("the revoked stream ended without its status"),
        }
        // The other session's stream still follows the bus.
        let mut kept_saw = Vec::new();
        while kept_saw.len() < 3 {
            match kept.soon().await {
                Some(Frame::Message(event)) => kept_saw.push(event.subject),
                other => panic!(
                    "the kept stream ended: {:?}",
                    other.map(|f| match f {
                        Frame::Trailers(t) => t,
                        Frame::Message(_) => unreachable!(),
                    })
                ),
            }
        }
        assert_eq!(
            kept_saw,
            ["profile/one", "profile/two", "profile/after"],
            "the kept session's stream"
        );
        let mut native_saw = Vec::new();
        while native_saw.len() < 3 {
            native_saw.push(native_next(&mut native).await.subject);
        }
        assert_eq!(
            native_saw,
            ["profile/one", "profile/two", "profile/after"],
            "the native client's stream"
        );

        // Stopping the server ends the streams still open at once, each with
        // status 14 (UNAVAILABLE): an interruption the client sees and
        // recovers from on a running server, never a silent completion.
        stop.send(()).unwrap();
        match kept.soon().await {
            Some(Frame::Trailers(trailers)) => {
                assert!(trailers.contains("grpc-status:14"), "{trailers}")
            }
            Some(Frame::Message(event)) => panic!("an event while stopping: {}", event.subject),
            None => panic!("the stream ended without its status"),
        }
        let native_end = tokio::time::timeout(std::time::Duration::from_secs(5), native.message())
            .await
            .expect("the native stream ends when the server stops");
        match native_end {
            Err(status) => assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}"),
            Ok(next) => panic!("the native stream did not report the stop: {next:?}"),
        }
        serving.await.unwrap().unwrap();

        // The server starts again on the same store: the native client opens
        // its stream again under its current authority and follows the bus.
        let grpc = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let grpc_addr = grpc.local_addr().unwrap();
        let c = sid_server::init::init_ce_with(Default::default())
            .await
            .unwrap();
        let bus = c.event_bus.clone();
        let services = sid_server::serve::CeServices::new(&c, Default::default())
            .await
            .unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let serving = tokio::spawn(sid_server::serve::serve_on(grpc, c, services, async {
            stopped.await.ok();
        }));
        let mut reopened = native_subscribe(grpc_addr, &token).await;
        // The subscription is registered on the bus before the event.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        bus.publish(
            Event::new("test", event_types::USER_CREATED).with_subject("profile/restarted"),
        )
        .await
        .unwrap();
        assert_eq!(
            native_next(&mut reopened).await.subject,
            "profile/restarted"
        );
        drop(reopened);
        stop.send(()).unwrap();
        serving.await.unwrap().unwrap();
    });
    runtime.shutdown_background();
}

/// A native gRPC subscription to user events on the gRPC listener at
/// `addr`, presenting `token`; the listener may still be starting.
async fn native_subscribe(addr: std::net::SocketAddr, token: &str) -> tonic::Streaming<CloudEvent> {
    use sid_proto::sid::v1::events::event_stream_service_client::EventStreamServiceClient;
    let mut tries = 0;
    let mut client = loop {
        match EventStreamServiceClient::connect(format!("http://{addr}")).await {
            Ok(client) => break client,
            Err(_) if tries < 100 => {
                tries += 1;
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            Err(e) => panic!("connect: {e}"),
        }
    };
    let mut request = tonic::Request::new(SubscribeRequest {
        event_types: vec!["sid.user.*".to_owned()],
        filters: Default::default(),
    });
    request
        .metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    client.subscribe(request).await.unwrap().into_inner()
}

/// The next event of a native stream within five seconds.
async fn native_next(stream: &mut tonic::Streaming<CloudEvent>) -> CloudEvent {
    tokio::time::timeout(std::time::Duration::from_secs(5), stream.message())
        .await
        .expect("the native stream answers within its bound")
        .expect("the native stream is open")
        .expect("the native stream has not ended")
}
