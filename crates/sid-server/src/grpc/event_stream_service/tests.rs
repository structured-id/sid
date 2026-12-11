use super::*;
use prost::Message;
use sid_authn::jwt::JwtService;
use sid_core::models::event::event_types;
use sid_core::models::{Profile, Session};
use sid_plugin::StorageBackend;
use sid_plugin::event_bus::InProcessEventBus;
use tokio_stream::StreamExt;

fn test_jwt() -> Arc<JwtService> {
    Arc::new(
        JwtService::new(
            include_bytes!("../../../../sid-authn/tests/fixtures/test_ed25519_private.pem"),
            include_bytes!("../../../../sid-authn/tests/fixtures/test_ed25519_public.pem"),
            "https://sid.example.com".to_string(),
        )
        .expect("JWT creation failed"),
    )
}

/// The Profile [`admin`] requests come from; every [`service`] stores it as
/// an installation administrator.
static ADMIN: std::sync::LazyLock<ProfileId> = std::sync::LazyLock::new(ProfileId::generate);

/// A service over its own store, which holds [`ADMIN`] as an installation
/// administrator.
struct Fixture {
    svc: EventStreamServiceImpl,
    storage: Arc<dyn StorageBackend>,
    /// Stops the server the service runs in.
    stopper: sid_serve::Stopper,
    _dir: tempfile::TempDir,
}

impl std::ops::Deref for Fixture {
    type Target = EventStreamServiceImpl;

    fn deref(&self) -> &EventStreamServiceImpl {
        &self.svc
    }
}

impl Fixture {
    /// Store `profile` and give it the installation administrator role,
    /// until `expires` when given; the assignment.
    async fn administrator(
        &self,
        profile: &Profile,
        expires: Option<jiff::Timestamp>,
    ) -> sid_core::models::RoleAssignmentId {
        use sid_core::models::{AuditEntry, Role, RoleAssignment, RoleAssignmentPrincipal};
        if self
            .storage
            .get_profile(profile.id)
            .await
            .unwrap()
            .is_none()
        {
            self.storage
                .create_profile(profile, AuditEntry::system("test", "profile").into())
                .await
                .unwrap();
        }
        let mut assignment = RoleAssignment::new(
            RoleAssignmentPrincipal::Profile(profile.id),
            Role::installation_administrator().id,
        )
        .on_installation();
        if let Some(expires) = expires {
            assignment = assignment.with_expiry(expires);
        }
        self.storage
            .create_role_assignment(
                &assignment,
                AuditEntry::system("test", "administrator").into(),
            )
            .await
            .unwrap();
        assignment.id
    }
}

async fn service(bus: Arc<dyn EventBus>) -> Fixture {
    use sid_core::models::AuditEntry;
    let dir = tempfile::tempdir().unwrap();
    let storage: Arc<dyn StorageBackend> = Arc::new(
        sid_storage::sqlite::SqliteBackend::new(dir.path().join("sid.db").to_str().unwrap())
            .await
            .unwrap(),
    );
    storage
        .ensure_system_project(AuditEntry::system("test", "system-project").into())
        .await
        .unwrap();
    sid_authz::builtin::ensure_installation_administrator_role(storage.as_ref())
        .await
        .unwrap();
    let (stopper, stopped) = sid_serve::stop_signal();
    let fixture = Fixture {
        svc: EventStreamServiceImpl::new(
            bus,
            storage.clone(),
            test_jwt().shared_verifier(),
            Arc::new(RevocationCache::new(
                std::time::Duration::from_secs(900),
                Arc::new(sid_plugin::cache::InMemoryCacheBackend::new()),
            )),
            stopped,
        ),
        storage,
        stopper,
        _dir: dir,
    };
    let mut admin = Profile::new(Some("events-admin"));
    admin.id = *ADMIN;
    fixture.administrator(&admin, None).await;
    fixture
}

/// A token of `profile` in a new session ending at `ends`, and the session.
fn session_token(profile: &Profile, ends: jiff::Timestamp) -> (String, Session) {
    let session = Session::new(profile.id, None, ends);
    (token_in(profile, &session), session)
}

/// Another token of `profile` in `session`.
fn token_in(profile: &Profile, session: &Session) -> String {
    test_jwt()
        .issue_access_token(
            &profile.id.to_string(),
            Some(&profile.id.to_string()),
            &profile.roles,
            session,
            &["openid".to_string()],
            None,
            None,
        )
        .unwrap()
}

fn token_for(profile: &Profile) -> String {
    session_token(
        profile,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    )
    .0
}

fn with_token<T>(msg: T, token: &str) -> Request<T> {
    let mut req = Request::new(msg);
    req.metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    req
}

/// A request from an administrator.
fn admin<T>(msg: T) -> Request<T> {
    with_token(msg, &token_for(&admin_profile()))
}

/// [`ADMIN`] as its tokens describe it.
fn admin_profile() -> Profile {
    let mut profile = Profile::new(Some("events-admin"));
    profile.id = *ADMIN;
    profile.roles = vec!["admin".to_string()];
    profile
}

#[test]
fn test_event_to_proto_basic() {
    let event = Event::new("sid-identity.test", event_types::USER_CREATED)
        .with_subject("profile/prof_123")
        .with_data(serde_json::json!({"name": "Alice"}))
        .with_sequence(42);

    let proto = event_to_proto(&event).unwrap();

    assert_eq!(proto.id, event.id);
    assert_eq!(proto.source, "sid-identity.test");
    assert_eq!(proto.spec_version, "1.0");
    assert_eq!(proto.r#type, "sid.user.created.v1");
    assert_eq!(proto.subject, "profile/prof_123");
    assert_eq!(proto.datacontenttype, "application/json");
    assert_eq!(proto.sequence, 42);
    assert!(proto.time.is_some());

    // Data should be JSON bytes.
    let data: serde_json::Value = serde_json::from_slice(&proto.data).unwrap();
    assert_eq!(data["name"], "Alice");
}

#[test]
fn test_event_to_proto_null_data() {
    let event = Event::new("src", "test.v1");
    let proto = event_to_proto(&event).unwrap();
    assert!(proto.data.is_empty());
}

#[test]
fn test_event_to_proto_no_subject() {
    let event = Event::new("src", "test.v1");
    let proto = event_to_proto(&event).unwrap();
    assert_eq!(proto.subject, "");
}

/// Regression:without a token nobody subscribes to or replays the
/// event stream, which carries profile, session and provisioning events.
#[tokio::test]
async fn test_stream_requires_a_token() {
    let svc = service(Arc::new(InProcessEventBus::new())).await;
    let err = svc
        .subscribe(Request::new(SubscribeRequest {
            event_types: vec!["sid.>".to_string()],
            filters: Default::default(),
        }))
        .await
        .expect_err("no token");
    assert_eq!(err.code(), tonic::Code::Unauthenticated);

    let err = svc
        .replay(Request::new(ReplayRequest {
            from: Some(prost_types::Timestamp {
                seconds: 0,
                nanos: 0,
            }),
            to: None,
            event_types: vec![],
        }))
        .await
        .expect_err("no token");
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
}

/// Regression:a signed-in user without the administrator role
/// cannot read other users' events.
#[tokio::test]
async fn test_stream_refuses_a_non_admin() {
    let svc = service(Arc::new(InProcessEventBus::new())).await;
    let token = token_for(&Profile::new(Some("mallory")));
    let err = svc
        .subscribe(with_token(
            SubscribeRequest {
                event_types: vec!["sid.user.*".to_string()],
                filters: Default::default(),
            },
            &token,
        ))
        .await
        .expect_err("not an administrator");
    assert_eq!(err.code(), tonic::Code::PermissionDenied);
}

#[tokio::test]
async fn test_subscribe_with_in_process_bus() {
    let bus = Arc::new(InProcessEventBus::new());
    let svc = service(bus.clone()).await;

    let request = admin(SubscribeRequest {
        event_types: vec!["sid.user.*".to_string()],
        filters: Default::default(),
    });

    let response = svc.subscribe(request).await.unwrap();
    let mut stream = response.into_inner();

    // Publish an event.
    let event = Event::new("test", event_types::USER_CREATED)
        .with_subject("profile/p1")
        .with_data(serde_json::json!({"method": "password"}));
    bus.publish(event.clone()).await.unwrap();

    // Should receive it via the stream.
    let received = tokio::time::timeout(std::time::Duration::from_secs(1), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    assert_eq!(received.r#type, "sid.user.created.v1");
    assert_eq!(received.spec_version, "1.0");
    assert_eq!(received.subject, "profile/p1");
}

#[tokio::test]
async fn test_subscribe_filters_events() {
    let bus = Arc::new(InProcessEventBus::new());
    let svc = service(bus.clone()).await;

    let request = admin(SubscribeRequest {
        event_types: vec!["sid.security.*".to_string()],
        filters: Default::default(),
    });

    let response = svc.subscribe(request).await.unwrap();
    let mut stream = response.into_inner();

    // Publish a user event (should be filtered out).
    bus.publish(Event::new("test", event_types::USER_CREATED))
        .await
        .unwrap();

    // Publish a security event (should pass).
    bus.publish(Event::new("test", event_types::SECURITY_BRUTE_FORCE))
        .await
        .unwrap();

    let received = tokio::time::timeout(std::time::Duration::from_secs(1), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    assert_eq!(received.r#type, "sid.security.brute_force.v1");
}

/// A deployment without event history says so: an empty replay used to be
/// indistinguishable from "nothing happened".
#[tokio::test]
async fn test_replay_without_history_is_refused() {
    let svc = service(Arc::new(InProcessEventBus::new())).await;

    let request = admin(ReplayRequest {
        from: Some(prost_types::Timestamp {
            seconds: 0,
            nanos: 0,
        }),
        to: None,
        event_types: vec![],
    });

    let err = svc.replay(request).await.expect_err("no history");
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    assert_eq!(reason(&err).as_deref(), Some("FEATURE_NOT_CONFIGURED"));
}

/// `ErrorInfo.reason` of a refusal.
fn reason(status: &tonic::Status) -> Option<String> {
    sid_infra::grpc_error::extract_error_info(status).map(|(reason, _, _)| reason)
}

/// A bus whose history is `count` events.
struct HistoryBus {
    count: usize,
}

#[tonic::async_trait]
impl EventBus for HistoryBus {
    async fn publish(&self, _: Event) -> sid_plugin::event_bus::EventBusResult<()> {
        Ok(())
    }
    async fn subscribe(
        &self,
        _: EventFilter,
    ) -> sid_plugin::event_bus::EventBusResult<mpsc::Receiver<Event>> {
        let (_tx, rx) = mpsc::channel(1);
        Ok(rx)
    }
    async fn replay(
        &self,
        _: jiff::Timestamp,
        _: Option<jiff::Timestamp>,
        _: EventFilter,
    ) -> sid_plugin::event_bus::EventBusResult<mpsc::Receiver<Event>> {
        let (tx, rx) = mpsc::channel(16);
        let count = self.count;
        tokio::spawn(async move {
            for _ in 0..count {
                if tx
                    .send(Event::new("history", event_types::USER_CREATED))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        Ok(rx)
    }
    async fn health_check(&self) -> sid_plugin::event_bus::EventBusResult<()> {
        Ok(())
    }
}

fn replay_from_epoch() -> ReplayRequest {
    ReplayRequest {
        from: Some(prost_types::Timestamp {
            seconds: 0,
            nanos: 0,
        }),
        to: None,
        event_types: vec![],
    }
}

/// A history larger than one replay may deliver ends with
/// `RESOURCE_EXHAUSTED` after the bound, never as a silently complete stream.
#[tokio::test]
async fn test_replay_window_is_bounded() {
    let svc = service(Arc::new(HistoryBus {
        count: MAX_REPLAY_EVENTS + 1,
    }))
    .await;
    let mut stream = svc
        .replay(admin(replay_from_epoch()))
        .await
        .unwrap()
        .into_inner();

    let mut delivered = 0;
    let last = loop {
        match stream.next().await.expect("stream ends with a status") {
            Ok(_) => delivered += 1,
            Err(status) => break status,
        }
    };
    assert_eq!(delivered, MAX_REPLAY_EVENTS);
    assert_eq!(last.code(), tonic::Code::ResourceExhausted);
    assert_eq!(reason(&last).as_deref(), Some("QUOTA_EXCEEDED"));
    // Repeating the same window cannot help, so no retry delay is offered.
    assert!(sid_infra::grpc_error::extract_retry_delay(&last).is_none());
}

/// A window within the bound is delivered whole.
#[tokio::test]
async fn test_replay_small_window_is_whole() {
    let svc = service(Arc::new(HistoryBus { count: 3 })).await;
    let events: Vec<_> = svc
        .replay(admin(replay_from_epoch()))
        .await
        .unwrap()
        .into_inner()
        .collect()
        .await;
    assert_eq!(events.len(), 3);
    assert!(events.iter().all(Result::is_ok));
}

/// A timestamp the protobuf cannot mean, or a window ending before it
/// starts, is refused; `from` used to become "now" when unreadable.
#[tokio::test]
async fn test_replay_invalid_window_is_refused() {
    let svc = service(Arc::new(HistoryBus { count: 1 })).await;
    let bad_from = ReplayRequest {
        from: Some(prost_types::Timestamp {
            seconds: 0,
            nanos: -1,
        }),
        ..replay_from_epoch()
    };
    let backwards = ReplayRequest {
        from: Some(prost_types::Timestamp {
            seconds: 100,
            nanos: 0,
        }),
        to: Some(prost_types::Timestamp {
            seconds: 50,
            nanos: 0,
        }),
        event_types: vec![],
    };
    for request in [bad_from, backwards] {
        let err = svc
            .replay(admin(request))
            .await
            .expect_err("invalid window");
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert_eq!(reason(&err).as_deref(), Some("INVALID_FIELD_VALUE"));
    }
}

/// One administrator holds a bounded number of open streams; a closed
/// stream frees its place.
#[tokio::test]
async fn test_streams_per_caller_are_bounded() {
    let svc = service(Arc::new(InProcessEventBus::new())).await;
    let profile = admin_profile();
    let token = token_for(&profile);
    let open = || {
        svc.subscribe(with_token(
            SubscribeRequest {
                event_types: vec!["sid.user.*".to_string()],
                filters: Default::default(),
            },
            &token,
        ))
    };

    let mut streams = Vec::new();
    for _ in 0..MAX_STREAMS_PER_CALLER {
        streams.push(open().await.unwrap());
    }
    let err = open().await.expect_err("limit reached");
    assert_eq!(err.code(), tonic::Code::ResourceExhausted);
    assert_eq!(reason(&err).as_deref(), Some("QUOTA_EXCEEDED"));
    // Streams end when their clients leave, so a retry later can succeed.
    assert!(sid_infra::grpc_error::extract_retry_delay(&err).is_some());

    drop(streams.pop());
    // No event arrives: the forwarder notices the closed stream by itself.
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        loop {
            if svc.per_caller.get(&profile.id).map(|n| *n) == Some(MAX_STREAMS_PER_CALLER - 1) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("closed stream released");
    open().await.expect("a freed place is reusable");
}

/// Once the administrator's session is revoked at this server, the stream
/// opened under it delivers no event created afterwards: it ends with the
/// refusal instead, while the event published before the revocation was
/// delivered. A new Subscribe or Replay under the same token is refused.
/// Bug prevented: a stream admitted once kept handing every later protected
/// event to a session that had been revoked.
#[tokio::test]
async fn test_a_revoked_session_receives_no_later_event() {
    let bus = Arc::new(InProcessEventBus::new());
    let svc = service(bus.clone()).await;
    let mut profile = Profile::new(Some("revoked-admin"));
    profile.roles = vec!["admin".to_string()];
    svc.administrator(&profile, None).await;
    let (token, session) = session_token(
        &profile,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    let subscribe = || SubscribeRequest {
        event_types: vec!["sid.user.*".to_string()],
        filters: Default::default(),
    };
    let mut stream = svc
        .subscribe(with_token(subscribe(), &token))
        .await
        .unwrap()
        .into_inner();
    async fn next(
        stream: &mut EventStream,
    ) -> Result<Option<Result<CloudEvent, Status>>, tokio::time::error::Elapsed> {
        tokio::time::timeout(std::time::Duration::from_secs(1), stream.next()).await
    }

    bus.publish(Event::new("test", event_types::USER_CREATED).with_subject("profile/before"))
        .await
        .unwrap();
    let before = next(&mut stream).await.unwrap().unwrap().unwrap();
    assert_eq!(before.subject, "profile/before");

    svc.revocation
        .revoke_session(session.id.to_string())
        .await
        .unwrap();
    bus.publish(Event::new("test", event_types::USER_CREATED).with_subject("profile/after"))
        .await
        .unwrap();
    match next(&mut stream).await.expect("the stream answers") {
        Some(Ok(event)) => panic!("an event after the revocation: {}", event.subject),
        Some(Err(status)) => assert_eq!(status.code(), tonic::Code::Unauthenticated),
        None => {}
    }

    let err = svc
        .subscribe(with_token(subscribe(), &token))
        .await
        .expect_err("a revoked session subscribes again");
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
    let err = svc
        .replay(with_token(replay_from_epoch(), &token))
        .await
        .expect_err("a revoked session replays");
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
}

/// Subscribe with `token` to user events.
async fn subscribe_with(svc: &Fixture, token: &str) -> EventStream {
    svc.subscribe(with_token(
        SubscribeRequest {
            event_types: vec!["sid.user.*".to_string()],
            filters: Default::default(),
        },
        token,
    ))
    .await
    .unwrap()
    .into_inner()
}

/// Publish a user event with `subject` and what the stream then yields.
async fn publish_and_read(
    bus: &InProcessEventBus,
    stream: &mut EventStream,
    subject: &str,
) -> Option<Result<CloudEvent, Status>> {
    bus.publish(Event::new("test", event_types::USER_CREATED).with_subject(subject))
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
        .await
        .expect("the stream answers")
}

/// An administrator whose installation administrator assignment is removed
/// while the session stays live receives no event published afterwards: the
/// stream ends PERMISSION_DENIED at the next event.
/// Bug prevented: the administrator authority checked when the stream
/// opened kept every later protected event flowing to a Profile that no
/// longer held it.
#[tokio::test]
async fn test_an_administrator_whose_assignment_is_removed_receives_no_later_event() {
    let bus = Arc::new(InProcessEventBus::new());
    let svc = service(bus.clone()).await;
    let mut profile = Profile::new(Some("removed-admin"));
    profile.roles = vec!["admin".to_string()];
    let assignment = svc.administrator(&profile, None).await;
    let mut stream = subscribe_with(&svc, &token_for(&profile)).await;

    let before = publish_and_read(&bus, &mut stream, "profile/before").await;
    assert_eq!(before.unwrap().unwrap().subject, "profile/before");

    svc.storage
        .delete_role_assignment(
            assignment,
            sid_core::models::AuditEntry::system("test", "revoke").into(),
        )
        .await
        .unwrap();
    match publish_and_read(&bus, &mut stream, "profile/after").await {
        Some(Ok(event)) => panic!("an event after the removal: {}", event.subject),
        Some(Err(status)) => assert_eq!(status.code(), tonic::Code::PermissionDenied),
        None => panic!("the stream ended without saying why"),
    }
}

/// An assignment that expires ends the stream at the next event after its
/// expiry, with nobody removing it.
/// Bug prevented: an expiring administrator assignment granted the stream
/// for as long as it stayed open.
#[tokio::test]
async fn test_an_expired_assignment_receives_no_later_event() {
    let bus = Arc::new(InProcessEventBus::new());
    let svc = service(bus.clone()).await;
    let mut profile = Profile::new(Some("expiring-admin"));
    profile.roles = vec!["admin".to_string()];
    svc.administrator(
        &profile,
        Some(jiff::Timestamp::now() + jiff::SignedDuration::from_secs(1)),
    )
    .await;
    let mut stream = subscribe_with(&svc, &token_for(&profile)).await;
    let before = publish_and_read(&bus, &mut stream, "profile/before").await;
    assert_eq!(before.unwrap().unwrap().subject, "profile/before");

    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    match publish_and_read(&bus, &mut stream, "profile/after").await {
        Some(Ok(event)) => panic!("an event after the expiry: {}", event.subject),
        Some(Err(status)) => assert_eq!(status.code(), tonic::Code::PermissionDenied),
        None => panic!("the stream ended without saying why"),
    }
}

/// A native client's own token revoked while its session stays live
/// receives no later event; another token of the same session is not
/// affected.
/// Bug prevented: only the session's revocation ended a stream, so a
/// revoked token kept receiving through the stream it had opened.
#[tokio::test]
async fn test_a_revoked_token_receives_no_later_event() {
    let bus = Arc::new(InProcessEventBus::new());
    let svc = service(bus.clone()).await;
    let (token, session) = session_token(
        &admin_profile(),
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    let other = token_in(&admin_profile(), &session);
    let claims = test_jwt().validate_access_token(&token).unwrap();
    let other_claims = test_jwt().validate_access_token(&other).unwrap();
    assert_eq!(claims.sid, other_claims.sid, "one session");
    assert_ne!(claims.jti, other_claims.jti, "two tokens");
    let mut stream = subscribe_with(&svc, &token).await;
    let mut kept = subscribe_with(&svc, &other).await;
    svc.revocation
        .revoke_jti(claims.jti, std::time::Duration::from_secs(900))
        .await
        .unwrap();

    match publish_and_read(&bus, &mut stream, "profile/after").await {
        Some(Ok(event)) => panic!("an event after the revocation: {}", event.subject),
        Some(Err(status)) => assert_eq!(status.code(), tonic::Code::Unauthenticated),
        None => panic!("the stream ended without saying why"),
    }
    let next = tokio::time::timeout(std::time::Duration::from_secs(5), kept.next())
        .await
        .unwrap();
    assert_eq!(next.unwrap().unwrap().subject, "profile/after");
}

/// When the server it runs in stops, an open stream ends at once with
/// UNAVAILABLE, idle or not, so its client sees the interruption and opens
/// it again on a running server.
/// Bug prevented: a stream whose bus subscription outlives the stop was
/// never ended by the server; its connection, outliving the drain interval
/// in a process that keeps running, held it open indefinitely.
#[tokio::test]
async fn test_a_stopping_server_ends_its_streams() {
    let bus = Arc::new(InProcessEventBus::new());
    let svc = service(bus.clone()).await;
    let mut stream = subscribe_with(&svc, &token_for(&admin_profile())).await;
    svc.stopper.stop();
    let end = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
        .await
        .expect("the stream ends when the server stops")
        .expect("with a status, not as complete")
        .expect_err("no event");
    assert_eq!(end.code(), tonic::Code::Unavailable, "{end:?}");
}

/// A token that expires ends its stream at the next event after `exp`.
/// Bug prevented: a stream outlived the token it was opened with.
#[tokio::test]
async fn test_an_expired_token_receives_no_later_event() {
    let bus = Arc::new(InProcessEventBus::new());
    let svc = service(bus.clone()).await;
    let (token, _) = session_token(
        &admin_profile(),
        jiff::Timestamp::now() + jiff::SignedDuration::from_secs(2),
    );
    let mut stream = subscribe_with(&svc, &token).await;
    let before = publish_and_read(&bus, &mut stream, "profile/before").await;
    assert_eq!(before.unwrap().unwrap().subject, "profile/before");

    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    match publish_and_read(&bus, &mut stream, "profile/after").await {
        Some(Ok(event)) => panic!("an event after the expiry: {}", event.subject),
        Some(Err(status)) => assert_eq!(status.code(), tonic::Code::Unauthenticated),
        None => panic!("the stream ended without saying why"),
    }
}

/// The last item of `stream` once it ends, every earlier one being an
/// event; with how many events came before it.
async fn drain(stream: &mut EventStream) -> (usize, Option<Status>) {
    let mut events = 0;
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
            .await
            .expect("the stream ends")
        {
            Some(Ok(_)) => events += 1,
            Some(Err(status)) => return (events, Some(status)),
            None => return (events, None),
        }
    }
}

/// A reader that does not keep up loses its subscription, and the stream
/// says so: it ends with a refusal after the events it could hold, never as
/// a stream that simply completed.
/// Bug prevented: a lagging subscriber dropped by the bus saw its stream end
/// with OK, indistinguishable from a deliberate end, so events were lost
/// silently.
#[tokio::test]
async fn test_a_reader_that_falls_behind_sees_the_interruption() {
    let bus = Arc::new(InProcessEventBus::new());
    let svc = service(bus.clone()).await;
    let mut stream = svc
        .subscribe(admin(SubscribeRequest {
            event_types: vec!["sid.user.*".to_string()],
            filters: Default::default(),
        }))
        .await
        .unwrap()
        .into_inner();
    let published = sid_plugin::event_bus::SUBSCRIPTION_CAPACITY + STREAM_BUFFER + 64;
    for _ in 0..published {
        bus.publish(Event::new("test", event_types::USER_CREATED))
            .await
            .unwrap();
        // Let the forwarder move what it can, as a running server would.
        tokio::task::yield_now().await;
    }
    let (events, end) = drain(&mut stream).await;
    assert!(events < published, "nothing was lost: {events}");
    let end = end.expect("the stream ends with a status, not as complete");
    assert!(
        matches!(
            end.code(),
            tonic::Code::Unavailable | tonic::Code::ResourceExhausted
        ),
        "{end:?}"
    );
}

/// What a stream holds for a reader that does not read is bounded in bytes,
/// whatever the events' size: past the bound the stream ends with
/// RESOURCE_EXHAUSTED instead of buffering more.
/// Bug prevented: a bound counted in events only, so large events let one
/// idle reader pin megabytes of the server's memory.
#[tokio::test]
async fn test_a_stream_holds_a_bounded_number_of_bytes() {
    let bus = Arc::new(InProcessEventBus::new());
    let svc = service(bus.clone()).await;
    let mut stream = svc
        .subscribe(admin(SubscribeRequest {
            event_types: vec!["sid.user.*".to_string()],
            filters: Default::default(),
        }))
        .await
        .unwrap()
        .into_inner();
    let large = "x".repeat(64 * 1024);
    let per_event = event_to_proto(
        &Event::new("test", event_types::USER_CREATED).with_data(serde_json::json!(large)),
    )
    .unwrap()
    .encoded_len();
    for _ in 0..64 {
        bus.publish(
            Event::new("test", event_types::USER_CREATED).with_data(serde_json::json!(large)),
        )
        .await
        .unwrap();
        tokio::task::yield_now().await;
    }
    // Wait until the forwarder has taken all it will.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let (events, end) = drain(&mut stream).await;
    assert!(
        events * per_event <= MAX_STREAM_BYTES + per_event,
        "{events} events of {per_event} bytes held"
    );
    let end = end.expect("the stream ends with a status");
    assert_eq!(end.code(), tonic::Code::ResourceExhausted, "{end:?}");
}

/// The size a stream counts before encoding an event is exactly the size
/// of its encoding, for events without data, with small and with large data.
/// Bug prevented: a size estimate that differed from the encoding, letting
/// the byte bound admit more than it accounts for.
#[test]
fn test_an_event_is_sized_as_it_encodes() {
    for data in [
        serde_json::Value::Null,
        serde_json::json!({"profile_id": "p", "n": 1}),
        serde_json::json!("y".repeat(300 * 1024)),
    ] {
        let plain = Event::new("test", event_types::USER_CREATED).with_data(data);
        let full = plain
            .clone()
            .with_subject("subject")
            .with_sequence(u64::MAX);
        for event in [plain, full] {
            assert_eq!(
                encoded_size(&event).unwrap(),
                event_to_proto(&event).unwrap().encoded_len()
            );
        }
    }
}

/// Publish `count` events carrying `bytes` of data each to a reader that
/// does not read, and the bytes its stream then holds (with the service, kept
/// while the stream is read).
async fn held_by_a_stopped_reader(bytes: usize, count: usize) -> (Fixture, EventStream, usize) {
    let bus = Arc::new(InProcessEventBus::new());
    let svc = service(bus.clone()).await;
    let stream = svc
        .subscribe(admin(SubscribeRequest {
            event_types: vec!["sid.user.*".to_string()],
            filters: Default::default(),
        }))
        .await
        .unwrap()
        .into_inner();
    for _ in 0..count {
        bus.publish(
            Event::new("test", event_types::USER_CREATED)
                .with_data(serde_json::json!("x".repeat(bytes))),
        )
        .await
        .unwrap();
        tokio::task::yield_now().await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let held = stream.held.load(Ordering::Acquire);
    (svc, stream, held)
}

/// While its reader is stopped, a stream holds at most the bound, whatever
/// the events' size; an event larger than the bound is held alone, only by
/// a stream that held nothing else, and reaches the reader whole.
/// Bug prevented: a peak measured by counting what a reader drains after it
/// resumes, which says nothing about what the server held meanwhile.
#[tokio::test]
async fn test_a_stopped_reader_holds_at_most_the_bound() {
    for (bytes, count) in [(1024, 2048), (64 * 1024, 64), (300 * 1024, 16)] {
        let (_svc, _stream, held) = held_by_a_stopped_reader(bytes, count).await;
        assert!(held > 0, "{bytes}-byte events were held");
        assert!(
            held <= MAX_STREAM_BYTES,
            "{held} bytes held for {bytes}-byte events"
        );
    }

    let oversized = 2 * MAX_STREAM_BYTES;
    let (_svc, mut stream, held) = held_by_a_stopped_reader(oversized, 3).await;
    let first = stream.next().await.unwrap().expect("delivered whole");
    assert_eq!(first.data.len(), oversized + 2);
    assert_eq!(held, first.encoded_len(), "only the first was held");
    let end = stream
        .next()
        .await
        .unwrap()
        .expect_err("the next did not fit");
    assert_eq!(end.code(), tonic::Code::ResourceExhausted, "{end:?}");
}

#[tokio::test]
async fn test_replay_requires_from_timestamp() {
    let svc = service(Arc::new(InProcessEventBus::new())).await;

    // Missing `from` → InvalidArgument.
    let request = admin(ReplayRequest {
        from: None,
        to: None,
        event_types: vec![],
    });

    let err = svc.replay(request).await.expect_err("missing from");
    assert_eq!(err.code(), tonic::Code::InvalidArgument);
    assert_eq!(reason(&err).as_deref(), Some("REQUIRED_FIELD_MISSING"));
}
