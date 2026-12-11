use super::*;
use prost::Message;
use sid_authn::jwt::JwtService;
use sid_core::models::event::event_types;
use sid_core::models::{Profile, Session};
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

fn service(bus: Arc<dyn EventBus>) -> EventStreamServiceImpl {
    EventStreamServiceImpl::new(
        bus,
        test_jwt().shared_verifier(),
        Arc::new(RevocationCache::new(
            std::time::Duration::from_secs(900),
            Arc::new(sid_plugin::cache::InMemoryCacheBackend::new()),
        )),
    )
}

fn token_for(profile: &Profile) -> String {
    let session = Session::new(
        profile.id,
        None,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    test_jwt()
        .issue_access_token(
            &profile.id.to_string(),
            Some(&profile.id.to_string()),
            &profile.roles,
            &session,
            &["openid".to_string()],
            None,
            None,
        )
        .unwrap()
}

fn with_token<T>(msg: T, token: &str) -> Request<T> {
    let mut req = Request::new(msg);
    req.metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    req
}

/// A request from an administrator.
fn admin<T>(msg: T) -> Request<T> {
    let mut profile = Profile::new(Some("events-admin"));
    profile.roles = vec!["admin".to_string()];
    with_token(msg, &token_for(&profile))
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
    let svc = service(Arc::new(InProcessEventBus::new()));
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
    let svc = service(Arc::new(InProcessEventBus::new()));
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
    let svc = service(bus.clone());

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
    let svc = service(bus.clone());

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
    let svc = service(Arc::new(InProcessEventBus::new()));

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
    }));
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
    let svc = service(Arc::new(HistoryBus { count: 3 }));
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
    let svc = service(Arc::new(HistoryBus { count: 1 }));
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
    let svc = service(Arc::new(InProcessEventBus::new()));
    let mut profile = Profile::new(Some("stream-admin"));
    profile.roles = vec!["admin".to_string()];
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
    let svc = service(bus.clone());
    let mut profile = Profile::new(Some("revoked-admin"));
    profile.roles = vec!["admin".to_string()];
    let session = Session::new(
        profile.id,
        None,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    let token = test_jwt()
        .issue_access_token(
            &profile.id.to_string(),
            Some(&profile.id.to_string()),
            &profile.roles,
            &session,
            &["openid".to_string()],
            None,
            None,
        )
        .unwrap();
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
    let svc = service(bus.clone());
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
    let svc = service(bus.clone());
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
        let event = Event::new("test", event_types::USER_CREATED)
            .with_subject("subject")
            .with_data(data);
        assert_eq!(
            encoded_size(&event).unwrap(),
            event_to_proto(&event).unwrap().encoded_len()
        );
    }
}

/// Publish `count` events carrying `bytes` of data each to a reader that
/// does not read, and the bytes its stream then holds.
async fn held_by_a_stopped_reader(bytes: usize, count: usize) -> (EventStream, usize) {
    let bus = Arc::new(InProcessEventBus::new());
    let svc = service(bus.clone());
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
    (stream, held)
}

/// While its reader is stopped, a stream holds at most the bound, whatever
/// the events' size; an event larger than the bound is held alone, only by
/// a stream that held nothing else, and reaches the reader whole.
/// Bug prevented: a peak measured by counting what a reader drains after it
/// resumes, which says nothing about what the server held meanwhile.
#[tokio::test]
async fn test_a_stopped_reader_holds_at_most_the_bound() {
    for (bytes, count) in [(1024, 2048), (64 * 1024, 64), (300 * 1024, 16)] {
        let (_stream, held) = held_by_a_stopped_reader(bytes, count).await;
        assert!(held > 0, "{bytes}-byte events were held");
        assert!(
            held <= MAX_STREAM_BYTES,
            "{held} bytes held for {bytes}-byte events"
        );
    }

    let oversized = 2 * MAX_STREAM_BYTES;
    let (mut stream, held) = held_by_a_stopped_reader(oversized, 3).await;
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
    let svc = service(Arc::new(InProcessEventBus::new()));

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
