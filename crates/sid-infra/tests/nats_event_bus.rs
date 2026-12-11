// SPDX-License-Identifier: AGPL-3.0-only
//! NatsEventBus against the test NATS server (`SID_TEST_NATS_URL`, default
//! `nats://localhost:4399`). An unreachable server fails the test. Each test
//! runs on a topology of its own subject root, so tests sharing the server
//! never see each other's streams.

use async_nats::jetstream::{self, stream};
use sid_core::models::event::{Event, EventFilter, WorkRecipient, event_types};
use sid_infra::{NatsEventBus, Topology, TopologyError, TopologyRole};
use sid_plugin::event_bus::{
    Delivery, DurableConsumer, EventBus, EventBusError, Settlement, SubscriptionBudget,
};
use std::time::Duration;
use tokio::sync::mpsc;

/// A byte budget no test event comes near.
fn budget() -> SubscriptionBudget {
    SubscriptionBudget::new(64 << 20)
}

fn nats_url() -> String {
    std::env::var("SID_TEST_NATS_URL").unwrap_or_else(|_| "nats://localhost:4399".to_string())
}

/// A topology no other test uses.
fn topology() -> Topology {
    let mut t = Topology::with_root(format!("t{}", uuid::Uuid::now_v7().simple())).unwrap();
    // The server reserves a work stream's byte bound, and tests run at once.
    t.work_max_bytes = 8 << 20;
    t
}

async fn jetstream() -> jetstream::Context {
    jetstream::new(
        async_nats::connect(nats_url())
            .await
            .expect("test NATS unreachable; start docker-compose.test.yml"),
    )
}

/// The bus of the topology's owner.
async fn owner(topology: &Topology) -> NatsEventBus {
    NatsEventBus::connect(&nats_url(), topology.clone(), TopologyRole::Own)
        .await
        .expect("test NATS unreachable; start docker-compose.test.yml")
}

/// Messages stream `name` holds.
async fn stored(name: &str) -> u64 {
    jetstream()
        .await
        .get_stream(name)
        .await
        .unwrap()
        .info()
        .await
        .unwrap()
        .state
        .messages
}

/// Remove the test's streams from the shared server.
async fn drop_topology(topology: &Topology) {
    let js = jetstream().await;
    for name in [topology.history_stream(), topology.work_stream()] {
        if let Err(e) = js.delete_stream(&name).await {
            eprintln!("delete {name}: {e}");
        }
    }
}

fn recipient(name: &str) -> WorkRecipient {
    WorkRecipient::new(name).unwrap()
}

/// The next delivery, within a bound a redelivery fits in.
async fn next(deliveries: &mut mpsc::Receiver<Delivery>) -> Delivery {
    tokio::time::timeout(Duration::from_secs(20), deliveries.recv())
        .await
        .expect("a delivery in time")
        .expect("the consumer is open")
}

/// Nothing more arrives within a short wait.
async fn quiet(deliveries: &mut mpsc::Receiver<Delivery>) -> bool {
    tokio::time::timeout(Duration::from_secs(3), deliveries.recv())
        .await
        .is_err()
}

fn consumer_of(name: &str) -> DurableConsumer {
    DurableConsumer {
        recipient: recipient(name),
        event_types: Vec::new(),
        ordered: false,
    }
}

/// Publishing the same fact again (a relay retry after a lost PubAck) stores
/// it once in history; another producer's event with the same id is a
/// different fact and is stored too.
#[tokio::test]
async fn test_republished_fact_is_stored_once() {
    let t = topology();
    let bus = owner(&t).await;
    let event = Event::new("sid-test", event_types::USER_CREATED);
    bus.publish(event.clone()).await.unwrap();
    bus.publish(event.clone()).await.unwrap();
    assert_eq!(stored(&t.history_stream()).await, 1, "stored twice");

    let mut other_source = event.clone();
    other_source.source = "sid-other".into();
    bus.publish(other_source).await.unwrap();
    assert_eq!(
        stored(&t.history_stream()).await,
        2,
        "a distinct fact was dropped"
    );
    drop_topology(&t).await;
}

/// The core of the retention contract: work handed to a receiver that is
/// not running survives past the history's age limit, while the same fact
/// in history is gone, and work is not history.
#[tokio::test]
async fn test_unsettled_work_outlives_history_retention() {
    let mut t = topology();
    t.history_max_age = Duration::from_secs(1);
    let bus = owner(&t).await;
    let notify = recipient("notify");
    let event = Event::new("sid-test", event_types::SESSION_REVOKED);
    bus.publish(event.clone()).await.unwrap();
    bus.deliver(&notify, event.delivery_id(&notify), &event)
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        stored(&t.history_stream()).await,
        0,
        "history kept past its age"
    );
    assert_eq!(stored(&t.work_stream()).await, 1, "work was lost to age");

    let mut deliveries = bus.consume(consumer_of("notify")).await.unwrap();
    let delivered = next(&mut deliveries).await;
    assert_eq!(delivered.event.id, event.id);
    delivered.settle(Settlement::Done);
    assert!(quiet(&mut deliveries).await);
    assert_eq!(stored(&t.work_stream()).await, 0, "settled work kept");
    drop_topology(&t).await;
}

/// A durable consumer gets work handed over before it existed and keeps
/// each until it is settled done: one settled for retry comes again, one
/// dropped unsettled goes to the next consumer of the same receiver (a
/// restart), and one settled done never comes back. A redelivered handoff
/// under the same id is held once.
#[tokio::test]
async fn test_durable_consumer_keeps_work_until_settled_done() {
    let t = topology();
    let bus = owner(&t).await;
    let receiver = recipient("evaluator");
    let first = Event::new("sid-test", event_types::PASSWORD_HISTORY_OWNER_PURGED);
    let second = Event::new("sid-test", event_types::PASSWORD_HISTORY_OWNER_PURGED);
    for event in [&first, &first, &second] {
        bus.deliver(&receiver, event.delivery_id(&receiver), event)
            .await
            .unwrap();
    }
    assert_eq!(
        stored(&t.work_stream()).await,
        2,
        "a repeated handoff was held twice"
    );

    let mut deliveries = bus.consume(consumer_of("evaluator")).await.unwrap();
    let delivered = next(&mut deliveries).await;
    assert_eq!(
        delivered.event.id, first.id,
        "handed over before the consumer"
    );
    delivered.settle(Settlement::Retry(Duration::from_millis(200)));
    let delivered = next(&mut deliveries).await;
    assert_eq!(delivered.event.id, second.id);
    delivered.settle(Settlement::Done);
    let delivered = next(&mut deliveries).await;
    assert_eq!(delivered.event.id, first.id, "the retried event came again");
    delivered.settle(Settlement::Done);

    let third = Event::new("sid-test", event_types::PASSWORD_HISTORY_OWNER_PURGED);
    bus.deliver(&receiver, third.delivery_id(&receiver), &third)
        .await
        .unwrap();
    let unsettled = next(&mut deliveries).await;
    assert_eq!(unsettled.event.id, third.id);
    drop(unsettled);
    drop(deliveries);

    let mut restarted = bus.consume(consumer_of("evaluator")).await.unwrap();
    let delivered = next(&mut restarted).await;
    assert_eq!(delivered.event.id, third.id, "the unsettled event survived");
    delivered.settle(Settlement::Done);
    assert!(quiet(&mut restarted).await, "settled work came back");
    drop_topology(&t).await;
}

/// A consumer lost on the server while it holds pending work (deleted, or
/// gone with a server failure) is reopened and the pending work, and work
/// handed over afterwards, still reach it; settled work does not come back.
#[tokio::test]
async fn test_durable_consumer_recovers_from_a_lost_consumer() {
    let t = topology();
    let bus = owner(&t).await;
    let receiver = recipient("recover");
    let mut deliveries = bus.consume(consumer_of("recover")).await.unwrap();
    let settled = Event::new("sid-test", event_types::PASSWORD_HISTORY_CLEANUP_SETTLED);
    bus.deliver(&receiver, settled.delivery_id(&receiver), &settled)
        .await
        .unwrap();
    let delivered = next(&mut deliveries).await;
    delivered.settle(Settlement::Done);
    let pending = Event::new("sid-test", event_types::PASSWORD_HISTORY_CLEANUP_SETTLED);
    bus.deliver(&receiver, pending.delivery_id(&receiver), &pending)
        .await
        .unwrap();
    let held = next(&mut deliveries).await;
    assert_eq!(held.event.id, pending.id);

    jetstream()
        .await
        .get_stream(t.work_stream())
        .await
        .unwrap()
        .delete_consumer("recover")
        .await
        .unwrap();
    drop(held);

    let after = Event::new("sid-test", event_types::PASSWORD_HISTORY_CLEANUP_SETTLED);
    bus.deliver(&receiver, after.delivery_id(&receiver), &after)
        .await
        .unwrap();
    let mut seen = Vec::new();
    for _ in 0..2 {
        let delivered = next(&mut deliveries).await;
        seen.push(delivered.event.id.clone());
        delivered.settle(Settlement::Done);
    }
    seen.sort();
    let mut wanted = vec![pending.id, after.id];
    wanted.sort();
    assert_eq!(seen, wanted, "pending and later work after the loss");
    assert!(quiet(&mut deliveries).await, "settled work came back");
    drop_topology(&t).await;
}

/// A durable consumer that already exists with another definition (made
/// unordered, or with another acknowledgement wait) is refused, not used
/// with weaker guarantees than the receiver asked for.
#[tokio::test]
async fn test_a_differing_durable_consumer_is_refused() {
    let t = topology();
    let bus = owner(&t).await;
    drop(bus.consume(consumer_of("drift")).await.unwrap());
    let ordered = DurableConsumer {
        ordered: true,
        ..consumer_of("drift")
    };
    assert!(
        bus.consume(ordered).await.is_err(),
        "an unordered consumer was taken as ordered"
    );

    jetstream()
        .await
        .get_stream(t.work_stream())
        .await
        .unwrap()
        .create_consumer(jetstream::consumer::pull::Config {
            durable_name: Some("slow".into()),
            ack_policy: jetstream::consumer::AckPolicy::Explicit,
            ack_wait: t.work_ack_wait * 2,
            max_deliver: -1,
            filter_subjects: t.work_filters(&recipient("slow"), &[]).unwrap(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        bus.consume(consumer_of("slow")).await.is_err(),
        "another acknowledgement wait was taken"
    );
    drop_topology(&t).await;
}

/// Independent receivers each hold their own copy, so one settling does not
/// settle the other; replicas of one receiver share its work, each event
/// going to one of them.
#[tokio::test]
async fn test_receivers_are_independent_and_replicas_share() {
    let t = topology();
    let bus = owner(&t).await;
    let (a, b) = (recipient("a"), recipient("b"));
    let event = Event::new("sid-test", event_types::USER_CREATED);
    for receiver in [&a, &b] {
        bus.deliver(receiver, event.delivery_id(receiver), &event)
            .await
            .unwrap();
    }
    let mut at_a = bus.consume(consumer_of("a")).await.unwrap();
    next(&mut at_a).await.settle(Settlement::Done);
    let mut at_b = bus.consume(consumer_of("b")).await.unwrap();
    let delivered = next(&mut at_b).await;
    assert_eq!(
        delivered.event.id, event.id,
        "b's copy went with a's settlement"
    );
    delivered.settle(Settlement::Done);

    let replica = owner(&t).await;
    let mut other = replica.consume(consumer_of("a")).await.unwrap();
    let events: Vec<Event> = (0..4)
        .map(|_| Event::new("sid-test", event_types::USER_CREATED))
        .collect();
    for event in &events {
        bus.deliver(&a, event.delivery_id(&a), event).await.unwrap();
    }
    let mut seen = Vec::new();
    while seen.len() < events.len() {
        let delivered = tokio::select! {
            d = next(&mut at_a) => d,
            d = next(&mut other) => d,
        };
        seen.push(delivered.event.id.clone());
        delivered.settle(Settlement::Done);
    }
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), events.len(), "an event went to both replicas");
    drop_topology(&t).await;
}

/// An ordered receiver's replicas get its events in delivery order, one at a
/// time: none gets the second while the first is held or waits for its
/// retry, and the second comes once the first is settled done.
#[tokio::test]
async fn test_ordered_consumer_holds_later_events_across_replicas() {
    let t = topology();
    let bus = owner(&t).await;
    let receiver = recipient("ordered");
    let (first, second) = (
        Event::new("sid-test", event_types::USER_CREATED),
        Event::new("sid-test", event_types::USER_CREATED),
    );
    for event in [&first, &second] {
        bus.deliver(&receiver, event.delivery_id(&receiver), event)
            .await
            .unwrap();
    }
    let ordered = DurableConsumer {
        ordered: true,
        ..consumer_of("ordered")
    };
    let replica = owner(&t).await;
    let mut at_a = bus.consume(ordered.clone()).await.unwrap();
    let mut at_b = replica.consume(ordered).await.unwrap();

    let held = tokio::select! {
        d = next(&mut at_a) => d,
        d = next(&mut at_b) => d,
    };
    assert_eq!(held.event.id, first.id, "out of delivery order");
    // Nothing reaches either replica within a short wait.
    async fn both_quiet(
        a: &mut mpsc::Receiver<Delivery>,
        b: &mut mpsc::Receiver<Delivery>,
    ) -> bool {
        tokio::time::timeout(Duration::from_secs(3), async {
            tokio::select! {
                _ = a.recv() => {}
                _ = b.recv() => {}
            }
        })
        .await
        .is_err()
    }
    assert!(
        both_quiet(&mut at_a, &mut at_b).await,
        "a later event went out while the first was held"
    );
    held.settle(Settlement::Retry(Duration::from_secs(6)));
    assert!(
        both_quiet(&mut at_a, &mut at_b).await,
        "a later event overtook the one waiting for its retry"
    );

    for wanted in [&first, &second] {
        let delivered = tokio::select! {
            d = next(&mut at_a) => d,
            d = next(&mut at_b) => d,
        };
        assert_eq!(delivered.event.id, wanted.id, "out of delivery order");
        delivered.settle(Settlement::Done);
    }
    drop_topology(&t).await;
}

/// An unordered consumer hands out further work while earlier deliveries are
/// still unsettled, so its receiver can accept them concurrently, and each
/// is settled on its own (regression: the bus waited for each settlement
/// before reading the next message, so a receiver held one event at a time
/// whatever its own concurrency).
#[tokio::test]
async fn test_unordered_consumer_hands_out_work_before_settlement() {
    let t = topology();
    let bus = owner(&t).await;
    let receiver = recipient("unordered");
    let events: Vec<Event> = (0..5)
        .map(|_| Event::new("sid-test", event_types::USER_CREATED))
        .collect();
    for event in &events {
        bus.deliver(&receiver, event.delivery_id(&receiver), event)
            .await
            .unwrap();
    }
    let mut deliveries = bus.consume(consumer_of("unordered")).await.unwrap();

    let mut held = Vec::new();
    for _ in 0..events.len() {
        held.push(next(&mut deliveries).await);
    }
    let mut ids: Vec<_> = held.iter().map(|d| d.event.id.clone()).collect();
    ids.sort();
    let mut wanted: Vec<_> = events.iter().map(|e| e.id.clone()).collect();
    wanted.sort();
    assert_eq!(ids, wanted, "not every event was handed out unsettled");

    // Settled out of order, each on its own: nothing comes back.
    for delivery in held.into_iter().rev() {
        delivery.settle(Settlement::Done);
    }
    assert!(quiet(&mut deliveries).await, "a settled event came again");
    drop_topology(&t).await;
}

/// A delivery waiting for its receiver to take it is renewed from the moment
/// it is read, so a busy receiver keeps it past the acknowledgement wait and
/// another replica does not get it meanwhile (regression: renewal began only
/// once the receiver had taken the delivery, so one waiting behind a busy
/// receiver expired and went to another replica while still this one's).
#[tokio::test]
async fn test_a_delivery_waiting_for_a_busy_receiver_stays_with_it() {
    let mut t = topology();
    t.work_ack_wait = Duration::from_secs(2);
    let bus = owner(&t).await;
    let receiver = recipient("busy");
    let events: Vec<Event> = (0..2)
        .map(|_| Event::new("sid-test", event_types::USER_CREATED))
        .collect();
    for event in &events {
        bus.deliver(&receiver, event.delivery_id(&receiver), event)
            .await
            .unwrap();
    }
    // Not read for well past the acknowledgement wait: the first delivery
    // waits in the receiver's channel, the second behind it. An expired one
    // would come back from the server as a second attempt.
    let mut deliveries = bus.consume(consumer_of("busy")).await.unwrap();
    tokio::time::sleep(Duration::from_secs(7)).await;

    for _ in &events {
        let delivery = next(&mut deliveries).await;
        assert_eq!(
            delivery.attempt, 1,
            "a waiting delivery expired and came again"
        );
        delivery.settle(Settlement::Done);
    }
    assert!(
        quiet(&mut deliveries).await,
        "a delivery expired while waiting for its receiver"
    );
    drop_topology(&t).await;
}

/// A delivery its consumer is still processing is renewed past the
/// acknowledgement wait, so another replica does not get it meanwhile, and
/// its hold stays ahead; one settled for retry comes again as attempt 2.
#[tokio::test]
async fn test_a_delivery_in_progress_stays_with_its_replica() {
    let mut t = topology();
    t.work_ack_wait = Duration::from_secs(2);
    let bus = owner(&t).await;
    let receiver = recipient("slow");
    let event = Event::new("sid-test", event_types::USER_CREATED);
    bus.deliver(&receiver, event.delivery_id(&receiver), &event)
        .await
        .unwrap();
    let replica = owner(&t).await;
    let mut at_a = bus.consume(consumer_of("slow")).await.unwrap();
    let held = next(&mut at_a).await;
    assert_eq!(held.attempt, 1);
    let mut at_b = replica.consume(consumer_of("slow")).await.unwrap();

    let started = tokio::time::Instant::now();
    while started.elapsed() < Duration::from_secs(7) {
        let left = held
            .hold()
            .remaining()
            .expect("a broker delivery is bounded");
        assert!(left > Duration::ZERO, "the hold ran out while renewed");
        assert!(
            tokio::time::timeout(Duration::from_millis(500), at_b.recv())
                .await
                .is_err(),
            "another replica got a delivery still in progress"
        );
    }
    held.settle(Settlement::Retry(Duration::from_millis(100)));
    let again = tokio::select! {
        d = next(&mut at_a) => d,
        d = next(&mut at_b) => d,
    };
    assert_eq!(again.event.id, event.id);
    assert_eq!(again.attempt, 2, "the redelivery is not counted");
    again.settle(Settlement::Done);
    drop_topology(&t).await;
}

/// A full work stream refuses new work instead of evicting what it holds:
/// the producer keeps its obligation and the held work is still delivered.
#[tokio::test]
async fn test_full_work_stream_refuses_new_work() {
    let mut t = topology();
    t.work_max_messages = 1;
    let bus = owner(&t).await;
    let receiver = recipient("full");
    let held = Event::new("sid-test", event_types::USER_CREATED);
    bus.deliver(&receiver, held.delivery_id(&receiver), &held)
        .await
        .unwrap();
    let refused = Event::new("sid-test", event_types::USER_CREATED);
    let result = bus
        .deliver(&receiver, refused.delivery_id(&receiver), &refused)
        .await;
    assert!(
        matches!(result, Err(EventBusError::PublishFailed(_))),
        "{result:?}"
    );
    let mut deliveries = bus.consume(consumer_of("full")).await.unwrap();
    let delivered = next(&mut deliveries).await;
    assert_eq!(delivered.event.id, held.id, "held work was evicted");
    delivered.settle(Settlement::Done);
    drop_topology(&t).await;
}

/// Each way of carrying an event takes only the types the registry gives
/// it: history takes identity facts, delivery takes identity facts and
/// addressed work, and nothing takes a platform or unknown type.
#[tokio::test]
async fn test_unroutable_types_are_refused() {
    let t = topology();
    let bus = owner(&t).await;
    let receiver = recipient("r");
    for (event_type, publish_ok, deliver_ok) in [
        (event_types::USER_CREATED, true, true),
        (event_types::PASSWORD_HISTORY_OWNER_PURGED, false, true),
        (event_types::ORG_TRIAL_ACTIVATED, false, false),
        ("sid.unknown.v1", false, false),
    ] {
        let event = Event::new("sid-test", event_type);
        let published = bus.publish(event.clone()).await;
        assert_eq!(published.is_ok(), publish_ok, "publish {event_type}");
        if !publish_ok {
            assert!(matches!(published, Err(EventBusError::Unroutable(_))));
        }
        let delivered = bus
            .deliver(&receiver, event.delivery_id(&receiver), &event)
            .await;
        assert_eq!(delivered.is_ok(), deliver_ok, "deliver {event_type}");
    }
    assert_eq!(stored(&t.history_stream()).await, 1);
    assert_eq!(stored(&t.work_stream()).await, 2);
    drop_topology(&t).await;
}

/// The platform family has streams of its own beside the identity ones on
/// one server: a platform bus keeps platform facts in platform history and
/// hands them to a required receiver as platform work, which that
/// receiver's consumer gets; it refuses identity types, and the identity
/// streams never see a platform event (the transport once carried only the
/// identity family, so a platform fact had no durable route).
#[tokio::test]
async fn test_platform_family_has_its_own_streams() {
    let identity = topology();
    let platform = identity
        .clone()
        .for_family(sid_core::models::event::EventFamily::Platform);
    assert_ne!(platform.history_stream(), identity.history_stream());
    assert_ne!(platform.work_stream(), identity.work_stream());
    let identity_bus = owner(&identity).await;
    let platform_bus = owner(&platform).await;
    let receiver = recipient("sid-notify");

    let trial = Event::new("sid-test", event_types::ORG_TRIAL_ACTIVATED);
    platform_bus.publish(trial.clone()).await.unwrap();
    platform_bus
        .deliver(&receiver, trial.delivery_id(&receiver), &trial)
        .await
        .unwrap();
    let identity_fact = Event::new("sid-test", event_types::USER_CREATED);
    assert!(matches!(
        platform_bus.publish(identity_fact.clone()).await,
        Err(EventBusError::Unroutable(_))
    ));
    assert!(matches!(
        identity_bus.publish(trial.clone()).await,
        Err(EventBusError::Unroutable(_))
    ));

    assert_eq!(stored(&platform.history_stream()).await, 1);
    assert_eq!(stored(&platform.work_stream()).await, 1);
    assert_eq!(stored(&identity.history_stream()).await, 0);
    assert_eq!(stored(&identity.work_stream()).await, 0);

    let mut deliveries = platform_bus
        .consume(consumer_of("sid-notify"))
        .await
        .unwrap();
    let delivery = next(&mut deliveries).await;
    assert_eq!(delivery.event.event_type, event_types::ORG_TRIAL_ACTIVATED);
    delivery.settle(Settlement::Done);
    drop(deliveries);
    drop_topology(&identity).await;
    drop_topology(&platform).await;
}

/// Replay reads facts only: work handed to a receiver is never replayed,
/// and replaying hands nobody anything.
#[tokio::test]
async fn test_replay_reads_history_only() {
    let t = topology();
    let bus = owner(&t).await;
    let receiver = recipient("r");
    let start = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(5);
    let fact = Event::new("sid-test", event_types::USER_CREATED);
    bus.publish(fact.clone()).await.unwrap();
    let work = Event::new("sid-test", event_types::PASSWORD_HISTORY_OWNER_PURGED);
    bus.deliver(&receiver, work.delivery_id(&receiver), &work)
        .await
        .unwrap();
    let mut replayed = bus
        .replay(start, None, EventFilter::default(), budget())
        .await
        .unwrap()
        .events;
    let first = tokio::time::timeout(Duration::from_secs(5), replayed.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.id, fact.id);
    assert!(
        tokio::time::timeout(Duration::from_secs(2), replayed.recv())
            .await
            .map_or(true, |e| e.is_none()),
        "replay showed work"
    );
    assert_eq!(stored(&t.work_stream()).await, 1, "replay touched work");
    drop_topology(&t).await;
}

/// A replay the reader is not keeping up with is held back by the server:
/// it sends no more than the reader's channel and the batch in flight hold,
/// rather than pushing the whole history into a client buffer that drops
/// what overflows. Every event still arrives once the reader reads.
#[tokio::test]
async fn test_replay_waits_for_a_slow_reader() {
    use futures::future::join_all;
    let t = topology();
    let bus = owner(&t).await;
    let start = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(5);
    const EVENTS: usize = 3_000;
    for chunk in (0..EVENTS).collect::<Vec<_>>().chunks(200) {
        join_all(
            chunk
                .iter()
                .map(|_| bus.publish(Event::new("sid-test", event_types::USER_CREATED))),
        )
        .await
        .into_iter()
        .for_each(|r| r.unwrap());
    }
    let mut replayed = bus
        .replay(start, None, EventFilter::default(), budget())
        .await
        .unwrap()
        .events;
    tokio::time::sleep(Duration::from_secs(2)).await;

    let js = jetstream().await;
    let stream = js.get_stream(t.history_stream()).await.unwrap();
    let mut names = stream.consumer_names();
    let name = futures::StreamExt::next(&mut names).await.unwrap().unwrap();
    let mut consumer: async_nats::jetstream::consumer::PullConsumer =
        stream.get_consumer(&name).await.unwrap();
    let delivered = consumer.info().await.unwrap().delivered.stream_sequence;
    assert!(
        delivered < EVENTS as u64,
        "the whole history was pushed past a reader that read nothing ({delivered})"
    );

    let mut read = 0;
    while let Ok(Some(_)) = tokio::time::timeout(Duration::from_secs(5), replayed.recv()).await {
        read += 1;
        if read == EVENTS {
            break;
        }
    }
    assert_eq!(read, EVENTS, "a replayed event was lost");
    drop_topology(&t).await;
}

/// A reader that stops for longer than the server would wait for an
/// acknowledgement (30s by default) still gets every replayed event exactly
/// once: nothing it has not read yet is sent to it a second time.
#[tokio::test]
async fn test_a_stalled_replay_reader_gets_each_event_once() {
    use futures::future::join_all;
    use std::collections::HashSet;
    let t = topology();
    let bus = owner(&t).await;
    let start = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(5);
    const EVENTS: usize = 3_000;
    for chunk in (0..EVENTS).collect::<Vec<_>>().chunks(200) {
        join_all(
            chunk
                .iter()
                .map(|_| bus.publish(Event::new("sid-test", event_types::USER_CREATED))),
        )
        .await
        .into_iter()
        .for_each(|r| r.unwrap());
    }
    let mut replayed = bus
        .replay(start, None, EventFilter::default(), budget())
        .await
        .unwrap()
        .events;
    tokio::time::sleep(Duration::from_secs(40)).await;

    let mut seen = HashSet::new();
    let mut read = 0;
    while let Ok(Some(observed)) =
        tokio::time::timeout(Duration::from_secs(5), replayed.recv()).await
    {
        read += 1;
        seen.insert(observed.event.id);
    }
    assert_eq!(seen.len(), EVENTS, "a replayed event was lost");
    assert_eq!(read, EVENTS, "a replayed event arrived twice");
    drop_topology(&t).await;
}

/// A window larger than the reader's byte budget is read in parts: while the
/// reader holds the whole budget, the history waits, and every event of the
/// window arrives once it reads, with the window reported complete at its
/// end. The budget is never exceeded on the way.
/// Bug prevented: a replay buffering a slow reader's window in events of any
/// size, or ending a window it had not read whole as if it were complete.
#[tokio::test]
async fn test_replay_reads_a_window_larger_than_the_budget_in_parts() {
    let t = topology();
    let bus = owner(&t).await;
    let start = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(5);
    const EVENTS: usize = 40;
    let data = serde_json::Value::String("x".repeat(4096));
    for _ in 0..EVENTS {
        bus.publish(Event::new("sid-test", event_types::USER_CREATED).with_data(data.clone()))
            .await
            .unwrap();
    }
    // The window ends before anything published after it.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let end = jiff::Timestamp::now();
    bus.publish(Event::new("sid-test", event_types::USER_CREATED))
        .await
        .unwrap();
    let budget = SubscriptionBudget::new(5 * 4096);
    let replayed = bus
        .replay(start, Some(end), EventFilter::default(), budget.clone())
        .await
        .unwrap();
    let (mut events, mut complete) = (replayed.events, replayed.complete);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        budget.held() <= 5 * 4096,
        "{} bytes held by a reader that read nothing",
        budget.held()
    );
    assert!(complete.try_recv().is_err(), "complete before it was read");

    let mut read = 0;
    while let Some(observed) = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("the window keeps coming while it is read")
    {
        assert!(budget.held() <= 5 * 4096 + observed.charge.size());
        read += 1;
    }
    assert_eq!(read, EVENTS, "the window, whole");
    tokio::time::timeout(Duration::from_secs(5), complete)
        .await
        .unwrap()
        .expect("the window is reported complete");
    drop_topology(&t).await;
}

/// A replay without `to` reads the history up to its request: it completes
/// after the events already published, without a later publication to mark
/// the end, and an event published after it opened is not part of it.
/// Bug prevented: a window without `to` never completed, and a window on a
/// quiet history waited for a publication after it to end.
#[tokio::test]
async fn test_replay_without_to_completes_at_its_request() {
    let t = topology();
    let bus = owner(&t).await;
    let start = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(5);
    for _ in 0..3 {
        bus.publish(Event::new("sid-test", event_types::USER_CREATED))
            .await
            .unwrap();
    }
    let replayed = bus
        .replay(start, None, EventFilter::default(), budget())
        .await
        .unwrap();
    let (mut events, complete) = (replayed.events, replayed.complete);
    let after = Event::new("sid-test", event_types::USER_CREATED);
    bus.publish(after.clone()).await.unwrap();

    let mut read = Vec::new();
    while let Some(observed) = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("the window ends without a later publication")
    {
        read.push(observed.event.id.clone());
    }
    assert_eq!(read.len(), 3, "the events published before the request");
    assert!(!read.contains(&after.id), "an event after the request");
    tokio::time::timeout(Duration::from_secs(1), complete)
        .await
        .unwrap()
        .expect("the window is complete");
    drop_topology(&t).await;
}

/// A window ending in the past on a quiet history, and an empty window,
/// complete with what they hold, with no publication after them.
/// Bug prevented: a finite window completed only when an event at or after
/// its end arrived, so a quiet history left it open.
#[tokio::test]
async fn test_a_finite_window_on_a_quiet_history_completes() {
    let t = topology();
    let bus = owner(&t).await;
    let start = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(5);
    bus.publish(Event::new("sid-test", event_types::USER_CREATED))
        .await
        .unwrap();
    let end = jiff::Timestamp::now();
    for (from, expected) in [(start, 1), (end, 0)] {
        let replayed = bus
            .replay(from, Some(end), EventFilter::default(), budget())
            .await
            .unwrap();
        let (mut events, complete) = (replayed.events, replayed.complete);
        let mut read = 0;
        while tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .expect("the window ends on a quiet history")
            .is_some()
        {
            read += 1;
        }
        assert_eq!(read, expected);
        tokio::time::timeout(Duration::from_secs(1), complete)
            .await
            .unwrap()
            .expect("the window is complete");
    }
    drop_topology(&t).await;
}

/// A replay whose window loses messages to the history's age limit before
/// they were read is interrupted, not completed: a later publication does
/// not take a lost message's place, and on a quiet history the replay does
/// not wait for one.
/// Bug prevented: a window counted in messages took a later event for an
/// expired one and declared itself complete, or waited forever for it.
#[tokio::test]
async fn test_a_replay_that_loses_part_of_its_window_is_interrupted() {
    use futures::future::join_all;
    for late in [true, false] {
        let mut t = topology();
        t.history_max_age = Duration::from_secs(3);
        let bus = owner(&t).await;
        let start = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(5);
        const EVENTS: usize = 2_000;
        for chunk in (0..EVENTS).collect::<Vec<_>>().chunks(200) {
            join_all(
                chunk
                    .iter()
                    .map(|_| bus.publish(Event::new("sid-test", event_types::USER_CREATED))),
            )
            .await
            .into_iter()
            .for_each(|r| r.unwrap());
        }
        // One event's room: the reader holds the history back after the
        // first one, while the server expires what was not pulled.
        let replayed = bus
            .replay(
                start,
                None,
                EventFilter::default(),
                SubscriptionBudget::new(1),
            )
            .await
            .unwrap();
        let (mut events, complete) = (replayed.events, replayed.complete);
        tokio::time::sleep(Duration::from_secs(6)).await;
        let after = Event::new("sid-test", event_types::USER_CREATED);
        if late {
            bus.publish(after.clone()).await.unwrap();
        }

        let mut read = 0;
        let mut saw_late = false;
        while let Some(observed) = tokio::time::timeout(Duration::from_secs(30), events.recv())
            .await
            .unwrap_or_else(|_| panic!("the replay waits for lost positions (late: {late})"))
        {
            saw_late |= observed.event.id == after.id;
            read += 1;
        }
        assert!(read < EVENTS, "nothing expired (late: {late})");
        assert!(!saw_late, "a later event took a lost one's place");
        assert!(
            tokio::time::timeout(Duration::from_secs(1), complete)
                .await
                .unwrap()
                .is_err(),
            "a window that lost messages was reported complete (late: {late})"
        );
        drop_topology(&t).await;
    }
}

/// A replay that loses only the older part of its window, then reads the
/// rest of it through its end, is interrupted rather than completed: what
/// survived is no whole window.
/// Bug prevented: reading the surviving messages moved the replay past the
/// lost positions, after which it took its window for whole.
#[tokio::test]
async fn test_a_replay_that_loses_the_older_part_of_its_window_is_interrupted() {
    use futures::future::join_all;
    let mut t = topology();
    t.history_max_age = Duration::from_secs(3);
    let bus = owner(&t).await;
    let start = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(5);
    let publish = |count: usize| {
        let bus = &bus;
        async move {
            for chunk in (0..count).collect::<Vec<_>>().chunks(200) {
                join_all(
                    chunk
                        .iter()
                        .map(|_| bus.publish(Event::new("sid-test", event_types::USER_CREATED))),
                )
                .await
                .into_iter()
                .for_each(|r| r.unwrap());
            }
        }
    };
    // Older: expires first, beyond what one pull takes.
    publish(1_500).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    // Newer: still kept when the older part is gone.
    publish(50).await;
    let replayed = bus
        .replay(
            start,
            None,
            EventFilter::default(),
            SubscriptionBudget::new(1),
        )
        .await
        .unwrap();
    let (mut events, complete) = (replayed.events, replayed.complete);
    // Held back past the older part's age, not the newer's.
    tokio::time::sleep(Duration::from_millis(1_800)).await;
    let mut read = 0;
    while tokio::time::timeout(Duration::from_secs(30), events.recv())
        .await
        .expect("the replay ends")
        .is_some()
    {
        read += 1;
    }
    assert!(read < 1_550, "nothing expired");
    assert!(
        tokio::time::timeout(Duration::from_secs(1), complete)
            .await
            .unwrap()
            .is_err(),
        "a window that lost its older part was reported complete"
    );
    drop_topology(&t).await;
}

/// A consumer opened from a start time reports, before it delivers
/// anything, the stream position just before the first message at or after
/// that time: the position a replay's window begins after. Its first
/// delivery is that message.
/// Bug prevented: a window bounded from the stream's first position, so
/// that history before `from` expiring read as a loss of the window.
#[tokio::test]
async fn test_a_consumer_from_a_time_starts_after_the_history_before_it() {
    let t = topology();
    let bus = owner(&t).await;
    for _ in 0..5 {
        bus.publish(Event::new("sid-test", event_types::SESSION_CREATED))
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let from = jiff::Timestamp::now();
    tokio::time::sleep(Duration::from_millis(100)).await;
    bus.publish(Event::new("sid-test", event_types::USER_CREATED))
        .await
        .unwrap();

    let js = jetstream().await;
    let stream = js.get_stream(t.history_stream()).await.unwrap();
    let start_time = time::OffsetDateTime::from_unix_timestamp_nanos(from.as_nanosecond()).unwrap();
    let consumer = stream
        .create_consumer(async_nats::jetstream::consumer::pull::OrderedConfig {
            filter_subjects: t.history_filters(&[]).unwrap(),
            deliver_policy: async_nats::jetstream::consumer::DeliverPolicy::ByStartTime {
                start_time,
            },
            ..Default::default()
        })
        .await
        .unwrap();
    let before = consumer.cached_info().delivered.stream_sequence;
    let mut messages = consumer.messages().await.unwrap();
    let first = futures::StreamExt::next(&mut messages)
        .await
        .unwrap()
        .unwrap();
    let position = first.info().unwrap().stream_sequence;
    assert_eq!(before, 5, "the history before `from`");
    assert_eq!(position, before + 1, "the first message at or after `from`");
    drop_topology(&t).await;
}

/// Events before a replay's `from`, and events of other types, expiring
/// while its window is read are no loss of the window: it completes.
/// Bug prevented: any position the stream gave up after the replay opened
/// counted as a lost window message, so history outside the window ended
/// the replay as interrupted.
#[tokio::test]
async fn test_history_outside_the_window_expiring_is_no_loss() {
    use futures::future::join_all;
    let mut t = topology();
    t.history_max_age = Duration::from_secs(3);
    let bus = owner(&t).await;
    // Before `from`: expires while the window is read.
    join_all((0..200).map(|_| bus.publish(Event::new("sid-test", event_types::SESSION_CREATED))))
        .await
        .into_iter()
        .for_each(|r| r.unwrap());
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let from = jiff::Timestamp::now();
    tokio::time::sleep(Duration::from_millis(100)).await;
    for _ in 0..3 {
        bus.publish(Event::new("sid-test", event_types::USER_CREATED))
            .await
            .unwrap();
    }
    let replayed = bus
        .replay(
            from,
            None,
            EventFilter {
                event_types: vec![event_types::USER_CREATED.to_string()],
                ..Default::default()
            },
            SubscriptionBudget::new(1),
        )
        .await
        .unwrap();
    let (mut events, complete) = (replayed.events, replayed.complete);
    // Held back until what came before `from` expired; the window is
    // younger and kept.
    tokio::time::sleep(Duration::from_millis(1_800)).await;
    let mut read = 0;
    while tokio::time::timeout(Duration::from_secs(10), events.recv())
        .await
        .expect("the replay ends")
        .is_some()
    {
        read += 1;
    }
    assert_eq!(read, 3);
    tokio::time::timeout(Duration::from_secs(1), complete)
        .await
        .unwrap()
        .expect("expiry outside the window is no loss");
    drop_topology(&t).await;
}

/// A replay of one event type opens and completes while the same history is
/// written with another type without pause: the other type's publications
/// neither keep its window from opening nor enter it.
/// Bug prevented: a window taken only from a still stream could not open
/// while publishers kept writing other events to it.
#[tokio::test]
async fn test_a_replay_opens_while_other_events_are_published() {
    let t = topology();
    let bus = std::sync::Arc::new(owner(&t).await);
    let start = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(5);
    for _ in 0..3 {
        bus.publish(Event::new("sid-test", event_types::USER_CREATED))
            .await
            .unwrap();
    }
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer = tokio::spawn({
        let (bus, stop) = (bus.clone(), stop.clone());
        async move {
            while !stop.load(std::sync::atomic::Ordering::Acquire) {
                bus.publish(Event::new("sid-test", event_types::SESSION_CREATED))
                    .await
                    .unwrap();
            }
        }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let filter = EventFilter {
        event_types: vec![event_types::USER_CREATED.to_string()],
        ..Default::default()
    };
    let replayed = bus.replay(start, None, filter, budget()).await;
    stop.store(true, std::sync::atomic::Ordering::Release);
    writer.await.unwrap();
    let replayed = replayed.expect("the window opens while others write");
    let (mut events, complete) = (replayed.events, replayed.complete);
    let mut read = 0;
    while let Some(observed) = tokio::time::timeout(Duration::from_secs(10), events.recv())
        .await
        .expect("the window ends")
    {
        assert_eq!(observed.event.event_type, event_types::USER_CREATED);
        read += 1;
    }
    assert_eq!(read, 3);
    tokio::time::timeout(Duration::from_secs(1), complete)
        .await
        .unwrap()
        .expect("the window is complete");
    drop_topology(&t).await;
}

/// The history reader of a subscription whose receiver is dropped stops by
/// itself, on a quiet history and while its budget is full: its consumer is
/// gone once the server's inactivity threshold passes.
/// Bug prevented: a reader waiting for the next message or for room in the
/// budget never noticed its receiver was gone, and kept its consumer alive.
#[tokio::test]
async fn test_a_dropped_subscription_lets_go_of_its_consumer() {
    let t = topology();
    let bus = owner(&t).await;
    // Quiet: nothing is published.
    let quiet = bus
        .subscribe(EventFilter::default(), budget())
        .await
        .unwrap();
    // Full: the budget is held by an event nobody reads.
    let full_budget = SubscriptionBudget::new(1);
    let mut full = bus
        .subscribe(EventFilter::default(), full_budget.clone())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    for _ in 0..2 {
        bus.publish(Event::new("sid-test", event_types::USER_CREATED))
            .await
            .unwrap();
    }
    let held = tokio::time::timeout(Duration::from_secs(5), full.recv())
        .await
        .unwrap()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop((quiet, full));

    let js = jetstream().await;
    let stream = js.get_stream(t.history_stream()).await.unwrap();
    let gone = tokio::time::timeout(Duration::from_secs(50), async {
        loop {
            let mut names = stream.consumer_names();
            if futures::StreamExt::next(&mut names).await.is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    })
    .await;
    drop(held);
    assert!(gone.is_ok(), "a dropped subscription kept its consumer");
    drop_topology(&t).await;
}

/// Only the owner creates the streams; a process that verifies is not ready
/// while they are missing or differ, and works once they are as defined.
#[tokio::test]
async fn test_only_the_owner_creates_the_topology() {
    let t = topology();
    let verify = NatsEventBus::connect(&nats_url(), t.clone(), TopologyRole::Verify).await;
    assert!(
        verify.is_err(),
        "a verifier created or accepted no topology"
    );
    let js = jetstream().await;
    assert!(js.get_stream(t.history_stream()).await.is_err());

    owner(&t).await;
    NatsEventBus::connect(&nats_url(), t.clone(), TopologyRole::Verify)
        .await
        .expect("a verifier accepts the owner's topology");

    let mut shorter = t.clone();
    shorter.history_max_age = Duration::from_secs(60);
    let differs = shorter.prepare(&js, TopologyRole::Verify).await;
    assert!(
        matches!(differs, Err(TopologyError::NotReady { .. })),
        "{differs:?}"
    );
    drop_topology(&t).await;
}

/// An owner never changes a stream that exists: one holding another
/// definition (written by a newer or differently configured owner) is not
/// ready for it and stays exactly as it is, so a stale owner cannot roll a
/// definition back between reading and writing it.
#[tokio::test]
async fn test_an_owner_never_rewrites_an_existing_stream() {
    let t = topology();
    let mut other = t.clone();
    other.history_max_age = Duration::from_secs(60);
    let js = jetstream().await;
    other.prepare(&js, TopologyRole::Own).await.unwrap();

    let refused = t.prepare(&js, TopologyRole::Own).await;
    assert!(
        matches!(refused, Err(TopologyError::NotReady { .. })),
        "{refused:?}"
    );
    let kept = js
        .get_stream(t.history_stream())
        .await
        .unwrap()
        .info()
        .await
        .unwrap()
        .config
        .max_age;
    assert_eq!(kept, Duration::from_secs(60), "an owner rewrote the stream");
    drop_topology(&t).await;
}

/// Replicas of the topology owner starting at once (each creating the
/// missing streams) both come up on the one set of streams, as defined.
#[tokio::test]
async fn test_owner_replicas_prepare_together() {
    let t = topology();
    let (a, b) = (jetstream().await, jetstream().await);
    let (first, second) = tokio::join!(
        t.prepare(&a, TopologyRole::Own),
        t.prepare(&b, TopologyRole::Own)
    );
    first.expect("first owner replica");
    second.expect("second owner replica");
    t.prepare(&a, TopologyRole::Verify)
        .await
        .expect("the streams are as defined");
    drop_topology(&t).await;
}

/// An earlier broad stream holding the subjects is refused, not changed:
/// its messages, cursors and settings stay as they are.
#[tokio::test]
async fn test_broad_earlier_stream_is_left_alone() {
    let t = topology();
    let root = t
        .history_subject(event_types::USER_CREATED)
        .unwrap()
        .split('.')
        .next()
        .unwrap()
        .to_string();
    let js = jetstream().await;
    let broad = format!("{}_EVENTS", root.to_ascii_uppercase());
    js.create_stream(stream::Config {
        name: broad.clone(),
        subjects: vec![format!("{root}.>")],
        max_age: Duration::from_secs(3600),
        ..Default::default()
    })
    .await
    .unwrap();
    js.publish(format!("{root}.user.created.v1"), "old".into())
        .await
        .unwrap()
        .await
        .unwrap();

    let refused = t.prepare(&js, TopologyRole::Own).await;
    assert!(
        matches!(&refused, Err(TopologyError::Conflict { held_by, .. }) if *held_by == broad),
        "{refused:?}"
    );
    assert_eq!(stored(&broad).await, 1, "the earlier backlog was touched");
    assert!(js.get_stream(t.history_stream()).await.is_err());
    js.delete_stream(&broad).await.unwrap();
}
