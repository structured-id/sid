use super::*;
use sid_core::models::event::event_types;

/// A budget no test event comes near.
fn budget() -> SubscriptionBudget {
    SubscriptionBudget::new(1 << 20)
}

/// A budget takes what fits, and one event larger than all of it only while
/// it holds nothing; a dropped charge gives its bytes back.
/// Bug prevented: an observer's queue bounded only in events, whatever
/// their size, or a large event that could never pass at all.
#[test]
fn test_budget_charges_what_fits() {
    let budget = SubscriptionBudget::new(100);
    let a = budget.try_charge(60).expect("fits");
    assert!(budget.try_charge(41).is_none(), "over the limit");
    let b = budget.try_charge(40).expect("fits exactly");
    assert_eq!(budget.held(), 100);
    drop((a, b));
    assert_eq!(budget.held(), 0);
    let large = budget.try_charge(500).expect("alone into an empty budget");
    assert!(budget.try_charge(1).is_none(), "nothing beside it");
    drop(large);
    assert_eq!(budget.held(), 0);
}

/// A producer that can wait is woken when room frees, not before.
/// Bug prevented: history read past the budget of a slow reader, or a
/// waiting reader never resumed.
#[tokio::test]
async fn test_budget_charge_waits_for_room() {
    let budget = SubscriptionBudget::new(100);
    let held = budget.try_charge(80).unwrap();
    let waiting = tokio::spawn({
        let budget = budget.clone();
        async move { budget.charge(50).await }
    });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(!waiting.is_finished(), "no room yet");
    drop(held);
    let charge = tokio::time::timeout(std::time::Duration::from_secs(1), waiting)
        .await
        .expect("woken by the release")
        .unwrap();
    assert_eq!(charge.size(), 50);
    assert_eq!(budget.held(), 50);
}

/// A subscriber whose budget cannot take the next event is dropped before
/// a copy of it is made; its receiver ends after what it holds, and each
/// event read and dropped gives its bytes back.
/// Bug prevented: a stopped observer's queue held up to its event count of
/// copies whatever their size.
#[tokio::test]
async fn test_subscriber_over_budget_is_dropped() {
    let bus = InProcessEventBus::new();
    let template = Event::new("test", event_types::USER_CREATED)
        .with_data(serde_json::Value::String("x".repeat(1000)));
    let event = || template.clone();
    let size = event_size(&template);
    let budget = SubscriptionBudget::new(3 * size);
    let mut rx = bus
        .subscribe(EventFilter::default(), budget.clone())
        .await
        .unwrap();
    for _ in 0..10 {
        bus.publish(event()).await.unwrap();
    }
    assert_eq!(budget.held(), 3 * size, "the peak before the first read");
    let mut held = 0;
    while rx.recv().await.is_some() {
        held += 1;
    }
    assert_eq!(held, 3);
    assert_eq!(budget.held(), 0);
    assert!(bus.subscribers.lock().unwrap().is_empty());
}

/// The in-process bus keeps no event until it is settled, so it refuses a
/// durable consumer, and the addressed work one would consume, instead of
/// handling either lossily.
#[tokio::test]
async fn test_in_process_bus_refuses_durable_consumption() {
    let bus = InProcessEventBus::new();
    let recipient = WorkRecipient::new("test").unwrap();
    let refused = bus
        .consume(DurableConsumer {
            recipient: recipient.clone(),
            event_types: vec![event_types::USER_CREATED.into()],
            ordered: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(refused, EventBusError::DurableUnsupported));
    let event = Event::new("test", event_types::USER_CREATED);
    let refused = bus
        .deliver(&recipient, event.delivery_id(&recipient), &event)
        .await
        .unwrap_err();
    assert!(matches!(refused, EventBusError::DurableUnsupported));
}

/// A delivery dropped unsettled reads as not settled; a settled one as its
/// settlement.
#[tokio::test]
async fn test_delivery_reports_its_settlement() {
    let (delivery, outcome) = Delivery::new(Event::new("test", event_types::USER_CREATED));
    delivery.settle(Settlement::Done);
    assert_eq!(outcome.await.unwrap(), Settlement::Done);
    let (delivery, outcome) = Delivery::new(Event::new("test", event_types::USER_CREATED));
    drop(delivery);
    assert!(outcome.await.is_err());
}

#[tokio::test]
async fn test_publish_to_subscriber() {
    let bus = InProcessEventBus::new();

    let filter = EventFilter {
        event_types: vec![event_types::USER_CREATED.to_string()],
        ..Default::default()
    };
    let mut rx = bus.subscribe(filter, budget()).await.unwrap();

    let event = Event::new("test", event_types::USER_CREATED).with_subject("profile/123");
    bus.publish(event).await.unwrap();

    let received = rx.recv().await.unwrap();
    assert_eq!(received.event_type, event_types::USER_CREATED);
    assert_eq!(received.subject.as_deref(), Some("profile/123"));
}

#[tokio::test]
async fn test_publish_filtered_out() {
    let bus = InProcessEventBus::new();

    let filter = EventFilter {
        event_types: vec![event_types::USER_CREATED.to_string()],
        ..Default::default()
    };
    let mut rx = bus.subscribe(filter, budget()).await.unwrap();

    // Publish a different event type
    let event = Event::new("test", event_types::SESSION_CREATED);
    bus.publish(event).await.unwrap();

    // Should not receive anything
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn test_wildcard_subscription() {
    let bus = InProcessEventBus::new();

    let filter = EventFilter {
        event_types: vec!["sid.user.*".to_string()],
        ..Default::default()
    };
    let mut rx = bus.subscribe(filter, budget()).await.unwrap();

    bus.publish(Event::new("test", event_types::USER_CREATED))
        .await
        .unwrap();
    bus.publish(Event::new("test", event_types::USER_LOCKED))
        .await
        .unwrap();
    bus.publish(Event::new("test", event_types::SESSION_CREATED))
        .await
        .unwrap();

    // Should receive 2 user events, not the session event
    let e1 = rx.recv().await.unwrap();
    assert_eq!(e1.event_type, event_types::USER_CREATED);

    let e2 = rx.recv().await.unwrap();
    assert_eq!(e2.event_type, event_types::USER_LOCKED);

    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn test_multiple_subscribers() {
    let bus = InProcessEventBus::new();

    let filter_all = EventFilter::default();
    let filter_security = EventFilter {
        event_types: vec!["sid.security.*".to_string()],
        ..Default::default()
    };

    let mut rx_all = bus.subscribe(filter_all, budget()).await.unwrap();
    let mut rx_security = bus.subscribe(filter_security, budget()).await.unwrap();

    bus.publish(Event::new("test", event_types::USER_CREATED))
        .await
        .unwrap();
    bus.publish(Event::new("test", event_types::SECURITY_BRUTE_FORCE))
        .await
        .unwrap();

    // All-subscriber gets both
    rx_all.recv().await.unwrap();
    rx_all.recv().await.unwrap();

    // Security-subscriber gets only security event
    let sec = rx_security.recv().await.unwrap();
    assert_eq!(sec.event_type, event_types::SECURITY_BRUTE_FORCE);
    assert!(rx_security.try_recv().is_err());
}

#[tokio::test]
async fn test_closed_subscriber_cleaned_up() {
    let bus = InProcessEventBus::new();

    let filter = EventFilter::default();
    let rx = bus.subscribe(filter, budget()).await.unwrap();

    // Drop receiver — channel closes
    drop(rx);

    // Publishing should not error (just cleans up)
    bus.publish(Event::new("test", event_types::USER_CREATED))
        .await
        .unwrap();

    // Verify subscriber was removed
    let subs = bus.subscribers.lock().unwrap();
    assert!(subs.is_empty());
}

/// A subscriber that stops reading holds at most its buffer: once full it
/// is dropped and its receiver ends after the buffered events, while other
/// subscribers keep receiving. It used to grow without bound.
#[tokio::test]
async fn test_lagging_subscriber_is_dropped() {
    let bus = InProcessEventBus::new();
    let mut lagging = bus
        .subscribe(EventFilter::default(), budget())
        .await
        .unwrap();
    let mut reading = bus
        .subscribe(EventFilter::default(), budget())
        .await
        .unwrap();

    for _ in 0..=SUBSCRIPTION_CAPACITY {
        bus.publish(Event::new("test", event_types::USER_CREATED))
            .await
            .unwrap();
        reading.recv().await.unwrap();
    }

    let mut buffered = 0;
    while lagging.recv().await.is_some() {
        buffered += 1;
    }
    assert_eq!(buffered, SUBSCRIPTION_CAPACITY);

    bus.publish(Event::new("test", event_types::USER_LOCKED))
        .await
        .unwrap();
    assert_eq!(
        reading.recv().await.unwrap().event_type,
        event_types::USER_LOCKED
    );
    assert_eq!(bus.subscribers.lock().unwrap().len(), 1);
}

/// A bus without history says so instead of answering an empty history.
#[tokio::test]
async fn test_replay_unsupported_is_an_error() {
    let bus = InProcessEventBus::new();
    let err = bus
        .replay(
            jiff::Timestamp::now(),
            None,
            EventFilter::default(),
            budget(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, EventBusError::ReplayUnsupported), "{err:?}");
}

#[tokio::test]
async fn test_health_check() {
    let bus = InProcessEventBus::new();
    bus.health_check().await.unwrap();
}

#[tokio::test]
async fn test_event_bus_object_safety() {
    let bus: Box<dyn EventBus> = Box::new(InProcessEventBus::new());
    bus.health_check().await.unwrap();

    let mut rx = bus
        .subscribe(EventFilter::default(), budget())
        .await
        .unwrap();
    bus.publish(Event::new("test", "test.event.v1"))
        .await
        .unwrap();
    let event = rx.recv().await.unwrap();
    assert_eq!(event.event_type, "test.event.v1");
}

#[tokio::test]
async fn test_event_bus_is_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<InProcessEventBus>();
}

#[tokio::test]
async fn test_publish_with_no_subscribers() {
    let bus = InProcessEventBus::new();
    // Should not error
    bus.publish(Event::new("test", event_types::USER_CREATED))
        .await
        .unwrap();
}
