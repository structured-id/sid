// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use crate::work_runner::{RunnerConfig, WorkRunner};
use sid_core::models::event::event_types;
use sid_core::models::{
    EVENT_ADDRESSED_KIND, EndedWork, EventFilter, WorkFailure, WorkId, WorkRecipient, WorkRecord,
    WorkReplay, WorkState,
};
use sid_storage::sqlite::SqliteBackend;
use std::collections::HashMap;
use std::sync::Mutex;
use tokio::sync::mpsc;

fn recipient(name: &str) -> WorkRecipient {
    WorkRecipient::new(name).unwrap()
}

/// What a bus was sent, one entry per attempt: `history`, or the receiver
/// with the delivery id. A destination in `answers` gives its errors in
/// turn, then accepts.
#[derive(Default)]
struct ScriptedBus {
    sent: Mutex<Vec<(String, WorkId, Event)>>,
    answers: Mutex<HashMap<&'static str, Vec<EventBusError>>>,
}

impl ScriptedBus {
    fn answering(
        answers: impl IntoIterator<Item = (&'static str, Vec<EventBusError>)>,
    ) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.into_iter().collect()),
            ..Self::default()
        })
    }

    fn take(&self, destination: &str, id: WorkId, event: &Event) -> EventBusResult<()> {
        self.sent
            .lock()
            .unwrap()
            .push((destination.to_owned(), id, event.clone()));
        match self.answers.lock().unwrap().get_mut(destination) {
            Some(errors) if !errors.is_empty() => Err(errors.remove(0)),
            _ => Ok(()),
        }
    }

    /// The destinations sent to, in order.
    fn destinations(&self) -> Vec<String> {
        let sent = self.sent.lock().unwrap();
        sent.iter().map(|(to, ..)| to.clone()).collect()
    }
}

#[async_trait]
impl EventBus for ScriptedBus {
    async fn publish(&self, event: Event) -> EventBusResult<()> {
        self.take("history", event.relay_id(), &event)
    }
    async fn deliver(
        &self,
        recipient: &WorkRecipient,
        delivery: WorkId,
        event: &Event,
    ) -> EventBusResult<()> {
        self.take(recipient.as_str(), delivery, event)
    }
    async fn subscribe(
        &self,
        _: EventFilter,
        _: sid_plugin::event_bus::SubscriptionBudget,
    ) -> EventBusResult<mpsc::Receiver<sid_plugin::event_bus::Observed>> {
        Err(EventBusError::SubscribeFailed("not observed".into()))
    }
    async fn health_check(&self) -> EventBusResult<()> {
        Ok(())
    }
}

fn down() -> EventBusError {
    EventBusError::PublishFailed("broker unreachable".into())
}

fn unacknowledged() -> EventBusError {
    EventBusError::Unacknowledged("no reply".into())
}

async fn store() -> Arc<SqliteBackend> {
    Arc::new(SqliteBackend::new_in_memory().await.unwrap())
}

fn every(name: &str) -> RequiredReceiver {
    RequiredReceiver {
        recipient: recipient(name),
        event_types: Vec::new(),
    }
}

fn receivers() -> Vec<RequiredReceiver> {
    vec![
        every("sid-notify"),
        RequiredReceiver {
            recipient: recipient("scim"),
            event_types: vec!["sid.scim.*".into()],
        },
    ]
}

fn relay(bus: &Arc<ScriptedBus>, store: &Arc<SqliteBackend>) -> EventRelayHandler {
    EventRelayHandler::new(bus.clone(), store.clone(), receivers())
}

const LEASE: Duration = Duration::from_secs(60);

async fn claim(store: &SqliteBackend, handler: &dyn WorkHandler) -> ClaimedWork {
    let mut claimed = store
        .claim_work(std::slice::from_ref(handler.kind()), "w", 1, LEASE)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1, "one item was due");
    claimed.remove(0)
}

/// Run the one due item of `handler`'s kind and record its outcome as the
/// runner does, a retry being due at once.
async fn attempt(store: &SqliteBackend, handler: &dyn WorkHandler) -> WorkOutcome {
    let work = claim(store, handler).await;
    let outcome = handler.handle(&work).await;
    let past = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(5);
    let failed = |error: &str, ambiguous, retry: bool, progress| WorkFailure {
        error: error.to_owned(),
        ambiguous,
        retry_at: retry.then_some(past),
        on_dead: None,
        cancelled: false,
        progress,
    };
    let failure = match &outcome {
        WorkOutcome::Done(result) => {
            let done = store
                .complete_work(work.id, work.generation, result.as_deref())
                .await;
            assert!(done.unwrap());
            return outcome;
        }
        WorkOutcome::Retry(e) => failed(e, false, true, None),
        WorkOutcome::Permanent(e) => failed(e, false, false, None),
        WorkOutcome::Partial {
            progress,
            error,
            ambiguous,
            retry,
        } => failed(error, *ambiguous, *retry, Some(progress.clone())),
        other => panic!("unexpected outcome {other:?}"),
    };
    assert!(
        store
            .fail_work(work.id, work.generation, &failure)
            .await
            .unwrap()
    );
    outcome
}

async fn record(store: &SqliteBackend, id: WorkId) -> WorkRecord {
    store.get_work(id).await.unwrap().expect("the item is kept")
}

/// The plan recorded on `event`'s item.
async fn plan_of(store: &SqliteBackend, event: &Event) -> Option<EventPlan> {
    let stored = store.export_work().await.unwrap();
    let item = stored
        .iter()
        .find(|w| w.record.id == event.relay_id())
        .expect("the item is kept");
    serde_json::from_slice::<EventRelay>(&item.payload)
        .unwrap()
        .plan
}

/// The kinds of all stored work, sorted.
async fn kinds(store: &SqliteBackend) -> Vec<String> {
    let mut kinds: Vec<String> = store
        .export_work()
        .await
        .unwrap()
        .iter()
        .map(|w| w.record.kind.as_str().to_owned())
        .collect();
    kinds.sort_unstable();
    kinds
}

/// One item carries a fact to every receiver that requires its type, each
/// under its own delivery id, and to the history. A second fact adds one
/// item, and the store's mark of addressed facts stays one.
/// Bug prevented: a plan item and an item per receiver for every fact.
#[tokio::test]
async fn one_item_carries_a_fact_to_every_destination() {
    let (bus, store) = (Arc::new(ScriptedBus::default()), store().await);
    let event = Event::new("src", event_types::SCIM_USER_PROVISIONED).with_subject("profile/p");
    store.enqueue_work(&event.relay()).await.unwrap();
    let outcome = attempt(&store, &relay(&bus, &store)).await;
    assert!(matches!(outcome, WorkOutcome::Done(_)), "{outcome:?}");
    {
        let sent = bus.sent.lock().unwrap();
        let to: Vec<_> = sent.iter().map(|(to, id, _)| (to.as_str(), *id)).collect();
        assert_eq!(
            to,
            [
                ("sid-notify", event.delivery_id(&recipient("sid-notify"))),
                ("scim", event.delivery_id(&recipient("scim"))),
                ("history", event.relay_id()),
            ]
        );
        for (_, _, carried) in sent.iter() {
            assert_eq!(carried.id, event.id);
            assert_eq!(carried.subject.as_deref(), Some("profile/p"));
        }
    }
    // Another process: it does not know the mark is there.
    let other = Event::new("src", event_types::SESSION_REVOKED);
    store.enqueue_work(&other.relay()).await.unwrap();
    attempt(&store, &relay(&bus, &store)).await;
    assert_eq!(
        kinds(&store).await,
        [EVENT_ADDRESSED_KIND, EVENT_RELAY_KIND, EVENT_RELAY_KIND]
    );
    assert_eq!(
        bus.destinations()[3..],
        ["sid-notify", "history"],
        "a receiver got a type it does not require"
    );
}

/// A fact no receiver requires is still published, and leaves no mark: such
/// an installation may move to a bus without addressed work. Its plan
/// without receivers is fixed all the same, not taken for an unfixed one.
#[tokio::test]
async fn a_fact_without_receivers_is_published_and_marks_nothing() {
    let (bus, store) = (Arc::new(ScriptedBus::default()), store().await);
    let event = Event::new("src", event_types::USER_CREATED);
    store.enqueue_work(&event.relay()).await.unwrap();
    assert_eq!(plan_of(&store, &event).await, None);
    let handler = EventRelayHandler::new(bus.clone(), store.clone(), Vec::new());
    attempt(&store, &handler).await;
    assert_eq!(bus.destinations(), ["history"]);
    assert_eq!(kinds(&store).await, [EVENT_RELAY_KIND]);
    let plan = plan_of(&store, &event).await.expect("the plan was fixed");
    assert!(plan.receivers.is_empty());
}

/// The plan is stored before anything is sent. An attempt cut short after
/// its first handoff is taken over under another configuration: the planned
/// receivers get the fact, the one added later does not.
/// Bug prevented: a receiver lost, or a later one served, because the plan
/// was made again.
#[tokio::test]
async fn an_attempt_cut_short_leaves_the_plan_it_fixed() {
    /// Hangs once the first receiver was served, telling so.
    struct Cut(Arc<ScriptedBus>, tokio::sync::Notify);
    #[async_trait]
    impl EventBus for Cut {
        async fn publish(&self, _: Event) -> EventBusResult<()> {
            unreachable!("cut before the history")
        }
        async fn deliver(
            &self,
            to: &WorkRecipient,
            id: WorkId,
            event: &Event,
        ) -> EventBusResult<()> {
            self.0.take(to.as_str(), id, event)?;
            self.1.notify_one();
            std::future::pending().await
        }
        async fn subscribe(
            &self,
            _: EventFilter,
            _: sid_plugin::event_bus::SubscriptionBudget,
        ) -> EventBusResult<mpsc::Receiver<sid_plugin::event_bus::Observed>> {
            unreachable!()
        }
        async fn health_check(&self) -> EventBusResult<()> {
            Ok(())
        }
    }
    let (bus, store) = (Arc::new(ScriptedBus::default()), store().await);
    let event = Event::new("src", event_types::SCIM_USER_PROVISIONED);
    store.enqueue_work(&event.relay()).await.unwrap();
    let cut = Arc::new(Cut(bus.clone(), tokio::sync::Notify::new()));
    let handler = EventRelayHandler::new(cut.clone(), store.clone(), receivers());
    let lease = Duration::from_millis(200);
    let work = store
        .claim_work(std::slice::from_ref(handler.kind()), "w", 1, lease)
        .await
        .unwrap()
        .remove(0);
    tokio::select! {
        outcome = handler.handle(&work) => panic!("ended with {outcome:?}"),
        () = cut.1.notified() => {}
    }
    let planned = plan_of(&store, &event).await.expect("sent before planned");
    assert_eq!(planned.receivers.len(), 2);

    tokio::time::sleep(lease * 2).await;
    let changed = EventRelayHandler::new(bus.clone(), store.clone(), vec![every("audit-sink")]);
    let outcome = attempt(&store, &changed).await;
    assert!(matches!(outcome, WorkOutcome::Done(_)), "{outcome:?}");
    // The first handoff was not recorded, so it is repeated under its id.
    assert_eq!(
        bus.destinations(),
        ["sid-notify", "sid-notify", "scim", "history"]
    );
}

/// A worker whose claim lapsed before it recorded its plan sends nothing:
/// the item belongs to another worker, whose plan stands.
#[tokio::test]
async fn a_lapsed_claim_fixes_no_plan_and_sends_nothing() {
    let (bus, store) = (Arc::new(ScriptedBus::default()), store().await);
    let event = Event::new("src", event_types::USER_CREATED);
    store.enqueue_work(&event.relay()).await.unwrap();
    let handler = relay(&bus, &store);
    let mut stale = claim(&store, &handler).await;
    stale.generation -= 1;
    let outcome = handler.handle(&stale).await;
    assert!(matches!(outcome, WorkOutcome::Retry(_)), "{outcome:?}");
    assert!(bus.destinations().is_empty());
    assert_eq!(plan_of(&store, &event).await, None);
}

/// Through the runner: a destination that fails holds up no other, and the
/// next attempt goes to it alone, under the same id.
/// Bug prevented: every retry sending the fact again to the receivers that
/// had taken it.
#[tokio::test]
async fn a_retry_goes_only_where_the_fact_is_not_accepted() {
    let bus = ScriptedBus::answering([("sid-notify", vec![unacknowledged()])]);
    let store = store().await;
    let event = Event::new("src", event_types::SCIM_USER_PROVISIONED);
    store.enqueue_work(&event.relay()).await.unwrap();
    let runner = WorkRunner::new(
        store.clone(),
        "w",
        vec![Arc::new(relay(&bus, &store))],
        RunnerConfig {
            scan_interval: Duration::from_millis(20),
            ..RunnerConfig::default()
        },
    )
    .unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let running = tokio::spawn(runner.run(async move { stopped.await.unwrap_or(()) }));
    let settled = |state: WorkState, attempts: u32| {
        let (store, id) = (store.clone(), event.relay_id());
        async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            loop {
                let item = record(&store, id).await;
                if item.state == state && item.attempts == attempts {
                    return item;
                }
                assert!(tokio::time::Instant::now() < deadline, "{item:?}");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    };
    let first = settled(WorkState::Pending, 1).await;
    assert!(first.ambiguous, "a lost acknowledgement read as a refusal");
    let plan = plan_of(&store, &event).await.unwrap();
    let states: Vec<HandoffState> = plan.states().collect();
    assert_eq!(
        states,
        [
            HandoffState::Unconfirmed,
            HandoffState::Accepted,
            HandoffState::Accepted
        ]
    );
    settled(WorkState::Completed, 2).await;
    stop.send(()).unwrap();
    running.await.unwrap();
    assert_eq!(
        bus.destinations(),
        ["sid-notify", "scim", "history", "sid-notify"]
    );
    let sent = bus.sent.lock().unwrap();
    assert_eq!(
        sent[0].1, sent[3].1,
        "the repeated handoff has a new identity"
    );
}

/// A destination the bus refused for good, a receiver or the history, is not
/// asked again while another is still retried, and ends the item failed once
/// nothing else is owed. Only a replay asks it again, and it alone.
/// Bug prevented: the retry of an unreachable destination repeating a refused
/// one, whose terminal refusal a later answer then erased.
#[tokio::test]
async fn a_refused_destination_is_asked_again_only_by_a_replay() {
    for (refusing, unreachable) in [("scim", "history"), ("history", "scim")] {
        // Refused once: asked again, it would accept.
        let bus = ScriptedBus::answering([
            (refusing, vec![EventBusError::Unroutable("t".into())]),
            (unreachable, vec![down()]),
        ]);
        let store = store().await;
        let event = Event::new("src", event_types::SCIM_USER_PROVISIONED);
        store.enqueue_work(&event.relay()).await.unwrap();
        let handler = relay(&bus, &store);

        attempt(&store, &handler).await;
        let item = record(&store, event.relay_id()).await;
        assert_eq!(item.state, WorkState::Pending, "{unreachable} is owed");
        let first = bus.destinations().len();
        assert_eq!(first, 3);
        attempt(&store, &handler).await;
        assert_eq!(bus.destinations()[first..], [unreachable]);
        let item = record(&store, event.relay_id()).await;
        assert_eq!(item.state, WorkState::Failed);
        let error = item.last_error.unwrap();
        assert!(error.starts_with(refusing), "{error}");

        assert_eq!(
            store
                .replay_failed_work(event.relay_id(), handler.kind())
                .await
                .unwrap(),
            WorkReplay::Owed
        );
        let outcome = attempt(&store, &handler).await;
        assert!(matches!(outcome, WorkOutcome::Done(_)), "{outcome:?}");
        assert_eq!(bus.destinations()[first + 1..], [refusing]);
    }
}

/// Only registered identity facts are relayed: addressed work, a platform
/// fact and an unknown type fail visibly, planning and sending nothing.
#[tokio::test]
async fn the_relay_refuses_what_is_not_an_identity_fact() {
    let (bus, store) = (Arc::new(ScriptedBus::default()), store().await);
    for event_type in [
        event_types::PASSWORD_HISTORY_OWNER_PURGED,
        event_types::ORG_TRIAL_ACTIVATED,
        "sid.unknown.v1",
    ] {
        let event = Event::new("src", event_type);
        store.enqueue_work(&event.relay()).await.unwrap();
        let outcome = attempt(&store, &relay(&bus, &store)).await;
        assert!(
            matches!(outcome, WorkOutcome::Permanent(_)),
            "{event_type}: {outcome:?}"
        );
        assert_eq!(plan_of(&store, &event).await, None, "{event_type}");
    }
    assert!(bus.destinations().is_empty());
}

/// The fact a profile revocation owes is relayed as an identity fact.
/// Bug prevented: an unregistered type, failed by the relay, so no
/// revocation ever reached the event history or its receivers.
#[tokio::test]
async fn a_revocation_fact_is_relayed() {
    let (bus, store) = (Arc::new(ScriptedBus::default()), store().await);
    let event = Event::new("src", event_types::REVOCATION_EXECUTED);
    store.enqueue_work(&event.relay()).await.unwrap();
    attempt(&store, &relay(&bus, &store)).await;
    assert_eq!(bus.destinations(), ["sid-notify", "history"]);
}

/// A platform producer's relay carries platform facts to its required
/// receivers and refuses identity facts, as the identity relay refuses
/// platform ones: each family's facts travel only on their own bus.
#[tokio::test]
async fn a_platform_relay_carries_platform_facts_only() {
    let (bus, store) = (Arc::new(ScriptedBus::default()), store().await);
    let platform = relay(&bus, &store).for_family(EventFamily::Platform);
    let trial = Event::new("sid-ee-saas", event_types::ORG_TRIAL_ACTIVATED);
    store.enqueue_work(&trial.relay()).await.unwrap();
    attempt(&store, &platform).await;
    assert_eq!(bus.destinations(), ["sid-notify", "history"]);

    let identity = Event::new("src", event_types::SESSION_REVOKED);
    store.enqueue_work(&identity.relay()).await.unwrap();
    let outcome = attempt(&store, &platform).await;
    assert!(matches!(outcome, WorkOutcome::Permanent(_)), "{outcome:?}");
}

/// A payload that is not an event can never be relayed.
#[tokio::test]
async fn a_malformed_relay_is_permanent() {
    let (bus, store) = (Arc::new(ScriptedBus::default()), store().await);
    let mut work = Event::new("src", event_types::USER_CREATED).relay();
    work.payload = b"not json".to_vec();
    store.enqueue_work(&work).await.unwrap();
    let outcome = attempt(&store, &relay(&bus, &store)).await;
    assert!(matches!(outcome, WorkOutcome::Permanent(_)), "{outcome:?}");
}

/// Addressed work goes to its one receiver under the work's id, which is the
/// delivery id, so a repeated attempt is held once by the bus. An outage
/// retries it, a lost acknowledgement retries it as ambiguous; a type the
/// bus does not carry, a bus that keeps no addressed work and a payload that
/// is no delivery end it visibly.
#[tokio::test]
async fn addressed_work_outcomes() {
    let event = Event::new("src", event_types::PASSWORD_HISTORY_OWNER_PURGED);
    let evaluator = recipient("evaluator");
    let store = store().await;
    store
        .enqueue_work(&event.deliver(&evaluator))
        .await
        .unwrap();
    let bus = ScriptedBus::answering([(
        "evaluator",
        vec![
            down(),
            unacknowledged(),
            EventBusError::Unroutable("t".into()),
            EventBusError::DurableUnsupported,
        ],
    )]);
    let handler = EventDeliveryHandler::new(bus.clone());
    let mut work = claim(&store, &handler).await;
    assert!(matches!(handler.handle(&work).await, WorkOutcome::Retry(_)));
    assert!(matches!(
        handler.handle(&work).await,
        WorkOutcome::Ambiguous(_)
    ));
    for _ in 0..2 {
        let outcome = handler.handle(&work).await;
        assert!(matches!(outcome, WorkOutcome::Permanent(_)), "{outcome:?}");
    }
    assert_eq!(handler.handle(&work).await, WorkOutcome::Done(None));
    for (to, id, carried) in bus.sent.lock().unwrap().iter() {
        assert_eq!((to.as_str(), *id), ("evaluator", work.id));
        assert_eq!(*id, event.delivery_id(&evaluator));
        assert_eq!(carried.id, event.id);
    }
    work.payload = b"{}".to_vec();
    let outcome = handler.handle(&work).await;
    assert!(matches!(outcome, WorkOutcome::Permanent(_)), "{outcome:?}");
}

/// An observed event is stored as its own relay work, under the event's own
/// relay id, so observing it again stores nothing new.
#[tokio::test]
async fn an_observed_event_is_stored_as_its_relay() {
    let store = store().await;
    let event = Event::new("src", event_types::SECURITY_BRUTE_FORCE);
    relay_observed(store.as_ref(), &event).await.unwrap();
    relay_observed(store.as_ref(), &event).await.unwrap();
    assert_eq!(kinds(&store).await, [EVENT_RELAY_KIND]);
    record(&store, event.relay_id()).await;
}

/// The mark of addressed facts is never claimable, not even by a worker that
/// asks for its kind, and no purge of ended work drops it.
#[tokio::test]
async fn the_mark_of_addressed_facts_stays() {
    let store = store().await;
    let mark = addressed_events_mark();
    assert!(store.enqueue_work(&mark).await.unwrap());
    assert!(!store.enqueue_work(&addressed_events_mark()).await.unwrap());
    let kind = std::slice::from_ref(&mark.kind);
    assert!(
        store
            .claim_work(kind, "w", 1, LEASE)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(!store.has_due_work().await.unwrap());
    let later = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
    let purged = store.purge_ended_work(&mark.kind, EndedWork::Any, later);
    assert_eq!(purged.await.unwrap(), 0);
    assert!(store.has_work_of_kind(&mark.kind).await.unwrap());
}

/// A fact that reached every destination goes after its retention. One still
/// owed, one that failed and the mark stay.
#[tokio::test]
async fn relayed_facts_go_after_their_retention() {
    let refused = vec![EventBusError::Unroutable("t".into())];
    let (bus, store) = (ScriptedBus::answering([("scim", refused)]), store().await);
    let handler = relay(&bus, &store);
    let failed = Event::new("src", event_types::SCIM_USER_PROVISIONED);
    let relayed = Event::new("src", event_types::USER_CREATED);
    let owed = Event::new("src", event_types::USER_CREATED);
    for event in [&failed, &relayed] {
        store.enqueue_work(&event.relay()).await.unwrap();
        attempt(&store, &handler).await;
    }
    store.enqueue_work(&owed.relay()).await.unwrap();

    let now = jiff::Timestamp::now();
    let purge = async |now| purge_relayed_facts(store.as_ref(), now).await.unwrap();
    assert_eq!(purge(now).await, 0);
    let later = now + RELAYED_FACT_RETENTION + jiff::SignedDuration::from_mins(1);
    assert_eq!(purge(later).await, 1);
    assert!(store.get_work(relayed.relay_id()).await.unwrap().is_none());
    assert_eq!(
        kinds(&store).await,
        [EVENT_ADDRESSED_KIND, EVENT_RELAY_KIND, EVENT_RELAY_KIND]
    );
}

/// A broker that stays down, or a work stream that stays full, never ends a
/// required handoff: at the relay's slowest pace its attempts outlast a
/// century, so it is still pending when the broker returns.
#[test]
fn the_relay_budget_outlasts_any_outage() {
    let slowest = RELAY_RETRY.after(u32::MAX).as_secs();
    let lasts = u64::from(sid_core::models::EVENT_RELAY_ATTEMPTS) * slowest;
    assert!(
        lasts > 100 * 365 * 86_400,
        "a handoff gives up after {lasts} s"
    );
}
