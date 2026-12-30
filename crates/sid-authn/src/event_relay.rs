// SPDX-License-Identifier: AGPL-3.0-only
//! Relay of committed events to the event bus (transactional outbox).
//!
//! A mutation that produces a fact commits it as one item of durable work
//! ([`Event::relay`]) in its own transaction. [`EventRelayHandler`] fixes
//! where the fact goes, the receivers the deployment requires for its type
//! and the retained history, and records that plan on the item before it
//! sends anything; a later configuration never changes it. It then hands the
//! fact to each destination on its own and records together how far each got,
//! so a retry sends it only where it is not accepted yet. Every handoff keeps
//! its id across retries, so the bus stores a republication once.
//!
//! Work a producer addresses to one receiver ([`Event::deliver`]) needs no
//! plan: [`EventDeliveryHandler`] hands it on.

use crate::work_runner::{RetrySchedule, WorkHandler, WorkOutcome};
use async_trait::async_trait;
use sid_core::models::{
    ClaimedWork, EVENT_DELIVERY_KIND, EVENT_RELAY_KIND, EndedWork, Event, EventDelivery,
    EventFamily, EventPlan, EventRelay, EventRoute, HandoffState, NewWork, RequiredReceiver,
    WorkKind, addressed_events_mark, event_route,
};
use sid_plugin::WorkStore;
use sid_plugin::event_bus::{EventBus, EventBusError, EventBusResult};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::OnceCell;

/// Delays between publish attempts: quick at first, then hourly while the
/// bus stays unavailable.
pub const RELAY_RETRY: RetrySchedule = RetrySchedule::new(&[
    Duration::from_secs(1),
    Duration::from_secs(5),
    Duration::from_secs(30),
    Duration::from_secs(120),
    Duration::from_secs(600),
    Duration::from_secs(3600),
]);

/// Relay an event that no state change carries (a refused sign-in) as
/// durable work of its own.
pub async fn relay_observed<S: WorkStore + ?Sized>(
    store: &S,
    event: &Event,
) -> sid_core::Result<()> {
    store.enqueue_work(&event.relay()).await.map(|_| ())
}

/// How long a fact every destination accepted keeps its item. Until then the
/// item keeps the same fact, owed again by its source, from being announced
/// twice: a source that repeats itself stops within this time.
pub const RELAYED_FACT_RETENTION: jiff::SignedDuration = jiff::SignedDuration::from_hours(7 * 24);

/// Drop the facts relayed more than [`RELAYED_FACT_RETENTION`] before `now`.
/// A fact some destination has not accepted stays, failed or still owed.
/// Returns how many were dropped. Idempotent, so replicas may run it at once.
pub async fn purge_relayed_facts<S: WorkStore + ?Sized>(
    store: &S,
    now: jiff::Timestamp,
) -> sid_core::Result<u64> {
    let kind = WorkKind::new(EVENT_RELAY_KIND).expect("the relay kind is valid");
    let before = now - RELAYED_FACT_RETENTION;
    store
        .purge_ended_work(&kind, EndedWork::AllButFailed, before)
        .await
}

/// How far a handoff the bus answered with `error` got.
fn state_after(error: &EventBusError) -> HandoffState {
    match error {
        // Neither changes by retrying: the route is not carried, or this bus
        // keeps no addressed work at all (the in-process bus).
        EventBusError::Unroutable(_) | EventBusError::DurableUnsupported => HandoffState::Refused,
        EventBusError::Unacknowledged(_) => HandoffState::Unconfirmed,
        _ => HandoffState::Owed,
    }
}

/// Hands each committed fact to the receivers it is owed to and to the
/// history.
pub struct EventRelayHandler {
    kind: WorkKind,
    bus: Arc<dyn EventBus>,
    work: Arc<dyn WorkStore>,
    receivers: Vec<RequiredReceiver>,
    /// The family of the facts this producer relays; its bus carries no
    /// other.
    family: EventFamily,
    /// Set once this process knows the store records that it addressed facts.
    marked: OnceCell<()>,
}

impl EventRelayHandler {
    /// A relay of the identity facts in `work` onto `bus`, owing them to the
    /// `receivers` that require their types.
    pub fn new(
        bus: Arc<dyn EventBus>,
        work: Arc<dyn WorkStore>,
        receivers: Vec<RequiredReceiver>,
    ) -> Self {
        Self {
            kind: WorkKind::new(EVENT_RELAY_KIND).expect("the relay kind is valid"),
            bus,
            work,
            receivers,
            family: EventFamily::Identity,
            marked: OnceCell::new(),
        }
    }

    /// The same relay for the facts of `family` (a private platform
    /// producer relays platform facts on its own platform bus).
    pub fn for_family(self, family: EventFamily) -> Self {
        Self { family, ..self }
    }

    /// Fix where `event` goes and record it on its claimed `work`. Nothing
    /// was sent before this, so an attempt cut short leaves no receiver
    /// that a later configuration could drop or add.
    async fn fix_plan(&self, work: &ClaimedWork, event: &Event) -> Result<EventPlan, WorkOutcome> {
        let plan = EventPlan::owing(
            self.receivers
                .iter()
                .filter(|r| r.requires(&event.event_type))
                .map(|r| r.recipient.clone()),
        );
        // Stored before the first handoff it accounts for.
        if !plan.receivers.is_empty() {
            self.marked
                .get_or_try_init(|| async {
                    self.work
                        .enqueue_work(&addressed_events_mark())
                        .await
                        .map(|_| ())
                })
                .await
                .map_err(|e| WorkOutcome::Retry(format!("mark addressed events: {e}")))?;
        }
        match self
            .work
            .record_work_plan(work.id, work.generation, &payload(event, &plan))
            .await
        {
            Ok(true) => Ok(plan),
            // Another worker holds the item and follows its own plan; this
            // outcome is refused with the claim.
            Ok(false) => Err(WorkOutcome::Retry("the claim lapsed".into())),
            Err(e) => Err(WorkOutcome::Retry(format!("plan: {e}"))),
        }
    }
}

/// The item's payload with `plan` as far as it got.
fn payload(event: &Event, plan: &EventPlan) -> Vec<u8> {
    serde_json::to_vec(&EventRelay {
        event: event.clone(),
        plan: Some(plan.clone()),
    })
    .expect("an event and its plan serialize")
}

/// Record on `state` how a handoff to `destination` ended.
fn settle(
    state: &mut HandoffState,
    destination: &str,
    answer: EventBusResult<()>,
    errors: &mut Vec<String>,
) {
    *state = match answer {
        Ok(()) => HandoffState::Accepted,
        Err(e) => {
            errors.push(format!("{destination}: {e}"));
            state_after(&e)
        }
    };
}

#[async_trait]
impl WorkHandler for EventRelayHandler {
    fn kind(&self) -> &WorkKind {
        &self.kind
    }

    fn retry_schedule(&self) -> RetrySchedule {
        RELAY_RETRY
    }

    /// The failed work is the durable record of an event the bus never
    /// accepted; no further event is raised through the bus that failed.
    fn on_dead(&self, _work: &ClaimedWork, _error: &str) -> Option<NewWork> {
        None
    }

    async fn handle(&self, work: &ClaimedWork) -> WorkOutcome {
        let EventRelay { event, plan } = match serde_json::from_slice(&work.payload) {
            Ok(relay) => relay,
            Err(e) => return WorkOutcome::Permanent(format!("malformed relayed event: {e}")),
        };
        if event_route(&event.event_type) != Some(EventRoute::Fact(self.family)) {
            return WorkOutcome::Permanent(format!(
                "{} is not a registered {} fact",
                event.event_type,
                self.family.as_str()
            ));
        }
        let mut plan = match plan {
            Some(plan) => plan,
            None => match self.fix_plan(work, &event).await {
                Ok(plan) => plan,
                Err(outcome) => return outcome,
            },
        };

        // A retry leaves a refusal as it is. The item is run with nothing
        // open left in its plan only when its failure is replayed, which
        // asks the destinations that refused again.
        let replayed = !plan.states().any(HandoffState::is_open);
        // Independent destinations: one that fails holds up no other.
        let mut errors = Vec::new();
        for handoff in &mut plan.receivers {
            let to = handoff.recipient.as_str();
            if handoff.state.is_open() || (replayed && handoff.state == HandoffState::Refused) {
                let id = event.delivery_id(&handoff.recipient);
                let answer = self.bus.deliver(&handoff.recipient, id, &event).await;
                settle(&mut handoff.state, to, answer, &mut errors);
            } else if handoff.state == HandoffState::Refused {
                errors.push(format!("{to}: refused before"));
            }
        }
        if plan.history.is_open() || (replayed && plan.history == HandoffState::Refused) {
            let answer = self.bus.publish(event.clone()).await;
            settle(&mut plan.history, "history", answer, &mut errors);
        } else if plan.history == HandoffState::Refused {
            errors.push("history: refused before".into());
        }
        if errors.is_empty() {
            return WorkOutcome::Done(Some(format!(
                "published; handed to {} receivers",
                plan.receivers.len()
            )));
        }
        WorkOutcome::Partial {
            progress: payload(&event, &plan),
            error: errors.join("; "),
            ambiguous: plan.states().any(|s| s == HandoffState::Unconfirmed),
            retry: plan.states().any(HandoffState::is_open),
        }
    }
}

/// Hands each addressed event to its receiver.
pub struct EventDeliveryHandler {
    kind: WorkKind,
    bus: Arc<dyn EventBus>,
}

impl EventDeliveryHandler {
    pub fn new(bus: Arc<dyn EventBus>) -> Self {
        Self {
            kind: WorkKind::new(EVENT_DELIVERY_KIND).expect("the delivery kind is valid"),
            bus,
        }
    }
}

#[async_trait]
impl WorkHandler for EventDeliveryHandler {
    fn kind(&self) -> &WorkKind {
        &self.kind
    }

    fn retry_schedule(&self) -> RetrySchedule {
        RELAY_RETRY
    }

    /// The failed work is the durable record of a handoff the bus never
    /// accepted.
    fn on_dead(&self, _work: &ClaimedWork, _error: &str) -> Option<NewWork> {
        None
    }

    async fn handle(&self, work: &ClaimedWork) -> WorkOutcome {
        let delivery: EventDelivery = match serde_json::from_slice(&work.payload) {
            Ok(delivery) => delivery,
            Err(e) => return WorkOutcome::Permanent(format!("malformed delivery: {e}")),
        };
        // The work id is the delivery's identity, so the bus keeps one copy
        // however often this attempt is repeated.
        let Err(e) = self
            .bus
            .deliver(&delivery.recipient, work.id, &delivery.event)
            .await
        else {
            return WorkOutcome::Done(None);
        };
        let error = format!("deliver: {e}");
        match state_after(&e) {
            HandoffState::Refused => WorkOutcome::Permanent(error),
            HandoffState::Unconfirmed => WorkOutcome::Ambiguous(error),
            _ => WorkOutcome::Retry(error),
        }
    }
}

#[cfg(test)]
mod tests;
