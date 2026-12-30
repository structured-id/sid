// SPDX-License-Identifier: AGPL-3.0-only
//! Event bus abstraction for internal event publishing and subscription.
//!
//! All SID binaries publish domain events through the EventBus.
//! Implementations:
//! - embedded: in-process channel (single binary)
//! - external: NATS JetStream client
//!
//! Events follow CloudEvents 1.0 format (CNCF standard).

use async_trait::async_trait;
use sid_core::models::WorkId;
use sid_core::models::event::{Event, EventFilter, WorkRecipient};
use thiserror::Error;
use tokio::sync::mpsc;

/// Events a subscription buffers before its producer waits (NATS) or the
/// subscriber is dropped as lagging (in-process).
pub const SUBSCRIPTION_CAPACITY: usize = 1024;

/// Bytes an event counts against a [`SubscriptionBudget`]: the length of its
/// JSON form, the form NATS carries it in. Counted without building it.
pub fn event_size(event: &Event) -> usize {
    struct Counted(usize);
    impl std::io::Write for Counted {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counted = Counted(0);
    // An `Event` (strings, a timestamp and a JSON value) always serializes.
    serde_json::to_writer(&mut counted, event).expect("an event serializes");
    counted.0
}

/// The bytes one observer's events may occupy on their way to it: in the
/// subscription's queue, in the observer's own buffers, until it takes
/// each. One budget covers the whole path, so moving an event along it
/// never waits for room the event itself holds. An event larger than the
/// whole budget is still admitted alone, into an empty budget.
#[derive(Debug, Clone)]
pub struct SubscriptionBudget(std::sync::Arc<BudgetState>);

#[derive(Debug)]
struct BudgetState {
    held: std::sync::atomic::AtomicUsize,
    limit: usize,
    freed: tokio::sync::Notify,
}

impl SubscriptionBudget {
    /// A budget of `limit` bytes.
    pub fn new(limit: usize) -> Self {
        Self(std::sync::Arc::new(BudgetState {
            held: std::sync::atomic::AtomicUsize::new(0),
            limit,
            freed: tokio::sync::Notify::new(),
        }))
    }

    /// Charge `size` bytes if they fit, or if nothing is held.
    pub fn try_charge(&self, size: usize) -> Option<Charge> {
        use std::sync::atomic::Ordering;
        let state = &self.0;
        state
            .held
            .try_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                let fits = held
                    .checked_add(size)
                    .is_some_and(|total| total <= state.limit);
                (held == 0 || fits).then(|| held + size)
            })
            .ok()
            .map(|_| Charge {
                budget: self.clone(),
                size,
            })
    }

    /// Charge `size` bytes, waiting until they fit (see [`Self::try_charge`]).
    pub async fn charge(&self, size: usize) -> Charge {
        loop {
            let freed = self.0.freed.notified();
            tokio::pin!(freed);
            // Registered before the attempt: a release between the attempt
            // and the wait is not missed.
            freed.as_mut().enable();
            if let Some(charge) = self.try_charge(size) {
                return charge;
            }
            freed.await;
        }
    }

    /// The bytes now held.
    pub fn held(&self) -> usize {
        self.0.held.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// Bytes of a [`SubscriptionBudget`] one event holds, released when the
/// event is dropped wherever along the path that happens.
#[derive(Debug)]
pub struct Charge {
    budget: SubscriptionBudget,
    size: usize,
}

impl Charge {
    /// The bytes charged.
    pub fn size(&self) -> usize {
        self.size
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        let state = &self.budget.0;
        state
            .held
            .fetch_sub(self.size, std::sync::atomic::Ordering::AcqRel);
        state.freed.notify_waiters();
    }
}

/// An event on its way to one observer, holding its share of the
/// observer's [`SubscriptionBudget`] until it is dropped.
#[derive(Debug)]
pub struct Observed {
    pub event: Event,
    pub charge: Charge,
}

/// A replay's events, and whether its window was read whole: `complete`
/// resolves `Ok` only after the last event of the window was sent; an error
/// means the history read ended early.
#[derive(Debug)]
pub struct Replayed {
    pub events: mpsc::Receiver<Observed>,
    pub complete: tokio::sync::oneshot::Receiver<()>,
}

impl std::ops::Deref for Observed {
    type Target = Event;

    fn deref(&self) -> &Event {
        &self.event
    }
}

/// Errors from event bus operations.
#[derive(Debug, Error)]
pub enum EventBusError {
    #[error("publish failed: {0}")]
    PublishFailed(String),

    /// The event was sent and its acknowledgement never came: the bus may
    /// hold it. Sending it again under the same id is safe.
    #[error("publish not acknowledged: {0}")]
    Unacknowledged(String),

    #[error("subscribe failed: {0}")]
    SubscribeFailed(String),

    #[error("event bus not connected")]
    NotConnected,

    /// This bus keeps no event history to replay.
    #[error("event replay is not supported by this event bus")]
    ReplayUnsupported,

    /// The replay window cannot be expressed to the bus.
    #[error("invalid replay window: {0}")]
    InvalidReplayWindow(String),

    /// This bus keeps no event until a consumer settles it.
    #[error("durable consumption is not supported by this event bus")]
    DurableUnsupported,

    /// The event's type has no route this bus carries the event on: it is
    /// not registered, belongs to another family, or travels another way
    /// (a fact is published, addressed work is delivered).
    #[error("event type {0} is not routable here")]
    Unroutable(String),

    #[error("event bus error: {0}")]
    Other(String),
}

pub type EventBusResult<T> = Result<T, EventBusError>;

/// The durable consumer of one receiver's addressed work: what is addressed
/// to it is kept until it is settled, whether or not the receiver runs, and
/// its replicas share it, each event going to one of them.
#[derive(Debug, Clone)]
pub struct DurableConsumer {
    /// The receiver whose work this is.
    pub recipient: WorkRecipient,
    /// The event types it consumes (exact types or bus wildcards); empty is
    /// everything addressed to it.
    pub event_types: Vec<String>,
    /// Hand events over in the order they were delivered, one at a time
    /// across all replicas: none goes to any replica before the last is
    /// settled done or rejected, and one being retried holds the rest back.
    /// For a receiver whose effects on an entity depend on the earlier ones.
    pub ordered: bool,
}

/// What a durable consumer did with a delivered event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Settlement {
    /// The effect is recorded: the event is acknowledged and not delivered
    /// again.
    Done,
    /// Not done yet: the event stays the consumer's and is delivered again
    /// after `delay`.
    Retry(std::time::Duration),
    /// The event can never be processed (malformed, not this consumer's to
    /// act on): it is not delivered again.
    Reject(String),
}

/// How long a delivery is certainly still its consumer's alone: before then
/// no replica receives the same event. The bus renews it while the delivery
/// is unsettled; when it cannot (a lost broker connection), it runs out and
/// the event may go to another replica. Measured from before each renewal
/// was sent, so it ends no later than the broker's own deadline.
#[derive(Debug, Clone)]
pub struct Hold(Option<tokio::sync::watch::Receiver<tokio::time::Instant>>);

impl Hold {
    /// Held until settled: no other consumer can receive the event meanwhile.
    pub fn unbounded() -> Self {
        Self(None)
    }

    /// Held until the instant `deadline` currently names.
    pub fn until(deadline: tokio::sync::watch::Receiver<tokio::time::Instant>) -> Self {
        Self(Some(deadline))
    }

    /// The time left, `None` when unbounded. A hold that ran out has none.
    pub fn remaining(&self) -> Option<std::time::Duration> {
        self.0.as_ref().map(|deadline| {
            deadline
                .borrow()
                .checked_duration_since(tokio::time::Instant::now())
                .unwrap_or(std::time::Duration::ZERO)
        })
    }

    /// Whether it lasts at least `span` more: an effect that takes up to
    /// `span` and starts now ends before another replica can start it.
    pub fn lasts(&self, span: std::time::Duration) -> bool {
        self.remaining().is_none_or(|left| left >= span)
    }
}

/// One event handed to a durable consumer. The bus acknowledges it only on
/// [`Settlement::Done`]: until the consumer settles it, the event remains
/// the consumer's. A delivery dropped unsettled is delivered again.
#[derive(Debug)]
pub struct Delivery {
    pub event: Event,
    /// Which delivery of the event this is, from 1.
    pub attempt: u64,
    hold: Hold,
    settled: tokio::sync::oneshot::Sender<Settlement>,
}

impl Delivery {
    /// A first delivery of `event`, held until settled, and the receiver its
    /// settlement arrives on.
    pub fn new(event: Event) -> (Self, tokio::sync::oneshot::Receiver<Settlement>) {
        Self::held(event, 1, Hold::unbounded())
    }

    /// Delivery number `attempt` of `event`, held as `hold` says.
    pub fn held(
        event: Event,
        attempt: u64,
        hold: Hold,
    ) -> (Self, tokio::sync::oneshot::Receiver<Settlement>) {
        let (settled, outcome) = tokio::sync::oneshot::channel();
        (
            Self {
                event,
                attempt,
                hold,
                settled,
            },
            outcome,
        )
    }

    /// How long the delivery is certainly still this consumer's alone.
    pub fn hold(&self) -> &Hold {
        &self.hold
    }

    /// Settle the delivery. A bus that stopped waiting delivers it again.
    pub fn settle(self, settlement: Settlement) {
        if self.settled.send(settlement).is_err() {
            tracing::debug!("event settled after its bus stopped waiting; it is delivered again");
        }
    }
}

/// Internal event bus for publishing and subscribing to domain events.
///
/// All SID services publish events through this trait.
/// NATS JetStream is the production implementation; in-process channel
/// is used for single-binary CE deployments and testing.
#[async_trait]
pub trait EventBus: Send + Sync {
    /// Publish a fact to the retained history that observers and replay
    /// read. History is bounded and is never the last copy of work a
    /// receiver must not lose: that is [`EventBus::deliver`]ed.
    async fn publish(&self, event: Event) -> EventBusResult<()>;

    /// Hand `event` to `recipient` as addressed work under the stable
    /// `delivery` id: once this returns `Ok` the bus keeps it until the
    /// recipient's durable consumer settles it, whatever its age. A
    /// redelivery under the same id is not handed over twice.
    async fn deliver(
        &self,
        recipient: &WorkRecipient,
        delivery: WorkId,
        event: &Event,
    ) -> EventBusResult<()> {
        let _ = (recipient, delivery, event);
        Err(EventBusError::DurableUnsupported)
    }

    /// Subscribe to events matching the filter. The receiver holds at most
    /// [`SUBSCRIPTION_CAPACITY`] undelivered events, each charged to
    /// `budget` before it is buffered (sized by [`event_size`], before a
    /// copy or a decoding exists). An event the budget cannot take ends the
    /// subscription where the producer cannot wait (in-process), or holds
    /// the producer back where history keeps it (NATS).
    async fn subscribe(
        &self,
        filter: EventFilter,
        budget: SubscriptionBudget,
    ) -> EventBusResult<mpsc::Receiver<Observed>>;

    /// Replay historical events from `from` (inclusive) to `to` (exclusive,
    /// or now if None), filtered by event type patterns in `filter`, each
    /// charged to `budget` before it is buffered; reading the history waits
    /// for room, so a window larger than the budget is read in parts. The
    /// receiver ends once the window is complete; a history read that fails
    /// first sends nothing more and drops `complete` unsent, so the replay
    /// is never taken for whole.
    ///
    /// A bus without history refuses with [`EventBusError::ReplayUnsupported`]
    /// rather than answering an empty history.
    async fn replay(
        &self,
        from: jiff::Timestamp,
        to: Option<jiff::Timestamp>,
        filter: EventFilter,
        budget: SubscriptionBudget,
    ) -> EventBusResult<Replayed> {
        let _ = (from, to, filter, budget);
        Err(EventBusError::ReplayUnsupported)
    }

    /// Consume as `consumer`, at least once: every matching event delivered
    /// to its recipient, before or after it first ran, is handed over, and
    /// each stays the consumer's (delivered again after a crash, a drop or a
    /// retry) until it is settled [`Settlement::Done`] or
    /// [`Settlement::Reject`]. Deliveries arrive one at a time; the next
    /// follows the settlement of the last.
    ///
    /// A bus that keeps no event until it is settled refuses with
    /// [`EventBusError::DurableUnsupported`] rather than consume lossily.
    async fn consume(&self, consumer: DurableConsumer) -> EventBusResult<mpsc::Receiver<Delivery>> {
        let _ = consumer;
        Err(EventBusError::DurableUnsupported)
    }

    /// Check if the event bus is connected and healthy.
    async fn health_check(&self) -> EventBusResult<()>;
}

/// In-process event bus for single-binary CE deployments and testing.
///
/// Events are dispatched synchronously to all matching subscribers. A
/// subscriber whose buffer or budget is full is dropped (its receiver ends)
/// instead of slowing every publisher; it can subscribe again. No
/// durability, no replay.
pub struct InProcessEventBus {
    subscribers: std::sync::Mutex<Vec<Subscriber>>,
}

/// One in-process subscription: what it takes, where it goes, what it may
/// hold.
struct Subscriber {
    filter: EventFilter,
    sender: mpsc::Sender<Observed>,
    budget: SubscriptionBudget,
}

impl InProcessEventBus {
    pub fn new() -> Self {
        Self {
            subscribers: std::sync::Mutex::new(Vec::new()),
        }
    }
}

impl Default for InProcessEventBus {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl EventBus for InProcessEventBus {
    async fn publish(&self, event: Event) -> EventBusResult<()> {
        let mut subs = self
            .subscribers
            .lock()
            .map_err(|_| EventBusError::Other("subscriber list poisoned".into()))?;
        // Sized once, before any subscriber's copy exists.
        let mut size = None;
        subs.retain(|sub| {
            if !sub.filter.matches(&event) {
                return !sub.sender.is_closed();
            }
            // Room in the queue first, then in the budget, then the copy:
            // a subscriber that cannot take the event costs no copy of it.
            let Ok(slot) = sub.sender.try_reserve() else {
                if !sub.sender.is_closed() {
                    tracing::warn!("in-process event subscriber lagging; dropped");
                }
                return false;
            };
            let Some(charge) = sub
                .budget
                .try_charge(*size.get_or_insert_with(|| event_size(&event)))
            else {
                tracing::warn!("in-process event subscriber over its byte budget; dropped");
                return false;
            };
            slot.send(Observed {
                event: event.clone(),
                charge,
            });
            true
        });
        Ok(())
    }

    async fn subscribe(
        &self,
        filter: EventFilter,
        budget: SubscriptionBudget,
    ) -> EventBusResult<mpsc::Receiver<Observed>> {
        let (sender, rx) = mpsc::channel(SUBSCRIPTION_CAPACITY);
        self.subscribers
            .lock()
            .map_err(|_| EventBusError::Other("subscriber list poisoned".into()))?
            .push(Subscriber {
                filter,
                sender,
                budget,
            });
        Ok(rx)
    }

    async fn health_check(&self) -> EventBusResult<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
