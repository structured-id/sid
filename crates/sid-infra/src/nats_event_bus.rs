// SPDX-License-Identifier: AGPL-3.0-only
//! NATS JetStream event bus implementation.
//!
//! Production EventBus for multi-binary deployments, on one family's
//! [`Topology`]: facts of that family go to its retained history, addressed
//! work to its work stream, where it stays until its receiver settles it.
//! Events of another family are refused.
//!
//! Connects to an embedded or external NATS server.

use async_nats::jetstream::context::PublishErrorKind;
use async_nats::jetstream::{self, Context as JsContext};
use async_trait::async_trait;
use sid_core::models::WorkId;
use sid_core::models::event::{
    Event, EventFamily, EventFilter, EventRoute, WorkRecipient, event_route,
};
use sid_plugin::event_bus::{
    Delivery, DurableConsumer, EventBus, EventBusError, EventBusResult, Hold, Observed, Replayed,
    SUBSCRIPTION_CAPACITY, Settlement, SubscriptionBudget,
};
use tokio::sync::mpsc;

use crate::nats_topology::{Topology, TopologyRole};

/// When a delivery dropped unsettled is delivered again.
const DURABLE_REDELIVERY: std::time::Duration = std::time::Duration::from_secs(5);

/// Renewals of an unsettled delivery per acknowledgement wait: a missed one
/// still leaves most of the wait.
const RENEWALS_PER_ACK_WAIT: u32 = 4;

/// Renew `msg` for another `ack_wait`, the server confirming it. The hold
/// it gives ends at a tenth of the wait before the server's own deadline,
/// counted from before the renewal was sent; `None` when unconfirmed.
async fn renew(
    msg: &jetstream::Message,
    ack_wait: std::time::Duration,
) -> Option<tokio::time::Instant> {
    let sent = tokio::time::Instant::now();
    match msg.double_ack_with(jetstream::AckKind::Progress).await {
        Ok(()) => Some(sent + ack_wait - ack_wait / 10),
        Err(e) => {
            tracing::warn!("renew a delivery: {e}");
            None
        }
    }
}

/// Whether a delivery held until `deadline` may still be renewed at `now`.
/// Once the hold ran out, the server may have handed the event to another
/// replica and still accept a late renewal from this one
/// (nats-io/nats-server#4786): the hold stays out and nothing is renewed.
fn may_renew(deadline: tokio::time::Instant, now: tokio::time::Instant) -> bool {
    now < deadline
}

/// Deliveries an unordered durable consumer holds unsettled at once: its
/// receiver accepts them concurrently, and the bus reads no further message
/// while this many are held.
pub const DURABLE_IN_FLIGHT: usize = 64;

/// Keep `msg` renewed until its delivery's `outcome` arrives, then settle it.
/// `deadline` carries the hold the delivery's consumer reads. A delivery
/// dropped unsettled is delivered again.
async fn hold_and_settle(
    msg: jetstream::Message,
    mut outcome: tokio::sync::oneshot::Receiver<Settlement>,
    deadline: tokio::sync::watch::Sender<tokio::time::Instant>,
    ack_wait: std::time::Duration,
    name: &str,
) {
    // Renewed while it is processed, so a slow consumer keeps it rather than
    // another replica getting it.
    let every = ack_wait / RENEWALS_PER_ACK_WAIT;
    let mut renewal = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
    let settlement = loop {
        tokio::select! {
            // Dropped unsettled: delivered again.
            settled = &mut outcome => {
                break settled.unwrap_or(Settlement::Retry(DURABLE_REDELIVERY));
            }
            _ = renewal.tick() => {
                let held = *deadline.borrow();
                if !may_renew(held, tokio::time::Instant::now()) {
                    continue;
                }
                if let Some(until) = renew(&msg, ack_wait).await {
                    deadline.send_replace(until);
                }
            }
        }
    };
    acknowledge(&msg, &settlement, name).await;
}

/// Whether the consumer stopped before taking a delivery; such a delivery
/// is released at once, so another replica gets it without waiting.
fn release_unsent(sent: Result<(), mpsc::error::SendError<Delivery>>) -> bool {
    match sent {
        Ok(()) => false,
        Err(mpsc::error::SendError(delivery)) => {
            delivery.settle(Settlement::Retry(std::time::Duration::ZERO));
            true
        }
    }
}

/// Tell the server how `msg` was settled.
async fn acknowledge(msg: &jetstream::Message, settlement: &Settlement, name: &str) {
    use async_nats::jetstream::AckKind;
    let acked = match settlement {
        Settlement::Done => msg.double_ack().await,
        Settlement::Retry(delay) => msg.ack_with(AckKind::Nak(Some(*delay))).await,
        Settlement::Reject(reason) => {
            tracing::error!(consumer = %name, "event rejected: {reason}");
            msg.ack_with(AckKind::Term).await
        }
    };
    // An unconfirmed acknowledgement is delivered again; the consumer's
    // effect is idempotent under its own records.
    if let Err(e) = acked {
        tracing::warn!(consumer = %name, "settle an event: {e}");
    }
}

/// How often the server confirms a durable consumer's open pull; two missed
/// in a row reopen it.
const DURABLE_HEARTBEAT: std::time::Duration = std::time::Duration::from_secs(5);

/// How long one pull request stays open on the server.
const DURABLE_PULL_EXPIRES: std::time::Duration = std::time::Duration::from_secs(30);

/// The pause before a failed durable consumer is opened again.
const DURABLE_REOPEN: std::time::Duration = std::time::Duration::from_secs(1);

/// NATS JetStream event bus for production deployments.
pub struct NatsEventBus {
    /// NATS client connection.
    client: async_nats::Client,
    /// JetStream context for stream operations.
    jetstream: JsContext,
    topology: Topology,
}

impl NatsEventBus {
    /// Connect to the NATS server at `nats_url` and prepare `topology` in
    /// `role`: the deployment's topology owner creates or updates the
    /// streams, every other process requires them as defined.
    pub async fn connect(
        nats_url: &str,
        topology: Topology,
        role: TopologyRole,
    ) -> EventBusResult<Self> {
        let client = async_nats::connect(nats_url)
            .await
            .map_err(|e| EventBusError::Other(format!("NATS connect failed: {e}")))?;
        let jetstream = jetstream::new(client.clone());
        topology
            .prepare(&jetstream, role)
            .await
            .map_err(|e| EventBusError::Other(format!("event topology: {e}")))?;
        Ok(Self {
            client,
            jetstream,
            topology,
        })
    }

    /// Publish `payload` on `subject` with message id `id`, accepted only by
    /// `stream`, and wait for the stream's acknowledgement.
    async fn send(
        &self,
        stream: &str,
        subject: String,
        id: WorkId,
        payload: Vec<u8>,
    ) -> EventBusResult<()> {
        // The id travels as the message id, so a republication (a retry
        // after a lost acknowledgement) within the duplicate window is
        // stored once; the expected stream keeps it from landing anywhere
        // else should the subjects ever be captured by another stream.
        let message = jetstream::message::PublishMessage::build()
            .payload(payload.into())
            .message_id(id.to_string())
            .expected_stream(stream);
        self.jetstream
            .send_publish(subject, message)
            .await
            .map_err(|e| EventBusError::PublishFailed(format!("publish: {e}")))?
            .await
            .map_err(|e| match e.kind() {
                // No answer came: the stream may have stored the message.
                PublishErrorKind::TimedOut | PublishErrorKind::BrokenPipe => {
                    EventBusError::Unacknowledged(e.to_string())
                }
                _ => EventBusError::PublishFailed(format!("ack: {e}")),
            })?;
        Ok(())
    }

    /// The history on `subjects` from `deliver`, read in order by an ordered
    /// consumer: nothing is acknowledged, so the server never sends an event
    /// again, however long the reader takes. It is pulled a batch at a time,
    /// the next batch only once the reader took the last, so a reader that
    /// is behind holds the server back; a consumer the server dropped meanwhile
    /// is recreated from the last event read.
    async fn read_history(
        &self,
        subjects: Vec<String>,
        deliver: jetstream::consumer::DeliverPolicy,
    ) -> EventBusResult<jetstream::consumer::pull::Ordered> {
        let stream = self.history().await?;
        let consumer = open_ordered(&stream, subjects, deliver).await?;
        consumer
            .messages()
            .await
            .map_err(|e| EventBusError::SubscribeFailed(format!("messages stream: {e}")))
    }

    /// The history stream.
    async fn history(&self) -> EventBusResult<jetstream::stream::Stream> {
        self.jetstream
            .get_stream(self.topology.history_stream())
            .await
            .map_err(|e| EventBusError::SubscribeFailed(format!("get stream: {e}")))
    }

    /// The history on `subjects` from `deliver` as it stands now: read as
    /// [`Self::read_history`] reads it, with its window ending at the stream's
    /// last position before the reader opened. Anything published later,
    /// while publishers keep writing, lies after that end.
    async fn read_window(
        &self,
        subjects: Vec<String>,
        deliver: jetstream::consumer::DeliverPolicy,
        cutoff: Option<jiff::Timestamp>,
        done: tokio::sync::oneshot::Sender<()>,
    ) -> EventBusResult<(jetstream::consumer::pull::Ordered, Window)> {
        let stream = self.history().await?;
        let state = stream_state(&stream).await?;
        let consumer = open_ordered(&stream, subjects, deliver).await?;
        // Counted when the reader opened, so it also counts anything of its
        // subjects published since `state`: none means the window is empty.
        let empty = consumer.cached_info().num_pending == 0;
        let before_from = consumer.cached_info().delivered.stream_sequence;
        let messages = consumer
            .messages()
            .await
            .map_err(|e| EventBusError::SubscribeFailed(format!("messages stream: {e}")))?;
        Ok((
            messages,
            Window {
                empty,
                end: state.last_sequence,
                // Nothing of the window has been read: a loss is a position
                // of it the stream gave up, not history before `from`.
                read_up_to: window_start(state.first_sequence, before_from),
                read_published: None,
                checked: None,
                stream,
                cutoff,
                done,
            },
        ))
    }
}

/// How long a replay waits for its window's next message before it asks
/// the stream whether that message is still there.
const WINDOW_IDLE: std::time::Duration = std::time::Duration::from_secs(5);

/// An ordered consumer of `stream` on `subjects` from `deliver`.
async fn open_ordered(
    stream: &jetstream::stream::Stream,
    subjects: Vec<String>,
    deliver: jetstream::consumer::DeliverPolicy,
) -> EventBusResult<jetstream::consumer::Consumer<jetstream::consumer::pull::OrderedConfig>> {
    stream
        .create_consumer(jetstream::consumer::pull::OrderedConfig {
            filter_subjects: subjects,
            deliver_policy: deliver,
            ..Default::default()
        })
        .await
        .map_err(|e| EventBusError::SubscribeFailed(format!("create consumer: {e}")))
}

/// The last position before a replay's window, which no expiry of the
/// window can precede: the later of the position before `from` (as the
/// replay's consumer reports it on opening, `before_from`) and the
/// position before the stream's first kept message then (`first_kept`; an
/// empty stream reports 0).
fn window_start(first_kept: u64, before_from: u64) -> u64 {
    first_kept.saturating_sub(1).max(before_from)
}

/// The positions `stream` holds now.
async fn stream_state(
    stream: &jetstream::stream::Stream,
) -> EventBusResult<jetstream::stream::State> {
    stream
        .get_info()
        .await
        .map(|info| info.state)
        .map_err(|e| EventBusError::SubscribeFailed(format!("stream info: {e}")))
}

/// Refuses `event` unless its route is one `accepts` for `family`.
fn routed(
    event: &Event,
    family: EventFamily,
    accepts: fn(EventRoute, EventFamily) -> bool,
) -> EventBusResult<()> {
    match event_route(&event.event_type) {
        Some(route) if accepts(route, family) => Ok(()),
        _ => Err(EventBusError::Unroutable(event.event_type.clone())),
    }
}

/// A fact of the bus's family: the only thing kept in its history.
fn family_fact(route: EventRoute, family: EventFamily) -> bool {
    route == EventRoute::Fact(family)
}

/// Anything of the bus's family: a fact owed to a required receiver, or
/// work addressed to a named one.
fn family_work(route: EventRoute, family: EventFamily) -> bool {
    route.family() == family
}

#[async_trait]
impl EventBus for NatsEventBus {
    async fn publish(&self, event: Event) -> EventBusResult<()> {
        routed(&event, self.topology.family(), family_fact)?;
        let subject = self
            .topology
            .history_subject(&event.event_type)
            .ok_or_else(|| EventBusError::Unroutable(event.event_type.clone()))?;
        let payload = serde_json::to_vec(&event)
            .map_err(|e| EventBusError::PublishFailed(format!("serialize: {e}")))?;
        self.send(
            &self.topology.history_stream(),
            subject,
            event.relay_id(),
            payload,
        )
        .await
    }

    async fn deliver(
        &self,
        recipient: &WorkRecipient,
        delivery: WorkId,
        event: &Event,
    ) -> EventBusResult<()> {
        routed(event, self.topology.family(), family_work)?;
        let subject = self
            .topology
            .work_subject(recipient, &event.event_type)
            .ok_or_else(|| EventBusError::Unroutable(event.event_type.clone()))?;
        let payload = serde_json::to_vec(event)
            .map_err(|e| EventBusError::PublishFailed(format!("serialize: {e}")))?;
        self.send(&self.topology.work_stream(), subject, delivery, payload)
            .await
    }

    async fn subscribe(
        &self,
        filter: EventFilter,
        budget: SubscriptionBudget,
    ) -> EventBusResult<mpsc::Receiver<Observed>> {
        let subjects = self
            .topology
            .history_filters(&filter.event_types)
            .map_err(EventBusError::SubscribeFailed)?;
        // An observer: sees what is published while it exists and keeps
        // nothing for it.
        let messages = self
            .read_history(subjects, jetstream::consumer::DeliverPolicy::New)
            .await?;
        let (tx, rx) = mpsc::channel(SUBSCRIPTION_CAPACITY);
        tokio::spawn(forward_history(messages, tx, budget, None));
        Ok(rx)
    }

    async fn consume(&self, consumer: DurableConsumer) -> EventBusResult<mpsc::Receiver<Delivery>> {
        let subjects = self
            .topology
            .work_filters(&consumer.recipient, &consumer.event_types)
            .map_err(EventBusError::SubscribeFailed)?;
        let name = consumer.recipient.to_string();
        // One durable pull consumer per receiver: replicas pulling under the
        // name share it, each event going to one of them. The work stream
        // keeps an event until it is acknowledged, so a consumer created
        // after the event, or recreated after a loss, still gets it.
        // Pulling (rather than a push queue group, which cannot carry
        // heartbeats) lets a lost or deleted consumer surface as an error,
        // after which it is reopened.
        let mut config = jetstream::consumer::pull::Config {
            durable_name: Some(name.clone()),
            deliver_policy: jetstream::consumer::DeliverPolicy::All,
            ack_policy: jetstream::consumer::AckPolicy::Explicit,
            // A delivery neither settled nor renewed in time (a hung or
            // killed consumer) is delivered again; no limit, so redelivery
            // never drops an event.
            ack_wait: self.topology.work_ack_wait,
            max_deliver: -1,
            filter_subjects: subjects,
            ..Default::default()
        };
        let ordered = consumer.ordered;
        if ordered {
            // One unacknowledged event for the whole consumer: a message
            // negatively acknowledged with a delay stays pending until it is
            // redelivered, so no replica gets a later one meanwhile.
            config.max_ack_pending = 1;
        }
        let jetstream = self.jetstream.clone();
        let stream = self.topology.work_stream();
        let ack_wait = self.topology.work_ack_wait;
        // Opened once here, so a consumer that cannot be set up is refused to
        // the caller rather than retried unseen.
        let messages = open_durable(&jetstream, &stream, &name, &config).await?;

        let (tx, rx) = mpsc::channel(1);
        tokio::spawn(async move {
            use futures::StreamExt;
            let mut messages = messages;
            // The unordered consumer's held deliveries, each settled by its
            // own task; this loop owns them and waits for them at its end.
            let mut settling = tokio::task::JoinSet::new();
            let in_flight = std::sync::Arc::new(tokio::sync::Semaphore::new(DURABLE_IN_FLIGHT));
            loop {
                while settling.try_join_next().is_some() {}
                // A slot is taken before the next message is pulled, so no
                // pulled message waits unrenewed for room to be held.
                let permit = if ordered {
                    None
                } else {
                    Some(
                        in_flight
                            .clone()
                            .acquire_owned()
                            .await
                            .expect("the consumer's semaphore is never closed"),
                    )
                };
                let msg = match messages.next().await {
                    Some(Ok(msg)) => msg,
                    // A missed heartbeat, a deleted consumer or an ended
                    // stream: reopen (recreating the consumer if it is gone)
                    // until it works or the consumer is dropped.
                    failed => {
                        match failed {
                            Some(Err(e)) => {
                                tracing::warn!(consumer = %name, "durable consumer: {e}");
                            }
                            _ => tracing::warn!(consumer = %name, "durable consumer ended"),
                        }
                        match reopen_durable(&jetstream, &stream, &name, &config, &tx).await {
                            Some(reopened) => {
                                messages = reopened;
                                continue;
                            }
                            None => break,
                        }
                    }
                };
                let event = match serde_json::from_slice::<Event>(&msg.payload) {
                    Ok(event) => event.validate().map(|()| event).map_err(|e| e.to_string()),
                    Err(e) => Err(e.to_string()),
                };
                let event = match event {
                    Ok(event) => event,
                    Err(e) => {
                        let rejected = Settlement::Reject(format!("not an event: {e}"));
                        acknowledge(&msg, &rejected, &name).await;
                        continue;
                    }
                };
                let attempt = msg
                    .info()
                    .ok()
                    .and_then(|info| u64::try_from(info.delivered).ok())
                    .unwrap_or(1);
                let first = renew(&msg, ack_wait)
                    .await
                    .unwrap_or_else(tokio::time::Instant::now);
                let (deadline, hold) = tokio::sync::watch::channel(first);
                let (delivery, outcome) = Delivery::held(event, attempt, Hold::until(hold));
                // Renewal runs from here on, so a delivery waiting for a busy
                // receiver stays held rather than expiring and coming again.
                if ordered {
                    let mut holding =
                        std::pin::pin!(hold_and_settle(msg, outcome, deadline, ack_wait, &name));
                    let sent = tokio::select! {
                        sent = tx.send(delivery) => sent,
                        // Settled only through the delivery, which is not
                        // handed out yet: renewal runs here meanwhile.
                        () = &mut holding => unreachable!("settled before it was handed out"),
                    };
                    let stopped = release_unsent(sent);
                    // Settled before the next is read: the consumer's order.
                    holding.await;
                    if stopped {
                        break;
                    }
                } else {
                    // Held by its own task, so the next is handed out once it
                    // is taken; no more than `DURABLE_IN_FLIGHT` are held.
                    let held = name.clone();
                    settling.spawn(async move {
                        hold_and_settle(msg, outcome, deadline, ack_wait, &held).await;
                        drop(permit);
                    });
                    if release_unsent(tx.send(delivery).await) {
                        break;
                    }
                }
            }
            // Deliveries still held are settled before the consumer ends.
            while settling.join_next().await.is_some() {}
        });
        Ok(rx)
    }

    async fn replay(
        &self,
        from: jiff::Timestamp,
        to: Option<jiff::Timestamp>,
        filter: EventFilter,
        budget: SubscriptionBudget,
    ) -> EventBusResult<Replayed> {
        let subjects = self
            .topology
            .history_filters(&filter.event_types)
            .map_err(EventBusError::SubscribeFailed)?;

        // On the history only: replay reads facts and never hands anyone work.
        let start_time = time::OffsetDateTime::from_unix_timestamp_nanos(from.as_nanosecond())
            .map_err(|e| EventBusError::InvalidReplayWindow(format!("start {from}: {e}")))?;
        // The window is the history as it stands at this request (`to` may
        // end it earlier).
        let (done, complete) = tokio::sync::oneshot::channel();
        let (messages, window) = self
            .read_window(
                subjects,
                jetstream::consumer::DeliverPolicy::ByStartTime { start_time },
                to,
                done,
            )
            .await?;
        let (tx, events) = mpsc::channel(SUBSCRIPTION_CAPACITY);
        tokio::spawn(forward_history(messages, tx, budget, Some(window)));
        Ok(Replayed { events, complete })
    }

    async fn health_check(&self) -> EventBusResult<()> {
        // Verify connection is alive by checking server info.
        let state = self.client.connection_state();
        if state == async_nats::connection::State::Connected {
            Ok(())
        } else {
            Err(EventBusError::NotConnected)
        }
    }
}

/// A replay's window: the messages of its subjects at stream positions up
/// to `end`, the stream's last when it was opened, ending earlier at the
/// first event at or after `cutoff`; `done` reports it read whole. A
/// message of the window the stream gave up before it was read (its age
/// limit) is a loss: the replay ends unreported, never with a message from
/// after `end` in its place.
struct Window {
    /// Nothing of its subjects was there to read when it opened.
    empty: bool,
    end: u64,
    /// The last stream position read for the window, and when it was
    /// published (none yet read).
    read_up_to: u64,
    read_published: Option<time::OffsetDateTime>,
    /// The last check that found nothing lost: when it was made (this
    /// process's monotonic clock) and the publication time of the stream's
    /// first message then (the broker's clock).
    checked: Option<(tokio::time::Instant, time::OffsetDateTime)>,
    stream: jetstream::stream::Stream,
    cutoff: Option<jiff::Timestamp>,
    done: tokio::sync::oneshot::Sender<()>,
}

impl Window {
    fn complete(self) {
        if self.done.send(()).is_err() {
            tracing::debug!("replay reader left as its window completed");
        }
    }

    /// Whether no position after the last one read can have expired yet,
    /// from the broker's own data. The history's only retention limit is
    /// age, so a message expires `max_age` after its publication by the
    /// broker's clock. At the last check the stream's first message,
    /// published at `first`, was still kept: the broker's time then was
    /// before `first + max_age`. The positions after the last one read were
    /// published no earlier than it, at `last`, and expire no earlier than
    /// `last + max_age`. So none can have expired while less than
    /// `last - first` has passed since that check, measured here. No
    /// agreement between this process's clock and the broker's is assumed.
    fn surely_kept(&self) -> bool {
        let (Some((at, first)), Some(last)) = (self.checked, self.read_published) else {
            return false;
        };
        let Ok(margin) = std::time::Duration::try_from(last - first) else {
            return false;
        };
        at.elapsed() < margin
    }

    /// Whether the window can no longer be established whole: the stream
    /// gave up a position after the last one read for it. An answer that
    /// finds none is remembered for [`Self::surely_kept`].
    ///
    /// The stream keeps no record of what it gave up, its subjects included.
    /// Positions given up after the last one read may have been other
    /// subjects only, the window intact; that is then not known, so the
    /// replay is interrupted, not declared to have lost an event. Since the
    /// history gives up messages oldest first, this happens once the last
    /// message read for the window has itself expired; history before
    /// `from` is outside the window (see [`window_start`]).
    async fn lost(&mut self) -> bool {
        let at = tokio::time::Instant::now();
        match stream_state(&self.stream).await {
            Ok(state) if state.first_sequence > self.read_up_to + 1 => true,
            Ok(state) => {
                self.checked = Some((at, state.first_timestamp));
                false
            }
            Err(e) => {
                tracing::warn!("the replay cannot see its history: {e}");
                true
            }
        }
    }
}

/// Forward history `messages` into `tx` until the stream ends or fails, the
/// reader goes away, or a replay's `window` is read (then it is reported
/// complete, the only end that is). Each message waits for room in `tx` and
/// in `budget` (its JSON length) before it is decoded: while there is none
/// nothing more is read, which holds the server back. Every wait also ends
/// when the reader goes away, so a quiet history or a full budget does not
/// keep this reader, and its consumer, alive.
async fn forward_history(
    mut messages: jetstream::consumer::pull::Ordered,
    tx: mpsc::Sender<Observed>,
    budget: SubscriptionBudget,
    mut window: Option<Window>,
) {
    use futures::StreamExt;
    if window.as_ref().is_some_and(|w| w.empty) {
        if let Some(window) = window.take() {
            window.complete();
        }
        return;
    }
    loop {
        let read = tokio::select! {
            () = tx.closed() => return,
            read = messages.next() => Some(read),
            // A window's message that does not come may be gone.
            () = tokio::time::sleep(WINDOW_IDLE), if window.is_some() => None,
        };
        let read = match (read, window.as_mut()) {
            (Some(read), _) => read,
            (None, Some(window)) => {
                if window.lost().await {
                    tracing::warn!(
                        "the history gave up positions of the replay window; it cannot be read whole"
                    );
                    return;
                }
                continue;
            }
            (None, None) => continue,
        };
        let msg = match read {
            Some(Ok(msg)) => msg,
            Some(Err(e)) => {
                tracing::warn!("history read ended: {e}");
                return;
            }
            None => return,
        };
        // The window's last message: nothing of its subjects follows it.
        let mut last = false;
        if let Some(open) = window.as_mut() {
            let (position, pending, published) = match msg.info() {
                Ok(info) => (info.stream_sequence, info.pending, info.published),
                Err(e) => {
                    tracing::warn!("history message without its position: {e}");
                    return;
                }
            };
            if position > open.end {
                // After the window: it is whole only if nothing of it was
                // lost; never handed out in a lost message's place.
                if open.lost().await {
                    tracing::warn!(
                        "the history gave up positions of the replay window; it cannot be read whole"
                    );
                    return;
                }
                if let Some(whole) = window.take() {
                    whole.complete();
                }
                return;
            }
            // Positions skipped here may be other subjects, or messages of
            // the window the stream gave up: moving past them is safe only
            // once it is known they were not given up.
            if position > open.read_up_to + 1 && !open.surely_kept() && open.lost().await {
                tracing::warn!(
                    "the history gave up positions of the replay window; it cannot be read whole"
                );
                return;
            }
            open.read_up_to = position;
            open.read_published = Some(published);
            last = pending == 0;
        }
        // `reserve` itself fails once the reader is gone.
        let Ok(slot) = tx.reserve().await else {
            return;
        };
        let charge = tokio::select! {
            () = tx.closed() => return,
            charge = budget.charge(msg.payload.len()) => charge,
        };
        match serde_json::from_slice::<Event>(&msg.payload) {
            Ok(event)
                if window
                    .as_ref()
                    .and_then(|w| w.cutoff)
                    .is_some_and(|cutoff| event.time >= cutoff) =>
            {
                if let Some(window) = window.take() {
                    window.complete();
                }
                return;
            }
            Ok(event) => match event.validate() {
                Err(e) => tracing::warn!("invalid CloudEvents envelope, skipping: {e}"),
                Ok(()) => slot.send(Observed { event, charge }),
            },
            Err(e) => tracing::warn!("failed to deserialize NATS event: {e}"),
        }
        if last && let Some(mut whole) = window.take() {
            // Nothing follows on a quiet history: whole unless the stream
            // gave up positions of it before they were read.
            if whole.lost().await {
                tracing::warn!(
                    "the history gave up positions of the replay window; it cannot be read whole"
                );
                return;
            }
            whole.complete();
            return;
        }
    }
}

/// The messages of the durable consumer `name` on `stream`, created with
/// `config` when it does not exist. One message is pulled at a time: a
/// pulled message's acknowledgement deadline runs while it waits, so none
/// waits behind another.
async fn open_durable(
    jetstream: &jetstream::Context,
    stream: &str,
    name: &str,
    config: &jetstream::consumer::pull::Config,
) -> EventBusResult<jetstream::consumer::pull::Stream> {
    let stream = jetstream
        .get_stream(stream)
        .await
        .map_err(|e| EventBusError::SubscribeFailed(format!("get stream: {e}")))?;
    let mut durable: jetstream::consumer::Consumer<jetstream::consumer::pull::Config> = stream
        .get_or_create_consumer(name, config.clone())
        .await
        .map_err(|e| EventBusError::SubscribeFailed(format!("durable consumer {name}: {e}")))?;
    // An existing consumer is taken as it is (only push or pull is
    // checked): one defined otherwise would weaken the receiver's guarantees
    // unseen, so it is refused, and no process changes it.
    let found = durable
        .info()
        .await
        .map_err(|e| EventBusError::SubscribeFailed(format!("durable consumer {name}: {e}")))?;
    if let Some(field) = durable_differs(&found.config, config) {
        return Err(EventBusError::SubscribeFailed(format!(
            "durable consumer {name} exists with another {field}"
        )));
    }
    durable
        .stream()
        .max_messages_per_batch(1)
        .heartbeat(DURABLE_HEARTBEAT)
        .expires(DURABLE_PULL_EXPIRES)
        .messages()
        .await
        .map_err(|e| EventBusError::SubscribeFailed(format!("messages stream: {e}")))
}

/// The first setting of `wanted` that the existing consumer `found` does not
/// have. The pending limit counts only when `wanted` sets one (an ordered
/// consumer); otherwise the server's default stands.
fn durable_differs(
    found: &jetstream::consumer::Config,
    wanted: &jetstream::consumer::pull::Config,
) -> Option<&'static str> {
    let subjects = |single: &String, many: &[String]| {
        let mut all: Vec<String> = many.to_vec();
        if !single.is_empty() {
            all.push(single.clone());
        }
        all.sort();
        all
    };
    if found.deliver_policy != wanted.deliver_policy {
        Some("deliver policy")
    } else if found.ack_policy != wanted.ack_policy {
        Some("ack policy")
    } else if found.ack_wait != wanted.ack_wait {
        Some("acknowledgement wait")
    } else if found.backoff != wanted.backoff {
        // A backoff replaces the acknowledgement wait for redelivery, so a
        // held event would be handed on before its hold ends.
        Some("redelivery backoff")
    } else if found.headers_only != wanted.headers_only {
        // Without its payload every event would be settled as malformed.
        Some("payload delivery")
    } else if found.max_deliver != wanted.max_deliver {
        Some("delivery limit")
    } else if wanted.max_ack_pending != 0 && found.max_ack_pending != wanted.max_ack_pending {
        Some("pending limit")
    } else if subjects(&found.filter_subject, &found.filter_subjects)
        != subjects(&wanted.filter_subject, &wanted.filter_subjects)
    {
        Some("subject filter")
    } else {
        None
    }
}

/// Open the durable consumer `name` again, pausing between failed tries,
/// until it opens or `tx`'s receiver is dropped (`None`).
async fn reopen_durable(
    jetstream: &jetstream::Context,
    stream: &str,
    name: &str,
    config: &jetstream::consumer::pull::Config,
    tx: &mpsc::Sender<Delivery>,
) -> Option<jetstream::consumer::pull::Stream> {
    loop {
        tokio::select! {
            () = tx.closed() => return None,
            () = tokio::time::sleep(DURABLE_REOPEN) => {}
        }
        match open_durable(jetstream, stream, name, config).await {
            Ok(messages) => return Some(messages),
            Err(e) => tracing::warn!(consumer = %name, "reopen: {e}"),
        }
    }
}

#[cfg(test)]
mod tests;
