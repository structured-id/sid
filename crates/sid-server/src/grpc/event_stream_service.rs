// SPDX-License-Identifier: AGPL-3.0-only
//! gRPC EventStreamService implementation.
//!
//! Real-time CloudEvents streaming over gRPC server-streaming RPCs.
//! Delegates to EventBus (NATS JetStream or in-process) for event delivery.
//! Events carry profile, session and provisioning data of every user, so the
//! stream serves administrators only.

use dashmap::DashMap;
use sid_authn::caller::{Caller, TokenKind, TokenSource};
use sid_authn::jwt::TokenVerifier;
use sid_authn::revocation_cache::RevocationCache;
use sid_core::models::ProfileId;
use sid_core::models::event::{Event, EventFilter};
use sid_infra::authn::access::browser_caller;
use sid_infra::authn::caller::verify_request;
use sid_infra::grpc_error::refuse::{
    dependency_unavailable, internal, invalid_field, missing_field, not_configured,
};
use sid_infra::grpc_error::{ApiError, ErrorReason, IntoStatus, OrStatus};
use sid_plugin::StorageBackend;
use sid_plugin::event_bus::{Charge, EventBus, EventBusError, Observed, SubscriptionBudget};
use sid_proto::sid::v1::events::event_stream_service_server::EventStreamService;
use sid_proto::sid::v1::events::*;
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};
use tracing::{info, instrument};

/// Events buffered per stream before the forwarder waits for the client.
const STREAM_BUFFER: usize = 256;

/// The byte budget of one stream's events (their JSON size), from the bus
/// subscription through the stream's buffer until the reader takes each:
/// a reader that falls further behind loses an in-process subscription,
/// told so, and holds a NATS one back. One event larger than this still
/// passes alone. It bounds what queues for a slow reader, not every byte
/// a stream's processing touches (the event being decoded or encoded).
const MAX_STREAM_BYTES: usize = 1024 * 1024;

/// Open streams this instance serves at once, across all callers.
const MAX_STREAMS: usize = 64;

/// Open streams one administrator may hold on this instance.
const MAX_STREAMS_PER_CALLER: usize = 4;

/// Events one replay delivers before it ends with `RESOURCE_EXHAUSTED`; a
/// larger history is read in narrower windows.
const MAX_REPLAY_EVENTS: usize = 10_000;

pub struct EventStreamServiceImpl {
    event_bus: Arc<dyn EventBus>,
    /// Where the administrator assignment a stream is held under is read.
    storage: Arc<dyn StorageBackend>,
    tokens: Arc<TokenVerifier>,
    revocation: Arc<RevocationCache>,
    streams: Arc<Semaphore>,
    per_caller: Arc<DashMap<ProfileId, usize>>,
    /// Resolves when the server the streams run in stops.
    stopped: sid_serve::Stopped,
}

/// One open stream's share of the limits, released when the stream ends,
/// and the session it was admitted under.
struct StreamSlot {
    _permit: OwnedSemaphorePermit,
    caller: ProfileId,
    per_caller: Arc<DashMap<ProfileId, usize>>,
    /// The session whose revocation, once known here, ends the stream.
    session_id: String,
    revocation: Arc<RevocationCache>,
    /// What the stream was opened with and what holds it open.
    standing: Standing,
}

/// The credential a stream was opened with: what ends it, and where its
/// administrator authority comes from.
struct Standing {
    /// The token's own identifier, revocable apart from its session; a
    /// browser session has none of its own beyond the session.
    jti: Option<String>,
    /// When the credential stops acting: a token's `exp`, a browser
    /// session's end or its policy grace deadline.
    ends: Option<jiff::Timestamp>,
    /// The Profile's current installation administrator assignment, read
    /// again at each event, rather than what the credential carried.
    assignment: Option<Arc<dyn StorageBackend>>,
}

impl StreamSlot {
    /// Whether the stream may hand out its next event, decided when that
    /// event is due (an idle stream is not polled): the credential it was
    /// opened with still acts, neither it nor its session is revoked here,
    /// and the Profile still holds the installation administrator role
    /// under a live assignment (any one of them). An answer a record cannot
    /// give refuses too (a new call would be refused the same way).
    async fn admits(&self) -> Result<(), Status> {
        use sid_authn::caller::CallerError;
        if self
            .standing
            .ends
            .is_some_and(|ends| jiff::Timestamp::now() >= ends)
        {
            return Err(CallerError::Unauthenticated.into_status());
        }
        let jti = self.standing.jti.as_deref().unwrap_or_default();
        match self.revocation.is_revoked(jti, &self.session_id).await {
            Ok(false) => {}
            Ok(true) => return Err(CallerError::Unauthenticated.into_status()),
            Err(e) => return Err(dependency_unavailable("revocation record", e)),
        }
        if let Some(storage) = &self.standing.assignment {
            match sid_authn::account_roles::administers_installation(storage.as_ref(), self.caller)
                .await
            {
                Ok(true) => {}
                Ok(false) => return Err(CallerError::Denied.into_status()),
                Err(e) => return Err(dependency_unavailable("role assignments", e)),
            }
        }
        Ok(())
    }
}

impl Drop for StreamSlot {
    fn drop(&mut self) {
        self.per_caller.remove_if_mut(&self.caller, |_, open| {
            *open -= 1;
            *open == 0
        });
    }
}

impl EventStreamServiceImpl {
    pub fn new(
        event_bus: Arc<dyn EventBus>,
        storage: Arc<dyn StorageBackend>,
        tokens: Arc<TokenVerifier>,
        revocation: Arc<RevocationCache>,
        stopped: sid_serve::Stopped,
    ) -> Self {
        Self {
            event_bus,
            storage,
            tokens,
            revocation,
            streams: Arc::new(Semaphore::new(MAX_STREAMS)),
            per_caller: Arc::new(DashMap::new()),
            stopped,
        }
    }

    /// The caller of `request` and what holds its stream open: the
    /// installation's browser session the access guard admitted, else the
    /// bearer token, its administrator authority taken as the installation
    /// admits it ([`sid_authn::caller::Verified::at_installation`]).
    async fn standing<T>(&self, request: &Request<T>) -> Result<(Caller, Standing), Status> {
        if let Some(browser) = browser_caller(request.extensions()) {
            let session = &browser.session;
            let grace = session.grace_deadline.filter(|_| session.policy_grace);
            let ends = grace.map_or(session.expires_at, |grace| grace.min(session.expires_at));
            return Ok((
                browser.caller.clone(),
                Standing {
                    jti: None,
                    ends: Some(ends),
                    assignment: Some(self.storage.clone()),
                },
            ));
        }
        let verified = verify_request(request, &self.tokens, &self.revocation)
            .await?
            .at_installation(self.storage.as_ref())
            .await
            .or_status()?;
        // The same condition under which admission read the assignment; a
        // token of another kind keeps the authority it carries until `exp`.
        let assigned = verified.source == TokenSource::Installation
            && verified.caller.kind() == TokenKind::Interactive;
        let standing = Standing {
            jti: Some(verified.claims.jti.clone()),
            ends: jiff::Timestamp::from_second(verified.claims.exp).ok(),
            assignment: assigned.then(|| self.storage.clone()),
        };
        Ok((verified.caller, standing))
    }

    /// Authenticate an administrator and reserve a stream for them.
    #[allow(clippy::result_large_err)]
    async fn open_stream<T>(&self, request: &Request<T>) -> Result<StreamSlot, Status> {
        let (caller, standing) = self.standing(request).await?;
        caller.require_admin().or_status()?;
        let permit = self
            .streams
            .clone()
            .try_acquire_owned()
            .map_err(|_| too_many_streams("event_streams", MAX_STREAMS))?;
        {
            let mut open = self.per_caller.entry(caller.profile_id).or_insert(0);
            if *open >= MAX_STREAMS_PER_CALLER {
                return Err(too_many_streams(
                    "event_streams_per_caller",
                    MAX_STREAMS_PER_CALLER,
                ));
            }
            *open += 1;
        }
        Ok(StreamSlot {
            _permit: permit,
            caller: caller.profile_id,
            per_caller: self.per_caller.clone(),
            session_id: caller.session_id,
            revocation: self.revocation.clone(),
            standing,
        })
    }
}

/// How long a client waits before opening a stream again when the limit is
/// reached: open streams end when their clients leave.
const STREAM_RETRY_AFTER: std::time::Duration = std::time::Duration::from_secs(5);

/// QUOTA_EXCEEDED: `limit` streams of `quota` are already open.
fn too_many_streams(quota: &'static str, limit: usize) -> Status {
    ApiError::new(ErrorReason::QuotaExceeded, "too many open event streams")
        .with_quota_violation(quota, format!("at most {limit} open streams"))
        .with_metadata("limit", limit.to_string())
        .with_retry_after(STREAM_RETRY_AFTER)
        .into()
}

/// Convert domain Event → proto CloudEvent for gRPC streaming.
fn event_to_proto(event: &Event) -> Result<CloudEvent, serde_json::Error> {
    let time = sid_proto::time::to_proto(event.time);

    let data = if event.data.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(&event.data)?
    };

    Ok(CloudEvent {
        id: event.id.clone(),
        source: event.source.clone(),
        spec_version: event.specversion.clone(),
        r#type: event.event_type.clone(),
        subject: event.subject.clone().unwrap_or_default(),
        time: Some(time),
        datacontenttype: event.datacontenttype.clone(),
        data,
        sequence: event.sequence,
    })
}

/// How a stream ends, decided by its forwarder and read by its reader: a
/// status that preempts the events still buffered (the stream's authority
/// ended, the server stops), or one that follows them (the subscription or
/// the replay ended short). Neither: the stream completed.
#[derive(Debug, Default)]
struct Ends {
    preempting: std::sync::OnceLock<Status>,
    following: std::sync::OnceLock<Status>,
}

/// A stream's events on their way to its reader. Each holds its share of
/// the stream's byte budget until the reader takes it.
#[derive(Debug)]
pub struct EventStream {
    inner: ReceiverStream<(CloudEvent, Charge)>,
    ends: Arc<Ends>,
    done: bool,
    /// The stream's byte budget, which tests watch.
    #[cfg(test)]
    budget: Option<SubscriptionBudget>,
}

#[cfg(test)]
impl EventStream {
    fn watching(mut self, budget: SubscriptionBudget) -> Self {
        self.budget = Some(budget);
        self
    }
}

impl tokio_stream::Stream for EventStream {
    type Item = Result<CloudEvent, Status>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        use std::task::Poll;
        if self.done {
            return Poll::Ready(None);
        }
        // Set before the forwarder lets go of the channel, so a reader woken
        // by that sees it before any event still buffered.
        if let Some(status) = self.ends.preempting.get().cloned() {
            self.done = true;
            return Poll::Ready(Some(Err(status)));
        }
        match std::pin::Pin::new(&mut self.inner).poll_next(cx) {
            Poll::Pending => Poll::Pending,
            // The event's bytes go back to the budget as the reader takes it.
            Poll::Ready(Some((event, _charge))) => Poll::Ready(Some(Ok(event))),
            Poll::Ready(None) => {
                self.done = true;
                let ends = &self.ends;
                let end = ends.preempting.get().or(ends.following.get()).cloned();
                Poll::Ready(end.map(Err))
            }
        }
    }
}

/// The status a stream ends with when its server stops: its client opens
/// it again on a running server.
fn server_stopping() -> Status {
    dependency_unavailable("this server", "it is stopping")
}

/// Forward a bus subscription (or replay) into a gRPC stream until the
/// client leaves, the subscription ends, or `limit` events were sent. The
/// events' bytes are charged once, by the bus, to the budget the stream and
/// the subscription share; moving an event here never waits for room it
/// holds itself. Only a replay the bus reports `complete` ends as complete;
/// every other end carries a status, and an end that withdraws the stream's
/// authority (its session, credential or role) or the server stopping
/// preempts what is still buffered: the subscription and the stream's slot
/// are let go at once, whether or not the client reads.
fn forward(
    mut events: mpsc::Receiver<Observed>,
    complete: Option<tokio::sync::oneshot::Receiver<()>>,
    slot: StreamSlot,
    limit: Option<usize>,
    stopped: sid_serve::Stopped,
) -> EventStream {
    let (tx, rx) = mpsc::channel(STREAM_BUFFER);
    let ends = Arc::new(Ends::default());
    let ending = ends.clone();
    tokio::spawn(async move {
        // Written once: the loop breaks after each write.
        let preempt = |status: Status| {
            ending.preempting.set(status).expect("a stream ends once");
        };
        let follow = |status: Status| {
            ending.following.set(status).expect("a stream ends once");
        };
        let mut complete = complete;
        let mut sent = 0usize;
        let stop = stopped.wait();
        tokio::pin!(stop);
        loop {
            let observed = tokio::select! {
                biased;
                () = &mut stop => {
                    preempt(server_stopping());
                    break;
                }
                // A client that leaves frees its stream at once, not on the
                // next event.
                () = tx.closed() => break,
                observed = events.recv() => match observed {
                    Some(observed) => observed,
                    None => {
                        // The bus sends `complete` before it lets go of the
                        // events, so it has settled by now.
                        let whole = match complete.take() {
                            Some(complete) => complete.await.is_ok(),
                            None => false,
                        };
                        if !whole {
                            follow(match limit {
                                None => dependency_unavailable("event bus", "the subscription ended"),
                                Some(_) => dependency_unavailable(
                                    "event history",
                                    "the history read ended before the window",
                                ),
                            });
                        }
                        break;
                    }
                },
            };
            if limit.is_some_and(|max| sent >= max) {
                // The client is told the window was cut short, never shown
                // a partial history as complete.
                follow(
                    ApiError::new(
                        ErrorReason::QuotaExceeded,
                        "the replay window holds more events than one replay delivers; narrow it with `to`",
                    )
                    .with_quota_violation(
                        "replay_events",
                        format!("at most {MAX_REPLAY_EVENTS} events per replay"),
                    )
                    .with_metadata("limit", MAX_REPLAY_EVENTS.to_string())
                    .into(),
                );
                break;
            }
            // The admission of the stream is no grant beyond its session: a
            // revocation known here withholds this event and every later one.
            // The check reads records; one that stalls holds neither a
            // stopping server nor a client that left.
            let admitted = tokio::select! {
                biased;
                () = &mut stop => {
                    preempt(server_stopping());
                    break;
                }
                () = tx.closed() => break,
                admitted = slot.admits() => admitted,
            };
            if let Err(refused) = admitted {
                preempt(refused);
                break;
            }
            let Observed { event, charge } = observed;
            let item = match event_to_proto(&event) {
                Ok(item) => item,
                Err(e) => {
                    follow(internal("encode event", e));
                    break;
                }
            };
            drop(event);
            let permit = tokio::select! {
                biased;
                () = &mut stop => {
                    preempt(server_stopping());
                    break;
                }
                permit = tx.reserve() => match permit {
                    Ok(permit) => permit,
                    Err(_) => break,
                },
            };
            permit.send((item, charge));
            sent += 1;
        }
        tracing::debug!(sent, "event stream forwarder ended");
    });
    EventStream {
        inner: ReceiverStream::new(rx),
        ends,
        done: false,
        #[cfg(test)]
        budget: None,
    }
}

/// A request timestamp as a UTC time, or `InvalidArgument` naming the field.
#[allow(clippy::result_large_err)]
fn timestamp(field: &'static str, ts: prost_types::Timestamp) -> Result<jiff::Timestamp, Status> {
    sid_proto::time::from_proto(&ts).ok_or_else(|| invalid_field(field, "not a valid timestamp"))
}

#[tonic::async_trait]
impl EventStreamService for EventStreamServiceImpl {
    type SubscribeStream = EventStream;

    #[instrument(skip_all, fields(method = "subscribe"))]
    async fn subscribe(
        &self,
        request: Request<SubscribeRequest>,
    ) -> Result<Response<Self::SubscribeStream>, Status> {
        let slot = self.open_stream(&request).await?;
        let req = request.into_inner();

        let filter = EventFilter {
            event_types: req.event_types,
            attributes: req.filters,
        };

        info!("New event stream subscription: {:?}", filter.event_types);

        let budget = SubscriptionBudget::new(MAX_STREAM_BYTES);
        let events = self
            .event_bus
            .subscribe(filter, budget.clone())
            .await
            .map_err(|e| dependency_unavailable("event bus", e))?;

        let stream = forward(events, None, slot, None, self.stopped.clone());
        #[cfg(test)]
        let stream = stream.watching(budget);
        Ok(Response::new(stream))
    }

    type ReplayStream = EventStream;

    #[instrument(skip_all, fields(method = "replay"))]
    async fn replay(
        &self,
        request: Request<ReplayRequest>,
    ) -> Result<Response<Self::ReplayStream>, Status> {
        let slot = self.open_stream(&request).await?;
        let req = request.into_inner();

        let from = timestamp("from", req.from.ok_or_else(|| missing_field("from"))?)?;
        let to = req.to.map(|ts| timestamp("to", ts)).transpose()?;
        if to.is_some_and(|to| to <= from) {
            return Err(invalid_field("to", "not after from"));
        }

        let filter = EventFilter {
            event_types: req.event_types,
            attributes: Default::default(),
        };

        info!(
            from = %from,
            to = ?to,
            types = ?filter.event_types,
            "Replay request"
        );

        let budget = SubscriptionBudget::new(MAX_STREAM_BYTES);
        let replayed = self
            .event_bus
            .replay(from, to, filter, budget.clone())
            .await
            .map_err(|e| match e {
                // A deployment without a persistent event bus keeps no history.
                EventBusError::ReplayUnsupported => not_configured("event_history"),
                EventBusError::InvalidReplayWindow(_) => {
                    invalid_field("from", "not a time the event history can start from")
                }
                other => dependency_unavailable("event bus", other),
            })?;

        let stream = forward(
            replayed.events,
            Some(replayed.complete),
            slot,
            Some(MAX_REPLAY_EVENTS),
            self.stopped.clone(),
        );
        #[cfg(test)]
        let stream = stream.watching(budget);
        Ok(Response::new(stream))
    }
}

#[cfg(test)]
mod tests;
