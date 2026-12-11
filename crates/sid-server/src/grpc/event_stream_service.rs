// SPDX-License-Identifier: AGPL-3.0-only
//! gRPC EventStreamService implementation.
//!
//! Real-time CloudEvents streaming over gRPC server-streaming RPCs.
//! Delegates to EventBus (NATS JetStream or in-process) for event delivery.
//! Events carry profile, session and provisioning data of every user, so the
//! stream serves administrators only.

use dashmap::DashMap;
use prost::Message;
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
use sid_plugin::event_bus::{EventBus, EventBusError};
use sid_proto::sid::v1::events::event_stream_service_server::EventStreamService;
use sid_proto::sid::v1::events::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};
use tracing::{info, instrument};

/// Events buffered per stream before the forwarder waits for the client.
const STREAM_BUFFER: usize = 256;

/// Encoded bytes of events the stream's own buffer holds for its reader; a
/// reader that falls further behind loses the stream, told so. One event
/// larger than this still goes to a reader whose buffer is empty, so the
/// buffer holds at most this plus one event. Before it, the bus queue holds
/// up to `SUBSCRIPTION_CAPACITY` events of the subscription, counted in
/// events, and the event being encoded.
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

/// Bytes a serializer writes, counted without keeping them.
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

/// The encoded length of a length-delimited proto3 field numbered `tag`
/// holding `len` bytes; an empty string or `bytes` field is not encoded.
fn delimited_len(tag: u32, len: usize) -> usize {
    use prost::encoding::{encoded_len_varint, key_len};
    if len == 0 {
        0
    } else {
        key_len(tag) + encoded_len_varint(len as u64) + len
    }
}

/// The encoded size of `event` as [`event_to_proto`] would produce it,
/// computed from the event in place: nothing of it is copied or serialized
/// into memory. Field numbers are those of `CloudEvent` in
/// `sid/v1/events/event_stream.proto`.
fn encoded_size(event: &Event) -> Result<usize, serde_json::Error> {
    use prost::encoding::{encoded_len_varint, key_len};
    let data = if event.data.is_null() {
        0
    } else {
        let mut counted = Counted(0);
        serde_json::to_writer(&mut counted, &event.data)?;
        counted.0
    };
    // `time` is always set, so its message field is encoded even when empty.
    let time = sid_proto::time::to_proto(event.time).encoded_len();
    let sequence = if event.sequence == 0 {
        0
    } else {
        key_len(9) + encoded_len_varint(event.sequence)
    };
    Ok(delimited_len(1, event.id.len())
        + delimited_len(2, event.source.len())
        + delimited_len(3, event.specversion.len())
        + delimited_len(4, event.event_type.len())
        + delimited_len(5, event.subject.as_deref().map_or(0, str::len))
        + key_len(6)
        + encoded_len_varint(time as u64)
        + time
        + delimited_len(7, event.datacontenttype.len())
        + delimited_len(8, data)
        + sequence)
}

/// A stream's events on their way to its reader: what it holds is counted in
/// encoded bytes until the reader takes each event.
#[derive(Debug)]
pub struct EventStream {
    inner: ReceiverStream<Result<CloudEvent, Status>>,
    held: Arc<AtomicUsize>,
}

impl tokio_stream::Stream for EventStream {
    type Item = Result<CloudEvent, Status>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let polled = std::pin::Pin::new(&mut self.inner).poll_next(cx);
        if let std::task::Poll::Ready(Some(Ok(event))) = &polled {
            self.held.fetch_sub(event.encoded_len(), Ordering::AcqRel);
        }
        polled
    }
}

/// RESOURCE_EXHAUSTED: the reader fell further behind than the stream holds
/// for it; it subscribes again (and replays what it missed where history
/// is kept).
fn reader_behind() -> Status {
    ApiError::new(
        ErrorReason::QuotaExceeded,
        "the reader fell behind what the event stream holds; subscribe again",
    )
    .with_quota_violation(
        "event_stream_bytes",
        format!("at most {MAX_STREAM_BYTES} bytes held per stream"),
    )
    .with_metadata("limit", MAX_STREAM_BYTES.to_string())
    .into()
}

/// Forward bus events into a gRPC stream bounded in events and bytes until
/// the client disconnects, an event cannot be encoded, or `limit` events
/// were sent. A live subscription never ends as complete: the bus ending it
/// (a subscriber that fell behind is dropped), the reader falling behind or
/// the server stopping ends it with a status.
fn forward(
    mut event_rx: mpsc::Receiver<Event>,
    slot: StreamSlot,
    limit: Option<usize>,
    stopped: sid_serve::Stopped,
) -> EventStream {
    let (tx, rx) = mpsc::channel(STREAM_BUFFER);
    let held = Arc::new(AtomicUsize::new(0));
    let holding = held.clone();
    tokio::spawn(async move {
        let mut sent = 0usize;
        let stop = stopped.wait();
        tokio::pin!(stop);
        loop {
            // A client that leaves frees its stream at once, not on the next event.
            let event = tokio::select! {
                // The stream ends within the server's drain, told so: its
                // client opens it again on a running server.
                () = &mut stop => {
                    let stopping = dependency_unavailable("this server", "it is stopping");
                    if tx.send(Err(stopping)).await.is_err() {
                        info!("event stream client left before the stop was reported");
                    }
                    break;
                }
                event = event_rx.recv() => match event {
                    Some(event) => event,
                    None => {
                        // A replay's history is complete; a subscription was
                        // cut short by the bus.
                        if limit.is_none() {
                            let cut = dependency_unavailable("event bus", "the subscription ended");
                            if tx.send(Err(cut)).await.is_err() {
                                info!("event stream client left before its interruption was reported");
                            }
                        }
                        break;
                    }
                },
                () = tx.closed() => break,
            };
            if limit.is_some_and(|max| sent >= max) {
                // The client is told the window was cut short, never shown
                // a partial history as complete.
                let cut: Status = ApiError::new(
                    ErrorReason::QuotaExceeded,
                    "the replay window holds more events than one replay delivers; narrow it with `to`",
                )
                .with_quota_violation(
                    "replay_events",
                    format!("at most {MAX_REPLAY_EVENTS} events per replay"),
                )
                .with_metadata("limit", MAX_REPLAY_EVENTS.to_string())
                .into();
                if tx.send(Err(cut)).await.is_err() {
                    info!("replay client left before the window was cut");
                }
                break;
            }
            // The admission of the stream is no grant beyond its session: a
            // revocation known here withholds this event and every later one.
            if let Err(refused) = slot.admits().await {
                if tx.send(Err(refused)).await.is_err() {
                    info!("event stream client left before its session's end was reported");
                }
                break;
            }
            // Sized before it is encoded: an event the bound refuses is never
            // serialized into the stream's memory.
            let encoded = encoded_size(&event).and_then(|size| {
                // One event larger than the bound still goes to a reader that
                // holds nothing; otherwise the bound ends the stream.
                let holding_now = holding.load(Ordering::Acquire);
                if holding_now > 0 && holding_now + size > MAX_STREAM_BYTES {
                    return Ok(None);
                }
                event_to_proto(&event).map(|item| Some((item, size)))
            });
            let (item, size) = match encoded {
                Ok(Some(admitted)) => admitted,
                Ok(None) => {
                    if tx.send(Err(reader_behind())).await.is_err() {
                        info!("event stream client left before falling behind was reported");
                    }
                    break;
                }
                Err(e) => {
                    if tx.send(Err(internal("encode event", e))).await.is_err() {
                        info!("event stream client left before the encoding failure was reported");
                    }
                    break;
                }
            };
            debug_assert_eq!(item.encoded_len(), size);
            holding.fetch_add(size, Ordering::AcqRel);
            if tx.send(Ok(item)).await.is_err() {
                break;
            }
            sent += 1;
        }
    });
    EventStream {
        inner: ReceiverStream::new(rx),
        held,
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

        let event_rx = self
            .event_bus
            .subscribe(filter)
            .await
            .map_err(|e| dependency_unavailable("event bus", e))?;

        Ok(Response::new(forward(
            event_rx,
            slot,
            None,
            self.stopped.clone(),
        )))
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

        let event_rx = self
            .event_bus
            .replay(from, to, filter)
            .await
            .map_err(|e| match e {
                // A deployment without a persistent event bus keeps no history.
                EventBusError::ReplayUnsupported => not_configured("event_history"),
                EventBusError::InvalidReplayWindow(_) => {
                    invalid_field("from", "not a time the event history can start from")
                }
                other => dependency_unavailable("event bus", other),
            })?;

        Ok(Response::new(forward(
            event_rx,
            slot,
            Some(MAX_REPLAY_EVENTS),
            self.stopped.clone(),
        )))
    }
}

#[cfg(test)]
mod tests;
