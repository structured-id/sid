// SPDX-License-Identifier: AGPL-3.0-only
//! gRPC EventStreamService implementation.
//!
//! Real-time CloudEvents streaming over gRPC server-streaming RPCs.
//! Delegates to EventBus (NATS JetStream or in-process) for event delivery.
//! Events carry profile, session and provisioning data of every user, so the
//! stream serves administrators only.

use dashmap::DashMap;
use prost::Message;
use sid_authn::jwt::TokenVerifier;
use sid_authn::revocation_cache::RevocationCache;
use sid_core::models::ProfileId;
use sid_core::models::event::{Event, EventFilter};
use sid_infra::authn::caller::authenticate;
use sid_infra::grpc_error::refuse::{
    dependency_unavailable, internal, invalid_field, missing_field, not_configured,
};
use sid_infra::grpc_error::{ApiError, ErrorReason, IntoStatus, OrStatus};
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
    tokens: Arc<TokenVerifier>,
    revocation: Arc<RevocationCache>,
    streams: Arc<Semaphore>,
    per_caller: Arc<DashMap<ProfileId, usize>>,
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
}

impl StreamSlot {
    /// Whether the stream may still hand out an event: false once this
    /// server knows the session revoked. An answer the revocation record
    /// cannot give refuses too (the token would be refused on a new call).
    async fn admits(&self) -> Result<(), Status> {
        // Session scope: every token of the session is revoked with it.
        match self.revocation.is_revoked("", &self.session_id).await {
            Ok(false) => Ok(()),
            Ok(true) => Err(sid_authn::caller::CallerError::Unauthenticated.into_status()),
            Err(e) => Err(dependency_unavailable("revocation record", e)),
        }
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
        tokens: Arc<TokenVerifier>,
        revocation: Arc<RevocationCache>,
    ) -> Self {
        Self {
            event_bus,
            tokens,
            revocation,
            streams: Arc::new(Semaphore::new(MAX_STREAMS)),
            per_caller: Arc::new(DashMap::new()),
        }
    }

    /// Authenticate an administrator and reserve a stream for them.
    #[allow(clippy::result_large_err)]
    async fn open_stream<T>(&self, request: &Request<T>) -> Result<StreamSlot, Status> {
        let caller = authenticate(request, &self.tokens, &self.revocation).await?;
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

/// `CloudEvent.data` field number in `sid/v1/events/event_stream.proto`.
const DATA_FIELD: u32 = 8;

/// The encoded size of `event` as [`event_to_proto`] would produce it,
/// computed before its data is serialized into memory.
fn encoded_size(event: &Event) -> Result<usize, serde_json::Error> {
    let data = if event.data.is_null() {
        0
    } else {
        let mut counted = Counted(0);
        serde_json::to_writer(&mut counted, &event.data)?;
        counted.0
    };
    let envelope = CloudEvent {
        id: event.id.clone(),
        source: event.source.clone(),
        spec_version: event.specversion.clone(),
        r#type: event.event_type.clone(),
        subject: event.subject.clone().unwrap_or_default(),
        time: Some(sid_proto::time::to_proto(event.time)),
        datacontenttype: event.datacontenttype.clone(),
        data: Vec::new(),
        sequence: event.sequence,
    }
    .encoded_len();
    // An empty `bytes` field is not encoded; a present one adds its key,
    // length prefix and content.
    let field = if data == 0 {
        0
    } else {
        prost::encoding::key_len(DATA_FIELD)
            + prost::encoding::encoded_len_varint(data as u64)
            + data
    };
    Ok(envelope + field)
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
/// (a subscriber that fell behind is dropped) or the reader falling behind
/// ends it with a status.
fn forward(
    mut event_rx: mpsc::Receiver<Event>,
    slot: StreamSlot,
    limit: Option<usize>,
) -> EventStream {
    let (tx, rx) = mpsc::channel(STREAM_BUFFER);
    let held = Arc::new(AtomicUsize::new(0));
    let holding = held.clone();
    tokio::spawn(async move {
        let mut sent = 0usize;
        loop {
            // A client that leaves frees its stream at once, not on the next event.
            let event = tokio::select! {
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

        Ok(Response::new(forward(event_rx, slot, None)))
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
        )))
    }
}

#[cfg(test)]
mod tests;
