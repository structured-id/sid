// SPDX-License-Identifier: AGPL-3.0-only
//! The failed deliveries of an installation: listing them and scheduling one
//! more attempt of one. Every operation is instance administration. Only the
//! delivery kinds named here are administered; other durable work of the
//! installation is not reachable through its id. A replay commits its
//! attempt, audit and completion together and answers a retry with what the
//! first call recorded.

use std::sync::Arc;

use prost::Message;
use sid_authn::caller::{Caller, CallerError};
use sid_authn::operation::{CommandError, Effect, KeyedCommand, OperationError};
use sid_core::Error as SidError;
use sid_core::models::{
    AuditEntry, FailedWorkCursor, LOGOUT_DELIVERY_KIND, LogoutDelivery, LogoutFailure,
    MutationContext, OperationContext, WorkId, WorkKind, WorkReplay, WorkSnapshot,
};
use sid_plugin::storage::StorageBackend;
use sid_proto::keyed::admin::delivery_management_service;
use sid_proto::sid::v1::{self as pb};

use crate::wire::to_timestamp;

/// Deliveries a listing answers when the request names no page size.
const DEFAULT_PAGE_SIZE: u32 = 50;
/// The most deliveries one page holds (AIP-158: a larger request is coerced).
const MAX_PAGE_SIZE: u32 = 200;

/// Why a delivery operation was refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum DeliveryError {
    /// The caller is not admitted.
    #[error(transparent)]
    Caller(#[from] CallerError),
    /// The keyed command conflicts, is refused its period or its outcome is
    /// unknown.
    #[error(transparent)]
    Operation(#[from] OperationError),
    /// The store failed.
    #[error("store: {0}")]
    Store(#[from] SidError),
    /// A required field is absent.
    #[error("{0} is required")]
    MissingField(&'static str),
    /// A field holds a value the operation does not take.
    #[error("{field}: {reason}")]
    InvalidField {
        field: &'static str,
        reason: &'static str,
    },
    /// No delivery of an administered kind has this id.
    #[error("delivery not found")]
    NotFound,
    /// The delivery is not failed, or its validity ended.
    #[error("delivery cannot be replayed")]
    NotReplayable,
}

impl From<DeliveryError> for Effect<DeliveryError> {
    fn from(e: DeliveryError) -> Self {
        Self::Refused(e)
    }
}

impl From<CommandError<DeliveryError>> for DeliveryError {
    fn from(e: CommandError<DeliveryError>) -> Self {
        e.refusal()
    }
}

/// The work kind a wire delivery kind administers.
fn work_kind(kind: i32) -> Result<WorkKind, DeliveryError> {
    match pb::DeliveryKind::try_from(kind) {
        Ok(pb::DeliveryKind::BackchannelLogout) => Ok(logout_kind()),
        Ok(pb::DeliveryKind::Unspecified) => Err(DeliveryError::MissingField("kind")),
        Err(_) => Err(DeliveryError::InvalidField {
            field: "kind",
            reason: "not a delivery kind",
        }),
    }
}

fn logout_kind() -> WorkKind {
    WorkKind::new(LOGOUT_DELIVERY_KIND).expect("the logout kind is valid")
}

/// The wire kind of an administered work kind; `None` for any other work.
fn delivery_kind(kind: &WorkKind) -> Option<pb::DeliveryKind> {
    (kind.as_str() == LOGOUT_DELIVERY_KIND).then_some(pb::DeliveryKind::BackchannelLogout)
}

/// The cursor a page token names. A token is the failure time and id of the
/// last delivery of the page before, as this service wrote them.
fn cursor(token: &str) -> Result<Option<FailedWorkCursor>, DeliveryError> {
    if token.is_empty() {
        return Ok(None);
    }
    let parsed = token.split_once('.').and_then(|(at, id)| {
        let at = at.parse::<i128>().ok()?;
        Some(FailedWorkCursor {
            failed_at: jiff::Timestamp::from_nanosecond(at).ok()?,
            id: WorkId(uuid::Uuid::try_parse(id).ok()?),
        })
    });
    parsed.map(Some).ok_or(DeliveryError::InvalidField {
        field: "page_token",
        reason: "not a token this service issued",
    })
}

fn page_token(after: &FailedWorkCursor) -> String {
    format!(
        "{}.{}",
        after.failed_at.as_nanosecond(),
        after.id.0.simple()
    )
}

/// A failed delivery as its listing shows it: what failed and why, never
/// its payload, the user or the session.
fn message(work: &WorkSnapshot, kind: pb::DeliveryKind) -> pb::DlqMessage {
    let record = &work.record;
    let failure = LogoutFailure::of(record.last_error.as_deref().unwrap_or_default());
    let (reason, http_status) = match failure {
        LogoutFailure::Refused { status } => (pb::DeliveryFailureReason::RecipientRefused, status),
        LogoutFailure::NotConfirmed { status } => {
            (pb::DeliveryFailureReason::RecipientNotConfirmed, status)
        }
        LogoutFailure::TimedOut => (pb::DeliveryFailureReason::RecipientTimeout, 0),
        LogoutFailure::Unreachable => (pb::DeliveryFailureReason::RecipientUnreachable, 0),
        LogoutFailure::AnswerLost => (pb::DeliveryFailureReason::RecipientAnswerLost, 0),
        LogoutFailure::Abandoned => (pb::DeliveryFailureReason::AttemptAbandoned, 0),
        LogoutFailure::NotPrepared => (pb::DeliveryFailureReason::NotPrepared, 0),
    };
    let client_id = serde_json::from_slice::<LogoutDelivery>(&work.payload)
        .map(|delivery| delivery.client_id)
        .unwrap_or_default();
    pb::DlqMessage {
        delivery_id: record.id.0.as_bytes().to_vec(),
        kind: kind.into(),
        attempts: record.attempts,
        failed_at: Some(to_timestamp(record.updated_at)),
        reason: reason.into(),
        http_status: u32::from(http_status),
        ambiguous: record.ambiguous,
        client_id,
    }
}

/// The failed deliveries of one installation.
pub struct Deliveries {
    storage: Arc<dyn StorageBackend>,
}

impl Deliveries {
    pub fn new(storage: Arc<dyn StorageBackend>) -> Self {
        Self { storage }
    }

    /// The failed deliveries of one kind, from the most recently failed.
    pub async fn list(
        &self,
        caller: &Caller,
        req: pb::ListDlqRequest,
    ) -> Result<pb::ListDlqResponse, DeliveryError> {
        caller.require_admin()?;
        let kind = work_kind(req.kind)?;
        let wire_kind = delivery_kind(&kind).expect("work_kind answers administered kinds");
        let after = cursor(&req.page_token)?;
        let limit = match u32::try_from(req.page_size) {
            Ok(0) => DEFAULT_PAGE_SIZE,
            Ok(size) => size.min(MAX_PAGE_SIZE),
            Err(_) => {
                return Err(DeliveryError::InvalidField {
                    field: "page_size",
                    reason: "negative",
                });
            }
        };
        let failed = self.storage.list_failed_work(&kind, after, limit).await?;
        // A full page may have a next one; a short page is the last.
        let next_page_token = failed
            .last()
            .filter(|_| failed.len() == limit as usize)
            .map(|last| page_token(&FailedWorkCursor::after(&last.record)))
            .unwrap_or_default();
        Ok(pb::ListDlqResponse {
            messages: failed.iter().map(|w| message(w, wire_kind)).collect(),
            next_page_token,
        })
    }

    /// Schedule one more attempt of a failed delivery. The handler checks
    /// its recipient's registration when the attempt is sent; this answers
    /// that the attempt is owed. A retry of a completed replay answers as
    /// the first call did and schedules nothing, also when that attempt has
    /// failed since.
    pub async fn replay(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: pb::ReplayDlqRequest,
    ) -> Result<(), DeliveryError> {
        caller.require_admin()?;
        let id = uuid::Uuid::from_slice(&req.delivery_id)
            .map(WorkId)
            .map_err(|_| match req.delivery_id.is_empty() {
                true => DeliveryError::MissingField("delivery_id"),
                false => DeliveryError::InvalidField {
                    field: "delivery_id",
                    reason: "not a delivery reference",
                },
            })?;
        let command = KeyedCommand::by_profile::<delivery_management_service::ReplayDlqMessage>(
            caller.profile_id,
            operation,
            &req,
        );
        command
            .execute(&*self.storage, || async {
                // Only an administered kind: the id of any other work of the
                // installation names no delivery here.
                let kind = match self.storage.get_work(id).await? {
                    Some(record) if delivery_kind(&record.kind).is_some() => record.kind,
                    _ => return Err(DeliveryError::NotFound.into()),
                };
                let audit = MutationContext::from(AuditEntry::admin(
                    caller.profile_id.to_string(),
                    "delivery.replay",
                    id.to_string(),
                ))
                .with_operation(command.completion(().encode_to_vec()));
                match self.storage.replay_dead_delivery(id, &kind, audit).await? {
                    WorkReplay::Owed => Ok(()),
                    WorkReplay::NotFailed | WorkReplay::Expired => {
                        Err(DeliveryError::NotReplayable.into())
                    }
                    WorkReplay::Absent => Err(DeliveryError::NotFound.into()),
                }
            })
            .await
            .map_err(CommandError::<DeliveryError>::refusal)
    }
}

#[cfg(test)]
mod tests;
