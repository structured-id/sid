// SPDX-License-Identifier: AGPL-3.0-only
//! Required work committed together with the state change that needs it
//! (transactional outbox): stored, claimed by one worker at a time under a
//! fenced lease, retried, and ended in a recorded outcome.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Stable logical identity of one piece of work. Enqueuing the same id twice
/// stores it once, so a retried command creates no second obligation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WorkId(pub Uuid);

impl WorkId {
    /// A new, time-ordered identity.
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }
}

impl Default for WorkId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for WorkId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// What a piece of work is, naming the handler that performs it
/// (for example `logout.backchannel`, `notify.email`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WorkKind(String);

impl WorkKind {
    /// A kind: lowercase ASCII letters, digits, `.` and `_`, 1-64 characters.
    pub fn new(kind: &str) -> crate::Result<Self> {
        let valid = (1..=64).contains(&kind.len())
            && kind
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_');
        if valid {
            Ok(Self(kind.to_string()))
        } else {
            Err(crate::Error::Validation(format!(
                "invalid work kind: {kind:?}"
            )))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Where a piece of work is in its life. Terminal states stay distinguishable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkState {
    /// Waiting for a worker (initially, or after a failed attempt).
    Pending,
    /// Held by a worker under a lease.
    Claimed,
    Completed,
    /// Attempts exhausted or a permanent failure: the dead-letter outcome.
    Failed,
    /// Its validity ended before it could be done (an expired code is not resent).
    Expired,
    Cancelled,
}

impl WorkState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Claimed => "claimed",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn parse(s: &str) -> crate::Result<Self> {
        Ok(match s {
            "pending" => Self::Pending,
            "claimed" => Self::Claimed,
            "completed" => Self::Completed,
            "failed" => Self::Failed,
            "expired" => Self::Expired,
            "cancelled" => Self::Cancelled,
            other => {
                return Err(crate::Error::Storage(format!(
                    "unknown work state: {other}"
                )));
            }
        })
    }
}

/// Which ended work of a kind its owner lets go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndedWork {
    /// Whatever its outcome: a failure is of no use to anyone by then.
    Any,
    /// Completed, expired or cancelled. Failed work stays: it is the only
    /// record of an obligation nobody has met, and may be replayed.
    AllButFailed,
}

/// Work to enqueue with a state change. Serializable so a change prepared
/// now and committed later (a code's spend kept with its pending sign-in)
/// owes the same work, under the same id, whenever it commits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewWork {
    pub id: WorkId,
    pub kind: WorkKind,
    /// Handler input, in the owning data class's protection (sealed if secret).
    pub payload: Vec<u8>,
    /// Earliest time a worker may take it; `None` is due at once, stamped by
    /// the store's own clock so a skewed replica clock cannot delay it.
    pub not_before: Option<Timestamp>,
    /// After this the work is expired, never attempted.
    pub expires_at: Option<Timestamp>,
    /// Attempts before the work fails (dead-letter).
    pub max_attempts: u32,
}

impl NewWork {
    /// Work of `kind` due now, five attempts, no expiry.
    pub fn new(kind: WorkKind, payload: Vec<u8>) -> Self {
        Self {
            id: WorkId::new(),
            kind,
            payload,
            not_before: None,
            expires_at: None,
            max_attempts: 5,
        }
    }
}

/// Work held by a worker. `generation` fences its outcome: once the lease
/// expired and another worker claimed the work, this holder's outcome is
/// refused.
#[derive(Debug, Clone)]
pub struct ClaimedWork {
    pub id: WorkId,
    pub kind: WorkKind,
    pub payload: Vec<u8>,
    /// Attempts including this one.
    pub attempt: u32,
    pub max_attempts: u32,
    pub generation: i64,
    pub expires_at: Option<Timestamp>,
    /// When the work was stored.
    pub created_at: Timestamp,
    /// Its due time when claimed: the first due time or the retry time a
    /// failed attempt set. Work reclaimed after a lapsed lease keeps the due
    /// time of the attempt that lapsed.
    pub due_at: Timestamp,
}

/// A done attempt as recorded on its work: what it produced and the
/// follow-up work it owes, stored in the same commit.
#[derive(Debug, Clone)]
pub struct WorkCompletion {
    pub id: WorkId,
    /// The claim the attempt ran under; a later claim refuses it.
    pub generation: i64,
    pub result: Option<String>,
    pub owed: Vec<NewWork>,
}

/// The error recorded on work whose last attempt was claimed and never
/// answered: its lease ran out, and what the attempt did is not known.
pub const ABANDONED_LAST_ATTEMPT: &str = "lease expired on the last attempt";

/// A failed attempt as recorded on its work.
#[derive(Debug, Clone)]
pub struct WorkFailure {
    pub error: String,
    /// The effect may have happened (a provider accepted the request but its
    /// reply was lost); recorded so it is never reported as a clean failure.
    pub ambiguous: bool,
    /// When to try again; `None` is a permanent failure. The work also fails
    /// when no attempts remain.
    pub retry_at: Option<Timestamp>,
    /// Work enqueued in the same transaction when this failure ends the work
    /// (the dead-letter alert), so a recorded failure never lacks it.
    pub on_dead: Option<NewWork>,
    /// The work is no longer owed (its target was removed): it ends
    /// cancelled with `error` as the reason, whatever `retry_at` says, and
    /// raises no dead-letter alert.
    pub cancelled: bool,
    /// What the attempt achieved of work with several independent parts: the
    /// payload the next attempt, a replay included, is given instead of the
    /// one this attempt had. `None` leaves the payload as it is.
    pub progress: Option<Vec<u8>>,
}

/// Stored record of a piece of work.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkRecord {
    pub id: WorkId,
    pub kind: WorkKind,
    pub state: WorkState,
    pub attempts: u32,
    pub max_attempts: u32,
    pub generation: i64,
    pub last_error: Option<String>,
    /// Whether the last failed attempt had an ambiguous outcome.
    pub ambiguous: bool,
    /// What completing it produced (a provider receipt), if anything.
    pub result: Option<String>,
    pub not_before: Timestamp,
    pub expires_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// Where a listing of failed work continues: the last item of the page
/// before. Failed work is listed from the most recently failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailedWorkCursor {
    /// When that item failed (its record's `updated_at`).
    pub failed_at: Timestamp,
    pub id: WorkId,
}

impl FailedWorkCursor {
    /// The cursor after `record`, the last item of a page.
    pub fn after(record: &WorkRecord) -> Self {
        Self {
            failed_at: record.updated_at,
            id: record.id,
        }
    }
}

/// What asking for failed work to be attempted again did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkReplay {
    /// The work is due again, under its own id, for one more attempt.
    Owed,
    /// The work is not failed (a repeat of a replay finds it due already):
    /// nothing changed.
    NotFailed,
    /// Its validity ended: it is never attempted again.
    Expired,
    /// No work of that kind has this id.
    Absent,
}

/// A piece of work as carried from one store to another: its record and
/// its payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkSnapshot {
    pub record: WorkRecord,
    pub payload: Vec<u8>,
}

impl WorkSnapshot {
    /// The record as the receiving store keeps it. A claim does not travel
    /// (its worker belongs to the other store): claimed work is due again
    /// with the attempts it used. Work whose claim was its last attempt is
    /// then claimed once more beyond its maximum and ended by its worker with
    /// its dead-letter alert, as an abandoned last attempt is in the store it
    /// came from.
    pub fn at_rest(&self) -> WorkRecord {
        let mut record = self.record.clone();
        if record.state == WorkState::Claimed {
            record.state = WorkState::Pending;
        }
        record
    }
}

#[cfg(test)]
mod tests;
