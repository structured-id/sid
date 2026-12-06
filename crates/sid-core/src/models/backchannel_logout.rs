// SPDX-License-Identifier: AGPL-3.0-only
//! Back-channel logout owed to a relying party for an ended session.
//!
//! It is durable work: delivered by a worker, retried, and kept as a failed
//! record (the dead letter) when every attempt fails.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::durable_work::{NewWork, WorkId, WorkKind};
use super::event::{Event, event_types};
use super::oidc_issuer::IssuerId;

/// Work kind delivering one back-channel logout.
pub const LOGOUT_DELIVERY_KIND: &str = "logout.backchannel";

/// How many times a relying party's logout is tried again after its first
/// attempt: the issuer's setting for one client. None leaves the first
/// attempt alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct LogoutRetries(u32);

impl LogoutRetries {
    /// Five retries, as a client registered without a setting gets.
    pub const DEFAULT: Self = Self(5);

    /// The most a client may be given: with the first attempt it still fits
    /// the attempt count every store keeps (a signed 32-bit integer).
    pub const MAX: u32 = i32::MAX.unsigned_abs() - 1;

    pub const fn get(self) -> u32 {
        self.0
    }

    /// The attempts a delivery under this setting has: the first and the
    /// retries.
    pub const fn attempts(self) -> u32 {
        // At most `MAX + 1`, which a u32 holds.
        self.0 + 1
    }
}

impl Default for LogoutRetries {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// More retries than [`LogoutRetries::MAX`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("logout retries must be at most {}", LogoutRetries::MAX)]
pub struct TooManyLogoutRetries;

impl TryFrom<u32> for LogoutRetries {
    type Error = TooManyLogoutRetries;

    fn try_from(retries: u32) -> Result<Self, Self::Error> {
        if retries > Self::MAX {
            return Err(TooManyLogoutRetries);
        }
        Ok(Self(retries))
    }
}

impl From<LogoutRetries> for u32 {
    fn from(retries: LogoutRetries) -> Self {
        retries.0
    }
}

/// The retries of the clients a set of ended sessions belongs to, by client
/// id, as the registrations stood when the sessions ended. A client it does
/// not hold (removed since, or never an OAuth client) has the default.
pub type LogoutRetriesByClient = std::collections::HashMap<String, LogoutRetries>;

/// Namespace of logout delivery ids.
const LOGOUT_NAMESPACE: Uuid = Uuid::from_u128(0x7c1e_52a9_03d4_4f6b_8a2e_91c0_5d37_e684);

/// The id of the work delivering the logout session `session_id` owes
/// client `client_id`: the same whenever and wherever it is computed, so a
/// reader finds the delivery an end committed.
pub fn logout_work_id(session_id: &str, client_id: &str) -> WorkId {
    WorkId(Uuid::new_v5(
        &LOGOUT_NAMESPACE,
        format!("{session_id}:{client_id}").as_bytes(),
    ))
}

/// A back-channel logout owed to one relying party for one ended session,
/// committed with the revocation that ends the session. It names the user
/// as the session's tokens did: the issuer and `sub` recorded when they were
/// issued, never the subject today's registration would give.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogoutDelivery {
    pub client_id: String,
    pub issuer_id: IssuerId,
    pub sub: Uuid,
    pub session_id: String,
}

impl LogoutDelivery {
    /// The logout an ended session owes: one whose tokens went to a relying
    /// party owes it; a first-party or machine session owes none.
    pub fn for_ended_session<O>(session: &super::session::Session<O>) -> Option<Self> {
        let client_id = session.client_id.as_ref()?;
        let issued = session.issued?;
        Some(Self {
            client_id: client_id.clone(),
            issuer_id: issued.issuer_id,
            sub: issued.sub,
            session_id: session.id.to_string(),
        })
    }

    /// The id of the work that delivers it: it follows from the session and
    /// client, so ending the same session again owes nothing new.
    pub fn work_id(&self) -> WorkId {
        logout_work_id(&self.session_id, &self.client_id)
    }

    /// The durable work that delivers it, tried `retries` times after its
    /// first attempt: the count is fixed here, in the work, and a later
    /// change of the client's setting leaves this delivery as it was owed.
    pub fn work(&self, retries: LogoutRetries) -> NewWork {
        let kind = WorkKind::new(LOGOUT_DELIVERY_KIND).expect("the logout kind is valid");
        let payload = serde_json::to_vec(self).expect("a logout delivery serializes");
        let mut work = NewWork::new(kind, payload);
        work.id = self.work_id();
        work.max_attempts = retries.attempts();
        work
    }

    /// The dead-letter fact of logout work `work_id`, failed after `attempts`
    /// with `error`: `sid.notify.dlq.v1` naming the logout kind and, when
    /// the work's delivery could be read, the relying party; never the user
    /// or the session. Its id follows from the work and the attempt that
    /// ended it: the same death recorded again owes the same fact, and work
    /// replayed by an administrator that fails once more owes a new one.
    pub fn dead_letter(
        delivery: Option<&Self>,
        work_id: WorkId,
        attempts: u32,
        error: &str,
    ) -> Event {
        let mut data = serde_json::json!({
            "work_id": work_id.to_string(),
            "kind": LOGOUT_DELIVERY_KIND,
            "attempts": attempts,
            // The reason without the transport's words: they can hold the
            // relying party's address, and the fact is published.
            "error": LogoutFailure::of(error).recorded(None),
        });
        let mut event = Event::new("sid-logout", event_types::NOTIFY_DLQ);
        if let Some(delivery) = delivery {
            data["client_id"] = serde_json::Value::String(delivery.client_id.clone());
            event = event.with_subject(format!("client/{}", delivery.client_id));
        }
        event = event.with_data(data);
        event.id = Uuid::new_v5(
            &LOGOUT_NAMESPACE,
            format!("dlq:{work_id}:{attempts}").as_bytes(),
        )
        .to_string();
        event
    }
}

/// Why an attempt to deliver a logout failed. The text recorded on the work
/// starts with what [`Self::recorded`] writes and may go on with the
/// transport's own words, which can hold the relying party's address; this
/// is the part of it that is safe to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogoutFailure {
    /// The relying party refused the logout for good (HTTP 400).
    Refused { status: u16 },
    /// The relying party answered without confirming the logout.
    NotConfirmed { status: u16 },
    /// The relying party did not answer in time.
    TimedOut,
    /// No connection to the relying party was made: nothing was sent.
    Unreachable,
    /// The connection was made and it ended without an answer: the logout
    /// may have reached the relying party.
    AnswerLost,
    /// The attempt's outcome was never recorded: its worker stopped.
    Abandoned,
    /// The installation could not prepare the logout (its storage or
    /// signing failed, or the stored delivery could not be read).
    NotPrepared,
}

impl LogoutFailure {
    const REFUSED: &'static str = "RP refused the logout: HTTP ";
    const NOT_CONFIRMED: &'static str = "RP answered HTTP ";
    const TIMED_OUT: &'static str = "RP timed out";
    const UNREACHABLE: &'static str = "RP unreachable";
    const ANSWER_LOST: &'static str = "RP answer lost";

    /// The error an attempt that failed this way records, followed by
    /// `detail` when the transport said more. Not for
    /// [`Self::Abandoned`] and [`Self::NotPrepared`], whose text their own
    /// sources write.
    pub fn recorded(self, detail: Option<&dyn std::fmt::Display>) -> String {
        let head = match self {
            Self::Refused { status } => format!("{}{status}", Self::REFUSED),
            Self::NotConfirmed { status } => format!("{}{status}", Self::NOT_CONFIRMED),
            Self::TimedOut => Self::TIMED_OUT.to_owned(),
            Self::Unreachable => Self::UNREACHABLE.to_owned(),
            Self::AnswerLost => Self::ANSWER_LOST.to_owned(),
            Self::Abandoned => super::ABANDONED_LAST_ATTEMPT.to_owned(),
            Self::NotPrepared => "not prepared".to_owned(),
        };
        match detail {
            Some(detail) => format!("{head}: {detail}"),
            None => head,
        }
    }

    /// The failure a recorded error names. Text no attempt at the relying
    /// party wrote is the installation's own failure.
    pub fn of(error: &str) -> Self {
        let status = |rest: &str| {
            let digits = rest.split(|c: char| !c.is_ascii_digit()).next()?;
            digits.parse::<u16>().ok()
        };
        if let Some(status) = error.strip_prefix(Self::REFUSED).and_then(status) {
            Self::Refused { status }
        } else if let Some(status) = error.strip_prefix(Self::NOT_CONFIRMED).and_then(status) {
            Self::NotConfirmed { status }
        } else if error.starts_with(Self::TIMED_OUT) {
            Self::TimedOut
        } else if error.starts_with(Self::UNREACHABLE) {
            Self::Unreachable
        } else if error.starts_with(Self::ANSWER_LOST) {
            Self::AnswerLost
        } else if error == super::ABANDONED_LAST_ATTEMPT {
            Self::Abandoned
        } else {
            Self::NotPrepared
        }
    }
}

#[cfg(test)]
mod tests;
