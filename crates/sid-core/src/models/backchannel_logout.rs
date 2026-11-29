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
        WorkId(Uuid::new_v5(
            &LOGOUT_NAMESPACE,
            format!("{}:{}", self.session_id, self.client_id).as_bytes(),
        ))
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
            "error": error,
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

#[cfg(test)]
mod tests;
