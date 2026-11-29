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

/// Attempts per logout delivery: the first and five retries.
pub const LOGOUT_DELIVERY_ATTEMPTS: u32 = 6;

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

    /// The durable work that delivers it. Its id follows from the session and
    /// client, so ending the same session again owes nothing new.
    pub fn work(&self) -> NewWork {
        let kind = WorkKind::new(LOGOUT_DELIVERY_KIND).expect("the logout kind is valid");
        let payload = serde_json::to_vec(self).expect("a logout delivery serializes");
        let mut work = NewWork::new(kind, payload);
        work.id = WorkId(Uuid::new_v5(
            &LOGOUT_NAMESPACE,
            format!("{}:{}", self.session_id, self.client_id).as_bytes(),
        ));
        work.max_attempts = LOGOUT_DELIVERY_ATTEMPTS;
        work
    }

    /// The dead-letter fact of logout work `work_id`, failed after `attempts`
    /// with `error`: `sid.notify.dlq.v1` naming the logout kind and, when
    /// the work's delivery could be read, the relying party; never the user
    /// or the session. Its id follows from the work, so a repeated failure
    /// owes the same fact.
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
        event.id = Uuid::new_v5(&LOGOUT_NAMESPACE, format!("dlq:{work_id}").as_bytes()).to_string();
        event
    }
}

#[cfg(test)]
mod tests;
