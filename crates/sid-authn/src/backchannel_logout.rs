// SPDX-License-Identifier: AGPL-3.0-only
//! OIDC Back-Channel Logout (OpenID Connect Back-Channel Logout 1.0).
//!
//! Every ended session issued to a client owes that client a `logout_token`
//! POST; the storage commits the owed delivery with the session's deletion,
//! and this handler performs one attempt of it for the durable work runner,
//! which retries it as often as the session's client was set to when the
//! session ended, backing off from 1 s to 60 s, and records it failed after
//! the last attempt: the durable dead-letter record.

use crate::issuer::IssuerRegistry;
use crate::work_runner::{RetrySchedule, WorkHandler, WorkOutcome};
use async_trait::async_trait;
use sid_core::models::{
    ClaimedWork, LOGOUT_DELIVERY_KIND, LogoutDelivery, LogoutFailure, NewWork, WorkKind,
};
use sid_plugin::ClientResourceRegistry;
use std::sync::Arc;
use std::time::Duration;

/// How long one delivery waits for the RP before it counts as unknown.
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(10);

/// Delays between attempts: doubling from 1 s up to 60 s, which every later
/// retry of a client set to more of them waits.
pub const LOGOUT_RETRY: RetrySchedule = RetrySchedule::new(&[
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(16),
    Duration::from_secs(32),
    Duration::from_secs(60),
]);

/// Delivers owed back-channel logouts.
pub struct BackChannelLogoutHandler {
    kind: WorkKind,
    issuers: Arc<IssuerRegistry>,
    clients: Arc<dyn ClientResourceRegistry>,
    http: reqwest::Client,
    /// Deliver only to public addresses: the endpoints were registered by
    /// parties outside the installation.
    public_only: bool,
}

impl BackChannelLogoutHandler {
    /// A handler issuing each logout token as the issuer of the ended
    /// session's tokens, naming the subject those tokens carried, to the
    /// endpoint `clients` registers for the session's client. The endpoints
    /// are the installation's own configuration: an internal address is a
    /// relying party it set up.
    pub fn new(
        issuers: Arc<IssuerRegistry>,
        clients: Arc<dyn ClientResourceRegistry>,
    ) -> Result<Self, sid_plugin::http::HttpClientError> {
        let http = sid_plugin::client_builder()?
            .timeout(DELIVERY_TIMEOUT)
            .build()?;
        Ok(Self {
            kind: WorkKind::new(LOGOUT_DELIVERY_KIND).expect("the logout kind is valid"),
            issuers,
            clients,
            http,
            public_only: false,
        })
    }

    /// As [`Self::new`], for endpoints registered by parties outside the
    /// service (the managers of hosted organizations): an endpoint naming a
    /// non-public address is never posted to, names resolve only to public
    /// addresses, and no redirect is followed, since a relying party confirms
    /// a logout with its own answer (Back-Channel Logout 1.0 §2.8).
    pub fn for_registered_endpoints(
        issuers: Arc<IssuerRegistry>,
        clients: Arc<dyn ClientResourceRegistry>,
    ) -> Result<Self, sid_plugin::http::HttpClientError> {
        let http = sid_plugin::http::public_client_builder()?
            .redirect(reqwest::redirect::Policy::none())
            .timeout(DELIVERY_TIMEOUT)
            .build()?;
        Ok(Self {
            kind: WorkKind::new(LOGOUT_DELIVERY_KIND).expect("the logout kind is valid"),
            issuers,
            clients,
            http,
            public_only: true,
        })
    }
}

#[async_trait]
impl WorkHandler for BackChannelLogoutHandler {
    fn kind(&self) -> &WorkKind {
        &self.kind
    }

    fn retry_schedule(&self) -> RetrySchedule {
        LOGOUT_RETRY
    }

    /// The failed work is the durable dead-letter record. With it commits
    /// the relay of its `sid.notify.dlq.v1` fact, by which the installation
    /// is told that a relying party was not signed out; a delivery that
    /// cannot be read names no relying party.
    fn on_dead(&self, work: &ClaimedWork, error: &str) -> Option<NewWork> {
        let delivery = serde_json::from_slice::<LogoutDelivery>(&work.payload).ok();
        Some(LogoutDelivery::dead_letter(delivery.as_ref(), work.id, work.attempt, error).relay())
    }

    async fn handle(&self, work: &ClaimedWork) -> WorkOutcome {
        let delivery: LogoutDelivery = match serde_json::from_slice(&work.payload) {
            Ok(delivery) => delivery,
            Err(e) => return WorkOutcome::Permanent(format!("malformed logout delivery: {e}")),
        };
        // The registration decides whether the logout may still be sent: a
        // removed client or endpoint cancels it. The RP's session is not
        // thereby known to have ended, so this is never recorded as done.
        let client = match self.clients.get_oauth2_client(&delivery.client_id).await {
            Ok(Some(client)) => client,
            Ok(None) => return WorkOutcome::Cancelled("client removed".into()),
            Err(e) => return WorkOutcome::Retry(format!("client lookup: {e}")),
        };
        let Some(logout_uri) = client.backchannel_logout_uri.as_deref() else {
            return WorkOutcome::Cancelled("no back-channel logout endpoint".into());
        };
        if self.public_only
            && !url::Url::parse(logout_uri)
                .is_ok_and(|url| sid_plugin::http::public_destination(&url))
        {
            // Not sent: the address could be one of the service's own.
            return WorkOutcome::Cancelled("the endpoint is not a public address".into());
        }
        // Signed by the issuer the session's tokens came from, never by the
        // one today's registration would select: the client must still be
        // that issuer's.
        let issuer = match client.org_id {
            Some(org) => match self.issuers.of_org(org).await {
                Ok(issuer) => issuer.filter(|issuer| issuer.id == delivery.issuer_id),
                Err(e) => return WorkOutcome::Retry(format!("issuer lookup: {e}")),
            },
            None => None,
        };
        let Some(issuer) = issuer else {
            return WorkOutcome::Cancelled(
                "the client is no longer registered at the session's issuer".into(),
            );
        };
        let signer = match self.issuers.signer(&issuer).await {
            Ok(signer) => signer,
            Err(e) => return WorkOutcome::Retry(format!("issuer signing key: {e}")),
        };
        // The subject and session the client's tokens named, as recorded
        // when they were issued (Back-Channel Logout 1.0 §2.4).
        let token = match crate::jwt::logout_token_signed_by(
            signer.as_ref(),
            &delivery.sub.to_string(),
            crate::jwt::IdTokenRecipient {
                client_id: &client.client_id,
                algorithm: client.id_token_signed_response_alg,
            },
            Some(&delivery.session_id),
        ) {
            Ok(token) => token,
            Err(e) => return WorkOutcome::Retry(format!("logout token: {e}")),
        };
        match self
            .http
            .post(logout_uri)
            .form(&[("logout_token", token.as_str())])
            .send()
            .await
        {
            Ok(resp) => match resp.status().as_u16() {
                // The RP confirms the logout with 200; 204 is accepted too
                // (Back-Channel Logout 1.0 §2.8).
                status @ (200 | 204) => WorkOutcome::Done(Some(format!("HTTP {status}"))),
                // The RP refuses the request or could not log out (§2.8):
                // repeating the same logout cannot succeed.
                status @ 400 => {
                    WorkOutcome::Permanent(LogoutFailure::Refused { status }.recorded(None))
                }
                // Any other answer, 202 and other 2xx included, confirms
                // nothing: the logout is still owed.
                status => WorkOutcome::Retry(LogoutFailure::NotConfirmed { status }.recorded(None)),
            },
            // No connection was made (refused, unresolved, or timed out
            // while connecting): nothing was sent, so this is a clean
            // failure.
            Err(e) if e.is_connect() => {
                WorkOutcome::Retry(LogoutFailure::Unreachable.recorded(Some(&e)))
            }
            // Past the connection the request may have reached the RP,
            // whether the answer was late or the connection ended without
            // one; a repeated logout of an ended session is harmless to it.
            Err(e) if e.is_timeout() => {
                WorkOutcome::Ambiguous(LogoutFailure::TimedOut.recorded(Some(&e)))
            }
            Err(e) => WorkOutcome::Ambiguous(LogoutFailure::AnswerLost.recorded(Some(&e))),
        }
    }
}

#[cfg(test)]
mod tests;
