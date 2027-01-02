// SPDX-License-Identifier: AGPL-3.0-only
//! The browsers an account's notifications reach while nobody is signed in
//! there. An endpoint and its keys are the capability to send to a browser,
//! so they are kept sealed and named elsewhere only by digest.

use std::sync::Arc;

use jiff::Timestamp;
use sid_authn::push::{Pushed, push};
use sid_authn::sealed_secret::{self, SealedSecretError};
use sid_core::Error as SidError;
use sid_core::models::{AuditEntry, ProfileId, PushEndpointDigest, PushSubscription, SessionId};
use sid_keys::KeyManager;
use sid_plugin::notification::{
    DeliveryError, RenderedMessage, WebPushSender, WebPushSubscription,
};
use sid_plugin::storage::StorageBackend;

/// A subscription is sealed for its holder: a row moved to another profile
/// opens for nobody.
fn sealing_context(holder: ProfileId) -> String {
    format!("push.subscription:{holder}")
}

/// Why a browser was not subscribed.
#[derive(Debug, thiserror::Error)]
pub enum SubscribeError {
    /// No message could be sent to this subscription.
    #[error(transparent)]
    Unusable(DeliveryError),
    /// The session asking has ended.
    #[error("the session has ended")]
    SessionEnded,
    #[error("seal the subscription: {0}")]
    Sealing(#[from] SealedSecretError),
    #[error(transparent)]
    Store(#[from] SidError),
}

/// Push to the accounts of an installation that sends Web Push.
pub struct AccountPush {
    storage: Arc<dyn StorageBackend>,
    keys: Arc<dyn KeyManager>,
    channel: Arc<dyn WebPushSender>,
}

impl AccountPush {
    pub fn new(
        storage: Arc<dyn StorageBackend>,
        keys: Arc<dyn KeyManager>,
        channel: Arc<dyn WebPushSender>,
    ) -> Self {
        Self {
            storage,
            keys,
            channel,
        }
    }

    /// The key a page subscribes with.
    pub fn application_server_key(&self) -> &[u8] {
        self.channel.application_server_key()
    }

    /// Have the notifications of `holder` reach the browser `subscription`
    /// belongs to, until `session` is signed out or revoked. The browser is
    /// its last holder's only.
    pub async fn subscribe(
        &self,
        holder: ProfileId,
        session: SessionId,
        subscription: &WebPushSubscription,
    ) -> Result<(), SubscribeError> {
        self.channel
            .check(subscription)
            .map_err(SubscribeError::Unusable)?;
        let plain =
            serde_json::to_vec(subscription).map_err(|e| SidError::Internal(e.to_string()))?;
        let kept = PushSubscription {
            endpoint: PushEndpointDigest::of(&subscription.endpoint),
            profile_id: holder,
            session_id: Some(session),
            sealed: sealed_secret::seal(self.keys.as_ref(), &sealing_context(holder), &plain)
                .await?,
            set_at: Timestamp::now(),
        };
        let audit = AuditEntry::user(holder.to_string(), "push.subscribed", session.to_string());
        if self
            .storage
            .set_push_subscription(&kept, audit.into())
            .await?
        {
            Ok(())
        } else {
            Err(SubscribeError::SessionEnded)
        }
    }

    /// Send `message` to every browser of `holder`, dropping those that are
    /// gone.
    pub async fn send(
        &self,
        holder: ProfileId,
        message: &RenderedMessage,
    ) -> Result<Pushed, SidError> {
        let mut subscriptions = Vec::new();
        for kept in self.storage.list_push_subscriptions(holder).await? {
            match sealed_secret::open(self.keys.as_ref(), &sealing_context(holder), &kept.sealed)
                .await
            {
                Ok(opened) => match serde_json::from_slice(&opened.secret) {
                    Ok(subscription) => subscriptions.push((kept.endpoint, subscription)),
                    Err(_) => tracing::error!(%holder, "a push subscription is not readable"),
                },
                // The key may answer later: nothing says the browser is gone.
                Err(SealedSecretError::KeyManager(e)) => {
                    return Err(SidError::Unavailable(format!(
                        "open a push subscription: {e}"
                    )));
                }
                Err(e) => tracing::error!(%holder, error = %e, "a push subscription does not open"),
            }
        }
        let outcome = push(&self.channel, subscriptions, message).await;
        for endpoint in outcome.gone {
            let audit = AuditEntry::system("push.subscription_gone", holder.to_string());
            self.storage
                .remove_push_subscription(holder, endpoint, audit.into())
                .await?;
        }
        Ok(outcome.pushed)
    }
}
