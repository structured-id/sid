// SPDX-License-Identifier: AGPL-3.0-only
//! Sending one notification to every browser a user subscribed, and what
//! that settles for the channels after it: a push taken replaces them, one
//! surely not taken leaves it to them, and one whose outcome is unknown is
//! sent again rather than doubled elsewhere.

use std::sync::Arc;

use sid_core::models::PushEndpointDigest;
use sid_keys::KeyManager;
use sid_plugin::notification::{
    DeliveryError, Recipient, RenderedMessage, WebPushSender, WebPushSubscription,
};
use tokio::task::JoinSet;

use crate::sealed_secret::{self, SealedSecretError};

/// How one notification went over a user's subscriptions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pushed {
    /// A push service took it: the message's id there, if it gave one.
    Accepted(Option<String>),
    /// None is known to have taken it and one may have.
    Unknown(String),
    /// Nobody took it, or nobody was subscribed.
    NotAccepted,
}

/// [`Pushed`], and the subscriptions that exist no more, by the caller's
/// name for each.
#[derive(Debug)]
pub struct PushOutcome<K> {
    pub pushed: Pushed,
    pub gone: Vec<K>,
}

/// `subscription` as a store keeps it: sealed in `context`, which names its
/// holder, so that one moved to another holder opens for nobody.
pub async fn seal(
    keys: &dyn KeyManager,
    context: &str,
    subscription: &WebPushSubscription,
) -> Result<Vec<u8>, SealedSecretError> {
    let plain = serde_json::to_vec(subscription)
        .map_err(|e| SealedSecretError::Malformed(e.to_string()))?;
    sealed_secret::seal(keys, context, &plain).await
}

/// [`push`] to subscriptions as [`seal`] left them in `context`, each named
/// by its endpoint's digest. An error when the keys could not be asked:
/// nothing was sent then. One that does not open is skipped.
pub async fn push_sealed(
    channel: &Arc<dyn WebPushSender>,
    keys: &dyn KeyManager,
    context: &str,
    kept: impl IntoIterator<Item = (PushEndpointDigest, Vec<u8>)>,
    message: &RenderedMessage,
) -> Result<PushOutcome<PushEndpointDigest>, SealedSecretError> {
    let mut subscriptions = Vec::new();
    for (endpoint, sealed) in kept {
        match sealed_secret::open(keys, context, &sealed).await {
            Ok(opened) => match serde_json::from_slice(&opened.secret) {
                Ok(subscription) => subscriptions.push((endpoint, subscription)),
                Err(_) => tracing::error!("a push subscription is not readable"),
            },
            // The key may answer later: nothing says the browser is gone.
            Err(e @ SealedSecretError::KeyManager(_)) => return Err(e),
            Err(e) => tracing::error!(error = %e, "a push subscription does not open"),
        }
    }
    Ok(push(channel, subscriptions, message).await)
}

/// Send `message` to each of `subscriptions` over `channel`, all at once: a
/// slow push service delays none of the others.
pub async fn push<K: Send + 'static>(
    channel: &Arc<dyn WebPushSender>,
    subscriptions: Vec<(K, WebPushSubscription)>,
    message: &RenderedMessage,
) -> PushOutcome<K> {
    let message = Arc::new(message.clone());
    let mut sending = JoinSet::new();
    for (name, subscription) in subscriptions {
        let (channel, message) = (Arc::clone(channel), Arc::clone(&message));
        sending.spawn(async move {
            let recipient = Recipient {
                profile_id: String::new(),
                email: None,
                phone: None,
                web_push: Some(subscription),
                device_token: None,
                locale: "en".into(),
            };
            (name, channel.deliver(&recipient, &message).await)
        });
    }
    let (mut accepted, mut unknown, mut gone) = (None, None, Vec::new());
    while let Some(sent) = sending.join_next().await {
        match sent {
            Ok((_, Ok(receipt))) => accepted = Some(receipt.message_id),
            Ok((_, Err(DeliveryError::Ambiguous(e)))) => unknown = Some(e),
            Ok((name, Err(DeliveryError::InvalidRecipient(_)))) => gone.push(name),
            Ok((_, Err(e))) => tracing::warn!(error = %e, "a push was not taken"),
            // The attempt ended without an answer, perhaps after sending.
            Err(e) => unknown = Some(format!("the push attempt failed: {e}")),
        }
    }
    let pushed = match (accepted, unknown) {
        (Some(id), _) => Pushed::Accepted(id),
        (None, Some(e)) => Pushed::Unknown(e),
        (None, None) => Pushed::NotAccepted,
    };
    PushOutcome { pushed, gone }
}

#[cfg(test)]
mod tests;
