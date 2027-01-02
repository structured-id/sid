// SPDX-License-Identifier: AGPL-3.0-only
//! Notification channel plugin traits for sid-notify.
//!
//! All external delivery (email, SMS, push, webhooks) goes through
//! sid-notify which uses `NotificationChannel` plugins for each transport.
//!
//! Built-in channels: Email (SMTP), Webhook (HTTP+HMAC), Web Push (VAPID).

use async_trait::async_trait;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// A notification recipient with contact details per channel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Recipient {
    /// Profile ID of the recipient.
    pub profile_id: String,

    /// Email address (for email channel).
    pub email: Option<String>,

    /// Phone number in E.164 format (for SMS channel).
    pub phone: Option<String>,

    /// Browser push subscription (for Web Push).
    pub web_push: Option<WebPushSubscription>,

    /// Device token (for FCM/APNs).
    pub device_token: Option<String>,

    /// Preferred locale (BCP 47 language tag).
    pub locale: String,
}

/// A browser's Web Push subscription (W3C Push API `PushSubscription`): where
/// its push service takes messages and the keys they are encrypted to.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebPushSubscription {
    /// The push service endpoint, an https URL.
    pub endpoint: String,
    /// The subscription's P-256 public key, 65 octets uncompressed
    /// (RFC 8291 §3.1, `p256dh`).
    pub p256dh: Vec<u8>,
    /// The subscription's authentication secret, 16 octets (RFC 8291 §3.2).
    pub auth: Vec<u8>,
}

/// The push service's origin only: the endpoint's path is the subscription's
/// capability, and the keys are its secrets.
impl core::fmt::Debug for WebPushSubscription {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let origin = url::Url::parse(&self.endpoint)
            .map(|url| url.origin().ascii_serialization())
            .unwrap_or_else(|_| "<invalid>".into());
        f.debug_struct("WebPushSubscription")
            .field("origin", &origin)
            .finish_non_exhaustive()
    }
}

/// A rendered message ready for delivery.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenderedMessage {
    /// Message subject/title (for email, push).
    pub subject: Option<String>,

    /// Message body (HTML for email, plain text for SMS, etc.).
    pub body: String,

    /// Plain text alternative (for email multipart).
    pub body_text: Option<String>,

    /// Notification priority.
    pub priority: NotificationPriority,

    /// Original event type that triggered this notification.
    pub event_type: String,

    /// The address a push opens when it is chosen; the other channels carry
    /// theirs in the body.
    pub opens: Option<String>,
}

/// `text` as HTML text or a quoted attribute value of a message's body: a
/// name somebody chose stays text, and a link's query joins its pairs with
/// `&`, which HTML reads as the start of a reference.
pub fn html(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            c => escaped.push(c),
        }
    }
    escaped
}

/// Notification priority levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NotificationPriority {
    /// Security-critical: cannot be disabled by recipient (new login, password change).
    Critical,
    /// Transactional: follows the action (OTP delivery, email verification).
    Transactional,
    /// Informational: respects opt-out (expiry reminders, product updates).
    Informational,
}

/// Receipt from a successful delivery attempt.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeliveryReceipt {
    /// What the provider calls the message. `None`: it took the message and
    /// named it nothing, which is no reason to send it again.
    pub message_id: Option<String>,

    /// Channel that delivered the message.
    pub channel: String,

    /// When the delivery was attempted.
    pub timestamp: Timestamp,

    /// Provider name (e.g., "smtp", "twilio", "fcm").
    pub provider: String,
}

/// Delivery status for tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeliveryStatus {
    /// Accepted by provider (not yet delivered to recipient).
    Accepted,
    /// Confirmed delivered to recipient.
    Delivered,
    /// Delivery failed permanently.
    Failed,
    /// Recipient bounced (invalid email, etc.).
    Bounced,
    /// Delivery pending (provider processing).
    Pending,
}

/// Channel health status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelHealth {
    /// Whether the channel is operational.
    pub healthy: bool,

    /// Optional status message.
    pub message: Option<String>,

    /// Last successful delivery timestamp.
    pub last_success: Option<Timestamp>,
}

/// Error during notification delivery.
#[derive(Debug, Error)]
pub enum DeliveryError {
    #[error("delivery failed: {0}")]
    Failed(String),

    /// The request reached the provider but its reply did not (a timeout
    /// after sending); the message may have been accepted.
    #[error("delivery outcome unknown: {0}")]
    Ambiguous(String),

    /// The provider refused the message permanently; sending it again
    /// cannot succeed.
    #[error("delivery rejected: {0}")]
    Rejected(String),

    #[error("recipient not reachable via this channel")]
    NotReachable,

    #[error("rate limited by provider")]
    RateLimited,

    #[error("invalid recipient: {0}")]
    InvalidRecipient(String),

    #[error("channel not configured")]
    NotConfigured,

    #[error("internal error: {0}")]
    Internal(String),
}

/// Plugin trait for notification delivery channels.
///
/// Implement this to add delivery channels to sid-notify.
/// Built-in: Email (SMTP), Webhook, Web Push.
#[async_trait]
pub trait NotificationChannel: Send + Sync {
    /// Channel identifier (e.g., "email", "sms", "webhook", "web_push").
    fn channel_id(&self) -> &str;

    /// Deliver a notification to a recipient.
    async fn deliver(
        &self,
        recipient: &Recipient,
        message: &RenderedMessage,
    ) -> Result<DeliveryReceipt, DeliveryError>;

    /// Check delivery status (if channel supports tracking).
    async fn delivery_status(
        &self,
        receipt: &DeliveryReceipt,
    ) -> Result<DeliveryStatus, DeliveryError> {
        // Default: accepted (no tracking support)
        let _ = receipt;
        Ok(DeliveryStatus::Accepted)
    }

    /// Health check for this channel.
    async fn health(&self) -> Result<ChannelHealth, DeliveryError>;
}

/// The channel browsers subscribe to.
pub trait WebPushSender: NotificationChannel {
    /// The key a page subscribes with (`applicationServerKey`, RFC 8292
    /// §3.2): the P-256 point, 65 octets uncompressed.
    fn application_server_key(&self) -> &[u8];

    /// Refuse a subscription no message could be sent to: its keys, or an
    /// endpoint this channel does not reach.
    fn check(&self, subscription: &WebPushSubscription) -> Result<(), DeliveryError>;
}

#[cfg(test)]
mod tests;
