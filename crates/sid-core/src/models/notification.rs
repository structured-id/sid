// SPDX-License-Identifier: AGPL-3.0-only
//! Notification delivery domain model.
//!
//! Core types for sid-notify integration. Notifications are published
//! to NATS JetStream and consumed by the sid-notify autonomous binary.

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::ProfileId;

/// Unique identifier for a notification request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NotificationId(pub Uuid);

impl core::fmt::Display for NotificationId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

impl NotificationId {
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }
}

impl Default for NotificationId {
    fn default() -> Self {
        Self::new()
    }
}

/// Delivery channel for notifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationChannel {
    /// Email (SMTP).
    Email,
    /// SMS (via provider API).
    Sms,
    /// Web push notification (RFC 8030).
    WebPush,
    /// In-app push (SID app via FCM/APNs).
    AppPush,
    /// Webhook (HTTP POST to registered URL).
    Webhook,
}

impl NotificationChannel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Sms => "sms",
            Self::WebPush => "web_push",
            Self::AppPush => "app_push",
            Self::Webhook => "webhook",
        }
    }

    /// The channel `name` names, as [`Self::as_str`] spells it.
    pub fn parse(name: &str) -> Option<Self> {
        [
            Self::Email,
            Self::Sms,
            Self::WebPush,
            Self::AppPush,
            Self::Webhook,
        ]
        .into_iter()
        .find(|channel| channel.as_str() == name)
    }
}

impl std::fmt::Display for NotificationChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Notification priority.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationPriority {
    /// Best-effort, may be batched.
    Low,
    /// Normal delivery.
    #[default]
    Normal,
    /// Immediate delivery (MFA codes, security alerts).
    High,
    /// Critical system alerts (breach notification, emergency revocation).
    Critical,
}

impl NotificationPriority {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Normal => "normal",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl std::fmt::Display for NotificationPriority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Delivery status.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryStatus {
    /// Queued for delivery.
    #[default]
    Pending,
    /// Sent to provider (in-flight).
    Sent,
    /// Confirmed delivered.
    Delivered,
    /// Delivery failed (all retries exhausted).
    Failed,
    /// Skipped (user opted out of this channel).
    Skipped,
}

impl DeliveryStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Sent => "sent",
            Self::Delivered => "delivered",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Delivered | Self::Failed | Self::Skipped)
    }
}

impl std::fmt::Display for DeliveryStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Notification request — published to NATS for sid-notify to process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationRequest {
    pub id: NotificationId,

    /// Target profile (used to resolve delivery addresses).
    pub profile_id: ProfileId,

    /// Notification type (e.g., "mfa_code", "password_reset", "security_alert").
    pub notification_type: String,

    /// Delivery channel.
    pub channel: NotificationChannel,

    /// Priority level.
    pub priority: NotificationPriority,

    /// Template parameters (JSON key-value pairs for template rendering).
    pub params: std::collections::HashMap<String, String>,

    /// Explicit delivery address (overrides profile lookup).
    /// Used for email confirmation to unverified addresses.
    pub delivery_address: Option<String>,

    pub created_at: Timestamp,
    /// TTL — notification becomes irrelevant after this time.
    pub expires_at: Option<Timestamp>,
}

impl NotificationRequest {
    pub fn new(
        profile_id: ProfileId,
        notification_type: impl Into<String>,
        channel: NotificationChannel,
    ) -> Self {
        Self {
            id: NotificationId::new(),
            profile_id,
            notification_type: notification_type.into(),
            channel,
            priority: NotificationPriority::Normal,
            params: std::collections::HashMap::new(),
            delivery_address: None,
            created_at: Timestamp::now(),
            expires_at: None,
        }
    }

    pub fn with_priority(mut self, priority: NotificationPriority) -> Self {
        self.priority = priority;
        self
    }

    pub fn with_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.params.insert(key.into(), value.into());
        self
    }

    pub fn with_delivery_address(mut self, address: impl Into<String>) -> Self {
        self.delivery_address = Some(address.into());
        self
    }

    pub fn with_ttl(mut self, ttl_seconds: i64) -> Self {
        self.expires_at = Some(self.created_at + SignedDuration::from_secs(ttl_seconds));
        self
    }

    /// Whether this notification has expired.
    pub fn is_expired(&self) -> bool {
        self.expires_at
            .map(|exp| Timestamp::now() >= exp)
            .unwrap_or(false)
    }
}

/// Delivery result — recorded after sid-notify processes the request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeliveryResult {
    pub notification_id: NotificationId,
    pub status: DeliveryStatus,

    /// Number of delivery attempts.
    pub attempt_count: u32,

    /// Provider-specific message ID (e.g., SMTP Message-ID, SMS provider ID).
    pub provider_id: Option<String>,

    /// Error message (if failed).
    pub error: Option<String>,

    pub delivered_at: Option<Timestamp>,
}

impl DeliveryResult {
    pub fn pending(notification_id: NotificationId) -> Self {
        Self {
            notification_id,
            status: DeliveryStatus::Pending,
            attempt_count: 0,
            provider_id: None,
            error: None,
            delivered_at: None,
        }
    }

    pub fn delivered(notification_id: NotificationId, provider_id: impl Into<String>) -> Self {
        Self {
            notification_id,
            status: DeliveryStatus::Delivered,
            attempt_count: 1,
            provider_id: Some(provider_id.into()),
            error: None,
            delivered_at: Some(Timestamp::now()),
        }
    }

    pub fn failed(
        notification_id: NotificationId,
        error: impl Into<String>,
        attempts: u32,
    ) -> Self {
        Self {
            notification_id,
            status: DeliveryStatus::Failed,
            attempt_count: attempts,
            provider_id: None,
            error: Some(error.into()),
            delivered_at: None,
        }
    }
}

/// CE hardcoded notification policy.
/// Retry schedule: immediate, 1s, 5s, 30s, 2m, 10m, 1h → DLQ.
pub const MAX_RETRY_ATTEMPTS: u32 = 7;
pub const MFA_CODE_TTL_SECONDS: i64 = 600; // 10 minutes

// ── Delivery Preferences ──────────────────────────────────────

/// Notification category for preference control.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationCategory {
    /// Security alerts: new login, password change, MFA change.
    /// MANDATORY — cannot be disabled by user.
    SecurityAlerts,
    /// Login notifications: successful login from new device.
    LoginNotifications,
    /// Session expiry reminders.
    SessionReminders,
    /// Invitations delivered to the user.
    Invitations,
    /// Product updates, feature announcements.
    Marketing,
}

impl NotificationCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SecurityAlerts => "security_alerts",
            Self::LoginNotifications => "login_notifications",
            Self::SessionReminders => "session_reminders",
            Self::Invitations => "invitations",
            Self::Marketing => "marketing",
        }
    }

    /// The category `name` names, as [`Self::as_str`] spells it.
    pub fn parse(name: &str) -> Option<Self> {
        Self::all()
            .into_iter()
            .find(|category| category.as_str() == name)
    }

    /// Whether this category is mandatory (cannot be disabled by user).
    pub fn is_mandatory(&self) -> bool {
        matches!(self, Self::SecurityAlerts)
    }

    /// All defined categories.
    pub fn all() -> Vec<Self> {
        vec![
            Self::SecurityAlerts,
            Self::LoginNotifications,
            Self::SessionReminders,
            Self::Invitations,
            Self::Marketing,
        ]
    }
}

impl std::fmt::Display for NotificationCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-category preference: which channels are enabled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryPreference {
    /// Notification category.
    pub category: NotificationCategory,
    /// Whether this category is enabled (mandatory categories ignore this).
    pub enabled: bool,
    /// Preferred delivery channels for this category.
    pub channels: Vec<NotificationChannel>,
}

impl CategoryPreference {
    /// Check if a specific channel is enabled for this category.
    pub fn is_channel_enabled(&self, channel: NotificationChannel) -> bool {
        if self.category.is_mandatory() {
            // Mandatory categories: all specified channels always active.
            self.channels.contains(&channel)
        } else {
            self.enabled && self.channels.contains(&channel)
        }
    }
}

/// Per-profile notification preferences.
///
/// Controls which notification categories are enabled and via which channels.
/// Security-critical categories (SecurityAlerts) cannot be disabled — the
/// `enabled` field is ignored for mandatory categories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationPreferences {
    /// Profile these preferences belong to.
    pub profile_id: ProfileId,
    /// Per-category settings.
    pub categories: Vec<CategoryPreference>,
    /// Last update timestamp.
    pub updated_at: Timestamp,
}

impl NotificationPreferences {
    /// Create default preferences for a new profile.
    ///
    /// All categories enabled, security alerts on email+push,
    /// others on email only.
    pub fn defaults(profile_id: ProfileId) -> Self {
        Self {
            profile_id,
            categories: vec![
                CategoryPreference {
                    category: NotificationCategory::SecurityAlerts,
                    enabled: true, // ignored — mandatory
                    channels: vec![NotificationChannel::Email, NotificationChannel::WebPush],
                },
                CategoryPreference {
                    category: NotificationCategory::LoginNotifications,
                    enabled: true,
                    channels: vec![NotificationChannel::WebPush],
                },
                CategoryPreference {
                    category: NotificationCategory::SessionReminders,
                    enabled: true,
                    channels: vec![NotificationChannel::Email],
                },
                // Push first: mailed only when no browser takes it.
                CategoryPreference {
                    category: NotificationCategory::Invitations,
                    enabled: true,
                    channels: vec![NotificationChannel::WebPush, NotificationChannel::Email],
                },
                CategoryPreference {
                    category: NotificationCategory::Marketing,
                    enabled: false,
                    channels: vec![NotificationChannel::Email],
                },
            ],
            updated_at: Timestamp::now(),
        }
    }

    /// What applies to `profile_id`: its `stored` choices, and the defaults
    /// for every category it made none for.
    pub fn in_force(profile_id: ProfileId, stored: Option<Self>) -> Self {
        let mut applied = Self::defaults(profile_id);
        if let Some(stored) = stored {
            applied.updated_at = stored.updated_at;
            for chosen in stored.categories {
                applied.choose(chosen);
            }
        }
        applied
    }

    /// Replace the choice for the category of `chosen`.
    pub fn choose(&mut self, chosen: CategoryPreference) {
        match self
            .categories
            .iter_mut()
            .find(|c| c.category == chosen.category)
        {
            Some(held) => *held = chosen,
            None => self.categories.push(chosen),
        }
    }

    /// Check if a notification should be delivered on a specific channel.
    pub fn should_deliver(
        &self,
        category: &NotificationCategory,
        channel: NotificationChannel,
    ) -> bool {
        // Mandatory categories always deliver on their configured channels.
        if category.is_mandatory() {
            return self
                .categories
                .iter()
                .find(|c| &c.category == category)
                .map(|c| c.channels.contains(&channel))
                .unwrap_or(true); // Default: deliver if no preference set
        }

        // Non-mandatory: check enabled + channel.
        self.categories
            .iter()
            .find(|c| &c.category == category)
            .map(|c| c.is_channel_enabled(channel))
            .unwrap_or(true) // Default: deliver if no preference set
    }
}

#[cfg(test)]
mod tests;
