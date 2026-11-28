// SPDX-License-Identifier: AGPL-3.0-only
//! StructuredID Notification Service.
//!
//! Autonomous binary consuming domain events from NATS JetStream
//! and delivering notifications through configured channels.
//!
//! ## Architecture
//!
//! ```text
//! NATS JetStream ──► NotifyServer ──► NotificationDispatcher ──┬── SmtpChannel
//!                        │                                      ├── WebhookChannel
//!                     gRPC API                                  └── WebPushChannel
//!                  (template mgmt)
//! ```
//!
//! Channels: Email (SMTP), Webhook (HMAC-SHA256), Web Push (VAPID).

pub mod access;
#[cfg(feature = "bench")]
pub mod bench;
pub mod channels;
pub mod config;
pub mod delivery;
pub mod dispatcher;
pub mod recipient;
pub(crate) mod recipient_resolver;
pub mod routing;
pub mod server;
pub mod template;
pub(crate) mod template_store;

#[cfg(test)]
#[path = "../../../tests/support/crypto.rs"]
mod test_crypto;

#[cfg(test)]
mod test_db;

pub use config::NotifyConfig;
pub use dispatcher::NotificationDispatcher;
pub use recipient::{RecipientSource, ResolveError};
pub use routing::{RoutingRule, RoutingTable};
pub use server::NotifyServer;
pub use template::TemplateEngine;
pub use template_store::{
    Channel as TemplateChannel, DeliveryTemplates, StoredContent as TemplateContent,
    TemplateCustomizations, TemplateStore,
};
