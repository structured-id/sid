// SPDX-License-Identifier: AGPL-3.0-only
//! Configuration for sid-notify standalone binary.
//!
//! Reads from environment variables:
//! - `SID_NATS_URL` — NATS server URL of the identity source (required, e.g., `nats://127.0.0.1:4222`)
//! - `SID_NOTIFY_PLATFORM_NATS_URL` — NATS URL of the private platform source, bound only where the composition permits it (optional); its work is consumed under the same receiver
//! - `SID_NOTIFY_BIND` — gRPC bind address (default: `0.0.0.0:9040`)
//! - `SID_NOTIFY_RECEIVER` — the receiver facts are owed to; replicas share it (default: `sid-notify`)
//! - `SID_EVENT_RECEIVERS` — the deployment's required receivers, as producers list them (required; `none` for none); this service owes its own facts to all but itself
//! - `SID_NATS_TOPOLOGY` and the `SID_NATS_*` bounds — the event topology, as for every SID service
//! - `SID_NOTIFY_DATABASE_URL` — PostgreSQL URL for delivery jobs and templates (required)
//! - `SID_IDENTITY_GRPC_ADDRESS` — sid-identity gRPC address for recipient resolution (optional, e.g., `http://127.0.0.1:9000`)
//! - `SID_GRPC_UPSTREAM`, `SID_RECEIVER_RESOURCE`,
//!   `SID_RECEIVER_ORIGIN`, `SID_AUTHZ_CHECKER_*` — the template API's
//!   receiver: the issuer it asks, the installation's account API resource it
//!   serves, its external origin and its own checker credential (required)
//! - `SID_SMTP_*` — the email provider, as
//!   [`sid_core::models::email_provider::environment`] reads it; none set
//!   leaves the email channel off
//! - `SID_VAPID_SUBJECT` — VAPID subject (mailto: or https:)
//! - `SID_VAPID_PUBLIC_KEY` — VAPID public key (base64url)
//! - `SID_VAPID_PRIVATE_KEY` — VAPID private key (base64url)
//! - `SID_WEB_PUSH_REACH` — `public` (default): push endpoints on public
//!   hosts only; `network`: also the installation's own network, for a
//!   push service it runs itself

use std::net::SocketAddr;

use sid_core::models::email_provider::environment::{EnvironmentError, from_environment};
use sid_core::models::{EmailProviderConfig, RequiredReceiver, WorkRecipient};

use crate::channels::web_push::{PushReach, VapidConfig};

/// sid-notify configuration.
#[derive(Debug, Clone)]
pub struct NotifyConfig {
    /// NATS server URL of the identity source.
    pub nats_url: String,

    /// NATS server URL of the platform source, when this deployment is
    /// bound to one: its platform facts are owed to `receiver` there too.
    pub platform_nats_url: Option<String>,

    /// gRPC server bind address.
    pub grpc_bind: SocketAddr,

    /// The receiver every fact is owed to as addressed work: producers name
    /// the same one in `SID_EVENT_RECEIVERS`, and replicas share its work.
    pub receiver: WorkRecipient,

    /// The receivers the facts this service raises (dead-letter alerts) are
    /// owed to: the deployment's required receivers other than itself.
    pub event_receivers: Vec<RequiredReceiver>,

    /// The email provider; without one the email channel is off.
    pub email: Option<EmailProviderConfig>,

    /// Whether webhook channel is enabled.
    pub webhook_enabled: bool,

    /// VAPID configuration for Web Push.
    pub vapid: Option<VapidConfig>,

    /// Which hosts a browser's push endpoint may name: public hosts unless
    /// the installation runs its own push service on its network.
    pub web_push_reach: PushReach,

    /// PostgreSQL connection URL: delivery jobs, their outcomes and template
    /// customizations live there. Required: without it no delivery can be
    /// owned durably.
    pub database_url: String,

    /// sid-identity gRPC address for recipient resolution (optional).
    /// When None, recipient info extracted from event data only.
    /// Example: `http://127.0.0.1:9000`
    pub identity_grpc_address: Option<String>,

    /// Where the template API's calls are admitted: the installation's
    /// account API resource, decided by its issuer (`crate::access`).
    pub api: sid_auth::config::ReceiverConfig,
}

impl NotifyConfig {
    /// Load configuration from environment variables.
    pub fn from_env() -> Result<Self, ConfigError> {
        let env = |name: &'static str| setting(name, std::env::var(name));
        let nats_url = env("SID_NATS_URL")?.ok_or(ConfigError::Missing("SID_NATS_URL"))?;

        let platform_nats_url =
            env("SID_NOTIFY_PLATFORM_NATS_URL")?.filter(|s| !s.trim().is_empty());

        let grpc_bind: SocketAddr = env("SID_NOTIFY_BIND")?
            .unwrap_or_else(|| "0.0.0.0:9040".into())
            .parse()
            .map_err(|e| ConfigError::Invalid("SID_NOTIFY_BIND", format!("{e}")))?;

        let receiver = WorkRecipient::new(
            env("SID_NOTIFY_RECEIVER")?.unwrap_or_else(|| DEFAULT_RECEIVER.into()),
        )
        .map_err(|e| ConfigError::Invalid("SID_NOTIFY_RECEIVER", e.to_string()))?;
        let event_receivers = other_receivers(
            &receiver,
            &env("SID_EVENT_RECEIVERS")?
                .filter(|s| !s.trim().is_empty())
                .ok_or(ConfigError::Missing("SID_EVENT_RECEIVERS"))?,
        )?;

        let email = from_environment(env)?;
        let webhook_enabled = enabled(
            "SID_WEBHOOK_ENABLED",
            env("SID_WEBHOOK_ENABLED")?.as_deref(),
        )?;

        let vapid = vapid(env)?;
        let web_push_reach = web_push_reach(env("SID_WEB_PUSH_REACH")?.as_deref())?;

        let database_url = env("SID_NOTIFY_DATABASE_URL")?
            .filter(|s| !s.is_empty())
            .ok_or(ConfigError::Missing("SID_NOTIFY_DATABASE_URL"))?;

        let identity_grpc_address = env("SID_IDENTITY_GRPC_ADDRESS")?.filter(|s| !s.is_empty());

        let api = sid_auth::config::ReceiverConfig::from_env()
            .map_err(|e| ConfigError::Invalid("template API receiver", e.to_string()))?;

        Ok(Self {
            nats_url,
            platform_nats_url,
            grpc_bind,
            receiver,
            event_receivers,
            email,
            webhook_enabled,
            vapid,
            web_push_reach,
            database_url,
            identity_grpc_address,
            api,
        })
    }
}

/// The Web Push identity `read` gives by setting name: none of the three
/// settings leaves the channel off, and only some of them is refused, never
/// read as off.
pub fn vapid<E: From<ConfigError>>(
    read: impl Fn(&'static str) -> Result<Option<String>, E>,
) -> Result<Option<VapidConfig>, E> {
    let given = |name| Ok::<_, E>(read(name)?.filter(|value| !value.is_empty()));
    let subject = given("SID_VAPID_SUBJECT")?;
    let public_key = given("SID_VAPID_PUBLIC_KEY")?;
    let private_key = given("SID_VAPID_PRIVATE_KEY")?;
    if subject.is_none() && public_key.is_none() && private_key.is_none() {
        return Ok(None);
    }
    Ok(Some(VapidConfig {
        subject: subject.ok_or(ConfigError::Missing("SID_VAPID_SUBJECT"))?,
        public_key: public_key.ok_or(ConfigError::Missing("SID_VAPID_PUBLIC_KEY"))?,
        private_key: private_key
            .ok_or(ConfigError::Missing("SID_VAPID_PRIVATE_KEY"))?
            .into(),
    }))
}

/// The push endpoints' reach `value` names; unset or empty is public.
pub fn web_push_reach(value: Option<&str>) -> Result<PushReach, ConfigError> {
    match value.unwrap_or_default() {
        "" | "public" => Ok(PushReach::Public),
        "network" => Ok(PushReach::Network),
        other => Err(ConfigError::Invalid(
            "SID_WEB_PUSH_REACH",
            format!("{other:?} is neither public nor network"),
        )),
    }
}

/// The setting `name` as `read` from the environment: unset is `None`; a
/// value that is no text is refused, named without its value (it may be a
/// secret), never read as unset.
pub fn setting(
    name: &'static str,
    read: Result<String, std::env::VarError>,
) -> Result<Option<String>, ConfigError> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(ConfigError::Invalid(name, "not valid Unicode".into()))
        }
    }
}

/// A switch `name` set to `value`: unset is on; anything but `true` or
/// `false` is refused, not read as on.
pub fn enabled(name: &'static str, value: Option<&str>) -> Result<bool, ConfigError> {
    match value {
        None | Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(other) => Err(ConfigError::Invalid(
            name,
            format!("{other:?} is neither true nor false"),
        )),
    }
}

/// The receiver when `SID_NOTIFY_RECEIVER` is unset.
pub const DEFAULT_RECEIVER: &str = "sid-notify";

/// The receivers `list` names other than `own`: this service does not route
/// its own facts, so owing them to itself would only fill its queue.
pub fn other_receivers(
    own: &WorkRecipient,
    list: &str,
) -> Result<Vec<RequiredReceiver>, ConfigError> {
    Ok(RequiredReceiver::parse_list(list)
        .map_err(|e| ConfigError::Invalid("SID_EVENT_RECEIVERS", e.to_string()))?
        .into_iter()
        .filter(|r| r.recipient != *own)
        .collect())
}

/// Configuration error.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("missing required env var: {0}")]
    Missing(&'static str),

    #[error("invalid value for {0}: {1}")]
    Invalid(&'static str, String),

    #[error(transparent)]
    Email(#[from] EnvironmentError),
}

#[cfg(test)]
mod tests;
