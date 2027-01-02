// SPDX-License-Identifier: AGPL-3.0-only
//! StructuredID Notification Service — standalone binary.
//!
//! Consumes the facts owed to it from NATS JetStream and delivers
//! notifications through configured channels (email, webhook, web push).
//!
//! ## Usage
//!
//! ```bash
//! # Required: NATS URL
//! SID_NATS_URL=nats://127.0.0.1:4222 sid-notify
//!
//! # With email through a relay that asks for no sign-in:
//! SID_NATS_URL=nats://127.0.0.1:4222 \
//! SID_SMTP_PROVIDER=custom \
//! SID_SMTP_AUTH=none \
//! SID_SMTP_HOST=mail.example.com \
//! SID_SMTP_PORT=587 \
//! SID_SMTP_ENCRYPTION=starttls \
//! SID_SMTP_FROM_ADDRESS=noreply@example.com \
//! sid-notify
//! ```

use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    sid_crypto::tls::aws_lc::provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("another TLS crypto provider is already installed"))?;
    sid_crypto::jwt::install_jwt_provider()?;

    tracing::info!("Starting sid-notify v{}", env!("CARGO_PKG_VERSION"));

    let config = sid_notify::config::NotifyConfig::from_env()?;
    tracing::info!(
        nats = %config.nats_url,
        bind = %config.grpc_bind,
        receiver = %config.receiver,
        email = config.email.is_some(),
        webhook = config.webhook_enabled,
        vapid = config.vapid.is_some(),
        identity = config.identity_grpc_address.is_some(),
        "Configuration loaded"
    );

    let server = sid_notify::server::NotifyServer::new(config).await?;
    server.serve().await
}
