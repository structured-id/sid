// SPDX-License-Identifier: AGPL-3.0-only
//! The channel mail goes out on under the installation's stored email
//! provider: XOAUTH2 when configured, plain SMTP otherwise. Sending and the
//! administrator's connection test take the same channel from here.

use std::sync::Arc;

use secrecy::ExposeSecret;
use sid_core::models::{EmailProviderConfig, SmtpAuthMethod, SmtpEncryption};
use sid_plugin::notification::NotificationChannel;

use super::{EmailAuthMethod, SmtpChannel, SmtpConfig, SmtpTlsMode, channel_from_email_config};

/// Why no channel could be built from the stored configuration.
#[derive(Debug, thiserror::Error)]
pub enum EmailChannelError {
    /// The XOAUTH2 HTTP client could not start: a failure of this
    /// installation, not of its configuration.
    #[error("XOAUTH2 HTTP client: {0}")]
    XOAuth2Client(String),
    /// The stored XOAUTH2 configuration lacks what its provider needs; an
    /// administrator must correct it.
    #[error("the XOAUTH2 configuration is incomplete")]
    XOAuth2Incomplete,
    /// The stored SMTP configuration makes no channel; an administrator
    /// must correct it.
    #[error("the SMTP configuration is invalid: {0}")]
    SmtpInvalid(String),
}

/// The channel mail goes out on under `cfg`.
pub fn email_channel(
    cfg: &EmailProviderConfig,
) -> Result<Arc<dyn NotificationChannel>, EmailChannelError> {
    if cfg.auth_type == SmtpAuthMethod::XOAuth2 {
        let channel = channel_from_email_config(cfg)
            .map_err(|e| EmailChannelError::XOAuth2Client(e.to_string()))?
            .ok_or(EmailChannelError::XOAuth2Incomplete)?;
        return Ok(Arc::new(channel));
    }
    let channel = SmtpChannel::new(smtp_config(cfg))
        .map_err(|e| EmailChannelError::SmtpInvalid(e.to_string()))?;
    Ok(Arc::new(channel))
}

/// The plain SMTP channel's configuration under `cfg` (no authentication or
/// a username and password).
pub fn smtp_config(cfg: &EmailProviderConfig) -> SmtpConfig {
    SmtpConfig {
        host: cfg.smtp_host.clone(),
        port: cfg.smtp_port,
        tls_mode: match cfg.encryption {
            SmtpEncryption::SslTls => SmtpTlsMode::Tls,
            SmtpEncryption::Starttls => SmtpTlsMode::StartTls,
            SmtpEncryption::None => SmtpTlsMode::None,
        },
        auth_method: match cfg.auth_type {
            SmtpAuthMethod::UsernamePassword => EmailAuthMethod::Plain,
            _ => EmailAuthMethod::None,
        },
        username: if cfg.username.is_empty() {
            None
        } else {
            Some(cfg.username.clone())
        },
        password: if cfg.password.expose_secret().is_empty() {
            None
        } else {
            Some(cfg.password.expose_secret().as_str().into())
        },
        from_address: cfg.from_address.clone(),
        from_name: cfg.from_display_name.clone(),
        ..SmtpConfig::default()
    }
}

#[cfg(test)]
mod tests;
