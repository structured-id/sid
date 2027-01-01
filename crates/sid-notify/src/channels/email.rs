// SPDX-License-Identifier: AGPL-3.0-only
//! The channel mail goes out on under the installation's email settings:
//! XOAUTH2 when configured, plain SMTP otherwise. Sending and the
//! administrator's test message take the same channel from here.

use std::sync::Arc;

use secrecy::ExposeSecret;
use sid_core::models::{EmailConfigProblem, EmailProviderConfig, SmtpAuthMethod, SmtpEncryption};
use sid_plugin::notification::NotificationChannel;

use super::{EmailAuthMethod, SmtpBuildError, SmtpChannel, SmtpConfig, SmtpTlsMode, xoauth2};

/// Why no channel could be built from the configuration.
#[derive(Debug, thiserror::Error)]
pub enum EmailChannelError {
    /// The XOAUTH2 HTTP client could not start: a failure of this
    /// installation, not of its configuration.
    #[error("XOAUTH2 HTTP client: {0}")]
    XOAuth2Client(String),
    /// The configuration lacks what its provider needs; an administrator
    /// must correct it.
    #[error("{setting:?}: {0}", setting = .0.setting())]
    Incomplete(#[from] EmailConfigProblem),
    /// The configuration makes no channel; an administrator must correct it.
    #[error("the SMTP configuration is invalid: {0}")]
    Invalid(#[from] SmtpBuildError),
}

/// The channel mail goes out on under `cfg`.
pub fn email_channel(
    cfg: &EmailProviderConfig,
) -> Result<Arc<dyn NotificationChannel>, EmailChannelError> {
    cfg.check()?;
    Ok(match (&cfg.auth_type, &cfg.xoauth2) {
        (SmtpAuthMethod::XOAuth2, Some(x)) => Arc::new(xoauth2::channel(cfg, x)?),
        _ => Arc::new(SmtpChannel::new(smtp_config(cfg))?),
    })
}

pub(super) fn tls_mode(encryption: SmtpEncryption) -> SmtpTlsMode {
    match encryption {
        SmtpEncryption::SslTls => SmtpTlsMode::Tls,
        SmtpEncryption::Starttls => SmtpTlsMode::StartTls,
        SmtpEncryption::None => SmtpTlsMode::None,
    }
}

/// The plain SMTP channel's configuration under `cfg` (no authentication or
/// a username and password).
pub fn smtp_config(cfg: &EmailProviderConfig) -> SmtpConfig {
    SmtpConfig {
        host: cfg.server.host().to_owned(),
        port: cfg.server.port(),
        tls_mode: tls_mode(cfg.server.encryption()),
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
        from_address: cfg.sender_address().to_owned(),
        from_name: cfg.from_display_name.clone(),
        reply_to: cfg.reply_to.clone(),
        ..SmtpConfig::default()
    }
}

#[cfg(test)]
mod tests;
