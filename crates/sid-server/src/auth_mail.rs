// SPDX-License-Identifier: AGPL-3.0-only
//! This server's transport of the authentication mails the engine owes
//! ([`sid::auth_mail`]): the mail settings in force, read at every attempt,
//! so all replicas send alike and a change applies to the next attempt.

use std::sync::Arc;

use anyhow::Context;
use async_trait::async_trait;
use sid::auth_mail::{MailTransport, StandardMail};
use sid::email_provider::MailSettings;
use sid_core::models::email_provider::environment::from_environment;
use sid_notify::channels::email_channel;
use sid_plugin::notification::NotificationChannel;
use sid_plugin::storage::StorageBackend;

use crate::init::Settings;

/// The installation's mail settings as a transport.
struct InForce(MailSettings);

#[async_trait]
impl MailTransport for InForce {
    async fn channel(&self) -> Result<Arc<dyn NotificationChannel>, String> {
        // No provider yet, or one an administrator must correct, leaves the
        // work waiting for it until its secret expires.
        let (cfg, _) = self
            .0
            .in_force()
            .await
            .map_err(|e| e.to_string())?
            .ok_or("no email provider is configured")?;
        email_channel(&cfg).map_err(|e| e.to_string())
    }
}

/// The standard authentication mail over the settings in force.
pub fn standard_mail(settings: &MailSettings) -> StandardMail {
    StandardMail::new(Arc::new(InForce(settings.clone())))
}

/// The installation's mail settings: those its administrator stored,
/// otherwise the `SID_SMTP_*` of `settings`. A mistake in these stops the
/// start whatever is stored, so it does not wait for the store to be emptied.
pub async fn open(
    settings: &Settings,
    storage: &Arc<dyn StorageBackend>,
    keys: &Arc<dyn sid_keys::KeyManager>,
) -> anyhow::Result<MailSettings> {
    let environment = from_environment(|name| settings.get(name))?;
    if let Some(cfg) = &environment {
        email_channel(cfg).context("the SID_SMTP_* settings make no email channel")?;
    }
    let mail = MailSettings::new(storage.clone(), keys.clone(), environment);
    match mail.in_force().await {
        Ok(Some((cfg, source))) => tracing::info!(
            source = source.as_str(),
            provider = cfg.server.provider(),
            sign_in = cfg.auth_type.as_str(),
            "email provider configured"
        ),
        Ok(None) => tracing::warn!(
            "no email provider is configured: this installation sends no mail; configure one in \
             the console or with SID_SMTP_PROVIDER"
        ),
        // Read again at every mail: an administrator can still correct it.
        Err(e) => tracing::error!(error = %e, "the stored email provider cannot be used"),
    }
    Ok(mail)
}
