// SPDX-License-Identifier: AGPL-3.0-only
//! The installation's email provider: its settings as an administrator reads
//! and replaces them, and the stored configuration with its credentials
//! opened for the host's delivery adapter. The credentials (SMTP password,
//! XOAUTH2 client secret and service-account key) are stored only sealed
//! under the key manager: whoever holds them sends mail as the instance.

use std::sync::Arc;

use base64::{Engine, engine::general_purpose::STANDARD};
use prost::Message;
use secrecy::{ExposeSecret, SecretBox};
use sid_authn::caller::{Caller, CallerError};
use sid_authn::operation::{CommandError, Effect, KeyedCommand, OperationError};
use sid_core::Error as SidError;
use sid_core::models::{
    AuditEntry, EmailProviderConfig, MutationContext, OperationContext, SmtpAuthMethod,
    SmtpEncryption, XOAuth2Config, XOAuth2Provider,
};
use sid_plugin::storage::StorageBackend;
use sid_proto::keyed::admin::realm_service as keyed;
use sid_proto::sid::v1::admin::{
    EmailSettings, SmtpAuthType, SmtpEncryptionType, XoAuth2ProviderType,
};
use tracing::info;

/// Sealing contexts of the stored email provider credentials: a value sealed
/// for one field is never accepted as another.
pub const SMTP_PASSWORD_CONTEXT: &str = "email_provider:smtp_password";
pub const XOAUTH2_CLIENT_SECRET_CONTEXT: &str = "email_provider:xoauth2_client_secret";
pub const XOAUTH2_SERVICE_ACCOUNT_KEY_CONTEXT: &str = "email_provider:xoauth2_service_account_key";

/// Why the stored email provider could not be read.
#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    #[error("read the email provider: {0}")]
    Storage(SidError),
    /// A stored credential that is not sealed for its field, or that the
    /// keys cannot open now.
    #[error("open an email provider credential: {0}")]
    Credential(String),
}

/// Why an email provider operation was refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum EmailProviderError {
    /// The caller is not admitted.
    #[error(transparent)]
    Caller(#[from] CallerError),
    /// The keyed command conflicts, is refused its period or its outcome is
    /// unknown.
    #[error(transparent)]
    Operation(#[from] OperationError),
    /// The store failed.
    #[error("store: {0}")]
    Store(#[from] SidError),
    /// A failure of this installation (a credential that cannot be sealed or
    /// opened); its cause is in the log, not the refusal.
    #[error("internal error")]
    Internal,
    /// A field holds a value the operation does not take.
    #[error("{field}: {reason}")]
    InvalidField { field: &'static str, reason: String },
    /// No email provider is configured.
    #[error("no email provider is configured")]
    NotConfigured,
}

impl From<EmailProviderError> for Effect<EmailProviderError> {
    fn from(e: EmailProviderError) -> Self {
        Self::Refused(e)
    }
}

impl From<CommandError<EmailProviderError>> for EmailProviderError {
    fn from(e: CommandError<EmailProviderError>) -> Self {
        e.refusal()
    }
}

impl From<ProviderError> for EmailProviderError {
    fn from(e: ProviderError) -> Self {
        match e {
            ProviderError::Storage(e) => Self::Store(e),
            ProviderError::Credential(cause) => {
                internal("open stored email provider credential", cause)
            }
        }
    }
}

/// An internal failure of `operation`: logged with its cause.
fn internal(operation: &'static str, cause: impl std::fmt::Display) -> EmailProviderError {
    tracing::error!(operation, error = %cause, "internal failure");
    EmailProviderError::Internal
}

/// The credential a stored value holds. A value that is not sealed for
/// `context` is refused rather than used as the credential.
async fn open_credential(
    keys: &dyn sid_keys::KeyManager,
    context: &str,
    stored: &SecretBox<String>,
) -> Result<SecretBox<String>, ProviderError> {
    if stored.expose_secret().is_empty() {
        return Ok(SecretBox::new(Box::new(String::new())));
    }
    let refused = |e: &dyn std::fmt::Display| ProviderError::Credential(e.to_string());
    let bytes = STANDARD
        .decode(stored.expose_secret())
        .map_err(|e| refused(&e))?;
    let opened = sid_authn::sealed_secret::open(keys, context, &bytes)
        .await
        .map_err(|e| refused(&e))?;
    let text = String::from_utf8(opened.secret.to_vec()).map_err(|e| refused(&e))?;
    Ok(SecretBox::new(Box::new(text)))
}

/// The installation's stored email provider with its credentials opened,
/// `None` when none is configured.
pub async fn stored(
    storage: &dyn StorageBackend,
    keys: &dyn sid_keys::KeyManager,
) -> Result<Option<EmailProviderConfig>, ProviderError> {
    let Some(mut cfg) = storage
        .get_email_provider_config()
        .await
        .map_err(ProviderError::Storage)?
    else {
        return Ok(None);
    };
    cfg.password = open_credential(keys, SMTP_PASSWORD_CONTEXT, &cfg.password).await?;
    if let Some(x) = cfg.xoauth2.as_mut() {
        x.client_secret =
            open_credential(keys, XOAUTH2_CLIENT_SECRET_CONTEXT, &x.client_secret).await?;
        if let Some(key) = x.service_account_key.as_ref() {
            x.service_account_key =
                Some(open_credential(keys, XOAUTH2_SERVICE_ACCOUNT_KEY_CONTEXT, key).await?);
        }
    }
    Ok(Some(cfg))
}

/// The email provider of one installation.
pub struct EmailProvider {
    storage: Arc<dyn StorageBackend>,
    /// Seals the provider's credentials before they are stored.
    keys: Arc<dyn sid_keys::KeyManager>,
}

impl EmailProvider {
    pub fn new(storage: Arc<dyn StorageBackend>, keys: Arc<dyn sid_keys::KeyManager>) -> Self {
        Self { storage, keys }
    }

    /// `secret` sealed for `context`, as the text the store keeps. An empty
    /// value (no credential) stays empty.
    async fn seal(
        &self,
        context: &str,
        secret: &SecretBox<String>,
    ) -> Result<SecretBox<String>, EmailProviderError> {
        if secret.expose_secret().is_empty() {
            return Ok(SecretBox::new(Box::new(String::new())));
        }
        let sealed = sid_authn::sealed_secret::seal(
            self.keys.as_ref(),
            context,
            secret.expose_secret().as_bytes(),
        )
        .await
        .map_err(|e| internal("seal email provider credential", e))?;
        Ok(SecretBox::new(Box::new(STANDARD.encode(sealed))))
    }

    /// `cfg` with its credentials sealed, as it is stored.
    async fn sealed(
        &self,
        cfg: &EmailProviderConfig,
    ) -> Result<EmailProviderConfig, EmailProviderError> {
        let mut stored = cfg.clone();
        stored.password = self.seal(SMTP_PASSWORD_CONTEXT, &cfg.password).await?;
        if let (Some(x), Some(plain)) = (stored.xoauth2.as_mut(), cfg.xoauth2.as_ref()) {
            x.client_secret = self
                .seal(XOAUTH2_CLIENT_SECRET_CONTEXT, &plain.client_secret)
                .await?;
            if let Some(key) = plain.service_account_key.as_ref() {
                x.service_account_key =
                    Some(self.seal(XOAUTH2_SERVICE_ACCOUNT_KEY_CONTEXT, key).await?);
            }
        }
        Ok(stored)
    }

    async fn load(&self) -> Result<Option<EmailProviderConfig>, EmailProviderError> {
        Ok(stored(self.storage.as_ref(), self.keys.as_ref()).await?)
    }

    /// The settings an administrator reads, without the write-only
    /// credentials; empty while none is configured.
    pub async fn settings(&self, caller: &Caller) -> Result<EmailSettings, EmailProviderError> {
        caller.require_admin()?;
        Ok(self
            .load()
            .await?
            .map(|cfg| config_to_proto(&cfg))
            .unwrap_or_default())
    }

    /// The configuration an administrator tests the connection with, its
    /// credentials opened.
    pub async fn configured(
        &self,
        caller: &Caller,
    ) -> Result<EmailProviderConfig, EmailProviderError> {
        caller.require_admin()?;
        self.load().await?.ok_or(EmailProviderError::NotConfigured)
    }

    /// Replace the settings. An empty credential keeps the stored one
    /// (an update without rotation). A retry of a completed change answers
    /// with the settings that change left and never writes them over a later
    /// change.
    pub async fn update(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: EmailSettings,
    ) -> Result<EmailSettings, EmailProviderError> {
        caller.require_admin()?;
        // The command's inputs leave the credentials out: the record keeps
        // only a digest of its inputs, and a digest of a secret would let
        // anyone holding it test guesses of the secret the store seals.
        let fingerprinted = EmailSettings {
            password: String::new(),
            xoauth2_client_secret: String::new(),
            xoauth2_service_account_key: String::new(),
            ..req.clone()
        };
        let command = KeyedCommand::by_profile::<keyed::UpdateEmailSettings>(
            caller.profile_id,
            operation,
            &fingerprinted,
        );
        command
            .execute(&*self.storage, || async {
                // Every value is checked before anything is read or written:
                // a refused request leaves the stored settings as they are.
                let encryption = encryption_from_proto(req.encryption)?;
                let smtp_port = port_from_proto(req.smtp_port, encryption)?;
                let auth_type = auth_from_proto(req.auth_type)?;
                let xoauth2_provider = xoauth2_provider_from_proto(req.xoauth2_provider)?;
                let existing = self.load().await?;
                // The stored account: what the stored settings authenticate
                // with, under the same authentication and the same XOAUTH2
                // provider. Its write-only values (login, password, secrets)
                // come back empty from a save of the settings as read and are
                // kept from it; another mode or provider is another account,
                // and nothing of the former one is carried.
                let same_account = existing.as_ref().filter(|stored| {
                    stored.auth_type == auth_type
                        && stored.xoauth2.as_ref().map(|x| x.provider)
                            == xoauth2_provider.filter(|_| auth_type == SmtpAuthMethod::XOAuth2)
                });
                let username = match same_account {
                    Some(stored) if req.username.is_empty() => stored.username.clone(),
                    _ => req.username.clone(),
                };
                let password = match same_account {
                    Some(stored) if req.password.is_empty() => {
                        SecretBox::new(Box::new(stored.password.expose_secret().clone()))
                    }
                    _ => SecretBox::new(Box::new(req.password.clone())),
                };
                let xoauth2 = if auth_type == SmtpAuthMethod::XOAuth2 {
                    let provider =
                        xoauth2_provider.ok_or_else(|| EmailProviderError::InvalidField {
                            field: "xoauth2_provider",
                            reason: "required when auth_type is XOAUTH2".into(),
                        })?;
                    let existing_xoauth2 = existing.as_ref().and_then(|c| c.xoauth2.as_ref());
                    Some(xoauth2_config_from_proto(
                        &req,
                        provider,
                        &username,
                        existing_xoauth2,
                    ))
                    // `existing` names the stored XOAUTH2 account whatever its
                    // provider: the conversion keeps from it only under the
                    // same provider.
                } else {
                    None
                };
                let cfg = EmailProviderConfig {
                    smtp_host: req.smtp_host.clone(),
                    smtp_port,
                    from_address: req.from_address.clone(),
                    from_display_name: req.from_display_name.clone(),
                    reply_to: req.reply_to.clone(),
                    encryption,
                    auth_type,
                    username,
                    password,
                    xoauth2,
                };
                let response = config_to_proto(&cfg);
                let audit = MutationContext::from(AuditEntry::admin(
                    caller.profile_id.to_string(),
                    "email_provider_config.update",
                    "email_provider_config",
                ))
                .with_operation(command.completion(response.encode_to_vec()));
                self.storage
                    .upsert_email_provider_config(&self.sealed(&cfg).await?, audit)
                    .await?;
                info!(host = %cfg.smtp_host, port = cfg.smtp_port, auth = ?cfg.auth_type, "Email provider config updated");
                Ok(response)
            })
            .await
            .map_err(CommandError::<EmailProviderError>::refusal)
    }
}

// ── Messages ────────────────────────────────────────────────────────

/// An unknown value on the wire is refused, never read as some mode.
fn unknown(field: &'static str, value: i32) -> EmailProviderError {
    EmailProviderError::InvalidField {
        field,
        reason: format!("unknown value {value}"),
    }
}

/// The encryption a request sets: unset is the contract's default,
/// STARTTLS; an explicit NONE is no TLS.
fn encryption_from_proto(enc: i32) -> Result<SmtpEncryption, EmailProviderError> {
    match SmtpEncryptionType::try_from(enc).map_err(|_| unknown("encryption", enc))? {
        SmtpEncryptionType::Unspecified | SmtpEncryptionType::Starttls => {
            Ok(SmtpEncryption::Starttls)
        }
        SmtpEncryptionType::SslTls => Ok(SmtpEncryption::SslTls),
        SmtpEncryptionType::None => Ok(SmtpEncryption::None),
    }
}

/// The port a request sets: unset is the canonical port of `encryption`
/// (587 STARTTLS, 465 SSL/TLS, 25 none); a set port is 1..=65535.
fn port_from_proto(port: u32, encryption: SmtpEncryption) -> Result<u16, EmailProviderError> {
    if port == 0 {
        return Ok(match encryption {
            SmtpEncryption::Starttls => 587,
            SmtpEncryption::SslTls => 465,
            SmtpEncryption::None => 25,
        });
    }
    u16::try_from(port).map_err(|_| EmailProviderError::InvalidField {
        field: "smtp_port",
        reason: format!("{port} is outside 1..65535"),
    })
}

fn encryption_to_proto(enc: SmtpEncryption) -> i32 {
    match enc {
        SmtpEncryption::SslTls => SmtpEncryptionType::SslTls as i32,
        SmtpEncryption::Starttls => SmtpEncryptionType::Starttls as i32,
        SmtpEncryption::None => SmtpEncryptionType::None as i32,
    }
}

/// The authentication a request sets: unset is the contract's default,
/// none.
fn auth_from_proto(auth: i32) -> Result<SmtpAuthMethod, EmailProviderError> {
    match SmtpAuthType::try_from(auth).map_err(|_| unknown("auth_type", auth))? {
        SmtpAuthType::Unspecified | SmtpAuthType::None => Ok(SmtpAuthMethod::None),
        SmtpAuthType::UsernamePassword => Ok(SmtpAuthMethod::UsernamePassword),
        SmtpAuthType::Xoauth2 => Ok(SmtpAuthMethod::XOAuth2),
    }
}

fn auth_to_proto(auth: SmtpAuthMethod) -> i32 {
    match auth {
        SmtpAuthMethod::UsernamePassword => SmtpAuthType::UsernamePassword as i32,
        SmtpAuthMethod::XOAuth2 => SmtpAuthType::Xoauth2 as i32,
        SmtpAuthMethod::None => SmtpAuthType::None as i32,
    }
}

/// `None` for `Unspecified` (no XOAUTH2 provider set); an unknown value is
/// refused.
fn xoauth2_provider_from_proto(v: i32) -> Result<Option<XOAuth2Provider>, EmailProviderError> {
    match XoAuth2ProviderType::try_from(v).map_err(|_| unknown("xoauth2_provider", v))? {
        XoAuth2ProviderType::Xoauth2ProviderTypeM365 => Ok(Some(XOAuth2Provider::M365)),
        XoAuth2ProviderType::Xoauth2ProviderTypeGoogle => Ok(Some(XOAuth2Provider::Google)),
        XoAuth2ProviderType::Xoauth2ProviderTypeUnspecified => Ok(None),
    }
}

fn xoauth2_provider_to_proto(p: XOAuth2Provider) -> i32 {
    match p {
        XOAuth2Provider::M365 => XoAuth2ProviderType::Xoauth2ProviderTypeM365 as i32,
        XOAuth2Provider::Google => XoAuth2ProviderType::Xoauth2ProviderTypeGoogle as i32,
    }
}

/// The settings as the API returns them: the write-only `username`,
/// `password`, `xoauth2_client_secret` and `xoauth2_service_account_key` are
/// never returned.
fn config_to_proto(cfg: &EmailProviderConfig) -> EmailSettings {
    let (xoauth2_provider, xoauth2_tenant_id, xoauth2_client_id, xoauth2_token_endpoint) =
        if let Some(ref x) = cfg.xoauth2 {
            (
                xoauth2_provider_to_proto(x.provider),
                x.tenant_id.clone().unwrap_or_default(),
                x.client_id.clone(),
                x.token_endpoint.clone().unwrap_or_default(),
            )
        } else {
            (0, String::new(), String::new(), String::new())
        };
    EmailSettings {
        smtp_host: cfg.smtp_host.clone(),
        smtp_port: cfg.smtp_port as u32,
        from_address: cfg.from_address.clone(),
        from_display_name: cfg.from_display_name.clone(),
        reply_to: cfg.reply_to.clone(),
        encryption: encryption_to_proto(cfg.encryption),
        auth_type: auth_to_proto(cfg.auth_type),
        username: String::new(),
        password: String::new(),
        xoauth2_provider,
        xoauth2_tenant_id,
        xoauth2_client_id,
        xoauth2_client_secret: String::new(),
        xoauth2_service_account_key: String::new(),
        xoauth2_token_endpoint,
    }
}

/// The XOAUTH2 configuration a request gives for `provider`, authenticating
/// as the mailbox `user_email`. `stored` is the stored XOAUTH2 account,
/// whatever its provider. Under the same provider an empty field keeps its
/// stored value (an update without rotating credentials). Under another
/// provider nothing of it is kept: no secret, and no identifier the page
/// sent back exactly as it read it (tenant, client, endpoint), while a value
/// given for the new provider is taken.
fn xoauth2_config_from_proto(
    req: &EmailSettings,
    provider: XOAuth2Provider,
    user_email: &str,
    stored: Option<&XOAuth2Config>,
) -> XOAuth2Config {
    let same = stored.filter(|x| x.provider == provider);
    let former = stored.filter(|x| x.provider != provider);
    let client_secret = if req.xoauth2_client_secret.is_empty() {
        same.map(|x| SecretBox::new(Box::new(x.client_secret.expose_secret().clone())))
            .unwrap_or_else(|| SecretBox::new(Box::new(String::new())))
    } else {
        SecretBox::new(Box::new(req.xoauth2_client_secret.clone()))
    };
    let service_account_key = if req.xoauth2_service_account_key.is_empty() {
        same.and_then(|x| {
            x.service_account_key
                .as_ref()
                .map(|k| SecretBox::new(Box::new(k.expose_secret().clone())))
        })
    } else {
        Some(SecretBox::new(Box::new(
            req.xoauth2_service_account_key.clone(),
        )))
    };
    // A returned identifier: kept under the same provider when left empty;
    // under another, the former provider's value sent back unchanged is
    // inherited from the page, not given, and is dropped.
    let identifier = |given: &str, kept: Option<&str>, former_value: Option<&str>| {
        if given.is_empty() {
            kept.map(str::to_owned)
        } else if former_value == Some(given) {
            None
        } else {
            Some(given.to_owned())
        }
    };
    let tenant_id = identifier(
        &req.xoauth2_tenant_id,
        same.and_then(|x| x.tenant_id.as_deref()),
        former.and_then(|x| x.tenant_id.as_deref()),
    );
    let token_endpoint = identifier(
        &req.xoauth2_token_endpoint,
        same.and_then(|x| x.token_endpoint.as_deref()),
        former.and_then(|x| x.token_endpoint.as_deref()),
    );
    let client_id = identifier(
        &req.xoauth2_client_id,
        same.map(|x| x.client_id.as_str()),
        former.map(|x| x.client_id.as_str()),
    );
    XOAuth2Config {
        provider,
        tenant_id,
        client_id: client_id.unwrap_or_default(),
        client_secret,
        service_account_key,
        token_endpoint,
        user_email: user_email.to_owned(),
    }
}

#[cfg(test)]
mod tests;
