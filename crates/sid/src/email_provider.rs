// SPDX-License-Identifier: AGPL-3.0-only
//! The installation's email provider: its settings as an administrator reads,
//! replaces and tests them, and the configuration in force with its
//! credentials opened for the host's delivery adapter. The credentials (SMTP
//! password, XOAUTH2 client secret and service-account key) are stored only
//! sealed under the key manager: whoever holds them sends mail as the
//! instance.

use std::sync::Arc;
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use prost::Message;
use secrecy::{ExposeSecret, SecretBox};
use sid_authn::caller::{Caller, CallerError};
use sid_authn::operation::{CommandError, Effect, KeyedCommand, OperationError};
use sid_core::Error as SidError;
use sid_core::models::{
    AuditEntry, EmailConfigProblem, EmailProviderConfig, EmailSetting, MailServer, MutationContext,
    OperationContext, SmtpAuthMethod, SmtpEncryption, XOAuth2Config, XOAuth2Provider,
};
use sid_plugin::notification::{
    DeliveryError, NotificationChannel, NotificationPriority, Recipient, RenderedMessage,
};
use sid_plugin::storage::StorageBackend;
use sid_proto::keyed::admin::realm_service as keyed;
use sid_proto::sid::v1::admin::{
    EmailProvider as ProviderType, EmailSettings, EmailSettingsSource, SmtpAuthType,
    SmtpEncryptionType, XoAuth2ProviderType,
};
use tracing::{info, warn};

/// Sealing contexts of the stored email provider credentials: a value sealed
/// for one field is never accepted as another.
pub const SMTP_PASSWORD_CONTEXT: &str = "email_provider:smtp_password";
pub const XOAUTH2_CLIENT_SECRET_CONTEXT: &str = "email_provider:xoauth2_client_secret";
pub const XOAUTH2_SERVICE_ACCOUNT_KEY_CONTEXT: &str = "email_provider:xoauth2_service_account_key";

/// How long a test message may take, its sign-in included: an administrator
/// waits for the answer.
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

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
    /// The settings in force make no channel until they are corrected.
    #[error("the email settings cannot be used: {0}")]
    Unusable(String),
    /// The administrator has no email address to send a test message to.
    #[error("the administrator has no email address")]
    NoOwnAddress,
    /// The provider refused the message or did not answer; its own text
    /// names hosts and accounts, so it goes to the log only.
    #[error("the email provider did not take the message")]
    NotAccepted(String),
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

/// Where the settings in force come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsSource {
    /// Stored by an administrator.
    Stored,
    /// The deployment's environment, while none are stored.
    Environment,
}

impl SettingsSource {
    /// The source's name in logs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stored => "stored",
            Self::Environment => "environment",
        }
    }
}

/// The mail settings of one installation: those an administrator stored,
/// otherwise those its environment gives. Read at every use, so all replicas
/// send alike and a stored change applies to the next mail.
#[derive(Clone)]
pub struct MailSettings {
    storage: Arc<dyn StorageBackend>,
    /// Seals the provider's credentials before they are stored.
    keys: Arc<dyn sid_keys::KeyManager>,
    environment: Option<Arc<EmailProviderConfig>>,
}

impl MailSettings {
    /// `environment` is what [`environment::from_environment`] read.
    ///
    /// [`environment::from_environment`]: sid_core::models::email_provider::environment::from_environment
    pub fn new(
        storage: Arc<dyn StorageBackend>,
        keys: Arc<dyn sid_keys::KeyManager>,
        environment: Option<EmailProviderConfig>,
    ) -> Self {
        Self {
            storage,
            keys,
            environment: environment.map(Arc::new),
        }
    }

    /// The stored settings with their credentials opened.
    async fn stored(&self) -> Result<Option<EmailProviderConfig>, ProviderError> {
        let keys = self.keys.as_ref();
        let Some(mut cfg) = self
            .storage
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

    /// Whether the installation has mail settings, without opening their
    /// credentials: a request refused for the lack of them asks no more.
    pub async fn configured(&self) -> Result<bool, SidError> {
        Ok(self.environment.is_some() || self.storage.get_email_provider_config().await?.is_some())
    }

    /// The settings in force, `None` when the installation sends no mail.
    /// Only the absence of stored settings selects the environment: a store
    /// that fails or a credential that cannot be opened is an error, or mail
    /// would silently go out through another provider.
    pub async fn in_force(
        &self,
    ) -> Result<Option<(EmailProviderConfig, SettingsSource)>, ProviderError> {
        if let Some(stored) = self.stored().await? {
            return Ok(Some((stored, SettingsSource::Stored)));
        }
        Ok(self
            .environment
            .as_deref()
            .map(|cfg| (cfg.clone(), SettingsSource::Environment)))
    }
}

/// The email provider of one installation, as its administrators manage it.
pub struct EmailProvider {
    settings: MailSettings,
}

impl EmailProvider {
    pub fn new(settings: MailSettings) -> Self {
        Self { settings }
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
            self.settings.keys.as_ref(),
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

    /// The settings an administrator reads, without the write-only
    /// credentials; only their source while there are none.
    pub async fn settings(&self, caller: &Caller) -> Result<EmailSettings, EmailProviderError> {
        caller.require_admin()?;
        Ok(match self.settings.in_force().await? {
            Some((cfg, source)) => config_to_proto(&cfg, source),
            None => EmailSettings {
                source: EmailSettingsSource::None as i32,
                ..Default::default()
            },
        })
    }

    /// Send the calling administrator a test message with the settings in
    /// force, over the channel `channel` makes of them. Accepted by the
    /// provider, it also shows that the provider takes the configured
    /// sender. A retry of a completed test sends nothing more.
    pub async fn send_test(
        &self,
        caller: &Caller,
        operation: OperationContext,
        channel: impl FnOnce(
            &EmailProviderConfig,
        ) -> Result<Arc<dyn NotificationChannel>, EmailProviderError>,
    ) -> Result<(), EmailProviderError> {
        caller.require_admin()?;
        let storage = self.settings.storage.as_ref();
        let command =
            KeyedCommand::by_profile::<keyed::SendTestEmail>(caller.profile_id, operation, &());
        if command.completed(storage).await?.is_some() {
            return Ok(());
        }
        let (cfg, _) = self
            .settings
            .in_force()
            .await?
            .ok_or(EmailProviderError::NotConfigured)?;
        let channel = channel(&cfg)?;
        let address = storage
            .primary_profile_emails(&[caller.profile_id])
            .await?
            .into_iter()
            .next()
            .ok_or(EmailProviderError::NoOwnAddress)?
            .email;

        // The message leaves this store, so the command is bound before it
        // is sent: a later attempt without a recorded completion cannot know
        // whether the message was accepted, and does not send it again.
        if !command.first_attempt(storage).await? {
            return match command.completed(storage).await? {
                Some(_) => Ok(()),
                None => Err(OperationError::OutcomeUnknown.into()),
            };
        }
        let recipient = Recipient {
            profile_id: caller.profile_id.to_string(),
            email: Some(address),
            phone: None,
            web_push: None,
            device_token: None,
            locale: "en".into(),
        };
        let message = test_message();
        match tokio::time::timeout(TEST_TIMEOUT, channel.deliver(&recipient, &message)).await {
            Ok(Ok(_)) => {}
            // Cut off where the message may already have been accepted.
            Ok(Err(DeliveryError::Ambiguous(e))) => {
                warn!(error = %e, "the outcome of the test email is unknown");
                return Err(OperationError::OutcomeUnknown.into());
            }
            Err(_) => {
                warn!("the email provider did not finish taking the test email in time");
                return Err(OperationError::OutcomeUnknown.into());
            }
            Ok(Err(e)) => return Err(EmailProviderError::NotAccepted(e.to_string())),
        }
        let recorded = MutationContext::from(AuditEntry::admin(
            caller.profile_id.to_string(),
            "email_provider_config.test_send",
            "email_provider_config",
        ))
        .with_operation(command.completion(().encode_to_vec()));
        if let Err(e) = storage.record_outcome(recorded).await {
            // The message was accepted; only its record is missing, and a
            // retry answers that its outcome is unknown.
            warn!(error = %e, "test email accepted but its completion was not recorded");
        }
        Ok(())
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
            .execute(&*self.settings.storage, || async {
                // Every value is checked before anything is read or written:
                // a refused request leaves the stored settings as they are.
                let server = server_from_proto(&req)?;
                let auth_type = auth_from_proto(req.auth_type)?;
                let xoauth2_provider = tokens_from_proto(&req, &server)?;
                // Never the environment's: its credentials stay there.
                let existing = self
                    .settings
                    .stored()
                    .await
                    .map_err(EmailProviderError::from)?;
                let xoauth2 = if auth_type == SmtpAuthMethod::XOAuth2 {
                    let provider =
                        xoauth2_provider.ok_or_else(|| EmailProviderError::InvalidField {
                            field: "xoauth2_provider",
                            reason: "required when auth_type is XOAUTH2".into(),
                        })?;
                    Some(xoauth2_config_from_proto(&req, provider))
                } else {
                    None
                };
                let mut cfg = EmailProviderConfig {
                    server,
                    from_address: req.from_address.clone(),
                    from_display_name: req.from_display_name.clone(),
                    reply_to: req.reply_to.clone(),
                    auth_type,
                    username: req.username.clone(),
                    // A password is used by username-and-password
                    // authentication only: under another mode none is stored,
                    // given or not.
                    password: SecretBox::new(Box::new(
                        if auth_type == SmtpAuthMethod::UsernamePassword {
                            req.password.clone()
                        } else {
                            String::new()
                        },
                    )),
                    xoauth2,
                };
                // The write-only values come back empty from a save of the
                // settings as read, and the stored ones are kept. Another
                // server, sign-in or account takes nothing of the former one:
                // its secret would go to whoever the new settings name.
                if let Some(stored) = existing.filter(|stored| stored.is_same_account(&cfg)) {
                    keep_write_only(&mut cfg, stored);
                }
                cfg.check().map_err(EmailProviderError::from)?;
                let response = config_to_proto(&cfg, SettingsSource::Stored);
                let audit = MutationContext::from(AuditEntry::admin(
                    caller.profile_id.to_string(),
                    "email_provider_config.update",
                    "email_provider_config",
                ))
                .with_operation(command.completion(response.encode_to_vec()));
                self.settings
                    .storage
                    .upsert_email_provider_config(&self.sealed(&cfg).await?, audit)
                    .await?;
                info!(provider = cfg.server.provider(), host = %cfg.server.host(), port = cfg.server.port(), auth = cfg.auth_type.as_str(), "Email provider config updated");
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

impl From<EmailConfigProblem> for EmailProviderError {
    fn from(problem: EmailConfigProblem) -> Self {
        Self::InvalidField {
            field: match problem.setting() {
                EmailSetting::Host => "smtp_host",
                EmailSetting::SignIn => "auth_type",
                EmailSetting::Username => "username",
                EmailSetting::Password => "password",
                EmailSetting::TenantId => "xoauth2_tenant_id",
                EmailSetting::ClientId => "xoauth2_client_id",
                EmailSetting::ClientSecret => "xoauth2_client_secret",
                EmailSetting::ServiceAccountKey => "xoauth2_service_account_key",
                EmailSetting::TokenEndpoint => "xoauth2_token_endpoint",
                EmailSetting::FromAddress => "from_address",
            },
            reason: problem.to_string(),
        }
    }
}

/// The message an administrator's test sends.
fn test_message() -> RenderedMessage {
    RenderedMessage {
        subject: Some("Test message".into()),
        body: "<h2>Test message</h2>\
               <p>Your installation can send email with its current settings.</p>"
            .into(),
        body_text: Some(
            "Test message\n\nYour installation can send email with its current settings.".into(),
        ),
        priority: NotificationPriority::Transactional,
        event_type: "sid.admin.test_email".into(),
        opens: None,
    }
}

/// The server a request names. A known provider's address is SID's to
/// supply, so a value given for it is refused rather than dropped.
fn server_from_proto(req: &EmailSettings) -> Result<MailServer, EmailProviderError> {
    let provider =
        ProviderType::try_from(req.provider).map_err(|_| unknown("provider", req.provider))?;
    let known = match provider {
        ProviderType::Unspecified => {
            return Err(EmailProviderError::InvalidField {
                field: "provider",
                reason: "required".into(),
            });
        }
        ProviderType::Custom => {
            let encryption = encryption_from_proto(req.encryption)?;
            return Ok(MailServer::Custom {
                host: req.smtp_host.clone(),
                port: port_from_proto(req.smtp_port, encryption)?,
                encryption,
            });
        }
        ProviderType::Google => MailServer::Google,
        ProviderType::GoogleRelay => MailServer::GoogleRelay,
        ProviderType::Microsoft365 => MailServer::Microsoft365,
    };
    for (field, given) in [
        ("smtp_host", !req.smtp_host.is_empty()),
        ("smtp_port", req.smtp_port != 0),
        (
            "encryption",
            req.encryption != SmtpEncryptionType::Unspecified as i32,
        ),
    ] {
        if given {
            return Err(EmailProviderError::InvalidField {
                field,
                reason: "only a custom server takes this setting".into(),
            });
        }
    }
    Ok(known)
}

/// Whose XOAUTH2 tokens a request uses at `server`: a known provider implies
/// its own, and another one is refused.
fn tokens_from_proto(
    req: &EmailSettings,
    server: &MailServer,
) -> Result<Option<XOAuth2Provider>, EmailProviderError> {
    let given = xoauth2_provider_from_proto(req.xoauth2_provider)?;
    if server.is_custom() {
        return Ok(given);
    }
    let own = server.xoauth2_provider();
    if given.is_some() && given != own {
        return Err(EmailProviderError::InvalidField {
            field: "xoauth2_provider",
            reason: "not the chosen provider's".into(),
        });
    }
    Ok(own)
}

fn provider_to_proto(server: &MailServer) -> i32 {
    match server {
        MailServer::Google => ProviderType::Google as i32,
        MailServer::GoogleRelay => ProviderType::GoogleRelay as i32,
        MailServer::Microsoft365 => ProviderType::Microsoft365 as i32,
        MailServer::Custom { .. } => ProviderType::Custom as i32,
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
fn config_to_proto(cfg: &EmailProviderConfig, source: SettingsSource) -> EmailSettings {
    let (smtp_host, smtp_port, encryption) = match &cfg.server {
        MailServer::Custom {
            host,
            port,
            encryption,
        } => (
            host.clone(),
            u32::from(*port),
            encryption_to_proto(*encryption),
        ),
        _ => Default::default(),
    };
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
        provider: provider_to_proto(&cfg.server),
        source: match source {
            SettingsSource::Stored => EmailSettingsSource::Stored as i32,
            SettingsSource::Environment => EmailSettingsSource::Environment as i32,
        },
        smtp_host,
        smtp_port,
        from_address: cfg.from_address.clone(),
        from_display_name: cfg.from_display_name.clone(),
        reply_to: cfg.reply_to.clone(),
        encryption,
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

/// The XOAUTH2 configuration a request gives for `provider`. The settings
/// read back (tenant, client, endpoint) are taken as given, an empty one
/// clearing its value. A secret this provider does not use is left out: the
/// client secret is Microsoft 365's, the service-account key Google's.
fn xoauth2_config_from_proto(req: &EmailSettings, provider: XOAuth2Provider) -> XOAuth2Config {
    let secret = |value: &str| SecretBox::new(Box::new(value.to_owned()));
    let given = |value: &str| (!value.is_empty()).then(|| value.to_owned());
    let (client_secret, service_account_key) = match provider {
        XOAuth2Provider::M365 => (req.xoauth2_client_secret.as_str(), None),
        XOAuth2Provider::Google => ("", given(&req.xoauth2_service_account_key)),
    };
    XOAuth2Config {
        provider,
        tenant_id: given(&req.xoauth2_tenant_id),
        client_id: req.xoauth2_client_id.clone(),
        client_secret: secret(client_secret),
        service_account_key: service_account_key.as_deref().map(secret),
        token_endpoint: given(&req.xoauth2_token_endpoint),
        user_email: req.username.clone(),
    }
}

/// Fill the write-only values `cfg` leaves empty from `stored`, the same
/// account's settings.
fn keep_write_only(cfg: &mut EmailProviderConfig, stored: EmailProviderConfig) {
    let empty = |secret: &SecretBox<String>| secret.expose_secret().is_empty();
    if cfg.username.is_empty() {
        cfg.username = stored.username;
    }
    if empty(&cfg.password) {
        cfg.password = stored.password;
    }
    if let (Some(x), Some(stored)) = (cfg.xoauth2.as_mut(), stored.xoauth2) {
        x.user_email.clone_from(&cfg.username);
        if empty(&x.client_secret) {
            x.client_secret = stored.client_secret;
        }
        if x.service_account_key.is_none() {
            x.service_account_key = stored.service_account_key;
        }
    }
}

#[cfg(test)]
mod tests;
