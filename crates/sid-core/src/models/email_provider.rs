// SPDX-License-Identifier: AGPL-3.0-only
//! Email provider configuration domain model.
//!
//! One configuration per installation: stored by an administrator, or read
//! from the environment ([`environment`]) while none is stored.

pub mod environment;

use secrecy::{ExposeSecret, SecretBox};
use serde::{Deserialize, Serialize};

/// SMTP TLS/encryption mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SmtpEncryption {
    /// Plain SMTP — no TLS (dev relays, port 25).
    None,
    /// Implicit TLS from first byte (port 465).
    SslTls,
    /// STARTTLS upgrade (port 587, default).
    #[default]
    Starttls,
}

impl SmtpEncryption {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::SslTls => "ssl_tls",
            Self::Starttls => "starttls",
        }
    }
}

// A stored value outside the known set is refused, never read as a default:
// a damaged configuration must not send mail with another encryption or
// without authentication.
impl std::str::FromStr for SmtpEncryption {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "none" => Ok(Self::None),
            "ssl_tls" => Ok(Self::SslTls),
            "starttls" => Ok(Self::Starttls),
            _ => Err(format!("unknown SMTP encryption {s:?}")),
        }
    }
}

impl std::str::FromStr for SmtpAuthMethod {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "none" => Ok(Self::None),
            "username_password" => Ok(Self::UsernamePassword),
            "xoauth2" => Ok(Self::XOAuth2),
            _ => Err(format!("unknown SMTP authentication {s:?}")),
        }
    }
}

impl std::str::FromStr for XOAuth2Provider {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "m365" => Ok(Self::M365),
            "google" => Ok(Self::Google),
            _ => Err(format!("unknown XOAUTH2 provider {s:?}")),
        }
    }
}

/// SMTP authentication method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SmtpAuthMethod {
    /// No authentication (open relay / dev relay).
    #[default]
    None,
    /// PLAIN / LOGIN with username + password.
    UsernamePassword,
    /// XOAUTH2 SASL mechanism via OAuth2 client credentials (M365) or
    /// service account JWT exchange (Google Workspace).
    XOAuth2,
}

impl SmtpAuthMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::UsernamePassword => "username_password",
            Self::XOAuth2 => "xoauth2",
        }
    }
}

/// OAuth2 provider type for XOAUTH2 SMTP authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XOAuth2Provider {
    /// Microsoft 365 via Azure AD client credentials flow.
    M365,
    /// Google Workspace via service account JWT bearer exchange.
    Google,
}

impl XOAuth2Provider {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::M365 => "m365",
            Self::Google => "google",
        }
    }
}

/// XOAUTH2-specific configuration stored alongside `EmailProviderConfig`.
///
/// `Clone` is implemented manually because `SecretBox<String>` requires
/// exposing the secret to create a new box — `String` does not implement
/// `CloneableSecret` in secrecy 0.10.
#[derive(Debug)]
pub struct XOAuth2Config {
    /// OAuth2 provider (M365 or Google).
    pub provider: XOAuth2Provider,
    /// Azure AD tenant ID (GUID or domain). Required for M365.
    pub tenant_id: Option<String>,
    /// OAuth2 client ID (Azure app reg client ID, or Google service account email).
    pub client_id: String,
    /// OAuth2 client secret (Azure client secret). Not used for Google.
    pub client_secret: SecretBox<String>,
    /// Google Workspace service account key JSON (full JSON content).
    pub service_account_key: Option<SecretBox<String>>,
    /// Optional override for the token endpoint URL.
    pub token_endpoint: Option<String>,
    /// SMTP username — the email address to authenticate as.
    pub user_email: String,
}

impl Clone for XOAuth2Config {
    fn clone(&self) -> Self {
        Self {
            provider: self.provider,
            tenant_id: self.tenant_id.clone(),
            client_id: self.client_id.clone(),
            client_secret: SecretBox::new(Box::new(self.client_secret.expose_secret().clone())),
            service_account_key: self
                .service_account_key
                .as_ref()
                .map(|k| SecretBox::new(Box::new(k.expose_secret().clone()))),
            token_endpoint: self.token_endpoint.clone(),
            user_email: self.user_email.clone(),
        }
    }
}

/// Whose SMTP server mail goes out through. For a known provider its name is
/// all that is stored: a release that corrects an address applies it to every
/// installation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "kebab-case")]
pub enum MailServer {
    /// A Google account or Workspace mailbox.
    Google,
    /// The Google Workspace SMTP relay.
    GoogleRelay,
    /// A Microsoft 365 mailbox.
    Microsoft365,
    /// Any SMTP server, addressed by the administrator.
    Custom {
        host: String,
        port: u16,
        encryption: SmtpEncryption,
    },
}

impl MailServer {
    /// The provider's name in settings and logs.
    pub fn provider(&self) -> &'static str {
        match self {
            Self::Google => "google",
            Self::GoogleRelay => "google-relay",
            Self::Microsoft365 => "microsoft365",
            Self::Custom { .. } => "custom",
        }
    }

    pub fn host(&self) -> &str {
        match self {
            Self::Google => "smtp.gmail.com",
            Self::GoogleRelay => "smtp-relay.gmail.com",
            Self::Microsoft365 => "smtp.office365.com",
            Self::Custom { host, .. } => host,
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Custom { port, .. } => *port,
            _ => 587,
        }
    }

    /// A known provider is always reached over TLS.
    pub fn encryption(&self) -> SmtpEncryption {
        match self {
            Self::Custom { encryption, .. } => *encryption,
            _ => SmtpEncryption::Starttls,
        }
    }

    pub fn is_custom(&self) -> bool {
        matches!(self, Self::Custom { .. })
    }

    /// Whose tokens XOAUTH2 uses at a known provider that offers it; the
    /// administrator names it for a custom server.
    pub fn xoauth2_provider(&self) -> Option<XOAuth2Provider> {
        match self {
            Self::Google => Some(XOAuth2Provider::Google),
            Self::Microsoft365 => Some(XOAuth2Provider::M365),
            Self::GoogleRelay | Self::Custom { .. } => None,
        }
    }

    /// Whether the provider can be signed in to with `method`.
    pub fn admits(&self, method: SmtpAuthMethod) -> bool {
        match self {
            Self::Google => method != SmtpAuthMethod::None,
            Self::GoogleRelay => method == SmtpAuthMethod::UsernamePassword,
            Self::Microsoft365 => method == SmtpAuthMethod::XOAuth2,
            Self::Custom { .. } => true,
        }
    }
}

/// Instance-level SMTP email provider configuration (CE singleton).
///
/// The credentials are stored sealed under the field-encryption key manager
/// in every edition; the service seals them before writing and opens them
/// after reading.
///
/// `Clone` is implemented manually — see `XOAuth2Config` for rationale.
#[derive(Debug)]
pub struct EmailProviderConfig {
    /// The provider and where its server is.
    pub server: MailServer,
    /// Envelope From / From header address as configured; empty is the
    /// account address ([`Self::sender_address`]).
    pub from_address: String,
    /// Display name in From header (e.g. "StructuredID").
    pub from_display_name: String,
    /// Optional Reply-To address (empty = none).
    pub reply_to: String,
    /// Authentication method.
    pub auth_type: SmtpAuthMethod,
    /// SMTP username, or the sending mailbox for XOAUTH2.
    pub username: String,
    /// SMTP password. Empty when auth_type != UsernamePassword.
    pub password: SecretBox<String>,
    /// XOAUTH2 configuration. Set when auth_type == XOAuth2.
    pub xoauth2: Option<XOAuth2Config>,
}

/// A setting of the email provider, for a refusal to name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmailSetting {
    Host,
    SignIn,
    Username,
    Password,
    TenantId,
    ClientId,
    ClientSecret,
    ServiceAccountKey,
    TokenEndpoint,
    FromAddress,
}

/// Why an email provider configuration cannot send mail as it stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EmailConfigProblem {
    /// The provider cannot be signed in to this way.
    #[error("the provider does not offer this sign-in")]
    SignInNotOffered,
    /// SID supplies this value for the provider.
    #[error("only a custom server takes this setting")]
    CustomOnly(EmailSetting),
    /// The provider and sign-in need this value.
    #[error("required for the chosen provider and sign-in")]
    Missing(EmailSetting),
}

impl EmailConfigProblem {
    /// The setting to correct.
    pub fn setting(self) -> EmailSetting {
        match self {
            Self::SignInNotOffered => EmailSetting::SignIn,
            Self::CustomOnly(setting) | Self::Missing(setting) => setting,
        }
    }
}

impl EmailProviderConfig {
    /// The address mail is sent from: the configured one, otherwise the
    /// account's.
    pub fn sender_address(&self) -> &str {
        if self.from_address.is_empty() {
            &self.username
        } else {
            &self.from_address
        }
    }

    /// Whether `other` signs in to the same account at the same server, so
    /// that a credential of one is a credential of the other. An empty
    /// username in `other` names none: it was never shown to be repeated.
    pub fn is_same_account(&self, other: &Self) -> bool {
        self.server == other.server
            && self.auth_type == other.auth_type
            && (other.username.is_empty() || self.username == other.username)
            && match (&self.xoauth2, &other.xoauth2) {
                (None, None) => true,
                (Some(own), Some(other)) => {
                    own.provider == other.provider
                        && own.tenant_id == other.tenant_id
                        && own.client_id == other.client_id
                        // Cleared, the endpoint is the provider's own.
                        && (other.token_endpoint.is_none()
                            || own.token_endpoint == other.token_endpoint)
                }
                _ => false,
            }
    }

    /// Whether the configuration, its credentials opened, holds all the
    /// chosen provider and sign-in need and nothing the provider refuses.
    pub fn check(&self) -> Result<(), EmailConfigProblem> {
        use EmailConfigProblem::{CustomOnly, Missing, SignInNotOffered};

        let present = |value: &str, setting| {
            if value.is_empty() {
                Err(Missing(setting))
            } else {
                Ok(())
            }
        };
        if !self.server.admits(self.auth_type) {
            return Err(SignInNotOffered);
        }
        present(self.server.host(), EmailSetting::Host)?;
        match self.auth_type {
            SmtpAuthMethod::None => {}
            SmtpAuthMethod::UsernamePassword => {
                present(&self.username, EmailSetting::Username)?;
                present(self.password.expose_secret(), EmailSetting::Password)?;
            }
            SmtpAuthMethod::XOAuth2 => {
                let x = self.xoauth2.as_ref().ok_or(SignInNotOffered)?;
                if self
                    .server
                    .xoauth2_provider()
                    .is_some_and(|own| own != x.provider)
                {
                    return Err(SignInNotOffered);
                }
                if !self.server.is_custom() && x.token_endpoint.is_some() {
                    return Err(CustomOnly(EmailSetting::TokenEndpoint));
                }
                present(&self.username, EmailSetting::Username)?;
                match x.provider {
                    XOAuth2Provider::M365 => {
                        // An endpoint given in full already names the tenant.
                        if x.token_endpoint.is_none() {
                            present(
                                x.tenant_id.as_deref().unwrap_or_default(),
                                EmailSetting::TenantId,
                            )?;
                        }
                        present(&x.client_id, EmailSetting::ClientId)?;
                        present(x.client_secret.expose_secret(), EmailSetting::ClientSecret)?;
                    }
                    // The key names its own client.
                    XOAuth2Provider::Google => present(
                        x.service_account_key
                            .as_ref()
                            .map(|key| key.expose_secret().as_str())
                            .unwrap_or_default(),
                        EmailSetting::ServiceAccountKey,
                    )?,
                }
            }
        }
        // A custom server's login need not be an address, so it is never
        // taken for the sender.
        if self.server.is_custom() {
            present(&self.from_address, EmailSetting::FromAddress)?;
        }
        Ok(())
    }
}

/// An email provider configuration as a document store and a snapshot keep
/// it: every credential is the sealed text, never the secret itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedEmailProvider {
    pub server: MailServer,
    pub from_address: String,
    pub from_display_name: String,
    pub reply_to: String,
    pub auth_type: SmtpAuthMethod,
    pub username: String,
    pub sealed_password: String,
    pub xoauth2: Option<SealedXOAuth2>,
}

/// The XOAUTH2 part of [`SealedEmailProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedXOAuth2 {
    pub provider: XOAuth2Provider,
    pub tenant_id: Option<String>,
    pub client_id: String,
    pub sealed_client_secret: String,
    pub sealed_service_account_key: Option<String>,
    pub token_endpoint: Option<String>,
}

impl SealedEmailProvider {
    /// `config` as it is stored: its credentials were sealed by the caller.
    pub fn of(config: &EmailProviderConfig) -> Self {
        Self {
            server: config.server.clone(),
            from_address: config.from_address.clone(),
            from_display_name: config.from_display_name.clone(),
            reply_to: config.reply_to.clone(),
            auth_type: config.auth_type,
            username: config.username.clone(),
            sealed_password: config.password.expose_secret().clone(),
            xoauth2: config.xoauth2.as_ref().map(|x| SealedXOAuth2 {
                provider: x.provider,
                tenant_id: x.tenant_id.clone(),
                client_id: x.client_id.clone(),
                sealed_client_secret: x.client_secret.expose_secret().clone(),
                sealed_service_account_key: x
                    .service_account_key
                    .as_ref()
                    .map(|key| key.expose_secret().clone()),
                token_endpoint: x.token_endpoint.clone(),
            }),
        }
    }

    /// The stored configuration, its credentials still sealed.
    pub fn into_config(self) -> EmailProviderConfig {
        let sealed = |text: String| SecretBox::new(Box::new(text));
        EmailProviderConfig {
            xoauth2: self.xoauth2.map(|x| XOAuth2Config {
                provider: x.provider,
                tenant_id: x.tenant_id,
                client_id: x.client_id,
                client_secret: sealed(x.sealed_client_secret),
                service_account_key: x.sealed_service_account_key.map(sealed),
                token_endpoint: x.token_endpoint,
                user_email: self.username.clone(),
            }),
            server: self.server,
            from_address: self.from_address,
            from_display_name: self.from_display_name,
            reply_to: self.reply_to,
            auth_type: self.auth_type,
            username: self.username,
            password: sealed(self.sealed_password),
        }
    }
}

impl Clone for EmailProviderConfig {
    fn clone(&self) -> Self {
        Self {
            server: self.server.clone(),
            from_address: self.from_address.clone(),
            from_display_name: self.from_display_name.clone(),
            reply_to: self.reply_to.clone(),
            auth_type: self.auth_type,
            username: self.username.clone(),
            password: SecretBox::new(Box::new(self.password.expose_secret().clone())),
            xoauth2: self.xoauth2.clone(),
        }
    }
}

#[cfg(test)]
mod tests;
