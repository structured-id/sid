// SPDX-License-Identifier: AGPL-3.0-only
//! The email provider as a deployment's environment gives it
//! (`SID_SMTP_*`): the one reader of these variables for every service and
//! embedding host. It applies only while no configuration is stored, and is
//! never copied into the store: a changed secret takes effect at a restart.

use secrecy::SecretBox;
use zeroize::Zeroizing;

use super::{
    EmailConfigProblem, EmailProviderConfig, EmailSetting, MailServer, SmtpAuthMethod,
    SmtpEncryption, XOAuth2Config, XOAuth2Provider,
};

const PROVIDER: &str = "SID_SMTP_PROVIDER";
const AUTH: &str = "SID_SMTP_AUTH";
const USERNAME: &str = "SID_SMTP_USERNAME";
const PASSWORD: &str = "SID_SMTP_PASSWORD";
const PASSWORD_FILE: &str = "SID_SMTP_PASSWORD_FILE";
const TENANT_ID: &str = "SID_SMTP_TENANT_ID";
const CLIENT_ID: &str = "SID_SMTP_CLIENT_ID";
const CLIENT_SECRET: &str = "SID_SMTP_CLIENT_SECRET";
const CLIENT_SECRET_FILE: &str = "SID_SMTP_CLIENT_SECRET_FILE";
const SERVICE_ACCOUNT_KEY_FILE: &str = "SID_SMTP_SERVICE_ACCOUNT_KEY_FILE";
const HOST: &str = "SID_SMTP_HOST";
const PORT: &str = "SID_SMTP_PORT";
const ENCRYPTION: &str = "SID_SMTP_ENCRYPTION";
const FROM_ADDRESS: &str = "SID_SMTP_FROM_ADDRESS";
const FROM_NAME: &str = "SID_SMTP_FROM_NAME";
const REPLY_TO: &str = "SID_SMTP_REPLY_TO";

/// Every variable read here: any of them set asks for mail.
const VARIABLES: [&str; 16] = [
    PROVIDER,
    AUTH,
    USERNAME,
    PASSWORD,
    PASSWORD_FILE,
    TENANT_ID,
    CLIENT_ID,
    CLIENT_SECRET,
    CLIENT_SECRET_FILE,
    SERVICE_ACCOUNT_KEY_FILE,
    HOST,
    PORT,
    ENCRYPTION,
    FROM_ADDRESS,
    FROM_NAME,
    REPLY_TO,
];

/// The From header's name when `SID_SMTP_FROM_NAME` is unset.
const DEFAULT_FROM_NAME: &str = "StructuredID";

/// A setting that stops the start: the variable to correct and why, never
/// its value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{variable}: {reason}")]
pub struct EnvironmentError {
    pub variable: &'static str,
    pub reason: String,
}

fn refused(variable: &'static str, reason: impl Into<String>) -> EnvironmentError {
    EnvironmentError {
        variable,
        reason: reason.into(),
    }
}

/// The variables as they are set. An empty value is unset, as a deployment
/// template leaves one it does not use.
struct Variables {
    values: Vec<(&'static str, Zeroizing<String>)>,
}

impl Variables {
    fn read<E: std::fmt::Display>(
        get: impl Fn(&'static str) -> Result<Option<String>, E>,
    ) -> Result<Self, EnvironmentError> {
        let mut values = Vec::new();
        for name in VARIABLES {
            let value = get(name).map_err(|e| refused(name, e.to_string()))?;
            if let Some(value) = value.filter(|value| !value.is_empty()) {
                values.push((name, Zeroizing::new(value)));
            }
        }
        Ok(Self { values })
    }

    fn get(&self, name: &'static str) -> Option<&str> {
        self.values
            .iter()
            .find(|(set, _)| *set == name)
            .map(|(_, value)| value.as_str())
    }

    fn text(&self, name: &'static str) -> String {
        self.get(name).unwrap_or_default().to_owned()
    }

    fn required(&self, name: &'static str) -> Result<&str, EnvironmentError> {
        self.get(name)
            .ok_or_else(|| refused(name, "required when any SID_SMTP_* variable is set"))
    }

    /// The secret `file` names a mounted file of: its one trailing line
    /// break is not part of the secret.
    fn file(&self, file: &'static str) -> Result<Option<SecretBox<String>>, EnvironmentError> {
        let Some(path) = self.get(file) else {
            return Ok(None);
        };
        let content = Zeroizing::new(
            std::fs::read_to_string(path).map_err(|e| refused(file, format!("{path}: {e}")))?,
        );
        let secret = content.strip_suffix('\n').unwrap_or(&content);
        let secret = secret.strip_suffix('\r').unwrap_or(secret);
        if secret.is_empty() {
            return Err(refused(file, format!("{path} is empty")));
        }
        Ok(Some(SecretBox::new(Box::new(secret.to_owned()))))
    }

    /// The secret given in `value` or in the file `file` names, not both.
    fn secret(
        &self,
        value: &'static str,
        file: &'static str,
    ) -> Result<SecretBox<String>, EnvironmentError> {
        match (self.get(value), self.file(file)?) {
            (Some(_), Some(_)) => Err(refused(value, format!("set together with {file}"))),
            (Some(secret), None) => Ok(SecretBox::new(Box::new(secret.to_owned()))),
            (None, Some(secret)) => Ok(secret),
            (None, None) => Ok(SecretBox::new(Box::new(String::new()))),
        }
    }

    /// Refuse the first of `names` that is set.
    fn refuse(&self, names: &[&'static str], reason: &str) -> Result<(), EnvironmentError> {
        match names.iter().find(|name| self.get(name).is_some()) {
            Some(name) => Err(refused(name, reason)),
            None => Ok(()),
        }
    }
}

/// The variable a refused setting is given by.
fn variable(setting: EmailSetting) -> &'static str {
    match setting {
        EmailSetting::Host => HOST,
        EmailSetting::SignIn => AUTH,
        EmailSetting::Username => USERNAME,
        EmailSetting::Password => PASSWORD,
        EmailSetting::TenantId => TENANT_ID,
        EmailSetting::ClientId => CLIENT_ID,
        EmailSetting::ClientSecret => CLIENT_SECRET,
        EmailSetting::ServiceAccountKey => SERVICE_ACCOUNT_KEY_FILE,
        // No variable sets an endpoint, so none is ever refused for it.
        EmailSetting::TokenEndpoint => PROVIDER,
        EmailSetting::FromAddress => FROM_ADDRESS,
    }
}

fn server(variables: &Variables) -> Result<MailServer, EnvironmentError> {
    let known = match variables.required(PROVIDER)? {
        "google" => MailServer::Google,
        "google-relay" => MailServer::GoogleRelay,
        "microsoft365" => MailServer::Microsoft365,
        "custom" => {
            let port = variables.required(PORT)?;
            return Ok(MailServer::Custom {
                host: variables.required(HOST)?.to_owned(),
                port: port
                    .parse()
                    .ok()
                    .filter(|port| *port != 0)
                    .ok_or_else(|| refused(PORT, format!("{port:?} is outside 1..65535")))?,
                encryption: match variables.required(ENCRYPTION)? {
                    "starttls" => SmtpEncryption::Starttls,
                    "tls" => SmtpEncryption::SslTls,
                    "none" => SmtpEncryption::None,
                    other => {
                        return Err(refused(
                            ENCRYPTION,
                            format!("{other:?} is not starttls, tls or none"),
                        ));
                    }
                },
            });
        }
        other => {
            return Err(refused(
                PROVIDER,
                format!("{other:?} is not google, google-relay, microsoft365 or custom"),
            ));
        }
    };
    variables.refuse(&[HOST, PORT, ENCRYPTION], "only a custom server takes it")?;
    Ok(known)
}

/// The sign-in `SID_SMTP_AUTH` names at `server`, and whose tokens it uses
/// when that is XOAUTH2.
fn sign_in(
    variables: &Variables,
    server: &MailServer,
) -> Result<(SmtpAuthMethod, Option<XOAuth2Provider>), EnvironmentError> {
    use SmtpAuthMethod::{None as Open, UsernamePassword, XOAuth2};

    let name = variables.required(AUTH)?;
    Ok(match (server, name) {
        (MailServer::Google | MailServer::GoogleRelay, "app-password") => (UsernamePassword, None),
        (MailServer::Google, "service-account") => (XOAuth2, Some(XOAuth2Provider::Google)),
        (MailServer::Microsoft365, "client-credentials") => (XOAuth2, Some(XOAuth2Provider::M365)),
        (MailServer::Custom { .. }, "none") => (Open, None),
        (MailServer::Custom { .. }, "password") => (UsernamePassword, None),
        // The credentials given say whose tokens a custom server takes.
        (MailServer::Custom { .. }, "xoauth2") => {
            let provider = if variables.get(SERVICE_ACCOUNT_KEY_FILE).is_some() {
                XOAuth2Provider::Google
            } else {
                XOAuth2Provider::M365
            };
            (XOAuth2, Some(provider))
        }
        (server, other) => {
            let offered = match server {
                MailServer::Google => "app-password or service-account",
                MailServer::GoogleRelay => "app-password",
                MailServer::Microsoft365 => "client-credentials",
                MailServer::Custom { .. } => "none, password or xoauth2",
            };
            return Err(refused(
                AUTH,
                format!(
                    "{other:?} is not {offered}, which {} offers",
                    server.provider()
                ),
            ));
        }
    })
}

/// The email provider the environment configures; `None` when no variable
/// is set. `get` reads one variable. A value that is missing, unknown or
/// foreign to the chosen provider and sign-in is refused, whatever is
/// stored: a mistake shows at the start, not when the store is emptied.
pub fn from_environment<E: std::fmt::Display>(
    get: impl Fn(&'static str) -> Result<Option<String>, E>,
) -> Result<Option<EmailProviderConfig>, EnvironmentError> {
    let variables = Variables::read(get)?;
    if variables.values.is_empty() {
        return Ok(None);
    }
    let server = server(&variables)?;
    let (auth_type, tokens) = sign_in(&variables, &server)?;

    const OF_PASSWORD: [&str; 2] = [PASSWORD, PASSWORD_FILE];
    const OF_M365: [&str; 4] = [TENANT_ID, CLIENT_ID, CLIENT_SECRET, CLIENT_SECRET_FILE];
    const FOREIGN: &str = "does not belong to the chosen sign-in";
    if auth_type != SmtpAuthMethod::UsernamePassword {
        variables.refuse(&OF_PASSWORD, FOREIGN)?;
    }
    if auth_type == SmtpAuthMethod::None {
        variables.refuse(&[USERNAME], FOREIGN)?;
    }
    if tokens != Some(XOAuth2Provider::M365) {
        variables.refuse(&OF_M365, FOREIGN)?;
    }
    if tokens != Some(XOAuth2Provider::Google) {
        variables.refuse(&[SERVICE_ACCOUNT_KEY_FILE], FOREIGN)?;
    }

    let username = variables.text(USERNAME);
    let config = EmailProviderConfig {
        from_address: variables.text(FROM_ADDRESS),
        from_display_name: variables
            .get(FROM_NAME)
            .unwrap_or(DEFAULT_FROM_NAME)
            .to_owned(),
        reply_to: variables.text(REPLY_TO),
        auth_type,
        password: variables.secret(PASSWORD, PASSWORD_FILE)?,
        xoauth2: match tokens {
            Some(provider) => Some(XOAuth2Config {
                provider,
                tenant_id: variables.get(TENANT_ID).map(str::to_owned),
                client_id: variables.text(CLIENT_ID),
                client_secret: variables.secret(CLIENT_SECRET, CLIENT_SECRET_FILE)?,
                service_account_key: variables.file(SERVICE_ACCOUNT_KEY_FILE)?,
                token_endpoint: None,
                user_email: username.clone(),
            }),
            None => None,
        },
        username,
        server,
    };
    config.check().map_err(|problem: EmailConfigProblem| {
        refused(variable(problem.setting()), problem.to_string())
    })?;
    Ok(Some(config))
}

#[cfg(test)]
mod tests;
