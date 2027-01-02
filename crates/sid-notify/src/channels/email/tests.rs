use super::*;
use secrecy::SecretBox;
use sid_core::models::{EmailSetting, MailServer, XOAuth2Config, XOAuth2Provider};

fn plain(server: MailServer) -> EmailProviderConfig {
    EmailProviderConfig {
        server,
        from_address: "noreply@example.com".into(),
        from_display_name: "Example".into(),
        reply_to: "help@example.com".into(),
        auth_type: SmtpAuthMethod::UsernamePassword,
        username: "user@example.com".into(),
        password: SecretBox::new(Box::new("pass".into())),
        xoauth2: None,
    }
}

fn custom() -> MailServer {
    MailServer::Custom {
        host: "smtp.example.com".into(),
        port: 465,
        encryption: SmtpEncryption::SslTls,
    }
}

#[test]
fn a_custom_server_is_used_as_configured() {
    let smtp = smtp_config(&plain(custom()));
    assert_eq!(smtp.host, "smtp.example.com");
    assert_eq!(smtp.port, 465);
    assert_eq!(smtp.tls_mode, SmtpTlsMode::Tls);
    assert_eq!(smtp.auth_method, EmailAuthMethod::Plain);
    assert_eq!(smtp.username.as_deref(), Some("user@example.com"));
    assert_eq!(
        smtp.password.as_ref().map(|p| p.expose_secret()),
        Some("pass")
    );
    assert_eq!(smtp.reply_to, "help@example.com");
}

/// An app password goes to the provider's own server over STARTTLS, and the
/// account sends when no other sender is set.
#[test]
fn an_app_password_goes_to_its_provider() {
    for (server, host) in [
        (MailServer::Google, "smtp.gmail.com"),
        (MailServer::GoogleRelay, "smtp-relay.gmail.com"),
    ] {
        let smtp = smtp_config(&EmailProviderConfig {
            from_address: String::new(),
            ..plain(server)
        });
        assert_eq!((smtp.host.as_str(), smtp.port), (host, 587));
        assert_eq!(smtp.tls_mode, SmtpTlsMode::StartTls);
        assert_eq!(smtp.auth_method, EmailAuthMethod::Plain);
        assert_eq!(smtp.from_address, "user@example.com");
    }
}

/// A configuration the provider cannot be signed in to with is one an
/// administrator must correct, told apart from a failure of this
/// installation.
#[test]
fn an_incomplete_configuration_is_its_own_error() {
    let without_tokens = EmailProviderConfig {
        auth_type: SmtpAuthMethod::XOAuth2,
        ..plain(custom())
    };
    assert!(matches!(
        email_channel(&without_tokens),
        Err(EmailChannelError::Incomplete(
            EmailConfigProblem::SignInNotOffered
        ))
    ));
    let without_password = EmailProviderConfig {
        password: SecretBox::new(Box::new(String::new())),
        ..plain(MailServer::Google)
    };
    assert!(matches!(
        email_channel(&without_password),
        Err(EmailChannelError::Incomplete(EmailConfigProblem::Missing(
            EmailSetting::Password
        )))
    ));
}

/// Both token sign-ins make a channel; a sender that is no address makes
/// none.
#[tokio::test]
async fn a_token_sign_in_makes_a_channel() {
    crate::test_crypto::install_tls();
    let tokens = |server, provider| {
        let secret = |text: &str| SecretBox::new(Box::new(text.to_owned()));
        EmailProviderConfig {
            auth_type: SmtpAuthMethod::XOAuth2,
            password: secret(""),
            xoauth2: Some(XOAuth2Config {
                provider,
                tenant_id: Some("tenant".into()),
                client_id: "client".into(),
                client_secret: secret("client-secret"),
                service_account_key: Some(secret("{}")),
                token_endpoint: None,
                user_email: "user@example.com".into(),
            }),
            ..plain(server)
        }
    };
    for (server, provider) in [
        (MailServer::Google, XOAuth2Provider::Google),
        (MailServer::Microsoft365, XOAuth2Provider::M365),
    ] {
        assert!(email_channel(&tokens(server, provider)).is_ok());
    }
    let wrong_sender = EmailProviderConfig {
        from_address: "noreply".into(),
        ..tokens(MailServer::Microsoft365, XOAuth2Provider::M365)
    };
    assert!(matches!(
        email_channel(&wrong_sender),
        Err(EmailChannelError::Invalid(_))
    ));
}
