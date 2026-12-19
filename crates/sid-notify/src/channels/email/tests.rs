use super::*;
use secrecy::SecretBox;

fn plain() -> EmailProviderConfig {
    EmailProviderConfig {
        smtp_host: "smtp.example.com".into(),
        smtp_port: 465,
        from_address: "noreply@example.com".into(),
        from_display_name: "Example".into(),
        reply_to: String::new(),
        encryption: SmtpEncryption::SslTls,
        auth_type: SmtpAuthMethod::UsernamePassword,
        username: "user".into(),
        password: SecretBox::new(Box::new("pass".into())),
        xoauth2: None,
    }
}

#[test]
fn test_smtp_config_mapping() {
    let smtp = smtp_config(&plain());
    assert_eq!(smtp.host, "smtp.example.com");
    assert_eq!(smtp.port, 465);
    assert_eq!(smtp.tls_mode, SmtpTlsMode::Tls);
    assert_eq!(smtp.auth_method, EmailAuthMethod::Plain);
    assert_eq!(smtp.username, Some("user".to_string()));
    assert_eq!(
        smtp.password.as_ref().map(|p| p.expose_secret()),
        Some("pass")
    );
}

/// An XOAUTH2 configuration without its provider settings is one an
/// administrator must correct, told apart from a failure of this
/// installation.
#[test]
fn an_incomplete_xoauth2_configuration_is_its_own_error() {
    let cfg = EmailProviderConfig {
        auth_type: SmtpAuthMethod::XOAuth2,
        ..plain()
    };
    assert!(matches!(
        email_channel(&cfg),
        Err(EmailChannelError::XOAuth2Incomplete)
    ));
}
