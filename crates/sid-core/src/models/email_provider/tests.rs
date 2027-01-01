use super::*;

/// Each stored mode, method and provider reads back as itself.
#[test]
fn stored_values_read_back() {
    for mode in [
        SmtpEncryption::None,
        SmtpEncryption::SslTls,
        SmtpEncryption::Starttls,
    ] {
        assert_eq!(mode.as_str().parse::<SmtpEncryption>(), Ok(mode));
    }
    for method in [
        SmtpAuthMethod::None,
        SmtpAuthMethod::UsernamePassword,
        SmtpAuthMethod::XOAuth2,
    ] {
        assert_eq!(method.as_str().parse::<SmtpAuthMethod>(), Ok(method));
    }
    for provider in [XOAuth2Provider::M365, XOAuth2Provider::Google] {
        assert_eq!(provider.as_str().parse::<XOAuth2Provider>(), Ok(provider));
    }
}

/// Each known provider is reached where its documentation says, always over
/// TLS, and keeps in the store only its name.
#[test]
fn a_known_provider_supplies_its_server() {
    for (server, name, host) in [
        (MailServer::Google, "google", "smtp.gmail.com"),
        (
            MailServer::GoogleRelay,
            "google-relay",
            "smtp-relay.gmail.com",
        ),
        (
            MailServer::Microsoft365,
            "microsoft365",
            "smtp.office365.com",
        ),
    ] {
        assert_eq!(server.provider(), name);
        assert_eq!(server.host(), host);
        assert_eq!(server.port(), 587);
        assert_eq!(server.encryption(), SmtpEncryption::Starttls);
        let stored = serde_json::to_value(&server).unwrap();
        assert_eq!(stored, serde_json::json!({ "provider": name }));
        assert_eq!(
            serde_json::from_value::<MailServer>(stored).unwrap(),
            server
        );
    }
}

/// A provider offers only its own ways to sign in.
#[test]
fn a_provider_admits_only_its_sign_ins() {
    use SmtpAuthMethod::{None, UsernamePassword, XOAuth2};
    let custom = MailServer::Custom {
        host: "smtp.sid.example.com".into(),
        port: 465,
        encryption: SmtpEncryption::SslTls,
    };
    for (server, admitted) in [
        (MailServer::Google, vec![UsernamePassword, XOAuth2]),
        (MailServer::GoogleRelay, vec![UsernamePassword]),
        (MailServer::Microsoft365, vec![XOAuth2]),
        (custom, vec![None, UsernamePassword, XOAuth2]),
    ] {
        for method in [None, UsernamePassword, XOAuth2] {
            assert_eq!(
                server.admits(method),
                admitted.contains(&method),
                "{server:?} {method:?}"
            );
        }
    }
}

fn secret(text: &str) -> SecretBox<String> {
    SecretBox::new(Box::new(text.into()))
}

fn microsoft() -> EmailProviderConfig {
    EmailProviderConfig {
        server: MailServer::Microsoft365,
        from_address: String::new(),
        from_display_name: "SID".into(),
        reply_to: "help@sid.example.com".into(),
        auth_type: SmtpAuthMethod::XOAuth2,
        username: "noreply@sid.example.com".into(),
        password: secret(""),
        xoauth2: Some(XOAuth2Config {
            provider: XOAuth2Provider::M365,
            tenant_id: Some("tenant".into()),
            client_id: "client".into(),
            client_secret: secret("client-secret"),
            service_account_key: None,
            token_endpoint: None,
            user_email: "noreply@sid.example.com".into(),
        }),
    }
}

/// A complete configuration is accepted; each value the sign-in needs is
/// named when it is missing, and a known provider's token address is not the
/// administrator's to change.
#[test]
fn a_configuration_names_what_it_lacks() {
    assert_eq!(microsoft().check(), Ok(()));
    let with = |change: fn(&mut XOAuth2Config)| {
        let mut config = microsoft();
        change(config.xoauth2.as_mut().unwrap());
        config.check()
    };
    assert_eq!(
        with(|x| x.tenant_id = None),
        Err(EmailConfigProblem::Missing(EmailSetting::TenantId))
    );
    assert_eq!(
        with(|x| x.client_secret = secret("")),
        Err(EmailConfigProblem::Missing(EmailSetting::ClientSecret))
    );
    assert_eq!(
        with(|x| x.provider = XOAuth2Provider::Google),
        Err(EmailConfigProblem::SignInNotOffered)
    );
    assert_eq!(
        with(|x| x.token_endpoint = Some("https://login.sid.example.com".into())),
        Err(EmailConfigProblem::CustomOnly(EmailSetting::TokenEndpoint))
    );
    // A custom server's login is never taken for the sender.
    let custom = EmailProviderConfig {
        server: MailServer::Custom {
            host: "smtp.sid.example.com".into(),
            port: 587,
            encryption: SmtpEncryption::Starttls,
        },
        ..microsoft()
    };
    assert_eq!(
        custom.check(),
        Err(EmailConfigProblem::Missing(EmailSetting::FromAddress))
    );
}

/// The account address sends unless another sender is set.
#[test]
fn the_sender_defaults_to_the_account() {
    let mut config = microsoft();
    assert_eq!(config.sender_address(), "noreply@sid.example.com");
    config.from_address = "accounts@sid.example.com".into();
    assert_eq!(config.sender_address(), "accounts@sid.example.com");
}

/// A change of who is signed in to, and as whom, is another account; values
/// that come back empty from an ordinary save are not. Bug prevented: a kept
/// secret sent to the server or directory an administrator typed in next.
#[test]
fn another_server_tenant_or_mailbox_is_another_account() {
    let stored = microsoft();
    let with = |change: fn(&mut EmailProviderConfig)| {
        let mut other = microsoft();
        change(&mut other);
        stored.is_same_account(&other)
    };
    assert!(with(|_| {}));
    assert!(with(|c| c.username = String::new()));
    assert!(with(|c| c.from_display_name = "Renamed".into()));
    assert!(!with(|c| c.username = "other@sid.example.com".into()));
    assert!(!with(|c| c.server = MailServer::Google));
    assert!(!with(|c| c.auth_type = SmtpAuthMethod::UsernamePassword));
    assert!(!with(|c| c.xoauth2 = None));
    assert!(!with(|c| {
        c.xoauth2.as_mut().unwrap().tenant_id = Some("another".into());
    }));
    assert!(!with(|c| {
        c.xoauth2.as_mut().unwrap().client_id = "another".into();
    }));
    assert!(!with(|c| {
        c.xoauth2.as_mut().unwrap().token_endpoint = Some("https://evil.example.net/".into());
    }));
}

/// What a document store and a snapshot keep reads back whole.
#[test]
fn the_stored_document_reads_back() {
    let document = SealedEmailProvider::of(&microsoft());
    let text = serde_json::to_string(&document).unwrap();
    let read: SealedEmailProvider = serde_json::from_str(&text).unwrap();
    assert_eq!(read, document);
    assert_eq!(SealedEmailProvider::of(&read.into_config()), document);
}

/// Bug prevented: an unknown stored value read as a default, so a damaged
/// configuration sent mail with another encryption, or with no
/// authentication at all. It is refused instead.
#[test]
fn an_unknown_stored_value_is_refused() {
    assert!("tls".parse::<SmtpEncryption>().is_err());
    assert!("".parse::<SmtpEncryption>().is_err());
    assert!("password".parse::<SmtpAuthMethod>().is_err());
    assert!("".parse::<SmtpAuthMethod>().is_err());
    assert!("azure".parse::<XOAuth2Provider>().is_err());
}
