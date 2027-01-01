use super::*;

fn secret(text: &str) -> SecretBox<String> {
    SecretBox::new(Box::new(text.to_owned()))
}

fn plain_config() -> EmailProviderConfig {
    EmailProviderConfig {
        server: MailServer::Custom {
            host: "smtp.example.com".into(),
            port: 587,
            encryption: SmtpEncryption::Starttls,
        },
        from_address: "noreply@example.com".into(),
        from_display_name: "Example".into(),
        reply_to: String::new(),
        auth_type: SmtpAuthMethod::UsernamePassword,
        username: "user@example.com".into(),
        password: secret("super-secret"),
        xoauth2: None,
    }
}

#[test]
fn test_encryption_round_trip() {
    for (enc, expected) in [
        (SmtpEncryption::None, SmtpEncryptionType::None as i32),
        (SmtpEncryption::SslTls, SmtpEncryptionType::SslTls as i32),
        (
            SmtpEncryption::Starttls,
            SmtpEncryptionType::Starttls as i32,
        ),
    ] {
        let proto_val = encryption_to_proto(enc);
        assert_eq!(proto_val, expected);
        assert_eq!(encryption_from_proto(proto_val).unwrap(), enc);
    }
}

/// Unset is the contract's default; an unknown value is refused.
#[test]
fn test_unset_and_unknown_modes() {
    assert_eq!(encryption_from_proto(0).unwrap(), SmtpEncryption::Starttls);
    assert_eq!(auth_from_proto(0).unwrap(), SmtpAuthMethod::None);
    assert!(encryption_from_proto(9).is_err());
    assert!(auth_from_proto(9).is_err());
    assert!(xoauth2_provider_from_proto(9).is_err());
    assert_eq!(port_from_proto(0, SmtpEncryption::SslTls).unwrap(), 465);
    assert_eq!(port_from_proto(65535, SmtpEncryption::None).unwrap(), 65535);
    assert!(port_from_proto(65536, SmtpEncryption::None).is_err());
}

#[test]
fn test_auth_round_trip() {
    for (auth, expected) in [
        (SmtpAuthMethod::None, SmtpAuthType::None as i32),
        (
            SmtpAuthMethod::UsernamePassword,
            SmtpAuthType::UsernamePassword as i32,
        ),
        (SmtpAuthMethod::XOAuth2, SmtpAuthType::Xoauth2 as i32),
    ] {
        let proto_val = auth_to_proto(auth);
        assert_eq!(proto_val, expected);
        assert_eq!(auth_from_proto(proto_val).unwrap(), auth);
    }
}

#[test]
fn test_xoauth2_provider_round_trip() {
    for (prov, expected) in [
        (
            XOAuth2Provider::M365,
            XoAuth2ProviderType::Xoauth2ProviderTypeM365 as i32,
        ),
        (
            XOAuth2Provider::Google,
            XoAuth2ProviderType::Xoauth2ProviderTypeGoogle as i32,
        ),
    ] {
        let proto_val = xoauth2_provider_to_proto(prov);
        assert_eq!(proto_val, expected);
        assert_eq!(xoauth2_provider_from_proto(proto_val).unwrap(), Some(prov));
    }
    // Unspecified → None
    assert!(xoauth2_provider_from_proto(0).unwrap().is_none());
}

/// A known provider is named alone: its server comes back from no request
/// and a request that sets one is refused, as is one naming no provider.
#[test]
fn test_known_provider_takes_no_server() {
    for (provider, server) in [
        (ProviderType::Google, MailServer::Google),
        (ProviderType::GoogleRelay, MailServer::GoogleRelay),
        (ProviderType::Microsoft365, MailServer::Microsoft365),
    ] {
        let named = EmailSettings {
            provider: provider as i32,
            ..Default::default()
        };
        assert_eq!(server_from_proto(&named).unwrap(), server);
        let read = config_to_proto(
            &EmailProviderConfig {
                server,
                ..plain_config()
            },
            SettingsSource::Stored,
        );
        assert_eq!(read.provider, provider as i32);
        assert!(read.smtp_host.is_empty());
        assert_eq!((read.smtp_port, read.encryption), (0, 0));
        for (field, with_server) in [
            (
                "smtp_host",
                EmailSettings {
                    smtp_host: "smtp.example.com".into(),
                    ..named.clone()
                },
            ),
            (
                "smtp_port",
                EmailSettings {
                    smtp_port: 25,
                    ..named.clone()
                },
            ),
            (
                "encryption",
                EmailSettings {
                    encryption: SmtpEncryptionType::None as i32,
                    ..named.clone()
                },
            ),
        ] {
            assert!(
                matches!(
                    server_from_proto(&with_server),
                    Err(EmailProviderError::InvalidField { field: refused, .. })
                        if refused == field
                ),
                "{field} was taken for {provider:?}"
            );
        }
    }
    for provider in [0, 9] {
        assert!(
            server_from_proto(&EmailSettings {
                provider,
                ..Default::default()
            })
            .is_err()
        );
    }
}

/// A known provider implies whose tokens it takes; a custom server's are
/// the administrator's to name.
#[test]
fn test_tokens_follow_the_provider() {
    let google = EmailSettings {
        xoauth2_provider: XoAuth2ProviderType::Xoauth2ProviderTypeGoogle as i32,
        ..Default::default()
    };
    let unset = EmailSettings::default();
    assert_eq!(
        tokens_from_proto(&unset, &MailServer::Microsoft365).unwrap(),
        Some(XOAuth2Provider::M365)
    );
    assert!(tokens_from_proto(&google, &MailServer::Microsoft365).is_err());
    assert_eq!(
        tokens_from_proto(&google, &plain_config().server).unwrap(),
        Some(XOAuth2Provider::Google)
    );
}

/// The write-only username and password never leave the engine.
#[test]
fn test_config_to_proto_hides_password() {
    let proto = config_to_proto(&plain_config(), SettingsSource::Environment);
    assert_eq!(proto.source, EmailSettingsSource::Environment as i32);
    assert_eq!(proto.smtp_host, "smtp.example.com");
    assert_eq!(proto.smtp_port, 587);
    assert!(proto.username.is_empty());
    assert!(proto.password.is_empty());
}

/// The XOAUTH2 secrets never leave the engine; the identifiers do.
#[test]
fn test_config_to_proto_hides_xoauth2_secrets() {
    let cfg = EmailProviderConfig {
        server: MailServer::Microsoft365,
        auth_type: SmtpAuthMethod::XOAuth2,
        username: "smtp@corp.example.com".into(),
        password: secret(""),
        xoauth2: Some(XOAuth2Config {
            provider: XOAuth2Provider::M365,
            tenant_id: Some("tenant-guid".into()),
            client_id: "client-guid".into(),
            client_secret: secret("secret"),
            service_account_key: None,
            token_endpoint: None,
            user_email: "smtp@corp.example.com".into(),
        }),
        ..plain_config()
    };
    let proto = config_to_proto(&cfg, SettingsSource::Stored);
    assert_eq!(
        proto.xoauth2_provider,
        XoAuth2ProviderType::Xoauth2ProviderTypeM365 as i32
    );
    assert_eq!(proto.xoauth2_tenant_id, "tenant-guid");
    assert_eq!(proto.xoauth2_client_id, "client-guid");
    assert!(proto.xoauth2_client_secret.is_empty());
    assert!(proto.xoauth2_service_account_key.is_empty());
    assert!(proto.username.is_empty());
    assert!(proto.password.is_empty());
}

/// Values left empty for the same account are the stored ones; a given one
/// replaces its own.
#[test]
fn test_empty_write_only_values_are_kept() {
    let stored = EmailProviderConfig {
        server: MailServer::Microsoft365,
        auth_type: SmtpAuthMethod::XOAuth2,
        username: "smtp@corp.example.com".into(),
        password: secret(""),
        xoauth2: Some(XOAuth2Config {
            provider: XOAuth2Provider::M365,
            tenant_id: Some("tenant".into()),
            client_id: "client".into(),
            client_secret: secret("old-secret"),
            service_account_key: None,
            token_endpoint: None,
            user_email: "smtp@corp.example.com".into(),
        }),
        ..plain_config()
    };
    let request = |client_secret: &str| EmailSettings {
        xoauth2_client_secret: client_secret.into(),
        xoauth2_tenant_id: "tenant".into(),
        xoauth2_client_id: "client".into(),
        ..EmailSettings::default()
    };
    for (given, expected) in [("", "old-secret"), ("new-secret", "new-secret")] {
        let mut cfg = EmailProviderConfig {
            username: String::new(),
            xoauth2: Some(xoauth2_config_from_proto(
                &request(given),
                XOAuth2Provider::M365,
            )),
            ..stored.clone()
        };
        assert!(stored.is_same_account(&cfg));
        keep_write_only(&mut cfg, stored.clone());
        assert_eq!(cfg.username, "smtp@corp.example.com");
        let x = cfg.xoauth2.unwrap();
        assert_eq!(x.user_email, "smtp@corp.example.com");
        assert_eq!(x.client_secret.expose_secret(), expected);
    }
}

/// The environment's settings are in force until an administrator stores
/// some; from then on every replica, and every restart under another
/// environment, sends through the stored ones, and nothing of the
/// environment was copied into them. Stored settings that cannot be opened
/// are an error. Bug prevented: mail silently leaving through the
/// environment's account after the console named another.
#[tokio::test]
async fn stored_settings_win_over_the_environment() {
    use crate::test_support::{administrator, keys, operation, storage, stored_profile};
    let storage: Arc<dyn StorageBackend> = storage().await;
    let keys = keys();
    let started_with = |environment: Option<EmailProviderConfig>| {
        MailSettings::new(storage.clone(), keys.clone(), environment)
    };
    let in_force = async |settings: &MailSettings| settings.in_force().await.unwrap().unwrap();
    let (first, second) = (
        started_with(Some(plain_config())),
        started_with(Some(plain_config())),
    );
    assert_eq!(in_force(&first).await.1, SettingsSource::Environment);
    assert!(storage.get_email_provider_config().await.unwrap().is_none());

    let admin = administrator(stored_profile(storage.as_ref(), "admin").await);
    let google = EmailSettings {
        provider: ProviderType::Google as i32,
        auth_type: SmtpAuthType::UsernamePassword as i32,
        username: "noreply@shop.example.com".into(),
        ..Default::default()
    };
    // The environment's password is not offered to the account typed in.
    let provider = EmailProvider::new(first.clone());
    let context = operation(storage.as_ref(), "without-password").await;
    assert!(matches!(
        provider.update(&admin, context, google.clone()).await,
        Err(EmailProviderError::InvalidField {
            field: "password",
            ..
        })
    ));
    assert_eq!(in_force(&first).await.1, SettingsSource::Environment);

    let with_password = EmailSettings {
        password: "app-password".into(),
        ..google
    };
    let context = operation(storage.as_ref(), "stored").await;
    let saved = provider
        .update(&admin, context, with_password)
        .await
        .unwrap();
    assert_eq!(saved.source, EmailSettingsSource::Stored as i32);
    let rotated = EmailProviderConfig {
        password: secret("rotated-in-the-mounted-file"),
        ..plain_config()
    };
    let restarted = started_with(Some(rotated));
    for replica in [&first, &second, &restarted, &started_with(None)] {
        let (cfg, source) = in_force(replica).await;
        assert_eq!(source, SettingsSource::Stored);
        assert_eq!(cfg.server, MailServer::Google);
        assert_eq!(cfg.username, "noreply@shop.example.com");
        assert_eq!(cfg.password.expose_secret(), "app-password");
    }

    // A credential the keys did not seal: no fallback to the environment.
    let mut damaged = storage.get_email_provider_config().await.unwrap().unwrap();
    damaged.password = secret("bm90IHNlYWxlZA==");
    storage
        .upsert_email_provider_config(&damaged, AuditEntry::system("test", "damage").into())
        .await
        .unwrap();
    assert!(matches!(
        second.in_force().await,
        Err(ProviderError::Credential(_))
    ));
}

/// A stored credential that is not sealed is an internal failure, never a
/// client refusal and never used.
#[test]
fn test_credential_failure_is_internal() {
    assert!(matches!(
        EmailProviderError::from(ProviderError::Credential("not sealed".into())),
        EmailProviderError::Internal
    ));
}
