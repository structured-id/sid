// SPDX-License-Identifier: AGPL-3.0-only
//! Email settings as an administrator changes them, read back from
//! PostgreSQL: the write-only login survives an ordinary save, and values the
//! contract does not take are refused before anything is written.
//!
//! Requires sid-test-postgres on port 54399.

use crate::common;

use std::sync::Arc;

use common::{issue_admin_token, test_jwt, test_revocation};
use secrecy::ExposeSecret;
use sid_core::models::{AuditEntry, SmtpAuthMethod, SmtpEncryption};
use sid_plugin::StorageBackend;
use sid_proto::sid::v1::admin::realm_service_server::RealmService;
use sid_proto::sid::v1::admin::{
    EmailProvider, EmailSettings, SmtpAuthType, SmtpEncryptionType, XoAuth2ProviderType,
};
use sid_server::grpc::realm_service::RealmServiceImpl;
use tonic::Request;

/// `msg` from an administrator, named as a new command.
fn admin<T>(msg: T) -> Request<T> {
    let token = issue_admin_token(&test_jwt(), sid_core::models::ProfileId::generate());
    let mut req = Request::new(msg);
    req.metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    common::name_new_command(req.metadata_mut());
    req
}

/// The realm service over `storage`, whose operation period the commands
/// are named under.
async fn realm(storage: Arc<dyn StorageBackend>) -> RealmServiceImpl {
    common::adopt_operation_period(storage.as_ref()).await;
    RealmServiceImpl::new(
        storage.clone(),
        test_jwt().shared_verifier(),
        test_revocation(),
        common::test_mail_settings(storage.clone()),
        common::test_federation_site(storage.clone()),
        common::test_web_settings(storage),
    )
}

/// What the administrator's page sends after reading the settings: the
/// login is never returned, so it comes back empty.
fn as_read_back(read: &EmailSettings, display_name: &str) -> EmailSettings {
    EmailSettings {
        from_display_name: display_name.into(),
        ..read.clone()
    }
}

/// Regression: saving the settings as read (the login is never returned, so
/// it comes back empty) wrote the empty login over the stored one, losing
/// the PLAIN user and the XOAUTH2 mailbox. Under the same mode (and the same
/// XOAUTH2 provider) an empty login keeps the stored one; it is still never
/// returned.
#[tokio::test]
async fn an_ordinary_save_keeps_the_stored_login() {
    sid_storage::testing::in_isolated_postgres(|backend| async move {
        let storage: Arc<dyn StorageBackend> = Arc::new(backend);
        storage
            .ensure_system_project(AuditEntry::system("test", "system").into())
            .await
            .unwrap();
        let svc = realm(storage.clone()).await;

        // PLAIN.
        let saved = svc
            .update_email_settings(admin(EmailSettings {
                provider: EmailProvider::Custom as i32,
                smtp_host: "smtp.sid.example.com".into(),
                smtp_port: 587,
                from_address: "noreply@sid.example.com".into(),
                encryption: SmtpEncryptionType::Starttls as i32,
                auth_type: SmtpAuthType::UsernamePassword as i32,
                username: "mailer".into(),
                password: "correct horse battery".into(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(saved.username.is_empty(), "the login was returned");
        svc.update_email_settings(admin(as_read_back(&saved, "Renamed")))
            .await
            .unwrap();
        let stored = storage.get_email_provider_config().await.unwrap().unwrap();
        assert_eq!(stored.from_display_name, "Renamed");
        assert_eq!(stored.username, "mailer", "the PLAIN login was lost");
        let read = svc
            .get_email_settings(admin(()))
            .await
            .unwrap()
            .into_inner();
        assert!(read.username.is_empty() && read.password.is_empty());

        // XOAUTH2, the mailbox kept the same way.
        let saved = svc
            .update_email_settings(admin(EmailSettings {
                provider: EmailProvider::Custom as i32,
                smtp_host: "smtp.office365.com".into(),
                smtp_port: 587,
                from_address: "noreply@sid.example.com".into(),
                encryption: SmtpEncryptionType::Starttls as i32,
                auth_type: SmtpAuthType::Xoauth2 as i32,
                username: "smtp@sid.example.com".into(),
                xoauth2_provider: XoAuth2ProviderType::Xoauth2ProviderTypeM365 as i32,
                xoauth2_tenant_id: "tenant".into(),
                xoauth2_client_id: "client".into(),
                xoauth2_client_secret: "xoauth-secret-value".into(),
                xoauth2_token_endpoint: "https://login.sid.example.com/token".into(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        // The PLAIN password belongs to the PLAIN account: it is not carried
        // into the XOAUTH2 settings.
        let stored = storage.get_email_provider_config().await.unwrap().unwrap();
        assert!(
            stored.password.expose_secret().is_empty(),
            "the PLAIN password was carried into XOAUTH2"
        );
        svc.update_email_settings(admin(as_read_back(&saved, "Renamed again")))
            .await
            .unwrap();
        let stored = storage.get_email_provider_config().await.unwrap().unwrap();
        let x = stored.xoauth2.expect("xoauth2 stored");
        assert_eq!(x.user_email, "smtp@sid.example.com", "the mailbox was lost");
        assert_eq!(stored.username, "smtp@sid.example.com");
        assert!(
            !x.client_secret.expose_secret().is_empty(),
            "the secret was lost"
        );
        assert_eq!(
            x.token_endpoint.as_deref(),
            Some("https://login.sid.example.com/token")
        );

        // Another provider is another account, switched to while the former
        // one's endpoint override is still stored. Its secret is not carried;
        // the values given are taken as given, the same endpoint as the
        // stored one included; a secret this provider does not use (an M365
        // client secret for Google) and a PLAIN password are not stored. Its
        // own login and key must be given: without them it is refused.
        let google = EmailSettings {
            xoauth2_provider: XoAuth2ProviderType::Xoauth2ProviderTypeGoogle as i32,
            ..as_read_back(&saved, "Google")
        };
        let refused = svc
            .update_email_settings(admin(google))
            .await
            .expect_err("the former account's login was carried");
        assert_eq!(refused.code(), tonic::Code::InvalidArgument);
        svc.update_email_settings(admin(EmailSettings {
            xoauth2_provider: XoAuth2ProviderType::Xoauth2ProviderTypeGoogle as i32,
            xoauth2_tenant_id: String::new(),
            xoauth2_client_id: "mailer@sid-project.iam.example.com".into(),
            xoauth2_client_secret: "stale-m365-secret".into(),
            xoauth2_service_account_key: "{}".into(),
            username: "google@sid.example.com".into(),
            xoauth2_token_endpoint: "https://login.sid.example.com/token".into(),
            password: "stale-plain-password".into(),
            ..as_read_back(&saved, "Google")
        }))
        .await
        .unwrap();
        let stored = storage.get_email_provider_config().await.unwrap().unwrap();
        assert_eq!(stored.username, "google@sid.example.com");
        assert!(
            stored.password.expose_secret().is_empty(),
            "a PLAIN password was stored for XOAUTH2"
        );
        let x = stored.xoauth2.expect("xoauth2 stored");
        assert!(
            x.client_secret.expose_secret().is_empty(),
            "an M365 client secret was stored for Google"
        );
        assert_eq!(
            x.token_endpoint.as_deref(),
            Some("https://login.sid.example.com/token"),
            "a given endpoint was dropped"
        );
        assert_eq!(x.tenant_id, None);
        assert_eq!(x.client_id, "mailer@sid-project.iam.example.com");

        // The endpoint is read back, so an empty one clears the override:
        // the provider's standard endpoint is used again.
        svc.update_email_settings(admin(EmailSettings {
            xoauth2_provider: XoAuth2ProviderType::Xoauth2ProviderTypeGoogle as i32,
            xoauth2_tenant_id: String::new(),
            xoauth2_client_id: "mailer@sid-project.iam.example.com".into(),
            xoauth2_token_endpoint: String::new(),
            ..as_read_back(&saved, "Standard endpoint")
        }))
        .await
        .unwrap();
        let stored = storage.get_email_provider_config().await.unwrap().unwrap();
        assert_eq!(
            stored.xoauth2.unwrap().token_endpoint,
            None,
            "a cleared override was kept"
        );
    })
    .await;
}

/// Values the contract does not take (a port outside 1..65535, an unknown
/// encryption, authentication or XOAUTH2 provider) are refused before
/// anything is written, and the stored settings stay. An unset mode or port
/// is the contract's default, not a refusal.
#[tokio::test]
async fn values_outside_the_contract_are_refused_and_change_nothing() {
    sid_storage::testing::in_isolated_postgres(|backend| async move {
        let storage: Arc<dyn StorageBackend> = Arc::new(backend);
        storage
            .ensure_system_project(AuditEntry::system("test", "system").into())
            .await
            .unwrap();
        let svc = realm(storage.clone()).await;
        let valid = EmailSettings {
            provider: EmailProvider::Custom as i32,
            smtp_host: "smtp.sid.example.com".into(),
            smtp_port: 465,
            from_address: "noreply@sid.example.com".into(),
            encryption: SmtpEncryptionType::SslTls as i32,
            auth_type: SmtpAuthType::UsernamePassword as i32,
            username: "mailer".into(),
            password: "correct horse battery".into(),
            ..Default::default()
        };
        svc.update_email_settings(admin(valid.clone()))
            .await
            .unwrap();

        for invalid in [
            EmailSettings {
                smtp_port: 70000,
                ..valid.clone()
            },
            EmailSettings {
                encryption: 9,
                ..valid.clone()
            },
            EmailSettings {
                auth_type: 9,
                ..valid.clone()
            },
            EmailSettings {
                auth_type: SmtpAuthType::Xoauth2 as i32,
                xoauth2_provider: 9,
                ..valid.clone()
            },
        ] {
            let refused = svc
                .update_email_settings(admin(invalid.clone()))
                .await
                .expect_err("an invalid value was taken");
            assert_eq!(refused.code(), tonic::Code::InvalidArgument, "{invalid:?}");
            let stored = storage.get_email_provider_config().await.unwrap().unwrap();
            assert_eq!(stored.server.port(), 465);
            assert_eq!(stored.server.encryption(), SmtpEncryption::SslTls);
            assert_eq!(stored.auth_type, SmtpAuthMethod::UsernamePassword);
            assert_eq!(stored.username, "mailer");
        }

        // Unset encryption, authentication and port: the contract's
        // defaults (STARTTLS on 587, no authentication).
        svc.update_email_settings(admin(EmailSettings {
            provider: EmailProvider::Custom as i32,
            smtp_host: "smtp.sid.example.com".into(),
            from_address: "noreply@sid.example.com".into(),
            ..Default::default()
        }))
        .await
        .unwrap();
        let stored = storage.get_email_provider_config().await.unwrap().unwrap();
        assert_eq!(stored.server.encryption(), SmtpEncryption::Starttls);
        assert_eq!(stored.auth_type, SmtpAuthMethod::None);
        assert_eq!(stored.server.port(), 587);

        // An explicit NONE is no unset value: no TLS, and port 25 by default.
        svc.update_email_settings(admin(EmailSettings {
            provider: EmailProvider::Custom as i32,
            smtp_host: "relay.sid.example.com".into(),
            from_address: "noreply@sid.example.com".into(),
            encryption: SmtpEncryptionType::None as i32,
            auth_type: SmtpAuthType::None as i32,
            ..Default::default()
        }))
        .await
        .unwrap();
        let stored = storage.get_email_provider_config().await.unwrap().unwrap();
        assert_eq!(stored.server.encryption(), SmtpEncryption::None);
        assert_eq!(stored.server.port(), 25);
    })
    .await;
}
