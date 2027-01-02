// SPDX-License-Identifier: AGPL-3.0-only
//! Installation and project configuration: flow configurations put whole
//! per project and flow type, and the email provider stored as one
//! configuration or refused with nothing stored.

use std::collections::HashMap;

use sid_core::models::{FlowConfig, FlowType, Project};
use sid_plugin::storage::StorageBackend;
use uuid::Uuid;

use super::test_audit;

fn flow(project: sid_core::models::ProjectId, flow_type: FlowType, timeout: u32) -> FlowConfig {
    FlowConfig {
        project_id: project,
        flow_type,
        steps: HashMap::new(),
        timeout_seconds: timeout,
        updated_at: jiff::Timestamp::now(),
    }
}

/// A flow configuration is one per project and flow type: a second save
/// replaces it (also two at once leave one), configurations list per project
/// and another project's are never returned.
pub async fn test_flow_configs(backend: &dyn StorageBackend) {
    let project = Project::new(format!("flows-{}", Uuid::now_v7().simple()), None);
    let other = Project::new(format!("flows-{}", Uuid::now_v7().simple()), None);
    for p in [&project, &other] {
        backend.create_project(p, test_audit()).await.unwrap();
    }
    assert!(
        backend
            .get_flow_config(project.id, FlowType::Authentication)
            .await
            .unwrap()
            .is_none()
    );

    for config in [
        flow(project.id, FlowType::Authentication, 300),
        flow(project.id, FlowType::Registration, 600),
        flow(other.id, FlowType::Authentication, 900),
    ] {
        backend
            .save_flow_config(&config, test_audit())
            .await
            .unwrap();
    }
    let (a, b) = (
        flow(project.id, FlowType::Authentication, 120),
        flow(project.id, FlowType::Authentication, 180),
    );
    let (ra, rb) = tokio::join!(
        backend.save_flow_config(&a, test_audit()),
        backend.save_flow_config(&b, test_audit()),
    );
    ra.unwrap();
    rb.unwrap();

    let stored = backend
        .get_flow_config(project.id, FlowType::Authentication)
        .await
        .unwrap()
        .unwrap();
    assert!(
        [120, 180].contains(&stored.timeout_seconds),
        "the configuration holds neither save: {}",
        stored.timeout_seconds
    );
    let mut types: Vec<_> = backend
        .list_flow_configs(project.id)
        .await
        .unwrap()
        .into_iter()
        .map(|c| (format!("{:?}", c.flow_type), c.project_id))
        .collect();
    types.sort_by(|x, y| x.0.cmp(&y.0));
    assert_eq!(
        types,
        vec![
            ("Authentication".to_string(), project.id),
            ("Registration".to_string(), project.id)
        ]
    );
    assert_eq!(
        backend
            .get_flow_config(other.id, FlowType::Authentication)
            .await
            .unwrap()
            .unwrap()
            .timeout_seconds,
        900,
        "another project's configuration changed"
    );
}

/// The email provider is one configuration of the installation: a second
/// write replaces the whole of it. Every provider and sign-in reads back as
/// written, its credentials as the caller sealed them.
pub async fn test_email_provider_config(backend: &dyn StorageBackend) {
    use sid_core::models::{
        MailServer, SealedEmailProvider, SealedXOAuth2, SmtpAuthMethod, SmtpEncryption,
        XOAuth2Provider,
    };

    let password = |server| SealedEmailProvider {
        server,
        from_address: String::new(),
        from_display_name: "SID".into(),
        reply_to: "help@sid.example.com".into(),
        auth_type: SmtpAuthMethod::UsernamePassword,
        username: "mail@sid.example.com".into(),
        sealed_password: "sealed-password".into(),
        xoauth2: None,
    };
    let tokens = |server, xoauth2| SealedEmailProvider {
        from_address: "noreply@sid.example.com".into(),
        reply_to: String::new(),
        auth_type: SmtpAuthMethod::XOAuth2,
        sealed_password: String::new(),
        xoauth2: Some(xoauth2),
        ..password(server)
    };
    let microsoft = || SealedXOAuth2 {
        provider: XOAuth2Provider::M365,
        tenant_id: Some("tenant".into()),
        client_id: "client".into(),
        sealed_client_secret: "sealed-secret".into(),
        sealed_service_account_key: None,
        token_endpoint: None,
    };
    for written in [
        password(MailServer::Google),
        tokens(
            MailServer::Google,
            SealedXOAuth2 {
                provider: XOAuth2Provider::Google,
                tenant_id: None,
                client_id: String::new(),
                sealed_client_secret: String::new(),
                sealed_service_account_key: Some("sealed-key".into()),
                token_endpoint: None,
            },
        ),
        password(MailServer::GoogleRelay),
        tokens(MailServer::Microsoft365, microsoft()),
        tokens(
            MailServer::Custom {
                host: "smtp1.sid.example.com".into(),
                port: 465,
                encryption: SmtpEncryption::SslTls,
            },
            SealedXOAuth2 {
                token_endpoint: Some("https://login.sid.example.com/token".into()),
                ..microsoft()
            },
        ),
        // Nothing of the former account is left behind.
        SealedEmailProvider {
            auth_type: SmtpAuthMethod::None,
            username: String::new(),
            sealed_password: String::new(),
            ..password(MailServer::Custom {
                host: "smtp2.sid.example.com".into(),
                port: 25,
                encryption: SmtpEncryption::None,
            })
        },
    ] {
        backend
            .upsert_email_provider_config(&written.clone().into_config(), test_audit())
            .await
            .unwrap();
        let stored = backend.get_email_provider_config().await.unwrap().unwrap();
        assert_eq!(SealedEmailProvider::of(&stored), written);
    }
}
