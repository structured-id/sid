// SPDX-License-Identifier: AGPL-3.0-only
//! An administrator's test message: it goes to their own address with the
//! settings in force, once per command, and a canonical refusal says why it
//! did not go out. The settings in force are the stored ones, otherwise the
//! environment's.

use crate::common;

use common::mock_storage::MockStorage;
use common::smtp_relay::SmtpRelay;
use common::{error_reason, issue_admin_token, test_jwt, test_key_manager, test_revocation};
use secrecy::SecretBox;
use sid::email_provider::MailSettings;
use sid_core::models::{
    AuditEntry, EmailProviderConfig, MailServer, ProfileId, SmtpAuthMethod, SmtpEncryption,
};
use sid_plugin::StorageBackend;
use sid_proto::sid::v1::admin::realm_service_server::RealmService;
use sid_proto::sid::v1::admin::{EmailProvider, EmailSettingsSource, SmtpAuthType};
use sid_server::grpc::realm_service::RealmServiceImpl;
use std::sync::Arc;
use tonic::{Code, Request};

/// A new command of the administrator `caller`.
fn command(caller: ProfileId) -> Request<()> {
    let token = issue_admin_token(&test_jwt(), caller);
    let mut req = Request::new(());
    req.metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    common::name_new_command(req.metadata_mut());
    req
}

/// The same command sent again.
fn again(command: &Request<()>) -> Request<()> {
    let mut req = Request::new(());
    *req.metadata_mut() = command.metadata().clone();
    req
}

/// One replica over `storage`, its environment configuring `environment`.
fn replica(
    storage: &Arc<MockStorage>,
    environment: Option<EmailProviderConfig>,
) -> RealmServiceImpl {
    RealmServiceImpl::new(
        storage.clone(),
        test_jwt().shared_verifier(),
        test_revocation(),
        MailSettings::new(storage.clone(), test_key_manager(), environment),
        common::test_federation_site(storage.clone()),
        common::test_web_settings(storage.clone()),
    )
}

/// An administrator with an address of their own.
async fn administrator(storage: &MockStorage) -> ProfileId {
    let id = ProfileId::generate();
    common::bind_mailbox(
        storage,
        id,
        "admin@sid.example.com",
        "admin@sid.example.com",
    )
    .await;
    id
}

/// A provider without credentials, so nothing needs sealing.
fn provider(port: u16, auth_type: SmtpAuthMethod) -> EmailProviderConfig {
    EmailProviderConfig {
        server: MailServer::Custom {
            host: "127.0.0.1".into(),
            port,
            encryption: SmtpEncryption::None,
        },
        from_address: "noreply@sid.example.com".into(),
        from_display_name: String::new(),
        reply_to: String::new(),
        auth_type,
        username: String::new(),
        password: SecretBox::new(Box::new(String::new())),
        xoauth2: None,
    }
}

async fn store(storage: &MockStorage, cfg: &EmailProviderConfig) {
    storage
        .upsert_email_provider_config(cfg, AuditEntry::system("test", "email").into())
        .await
        .unwrap();
}

/// The test message reaches the administrator with the configured sender and
/// reply address; its retry, at another replica too, sends nothing more, and
/// a new command sends again.
#[tokio::test]
async fn a_test_message_goes_to_the_administrator_once() {
    let relay = SmtpRelay::start().await;
    let storage = Arc::new(MockStorage::new());
    store(&storage, &relay.settings("noreply@sid.example.com")).await;
    let caller = administrator(&storage).await;
    let (one, other) = (replica(&storage, None), replica(&storage, None));

    let test = command(caller);
    one.send_test_email(again(&test)).await.unwrap();
    let received = relay.received();
    assert_eq!(received.len(), 1);
    for header in [
        "From: SID <noreply@sid.example.com>",
        "Reply-To: help@sid.example.com",
        "To: admin@sid.example.com",
    ] {
        assert!(
            received[0].contains(header),
            "no {header:?} in {received:?}"
        );
    }

    other.send_test_email(again(&test)).await.unwrap();
    one.send_test_email(again(&test)).await.unwrap();
    assert_eq!(relay.received().len(), 1, "a retry sent the message again");

    one.send_test_email(command(caller)).await.unwrap();
    assert_eq!(relay.received().len(), 2);
}

/// A provider that answers nothing may still have taken the message: after
/// ten seconds the outcome is unknown, and the same command sent again says
/// so without sending another one.
#[tokio::test]
async fn a_silent_provider_leaves_the_outcome_unknown() {
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let storage = Arc::new(MockStorage::new());
    store(
        &storage,
        &provider(silent.local_addr().unwrap().port(), SmtpAuthMethod::None),
    )
    .await;
    let caller = administrator(&storage).await;
    let svc = replica(&storage, None);
    let test = command(caller);

    let started = std::time::Instant::now();
    let err = svc.send_test_email(again(&test)).await.unwrap_err();
    assert!(started.elapsed() < std::time::Duration::from_secs(15));
    assert_eq!(
        error_reason(&err).as_deref(),
        Some("OPERATION_OUTCOME_UNKNOWN")
    );

    let relay = SmtpRelay::start().await;
    store(&storage, &relay.settings("noreply@sid.example.com")).await;
    let err = svc.send_test_email(again(&test)).await.unwrap_err();
    assert_eq!(
        error_reason(&err).as_deref(),
        Some("OPERATION_OUTCOME_UNKNOWN")
    );
    assert!(relay.received().is_empty(), "the command sent again");
}

/// Without stored settings the environment's are in force and say so; stored
/// ones replace them and the environment is not written to the store.
#[tokio::test]
async fn the_environment_applies_until_settings_are_stored() {
    let (environment, stored) = (SmtpRelay::start().await, SmtpRelay::start().await);
    let storage = Arc::new(MockStorage::new());
    let caller = administrator(&storage).await;
    let svc = replica(
        &storage,
        Some(environment.settings("environment@sid.example.com")),
    );

    let read = svc
        .get_email_settings(command(caller))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(read.source, EmailSettingsSource::Environment as i32);
    assert_eq!(read.provider, EmailProvider::Custom as i32);
    assert_eq!(read.auth_type, SmtpAuthType::None as i32);
    assert_eq!(read.from_address, "environment@sid.example.com");
    svc.send_test_email(command(caller)).await.unwrap();
    assert_eq!(environment.received().len(), 1);
    assert!(
        storage.get_email_provider_config().await.unwrap().is_none(),
        "the environment was copied into the store"
    );

    store(&storage, &stored.settings("stored@sid.example.com")).await;
    let read = svc
        .get_email_settings(command(caller))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(read.source, EmailSettingsSource::Stored as i32);
    svc.send_test_email(command(caller)).await.unwrap();
    assert_eq!(stored.received().len(), 1);
    assert_eq!(environment.received().len(), 1);
}

/// Stored settings that cannot be opened are an error: mail never goes out
/// through the environment's provider instead.
#[tokio::test]
async fn unreadable_stored_settings_do_not_select_the_environment() {
    let environment = SmtpRelay::start().await;
    let storage = Arc::new(MockStorage::new());
    let caller = administrator(&storage).await;
    store(
        &storage,
        &EmailProviderConfig {
            username: "mailer".into(),
            password: SecretBox::new(Box::new("not sealed".into())),
            ..provider(25, SmtpAuthMethod::UsernamePassword)
        },
    )
    .await;
    let svc = replica(
        &storage,
        Some(environment.settings("environment@sid.example.com")),
    );

    let err = svc.send_test_email(command(caller)).await.unwrap_err();
    assert_eq!(err.code(), Code::Internal);
    assert!(svc.get_email_settings(command(caller)).await.is_err());
    assert!(environment.received().is_empty());
}

/// Regression: without a provider the test was a bare FAILED_PRECONDITION
/// without a reason. It is FEATURE_NOT_CONFIGURED naming email, and the
/// settings say that there are none.
#[tokio::test]
async fn no_provider_is_feature_not_configured() {
    let storage = Arc::new(MockStorage::new());
    let caller = administrator(&storage).await;
    let svc = replica(&storage, None);
    let err = svc
        .send_test_email(command(caller))
        .await
        .expect_err("no provider");
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert_eq!(
        error_reason(&err).as_deref(),
        Some("FEATURE_NOT_CONFIGURED")
    );
    let read = svc.get_email_settings(command(caller)).await.unwrap();
    assert_eq!(read.into_inner().source, EmailSettingsSource::None as i32);
}

/// Regression: a provider that does not answer was OK with `success: false`
/// and its error text. It is DEPENDENCY_UNAVAILABLE with a retry delay.
#[tokio::test]
async fn unreachable_provider_is_unavailable() {
    let storage = Arc::new(MockStorage::new());
    store(&storage, &provider(1, SmtpAuthMethod::None)).await;
    let caller = administrator(&storage).await;
    let err = replica(&storage, None)
        .send_test_email(command(caller))
        .await
        .expect_err("nothing listens on port 1");
    assert_eq!(err.code(), Code::Unavailable);
    assert_eq!(
        error_reason(&err).as_deref(),
        Some("DEPENDENCY_UNAVAILABLE")
    );
    assert!(sid_infra::grpc_error::extract_retry_delay(&err).is_some());
}

/// Regression: a stored XOAUTH2 configuration without its provider details
/// was OK with `success: false`. It is INVALID_STATE: the stored
/// configuration cannot be used until an administrator completes it. So is
/// a test by an administrator without an address to send it to.
#[tokio::test]
async fn what_an_administrator_must_correct_is_invalid_state() {
    let storage = Arc::new(MockStorage::new());
    let caller = administrator(&storage).await;
    store(&storage, &provider(587, SmtpAuthMethod::XOAuth2)).await;
    let svc = replica(&storage, None);
    let incomplete = svc
        .send_test_email(command(caller))
        .await
        .expect_err("xoauth2 without its provider");

    let relay = SmtpRelay::start().await;
    store(&storage, &relay.settings("noreply@sid.example.com")).await;
    let no_address = svc
        .send_test_email(command(ProfileId::generate()))
        .await
        .expect_err("an administrator without an address");

    for err in [incomplete, no_address] {
        assert_eq!(err.code(), Code::FailedPrecondition);
        assert_eq!(error_reason(&err).as_deref(), Some("INVALID_STATE"));
    }
    assert!(relay.received().is_empty());
}

/// Settings this build does not implement are FEATURE_NOT_AVAILABLE with a
/// reason, not a bare UNIMPLEMENTED.
#[tokio::test]
async fn unimplemented_settings_name_the_feature() {
    let storage = Arc::new(MockStorage::new());
    let err = replica(&storage, None)
        .get_session_config(command(ProfileId::generate()))
        .await
        .expect_err("not in this build");
    assert_eq!(err.code(), Code::Unimplemented);
    assert_eq!(error_reason(&err).as_deref(), Some("FEATURE_NOT_AVAILABLE"));
}
