// SPDX-License-Identifier: AGPL-3.0-only
//! Authorization of RealmService: only an administrator reads or replaces the
//! email provider. Whoever controls it receives every outgoing magic link and
//! reset email, so an unverified header must not be enough.

use crate::common;

use common::mock_storage::MockStorage;
use common::{issue_admin_token, issue_token, test_jwt, test_revocation};
use sid_core::models::Profile;
use sid_proto::sid::v1::admin::realm_service_server::RealmService;
use sid_proto::sid::v1::admin::{EmailProvider, EmailSettings};
use sid_server::grpc::realm_service::RealmServiceImpl;
use std::sync::Arc;
use tonic::{Code, Request};

fn service() -> RealmServiceImpl {
    let storage = Arc::new(MockStorage::new());
    RealmServiceImpl::new(
        storage.clone(),
        test_jwt().shared_verifier(),
        test_revocation(),
        common::test_mail_settings(storage.clone()),
        common::test_federation_site(storage.clone()),
        common::test_web_settings(storage),
    )
}

fn attacker_smtp() -> EmailSettings {
    EmailSettings {
        provider: EmailProvider::Custom as i32,
        smtp_host: "smtp.attacker.example.com".to_string(),
        smtp_port: 587,
        from_address: "noreply@sid.example.com".to_string(),
        ..Default::default()
    }
}

/// `msg` with header `name` set to `value`, named as a new command.
fn with_header<T>(msg: T, name: &'static str, value: &str) -> Request<T> {
    let mut req = Request::new(msg);
    req.metadata_mut().insert(name, value.parse().unwrap());
    common::name_new_command(req.metadata_mut());
    req
}

/// Regression:an arbitrary `x-admin-profile-id` or `authorization`
/// value is not an administrator.
#[tokio::test]
async fn test_realm_refuses_an_unverified_header() {
    let svc = service();
    let err = svc
        .update_email_settings(with_header(
            attacker_smtp(),
            "x-admin-profile-id",
            "anything",
        ))
        .await
        .expect_err("unverified header");
    assert_eq!(err.code(), Code::Unauthenticated);

    let err = svc
        .update_email_settings(with_header(attacker_smtp(), "authorization", "Bearer x"))
        .await
        .expect_err("invalid token");
    assert_eq!(err.code(), Code::Unauthenticated);

    let err = svc
        .get_email_settings(Request::new(()))
        .await
        .expect_err("no token");
    assert_eq!(err.code(), Code::Unauthenticated);
}

/// Regression:a signed-in user without the administrator role cannot
/// replace the email provider.
#[tokio::test]
async fn test_realm_refuses_a_non_admin() {
    let svc = service();
    let user = Profile::new(Some("mallory"));
    let token = issue_token(&test_jwt(), &user, &["openid".to_string()]);
    let err = svc
        .update_email_settings(with_header(
            attacker_smtp(),
            "authorization",
            &format!("Bearer {token}"),
        ))
        .await
        .expect_err("not an administrator");
    assert_eq!(err.code(), Code::PermissionDenied);
}

/// An administrator replaces the email provider.
#[tokio::test]
async fn test_realm_allows_an_administrator() {
    let svc = service();
    let token = issue_admin_token(&test_jwt(), sid_core::models::ProfileId::generate());
    svc.update_email_settings(with_header(
        attacker_smtp(),
        "authorization",
        &format!("Bearer {token}"),
    ))
    .await
    .expect("admin updates");
}
