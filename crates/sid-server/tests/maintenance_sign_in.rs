// SPDX-License-Identifier: AGPL-3.0-only
//! Signing in during a backup, through the served sign-in and registration
//! calls on PostgreSQL (port 54399) and SQLite: the writes a password
//! sign-in needs commit under BACKUP, while a registration, a change, meets
//! the store's commit barrier however it reached the store.

use crate::common;

use std::sync::Arc;

use common::zkpp_client as client;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use sid_core::models::{AuditEntry, MaintenanceLevel, MaintenanceTransition, Profile};
use sid_opaque_ke::{ClientLogin, ClientLoginFinishParameters, CredentialResponse};
use sid_pake_core::pallas_opaque::PallasCipherSuite;
use sid_plugin::StorageBackend;
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_proto::sid::v1::*;
use sid_server::grpc::auth_service::AuthServiceImpl;
use tonic::Request;
use tonic_types::StatusExt;

const PASSWORD: &[u8] = b"backup battery staple horse";

struct Harness {
    storage: Arc<dyn StorageBackend>,
    auth: Arc<AuthServiceImpl>,
}

async fn harness(storage: Arc<dyn StorageBackend>) -> Harness {
    common::adopt_operation_period(storage.as_ref()).await;
    storage
        .ensure_system_project(AuditEntry::system("project.ensure_system", "system").into())
        .await
        .unwrap();
    // A claimed installation: self-registration follows its policy.
    let administrator = Profile::new(Some(format!("admin-{}", uuid::Uuid::now_v7().simple())));
    storage
        .create_profile(&administrator, AuditEntry::system("test", "profile").into())
        .await
        .unwrap();
    common::assign_administrator(storage.as_ref(), administrator.id).await;
    let cache: Arc<dyn sid_plugin::cache::CacheBackend> =
        Arc::new(sid_plugin::cache::InMemoryCacheBackend::new());
    let auth = common::auth_service_over(storage.clone(), cache, None);
    Harness { storage, auth }
}

/// Start a registration of `principal` and, when it starts, finish it.
async fn register(h: &Harness, principal: &str) -> Result<(), tonic::Status> {
    let started = client::start(PASSWORD);
    let start = h
        .auth
        .opaque_zkpp_registration_start(Request::new(OpaqueZkppRegistrationStartRequest {
            principal: principal.to_string(),
            registration_request: started.request.clone(),
            claim_token: None,
            invite_code: None,
            mailbox_proof: None,
        }))
        .await?
        .into_inner();
    let context = start.history.expect("the registration's history context");
    h.auth
        .opaque_zkpp_registration_finish(Request::new(OpaqueZkppRegistrationFinishRequest {
            operation_id: context.operation_id,
            registration_record: client::finish(started, PASSWORD, &start.registration_response),
            proof: None,
        }))
        .await?;
    Ok(())
}

/// Sign `principal` in with the password; the finish's answer.
async fn sign_in(h: &Harness, principal: &str) -> Result<OpaqueLoginFinishResponse, tonic::Status> {
    let login = ClientLogin::<PallasCipherSuite>::start(&mut UnwrapErr(SysRng), PASSWORD).unwrap();
    let started = h
        .auth
        .opaque_login_start(Request::new(OpaqueLoginStartRequest {
            principal: principal.to_string(),
            credential_request: login.message.serialize().to_vec(),
        }))
        .await?
        .into_inner();
    let finished = login
        .state
        .finish(
            &mut UnwrapErr(SysRng),
            PASSWORD,
            CredentialResponse::deserialize(&started.credential_response).unwrap(),
            ClientLoginFinishParameters::default(),
        )
        .expect("the client recovers its envelope");
    Ok(h.auth
        .opaque_login_finish(Request::new(OpaqueLoginFinishRequest {
            principal: principal.to_string(),
            credential_finalization: finished.message.serialize().to_vec(),
            login_id: started.login_id,
        }))
        .await?
        .into_inner())
}

/// A registered account signs in during BACKUP and gets its session, the
/// session stored; a new registration commits nothing and is refused as
/// maintenance. Bug prevented: a backup that locks every user out of
/// signing in, or one that lets an account be created while the snapshot
/// is taken.
async fn signing_in_goes_on_during_a_backup(h: Harness) {
    let member = format!("member-{}@sid.example.com", uuid::Uuid::now_v7().simple());
    register(&h, &member)
        .await
        .expect("registered before the backup");

    let raised = h
        .storage
        .set_maintenance_state(
            MaintenanceLevel::Backup,
            0,
            None,
            AuditEntry::system("backup", "raise").into(),
        )
        .await
        .unwrap();
    assert!(matches!(raised, MaintenanceTransition::Set(_)));

    let signed_in = sign_in(&h, &member)
        .await
        .expect("a password sign-in commits its session under BACKUP");
    let session = sid_core::models::SessionId::from_uuid(
        sid_ids_proto::required(signed_in.session_id.as_ref())
            .expect("the answer names its session")
            .into_uuid(),
    )
    .expect("a session id");
    assert!(
        h.storage.get_session(session).await.unwrap().is_some(),
        "the session the sign-in reported is stored"
    );

    let newcomer = format!("new-{}@sid.example.com", uuid::Uuid::now_v7().simple());
    let refused = register(&h, &newcomer)
        .await
        .expect_err("a registration is a change");
    assert_eq!(refused.code(), tonic::Code::Unavailable, "{refused:?}");
    assert_eq!(
        refused
            .get_error_details()
            .error_info()
            .map(|info| info.reason.as_str()),
        Some("SERVICE_MAINTENANCE"),
        "{refused:?}"
    );
}

#[tokio::test]
async fn signing_in_goes_on_during_a_backup_on_postgres() {
    let installation = sid_storage::testing::IsolatedPostgres::new().await;
    signing_in_goes_on_during_a_backup(harness(Arc::new(installation.backend().clone())).await)
        .await;
}

#[tokio::test]
async fn signing_in_goes_on_during_a_backup_on_sqlite() {
    signing_in_goes_on_during_a_backup(
        harness(Arc::new(
            sid_storage::sqlite::SqliteBackend::new_in_memory()
                .await
                .expect("in-memory SQLite"),
        ))
        .await,
    )
    .await;
}
