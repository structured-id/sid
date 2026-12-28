// SPDX-License-Identifier: AGPL-3.0-only
//! A password reset against a sign-in in flight, through the served sign-in
//! and reset calls on PostgreSQL (port 54399) and SQLite. The sign-in is held
//! after its last credential check, before its session commit; a reset
//! committed by other calls in that window is what the credential fence at
//! the commit closes (session-management.md, credential reset and in-flight
//! sign-in).

use crate::common;

use std::sync::Arc;

use common::zkpp_client as client;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use sha2::{Digest, Sha256};
use sid_core::models::{AuditEntry, PasswordResetSession, Profile};
use sid_opaque_ke::{ClientLogin, ClientLoginFinishParameters, CredentialResponse};
use sid_pake_core::pallas_opaque::PallasCipherSuite;
use sid_plugin::StorageBackend;
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_proto::sid::v1::*;
use sid_server::grpc::auth_service::AuthServiceImpl;
use tonic::Request;

const OLD_PASSWORD: &[u8] = b"old battery staple horse";
const NEW_PASSWORD: &[u8] = b"new battery staple horse";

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

async fn postgres() -> Harness {
    harness(Arc::new(sid_storage::testing::prepared_postgres().await)).await
}

async fn sqlite() -> Harness {
    harness(Arc::new(
        sid_storage::sqlite::SqliteBackend::new_in_memory()
            .await
            .expect("in-memory SQLite"),
    ))
    .await
}

/// Register `principal` with `password`; its Profile.
async fn register(h: &Harness, principal: &str, password: &[u8]) -> Profile {
    let started = client::start(password);
    let start = h
        .auth
        .opaque_zkpp_registration_start(Request::new(OpaqueZkppRegistrationStartRequest {
            principal: principal.to_string(),
            registration_request: started.request.clone(),
            claim_token: None,
            invite_code: None,
        }))
        .await
        .expect("registration start")
        .into_inner();
    let context = start.history.expect("the registration's history context");
    let done = h
        .auth
        .opaque_zkpp_registration_finish(Request::new(OpaqueZkppRegistrationFinishRequest {
            operation_id: context.operation_id,
            registration_record: client::finish(started, password, &start.registration_response),
            proof: None,
        }))
        .await
        .expect("registration finish")
        .into_inner();
    let credential = h
        .storage
        .get_credential(common::credential_of(&done.credential_id))
        .await
        .unwrap()
        .expect("the registered credential");
    h.storage
        .get_profile(credential.profile_id)
        .await
        .unwrap()
        .expect("the registered profile")
}

/// A sign-in of `principal` with `password` up to its finish: the server
/// read and answered with the credential, and the client derived its
/// finalization. Calling the finish commits, or refuses, the session.
async fn sign_in_started(
    h: &Harness,
    principal: &str,
    password: &[u8],
) -> OpaqueLoginFinishRequest {
    let login = ClientLogin::<PallasCipherSuite>::start(&mut UnwrapErr(SysRng), password).unwrap();
    let started = h
        .auth
        .opaque_login_start(Request::new(OpaqueLoginStartRequest {
            principal: principal.to_string(),
            credential_request: login.message.serialize().to_vec(),
        }))
        .await
        .expect("login start")
        .into_inner();
    let finished = login
        .state
        .finish(
            &mut UnwrapErr(SysRng),
            password,
            CredentialResponse::deserialize(&started.credential_response).unwrap(),
            ClientLoginFinishParameters::default(),
        )
        .expect("the client recovers its envelope");
    OpaqueLoginFinishRequest {
        principal: principal.to_string(),
        credential_finalization: finished.message.serialize().to_vec(),
        login_id: started.login_id,
    }
}

/// Reset `profile`'s password to `NEW_PASSWORD` through the mailbox link's
/// verification, the replacement's OPAQUE and the completion.
async fn reset(h: &Harness, profile: &Profile) {
    let token = format!("reset-{}", uuid::Uuid::now_v7().simple());
    let token_hash: String = Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let session = PasswordResetSession::new(
        profile.id,
        "race@sid.example.com".into(),
        "race@sid.example.com".into(),
        token_hash,
    );
    h.storage
        .create_reset_session(&session, AuditEntry::system("test", "reset").into())
        .await
        .unwrap();
    let context = h
        .auth
        .verify_password_reset(Request::new(VerifyPasswordResetRequest {
            reset_session_id: common::reset_wire(session.id),
            token,
        }))
        .await
        .expect("the mailbox token verifies")
        .into_inner()
        .history
        .expect("the reset's history context");
    let started = client::start(NEW_PASSWORD);
    let executed = h
        .auth
        .execute_password_reset(Request::new(ExecutePasswordResetRequest {
            operation_id: context.operation_id.clone(),
            registration_request: started.request.clone(),
        }))
        .await
        .expect("the OPAQUE start of the replacement password")
        .into_inner();
    h.auth
        .complete_password_reset(Request::new(CompletePasswordResetRequest {
            operation_id: context.operation_id,
            registration_record: client::finish(
                started,
                NEW_PASSWORD,
                &executed.registration_response,
            ),
            proof: None,
        }))
        .await
        .expect("the reset completes");
}

/// A sign-in that proved the old password before a reset committed and
/// reaches its session commit after it gets no session and no token: the
/// finish is refused and stores nothing. Signing in afterwards, the new
/// password succeeds and the old one fails. The installation sets no
/// session limit.
/// Bug prevented: a session, with its access and refresh tokens, created
/// for the replaced password because the sign-in's credential check
/// happened before the reset.
async fn a_sign_in_proved_before_a_reset_gets_no_session(h: Harness) {
    let principal = format!("race-{}@sid.example.com", uuid::Uuid::now_v7().simple());
    let profile = register(&h, &principal, OLD_PASSWORD).await;

    // The sign-in passes every credential check and is held before its
    // session commit; the reset commits meanwhile through its own calls.
    let in_flight = sign_in_started(&h, &principal, OLD_PASSWORD).await;
    let paused = sid::session_commit_barrier::pause_next().await;
    let auth = h.auth.clone();
    let finish =
        tokio::spawn(async move { auth.opaque_login_finish(Request::new(in_flight)).await });
    paused
        .reached
        .await
        .expect("the sign-in reaches its session commit");
    reset(&h, &profile).await;
    let after_reset: Vec<_> = h
        .storage
        .list_sessions(&profile.id)
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.id)
        .collect();
    paused.resume.send(()).expect("the sign-in waits");

    let refused = finish
        .await
        .unwrap()
        .expect_err("the stale sign-in is refused");
    assert_ne!(refused.code(), tonic::Code::Ok);
    let now: Vec<_> = h
        .storage
        .list_sessions(&profile.id)
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.id)
        .collect();
    assert_eq!(now, after_reset, "the refused sign-in stored a session");

    let current = sign_in_started(&h, &principal, NEW_PASSWORD).await;
    let signed_in = h
        .auth
        .opaque_login_finish(Request::new(current))
        .await
        .expect("the new password signs in")
        .into_inner();
    assert!(signed_in.session_id.is_some(), "the new password's session");

    // The old password no longer opens the credential's envelope.
    let login =
        ClientLogin::<PallasCipherSuite>::start(&mut UnwrapErr(SysRng), OLD_PASSWORD).unwrap();
    let started = h
        .auth
        .opaque_login_start(Request::new(OpaqueLoginStartRequest {
            principal: principal.clone(),
            credential_request: login.message.serialize().to_vec(),
        }))
        .await
        .expect("login start")
        .into_inner();
    assert!(
        login
            .state
            .finish(
                &mut UnwrapErr(SysRng),
                OLD_PASSWORD,
                CredentialResponse::deserialize(&started.credential_response).unwrap(),
                ClientLoginFinishParameters::default(),
            )
            .is_err(),
        "the old password still opens the credential"
    );
}

#[tokio::test]
async fn a_sign_in_proved_before_a_reset_gets_no_session_on_postgres() {
    a_sign_in_proved_before_a_reset_gets_no_session(postgres().await).await;
}

#[tokio::test]
async fn a_sign_in_proved_before_a_reset_gets_no_session_on_sqlite() {
    a_sign_in_proved_before_a_reset_gets_no_session(sqlite().await).await;
}
