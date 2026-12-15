// SPDX-License-Identifier: AGPL-3.0-only
//! Passkey ceremonies and records over a real shared store, on PostgreSQL
//! (replicas with pools of their own on one installation) and SQLite (the
//! same file opened again after a restart): a ceremony started on one
//! replica finishes on another after the first is gone, is consumed once,
//! and its repeat answers as its RPC promises; the stored record survives a
//! reopening, a revocation on one replica holds on another, and of two
//! assertions racing on one key only one is recorded.
//!
//! Requires sid-test-postgres on port 54399.

mod common;

use std::sync::Arc;

use sid_authn::webauthn::soft_authenticator::SoftAuthenticator;
use sid_core::models::{
    AuditEntry, AuthLevel, Credential, CredentialType, Principal, PrincipalType, Profile,
};
use sid_plugin::StorageBackend;
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_proto::sid::v1::*;
use sid_server::grpc::auth_service::AuthServiceImpl;
use tonic::Request;

const ORIGIN: &str = "https://sid.example.com";
const RP: &str = "sid.example.com";

/// Where the installation's database lives: each `open` is a new process's
/// connection to it.
enum Database {
    Postgres(String),
    Sqlite(String),
}

impl Database {
    async fn open(&self) -> Arc<dyn StorageBackend> {
        match self {
            Self::Postgres(url) => Arc::new(
                sid_storage::PostgresBackend::new(url, None)
                    .await
                    .expect("Failed to connect to PostgreSQL. Is sid-test-postgres running?"),
            ),
            Self::Sqlite(path) => Arc::new(
                sid_storage::sqlite::SqliteBackend::new(path)
                    .await
                    .expect("the SQLite file"),
            ),
        }
    }
}

/// One replica: its connection to the database and its AuthService.
struct Replica {
    storage: Arc<dyn StorageBackend>,
    auth: Arc<AuthServiceImpl>,
}

async fn replica(db: &Database) -> Replica {
    let storage = db.open().await;
    let auth = common::auth_service_over(
        storage.clone(),
        Arc::new(sid_plugin::cache::InMemoryCacheBackend::new()),
        None,
    );
    Replica { storage, auth }
}

/// `msg` as a new command of `bearer`'s.
fn authed<T>(msg: T, bearer: &str) -> Request<T> {
    let mut req = Request::new(msg);
    req.metadata_mut()
        .insert("authorization", format!("Bearer {bearer}").parse().unwrap());
    common::name_new_command(req.metadata_mut());
    req
}

/// A fresh session of `profile` stored through `r`, as its bearer token.
async fn bearer(r: &Replica, profile: &Profile) -> String {
    let session = common::authenticated_session(profile, AuthLevel::Standard, 0);
    r.storage
        .create_session(&session, AuditEntry::system("test", "session").into())
        .await
        .unwrap();
    common::issue_token_with_session(
        &common::test_jwt(),
        profile,
        &["openid".to_string()],
        session,
    )
    .0
}

/// An account signing in by `email`, created through `r`.
async fn account(r: &Replica, email: &str) -> Profile {
    let profile = Profile::new(Some(format!("u{}", uuid::Uuid::now_v7().simple())));
    r.storage
        .create_profile(&profile, AuditEntry::system("test", "profile").into())
        .await
        .unwrap();
    r.storage
        .save_principal(
            &Principal::new(profile.id, PrincipalType::Email, email),
            AuditEntry::system("test", "principal").into(),
        )
        .await
        .unwrap();
    profile
}

/// Register a passkey on `key` for `profile` entirely on `r`.
async fn register(r: &Replica, profile: &Profile, key: &mut SoftAuthenticator) {
    let token = bearer(r, profile).await;
    let start = r
        .auth
        .web_authn_registration_start(authed(Default::default(), &token))
        .await
        .unwrap()
        .into_inner();
    r.auth
        .web_authn_registration_finish(authed(
            WebAuthnRegistrationFinishRequest {
                credential: key.register(&start.options),
                ..Default::default()
            },
            &token,
        ))
        .await
        .expect("the passkey registers");
}

async fn passkeys(r: &Replica, profile: &Profile) -> Vec<Credential> {
    r.storage
        .get_credentials_by_profile(profile.id, Some(CredentialType::WebAuthn))
        .await
        .unwrap()
}

/// The started sign-in's options for `email`.
async fn sign_in_start(r: &Replica, email: &str) -> Vec<u8> {
    r.auth
        .web_authn_authentication_start(Request::new(WebAuthnAuthenticationStartRequest {
            principal: Some(email.into()),
        }))
        .await
        .expect("the sign-in starts")
        .into_inner()
        .options
}

async fn sign_in_finish(
    r: &Replica,
    email: &str,
    assertion: Vec<u8>,
) -> Result<WebAuthnAuthenticationFinishResponse, tonic::Status> {
    r.auth
        .web_authn_authentication_finish(Request::new(WebAuthnAuthenticationFinishRequest {
            credential: assertion,
            principal: Some(email.into()),
        }))
        .await
        .map(|r| r.into_inner())
}

/// The ErrorInfo reason of a refusal; an answer that is not a refusal fails.
fn refused<T: std::fmt::Debug>(answer: Result<T, tonic::Status>, what: &str) -> String {
    let status = answer.expect_err(what);
    common::error_reason(&status).unwrap_or_else(|| panic!("{what}: no reason in {status:?}"))
}

/// The answer to a repeat of a spent ceremony: the client starts again.
const CEREMONY_SPENT: &str = "INVALID_STATE";
/// The answer to an assertion that does not verify against the current
/// record: a revoked key, a counter not above the recorded one.
const NOT_VERIFIED: &str = "AUTHENTICATION_FAILED";

/// A registration started on A finishes on B after A is gone; its repeat on
/// a restarted replica finds the challenge spent and registers nothing.
async fn a_registration_outlives_its_replica(db: &Database) {
    let email = format!("reg{}@sid.example.com", uuid::Uuid::now_v7().simple());
    let a = replica(db).await;
    let profile = account(&a, &email).await;
    let token = bearer(&a, &profile).await;
    let start = a
        .auth
        .web_authn_registration_start(authed(Default::default(), &token))
        .await
        .unwrap()
        .into_inner();
    drop(a);

    let mut key = SoftAuthenticator::new(ORIGIN, RP);
    let response = key.register(&start.options);
    let b = replica(db).await;
    b.auth
        .web_authn_registration_finish(authed(
            WebAuthnRegistrationFinishRequest {
                credential: response.clone(),
                ..Default::default()
            },
            &token,
        ))
        .await
        .expect("B finishes A's registration");
    drop(b);

    let c = replica(db).await;
    let repeat = c
        .auth
        .web_authn_registration_finish(authed(
            WebAuthnRegistrationFinishRequest {
                credential: response,
                ..Default::default()
            },
            &token,
        ))
        .await;
    assert_eq!(refused(repeat, "the challenge is spent"), CEREMONY_SPENT);
    assert_eq!(passkeys(&c, &profile).await.len(), 1, "registered once");
}

/// A sign-in started on A finishes on B after A is gone, with the record as
/// the registration stored it on another connection; the repeat on a
/// restarted replica creates no session. After the restart the record holds
/// the counter that sign-in signed: a fresh ceremony signed with the same
/// counter is refused, one with a greater counter signs in.
async fn a_sign_in_outlives_its_replica(db: &Database) {
    let email = format!("in{}@sid.example.com", uuid::Uuid::now_v7().simple());
    let mut key = SoftAuthenticator::new(ORIGIN, RP);
    let profile = {
        let r = replica(db).await;
        let profile = account(&r, &email).await;
        register(&r, &profile, &mut key).await;
        profile
    };
    let registered = passkeys(&replica(db).await, &profile).await;
    assert_eq!(registered.len(), 1, "the record survives the reopening");

    let a = replica(db).await;
    let before = a.storage.list_sessions(&profile.id).await.unwrap().len();
    let options = sign_in_start(&a, &email).await;
    drop(a);
    key.behavior.counter = Some(5);
    let assertion = key.assert(&options);
    let b = replica(db).await;
    sign_in_finish(&b, &email, assertion.clone())
        .await
        .expect("B finishes A's sign-in");
    drop(b);

    let c = replica(db).await;
    assert_eq!(
        refused(
            sign_in_finish(&c, &email, assertion).await,
            "the challenge is spent"
        ),
        CEREMONY_SPENT
    );
    assert_eq!(
        c.storage.list_sessions(&profile.id).await.unwrap().len(),
        before + 1,
        "one session for one assertion"
    );
    drop(c);

    let d = replica(db).await;
    let options = sign_in_start(&d, &email).await;
    assert_eq!(
        refused(
            sign_in_finish(&d, &email, key.assert(&options)).await,
            "the recorded counter, signed again"
        ),
        NOT_VERIFIED
    );
    key.behavior.counter = Some(6);
    let options = sign_in_start(&d, &email).await;
    sign_in_finish(&d, &email, key.assert(&options))
        .await
        .expect("a counter above the recorded one signs in after a restart");
}

/// A passkey revoked on one replica signs in on no other, even for a
/// ceremony started before the revocation.
async fn a_revocation_holds_on_every_replica(db: &Database) {
    let email = format!("rev{}@sid.example.com", uuid::Uuid::now_v7().simple());
    let (mut first, mut second) = (
        SoftAuthenticator::new(ORIGIN, RP),
        SoftAuthenticator::new(ORIGIN, RP),
    );
    let a = replica(db).await;
    let profile = account(&a, &email).await;
    register(&a, &profile, &mut first).await;
    register(&a, &profile, &mut second).await;
    let started = sign_in_start(&a, &email).await;

    let b = replica(db).await;
    let revoked = passkeys(&b, &profile)
        .await
        .into_iter()
        .find(|c| {
            sid_authn::webauthn::passkey_credential_id(c.data.expose()).unwrap()
                == first.credentials[0].id
        })
        .expect("the first passkey");
    b.storage
        .revoke_credential(revoked.id, AuditEntry::system("test", "revoke").into())
        .await
        .expect("the first passkey is revoked; the second remains");

    assert_eq!(
        refused(
            sign_in_finish(&a, &email, first.assert(&started)).await,
            "a ceremony started before the revocation"
        ),
        NOT_VERIFIED
    );
    let c = replica(db).await;
    let options = sign_in_start(&c, &email).await;
    let offered: serde_json::Value = serde_json::from_slice(&options).unwrap();
    let revoked_id = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        &first.credentials[0].id,
    );
    assert!(
        offered["publicKey"]["allowCredentials"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["id"] != revoked_id),
        "a new ceremony offers no revoked passkey"
    );
    sign_in_finish(&c, &email, second.assert(&options))
        .await
        .expect("the passkey that remains signs in");
}

/// Two assertions of one key with the same counter, each for its own
/// ceremony, finish at once on two replicas. In whichever order they read
/// and write the record, only one is recorded and signs in: the second
/// either loses the record update or finds the counter already recorded.
async fn racing_assertions_record_one(db: &Database) {
    let email = format!("race{}@sid.example.com", uuid::Uuid::now_v7().simple());
    let mut key = SoftAuthenticator::new(ORIGIN, RP);
    let a = replica(db).await;
    let profile = account(&a, &email).await;
    register(&a, &profile, &mut key).await;
    let b = replica(db).await;
    let before = a.storage.list_sessions(&profile.id).await.unwrap().len();
    let (one, two) = (
        sign_in_start(&a, &email).await,
        sign_in_start(&b, &email).await,
    );
    key.behavior.counter = Some(7);
    let (one, two) = (key.assert(&one), key.assert(&two));
    let (x, y) = tokio::join!(
        sign_in_finish(&a, &email, one),
        sign_in_finish(&b, &email, two)
    );
    let loser = match (x, y) {
        (Ok(_), Err(lost)) | (Err(lost), Ok(_)) => lost,
        both => panic!("exactly one of two racing assertions signs in: {both:?}"),
    };
    assert_eq!(
        common::error_reason(&loser).as_deref(),
        Some(NOT_VERIFIED),
        "the losing assertion: {loser:?}"
    );
    assert_eq!(
        a.storage.list_sessions(&profile.id).await.unwrap().len(),
        before + 1
    );
}

async fn every_scenario(db: Database) {
    a_registration_outlives_its_replica(&db).await;
    a_sign_in_outlives_its_replica(&db).await;
    a_revocation_holds_on_every_replica(&db).await;
    racing_assertions_record_one(&db).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passkeys_on_postgres_replicas() {
    let installation = sid_storage::testing::IsolatedPostgres::new().await;
    common::adopt_operation_period(installation.backend()).await;
    every_scenario(Database::Postgres(installation.url())).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passkeys_on_a_reopened_sqlite_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sid.db");
    let db = Database::Sqlite(format!("sqlite://{}", path.display()));
    common::adopt_operation_period(db.open().await.as_ref()).await;
    every_scenario(db).await;
}
