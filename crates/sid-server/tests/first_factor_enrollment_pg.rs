// SPDX-License-Identifier: AGPL-3.0-only
//! The first password of an account the host assigned, through the
//! ordinary password registration RPCs over PostgreSQL: the browser presents
//! the enrollment context cookie the host opened, with its CSRF token from
//! the sign-in page, and the registration enrolls that context's account
//! once the host authorized it. Without that cookie the registration is an
//! ordinary one.
//!
//! Requires sid-test-postgres on port 54399.

use crate::common;

use std::sync::Arc;

use sid::first_factor::{FirstFactorEnrollments, Opened};
use sid_authn::sign_in_delivery::CeremonyClient;
use sid_core::models::{AuditEntry, PrincipalType, Profile, ProfileId, ProfileType};
use sid_plugin::StorageBackend;
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_proto::sid::v1::{OpaqueZkppRegistrationFinishRequest, OpaqueZkppRegistrationStartRequest};
use sid_server::grpc::auth_service::AuthServiceImpl;
use tonic::{Code, Request, Status};

const PASSWORD: &[u8] = b"a long enough first administrator password";

/// The assigning authority's start the browser arrives with.
const START: &str = "start-of-the-administration";

struct Installation {
    storage: Arc<dyn StorageBackend>,
    auth: Arc<AuthServiceImpl>,
    /// The host's side of the enrollments: it opens and authorizes them.
    host: FirstFactorEnrollments,
}

fn installation(storage: Arc<dyn StorageBackend>) -> Installation {
    let enrollments = || FirstFactorEnrollments::new(storage.clone(), common::test_key_manager());
    Installation {
        auth: common::auth_service_enrolling(storage.clone(), enrollments()),
        host: enrollments(),
        storage,
    }
}

/// The assigned account: a stored Corporate Profile with no login.
async fn assigned(storage: &dyn StorageBackend) -> ProfileId {
    let mut account = Profile::new(None::<&str>);
    account.profile_type = ProfileType::Corporate;
    storage
        .create_profile(&account, AuditEntry::system("test", "profile").into())
        .await
        .unwrap();
    account.id
}

/// `message` sent by the sign-in page presenting `opened`'s cookie and its
/// CSRF token.
fn presenting<T>(auth: &AuthServiceImpl, opened: &Opened, message: T) -> Request<T> {
    let name = sid_infra::route::enrollment_cookie(auth.browser_cookie().name());
    let mut request = Request::new(message);
    let metadata = request.metadata_mut();
    metadata.insert("origin", common::SIGN_IN_ORIGIN.parse().unwrap());
    metadata.insert(
        "cookie",
        format!("{name}={}", opened.secret.encode().as_str())
            .parse()
            .unwrap(),
    );
    metadata.insert(
        "x-csrf-token",
        opened.csrf.as_deref().unwrap().parse().unwrap(),
    );
    request
}

impl Installation {
    /// Enroll `login` through `opened`: the start, the client's finish and
    /// the finish, as the page sends them.
    async fn enroll(&self, opened: &Opened, login: &str) -> Result<(), Status> {
        let started = common::zkpp_client::start(PASSWORD);
        let start = self
            .auth
            .opaque_zkpp_registration_start(presenting(
                &self.auth,
                opened,
                OpaqueZkppRegistrationStartRequest {
                    principal: login.to_string(),
                    registration_request: started.request.clone(),
                    claim_token: None,
                    invite_code: None,
                    mailbox_proof: None,
                },
            ))
            .await?
            .into_inner();
        self.auth
            .opaque_zkpp_registration_finish(presenting(
                &self.auth,
                opened,
                OpaqueZkppRegistrationFinishRequest {
                    operation_id: start.history.expect("its operation").operation_id,
                    registration_record: common::zkpp_client::finish(
                        started,
                        PASSWORD,
                        &start.registration_response,
                    ),
                    proof: None,
                },
            ))
            .await
            .map(|_| ())
    }
}

/// An authorized context's cookie enrolls its account's first password
/// through the ordinary registration RPCs; nothing is granted with it.
async fn the_cookie_enrolls_the_assigned_account(at: Installation) {
    let account = assigned(at.storage.as_ref()).await;
    let opened = at
        .host
        .open(account, START, CeremonyClient::Browser)
        .await
        .unwrap();
    at.host
        .authorize(&opened.operation, account, START)
        .await
        .unwrap();

    at.enroll(&opened, "assigned_admin").await.unwrap();

    let held = at
        .storage
        .get_profile_by_principal(PrincipalType::Username, "assigned_admin")
        .await
        .unwrap()
        .expect("the login resolves its account");
    assert_eq!(held.id, account);
    assert!(
        at.storage
            .list_role_assignments_for_profile(account)
            .await
            .unwrap()
            .is_empty()
    );
}

/// A context its host never authorized enrolls nothing: the page is told to
/// open the administration again.
async fn an_unconfirmed_context_enrolls_nothing(at: Installation) {
    let account = assigned(at.storage.as_ref()).await;
    let opened = at
        .host
        .open(account, START, CeremonyClient::Browser)
        .await
        .unwrap();

    let refused = at.enroll(&opened, "unconfirmed_admin").await.unwrap_err();
    assert_eq!(refused.code(), Code::FailedPrecondition, "{refused:?}");
    assert!(
        at.storage
            .get_principals_by_profile(account)
            .await
            .unwrap()
            .is_empty()
    );
}

/// A cookie whose context ended (spent, expired, never opened) is refused
/// as an ended ceremony, not taken as an ordinary registration.
async fn an_ended_context_is_not_an_ordinary_registration(at: Installation) {
    let account = assigned(at.storage.as_ref()).await;
    let opened = at
        .host
        .open(account, START, CeremonyClient::Browser)
        .await
        .unwrap();
    at.host
        .authorize(&opened.operation, account, START)
        .await
        .unwrap();
    at.enroll(&opened, "ended_admin").await.unwrap();

    let refused = at.enroll(&opened, "after_end").await.unwrap_err();
    assert_eq!(refused.code(), Code::FailedPrecondition, "{refused:?}");
    assert!(
        at.storage
            .get_principal_by_value(PrincipalType::Username, "after_end")
            .await
            .unwrap()
            .is_none()
    );
}

/// The scenarios over one isolated PostgreSQL copy, removed at the end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_factor_enrollment() {
    sid_storage::testing::in_isolated_postgres(|backend| async move {
        common::adopt_operation_period(&backend).await;
        let storage: Arc<dyn StorageBackend> = Arc::new(backend);
        the_cookie_enrolls_the_assigned_account(installation(storage.clone())).await;
        an_unconfirmed_context_enrolls_nothing(installation(storage.clone())).await;
        an_ended_context_is_not_an_ordinary_registration(installation(storage)).await;
    })
    .await;
}
