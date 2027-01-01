// SPDX-License-Identifier: AGPL-3.0-only
//! The local administrative Work of a centrally managed (hosted)
//! installation, created by an administrator's step and enrolled by its
//! holder, over PostgreSQL: the step creates or returns the one Work, opens
//! its first password's enrollment context only for the holder who created
//! it and only while it has no sign-in, and that context enrolls the Work
//! through the ordinary password registration RPCs even with
//! self-registration closed.
//!
//! Requires sid-test-postgres on port 54399.

use crate::common;

use std::sync::Arc;

use sid::admin::{Admin, AdminError, InstallationWorkObligations};
use sid::first_factor::{FirstFactorEnrollments, Opened};
use sid_authn::revocation_cascade::RevocationCascadeService;
use sid_core::models::{
    AuditEntry, EnrollmentMode, PrincipalType, Profile, ProfileId, Role, RoleAssignment,
    RoleAssignmentPrincipal,
};
use sid_plugin::StorageBackend;
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_proto::sid::v1::{OpaqueZkppRegistrationFinishRequest, OpaqueZkppRegistrationStartRequest};
use sid_server::grpc::auth_service::AuthServiceImpl;
use tonic::{Code, Request, Status};

const PASSWORD: &[u8] = b"a long enough local administrator password";

fn audit() -> sid_core::models::MutationContext {
    AuditEntry::system("test", "installation_work").into()
}

/// `profile` signed in as an installation administrator.
fn administrator(profile: ProfileId) -> sid_authn::caller::Caller {
    let now = jiff::Timestamp::now().as_second();
    sid_authn::caller::Caller::from_claims(&sid_authn::jwt::AccessTokenClaims {
        sub: profile.to_string(),
        pid: Some(profile.to_string()),
        iss: "https://sid.example.com".into(),
        aud: vec!["https://sid.example.com".into()],
        client_id: None,
        exp: now + 300,
        iat: now,
        auth_time: now,
        acr: "standard".into(),
        scope: "openid".into(),
        roles: sid_authn::account_roles::ADMIN_ROLE_CLAIM.into(),
        sid: uuid::Uuid::now_v7().to_string(),
        amr: vec!["fed".into()],
        jti: uuid::Uuid::now_v7().to_string(),
        cnf: None,
        act: None,
        credential_kind: None,
    })
    .unwrap()
}

/// A stored administrator of the installation (the site's record of a
/// federated identity, as its creation made it).
async fn site_administrator(storage: &dyn StorageBackend) -> ProfileId {
    let profile = Profile::new(None::<&str>);
    storage.create_profile(&profile, audit()).await.unwrap();
    match storage
        .create_role(&Role::installation_administrator(), audit())
        .await
    {
        Ok(()) | Err(sid_core::Error::Conflict(_)) => {}
        Err(e) => panic!("store the administrator role: {e}"),
    }
    storage
        .create_role_assignment(
            &RoleAssignment::new(
                RoleAssignmentPrincipal::Profile(profile.id),
                Role::installation_administrator().id,
            )
            .on_installation(),
            audit(),
        )
        .await
        .unwrap();
    profile.id
}

struct Installation {
    storage: Arc<dyn StorageBackend>,
    admin: Admin,
    auth: Arc<AuthServiceImpl>,
    enrollments: FirstFactorEnrollments,
    /// The store's connections, where a scenario reads its rows directly.
    pool: Option<sqlx::PgPool>,
}

fn installation(storage: Arc<dyn StorageBackend>) -> Installation {
    let enrollments = || FirstFactorEnrollments::new(storage.clone(), common::test_key_manager());
    Installation {
        admin: Admin::new(
            storage.clone(),
            Arc::new(RevocationCascadeService::new(
                storage.clone(),
                common::test_revocation(),
            )),
        ),
        auth: common::auth_service_enrolling(storage.clone(), enrollments()),
        enrollments: enrollments(),
        storage,
        pool: None,
    }
}

/// `message` sent by the page at `origin` presenting `opened`'s cookie and
/// its CSRF token.
fn presenting<T>(auth: &AuthServiceImpl, origin: &str, opened: &Opened, message: T) -> Request<T> {
    let name = sid_infra::route::enrollment_cookie(auth.browser_cookie().name());
    let mut request = Request::new(message);
    let metadata = request.metadata_mut();
    metadata.insert("origin", origin.parse().unwrap());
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
    /// Enroll `login` through `opened`, as the sign-in page sends the steps.
    async fn enroll(&self, opened: &Opened, login: &str) -> Result<(), Status> {
        self.enroll_from(common::SIGN_IN_ORIGIN, opened, login)
            .await
    }

    /// Enroll `login` through `opened`, the steps sent by the page at
    /// `origin`.
    async fn enroll_from(&self, origin: &str, opened: &Opened, login: &str) -> Result<(), Status> {
        let started = common::zkpp_client::start(PASSWORD);
        let start = self
            .auth
            .opaque_zkpp_registration_start(presenting(
                &self.auth,
                origin,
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
                origin,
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

/// A self-managed installation creates no Work by the step: its Work is
/// prepared for its claim.
async fn a_self_managed_installation_refuses_the_step(at: &Installation) {
    let admin = site_administrator(at.storage.as_ref()).await;
    let refused = at
        .admin
        .create_installation_work(&administrator(admin))
        .await;
    assert!(
        matches!(refused, Err(AdminError::WorkPreparedForClaim)),
        "{refused:?}"
    );
    assert_eq!(at.storage.administrative_work().await.unwrap(), None);
    // A refused step owes nothing of what the host supplies.
    assert_eq!(owed_now(at).await, None);
}

/// The holder who created the Work enrolls its first password through the
/// context the step opens for it, with self-registration closed; another
/// administrator's step answers the same Work and opens nothing; the holder
/// repeating the step after a lost answer gets a new context, and once the
/// password is set no context opens and a context opened before enrolls no
/// replacement. Bugs prevented: a hosted Work nobody could sign in with
/// while registration is closed, another administrator taking over the
/// unfinished Work, a lost answer stranding the holder, and a retry
/// replacing the enrolled factor.
async fn the_holder_enrolls_the_work_once(at: &Installation) {
    at.storage.adopt_central_management(audit()).await.unwrap();
    let mut closed = at
        .storage
        .enrollment_policy()
        .await
        .unwrap()
        .unwrap_or_else(|| sid_core::models::SecurityPolicy::ce_default().enrollment);
    closed.mode = EnrollmentMode::AdminOnly;
    at.storage
        .set_enrollment_policy(&closed, audit())
        .await
        .unwrap();
    let (holder, other) = (
        site_administrator(at.storage.as_ref()).await,
        site_administrator(at.storage.as_ref()).await,
    );

    let created = at
        .admin
        .create_installation_work(&administrator(holder))
        .await
        .unwrap();
    assert!(created.enrolls);
    let by_other = at
        .admin
        .create_installation_work(&administrator(other))
        .await
        .unwrap();
    assert_eq!(by_other.account, created.account);
    assert!(!by_other.enrolls, "another administrator gets no context");

    // The first answer was lost: the holder repeats and continues.
    let again = at
        .admin
        .create_installation_work(&administrator(holder))
        .await
        .unwrap();
    assert_eq!(again.account, created.account);
    assert!(again.enrolls);
    let first = at
        .enrollments
        .open_for_holder(created.account, holder)
        .await
        .unwrap();
    let second = at
        .enrollments
        .open_for_holder(created.account, holder)
        .await
        .unwrap();
    at.enroll(&second, "local_admin").await.unwrap();
    let held = at
        .storage
        .get_profile_by_principal(PrincipalType::Username, "local_admin")
        .await
        .unwrap()
        .expect("the login resolves the Work");
    assert_eq!(held.id, created.account);

    // Enrolled: no context opens, and the one opened before enrolls no
    // replacement.
    let after = at
        .admin
        .create_installation_work(&administrator(holder))
        .await
        .unwrap();
    assert_eq!(after.account, created.account);
    assert!(!after.enrolls);
    let refused = at.enroll(&first, "replacement").await.unwrap_err();
    assert_eq!(refused.code(), Code::FailedPrecondition, "{refused:?}");
    assert_eq!(
        at.storage
            .get_principals_by_profile(created.account)
            .await
            .unwrap()
            .len(),
        1
    );
}

/// The console the administrator placed on its own host sets the Work's
/// first password through the context it opened, from that exact origin;
/// another origin presenting the same context enrolls nothing, and the
/// console without a context is no sign-in page: its ordinary registration is
/// refused. Bug prevented: an administrator whose console was moved to a
/// permitted host could not set the first password of the Work they created
/// ("a browser signs in only on the configured sign-in page").
async fn the_console_sets_the_first_password(at: &Installation) {
    at.storage.adopt_central_management(audit()).await.unwrap();
    let holder = site_administrator(at.storage.as_ref()).await;
    let created = at
        .admin
        .create_installation_work(&administrator(holder))
        .await
        .unwrap();
    let opened = at
        .enrollments
        .open_for_holder(created.account, holder)
        .await
        .unwrap();

    let foreign = at
        .enroll_from("https://elsewhere.example.com", &opened, "local_admin")
        .await
        .unwrap_err();
    assert_eq!(foreign.code(), Code::PermissionDenied, "{foreign:?}");

    let mut ordinary = Request::new(OpaqueZkppRegistrationStartRequest {
        principal: "someone".into(),
        registration_request: common::zkpp_client::start(PASSWORD).request,
        claim_token: None,
        invite_code: None,
        mailbox_proof: None,
    });
    ordinary
        .metadata_mut()
        .insert("origin", common::CONSOLE_ORIGIN.parse().unwrap());
    let refused = at
        .auth
        .opaque_zkpp_registration_start(ordinary)
        .await
        .unwrap_err();
    assert_eq!(refused.code(), Code::PermissionDenied, "{refused:?}");

    at.enroll_from(common::CONSOLE_ORIGIN, &opened, "local_admin")
        .await
        .unwrap();
    let held = at
        .storage
        .get_profile_by_principal(PrincipalType::Username, "local_admin")
        .await
        .unwrap()
        .expect("the login resolves the Work");
    assert_eq!(held.id, created.account);
}

/// The kind of the work a test host makes the Work's creation owe.
const OWED_KIND: &str = "test.installation_work";

/// A host owing one work per installation for the Work's holder.
struct OwingHost;

impl sid::admin::InstallationWorkObligations for OwingHost {
    fn owed(&self, holder: ProfileId) -> Vec<sid_core::models::NewWork> {
        let mut work = sid_core::models::NewWork::new(
            sid_core::models::WorkKind::new(OWED_KIND).unwrap(),
            holder.as_bytes().to_vec(),
        );
        work.id = sid_core::models::WorkId(uuid::Uuid::from_u128(
            0x0193_0000_7a1d_7000_8000_0000_0000_00ff,
        ));
        vec![work]
    }
}

/// The host's owed work as the store keeps it, read without leasing it:
/// the holder it names, if it is owed.
async fn owed_now(at: &Installation) -> Option<ProfileId> {
    let id = OwingHost.owed(ProfileId::generate())[0].id;
    at.storage.get_work(id).await.unwrap()?;
    let payload: Vec<u8> = sqlx::query_scalar("SELECT payload FROM durable_work WHERE id = $1")
        .bind(id.0)
        .fetch_one(at.pool.as_ref().expect("a PostgreSQL installation"))
        .await
        .unwrap();
    Some(ProfileId::from_slice(&payload).unwrap())
}

/// The holders named by the host's owed work, as a worker claims it.
async fn owed_holders(storage: &dyn StorageBackend) -> Vec<ProfileId> {
    let kind = sid_core::models::WorkKind::new(OWED_KIND).unwrap();
    storage
        .claim_work(&[kind], "test", 100, std::time::Duration::from_secs(60))
        .await
        .unwrap()
        .into_iter()
        .map(|work| ProfileId::from_slice(&work.payload).unwrap())
        .collect()
}

/// The step commits what the host makes it owe, naming the Work's holder,
/// with the Work, once however often it runs. Bugs prevented: a host's
/// obligation lost with a committed Work, and a repeat by another
/// administrator owing it a second time or naming that administrator.
async fn the_step_owes_the_hosts_work_once(at: &Installation) {
    at.storage.adopt_central_management(audit()).await.unwrap();
    let (holder, other) = (
        site_administrator(at.storage.as_ref()).await,
        site_administrator(at.storage.as_ref()).await,
    );
    at.admin
        .create_installation_work(&administrator(holder))
        .await
        .unwrap();
    // The first commit owes it already, before any repeat could add it.
    assert_eq!(owed_now(at).await, Some(holder));
    at.admin
        .create_installation_work(&administrator(other))
        .await
        .unwrap();
    assert_eq!(owed_holders(at.storage.as_ref()).await, vec![holder]);
}

/// A Work created by a commit that owed nothing gets the host's work on the
/// next step, naming its own holder rather than the caller.
async fn a_work_without_its_obligation_gets_it(at: &Installation) {
    at.storage.adopt_central_management(audit()).await.unwrap();
    let (holder, other) = (
        site_administrator(at.storage.as_ref()).await,
        site_administrator(at.storage.as_ref()).await,
    );
    let mut candidate = Profile::new(None::<&str>);
    candidate.profile_type = sid_core::models::ProfileType::Corporate;
    at.storage
        .create_installation_work(&candidate, holder, audit())
        .await
        .unwrap();
    assert!(owed_holders(at.storage.as_ref()).await.is_empty());
    at.admin
        .create_installation_work(&administrator(other))
        .await
        .unwrap();
    assert_eq!(owed_holders(at.storage.as_ref()).await, vec![holder]);
}

/// The work the store owes, of any kind.
async fn owed_work(pool: &sqlx::PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM durable_work")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// An installation whose host makes it owe nothing commits no work with its
/// Work, on creation or on a repeat, before any handler runs. Bug
/// prevented: a Community installation's Work owing a report that only a
/// missing handler ended later, so the obligation existed where none is
/// owed.
async fn without_a_host_obligation_nothing_is_owed(at: &Installation, pool: &sqlx::PgPool) {
    at.storage.adopt_central_management(audit()).await.unwrap();
    let (holder, other) = (
        site_administrator(at.storage.as_ref()).await,
        site_administrator(at.storage.as_ref()).await,
    );
    let before = owed_work(pool).await;
    at.admin
        .create_installation_work(&administrator(holder))
        .await
        .unwrap();
    at.admin
        .create_installation_work(&administrator(other))
        .await
        .unwrap();
    assert_eq!(owed_work(pool).await, before);
}

/// The scenarios over isolated PostgreSQL copies, removed at the end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn installation_work() {
    sid_storage::testing::in_isolated_postgres(|backend| async move {
        common::adopt_operation_period(&backend).await;
        let pool = backend.pool().clone();
        let storage: Arc<dyn StorageBackend> = Arc::new(backend);
        a_self_managed_installation_refuses_the_step(&owing(installation(storage), pool)).await;
    })
    .await;
    sid_storage::testing::in_isolated_postgres(|backend| async move {
        common::adopt_operation_period(&backend).await;
        let storage: Arc<dyn StorageBackend> = Arc::new(backend);
        the_holder_enrolls_the_work_once(&installation(storage)).await;
    })
    .await;
    sid_storage::testing::in_isolated_postgres(|backend| async move {
        common::adopt_operation_period(&backend).await;
        let storage: Arc<dyn StorageBackend> = Arc::new(backend);
        the_console_sets_the_first_password(&installation(storage)).await;
    })
    .await;
    sid_storage::testing::in_isolated_postgres(|backend| async move {
        common::adopt_operation_period(&backend).await;
        let pool = backend.pool().clone();
        let storage: Arc<dyn StorageBackend> = Arc::new(backend);
        the_step_owes_the_hosts_work_once(&owing(installation(storage), pool)).await;
    })
    .await;
    sid_storage::testing::in_isolated_postgres(|backend| async move {
        common::adopt_operation_period(&backend).await;
        let pool = backend.pool().clone();
        let storage: Arc<dyn StorageBackend> = Arc::new(backend);
        a_work_without_its_obligation_gets_it(&owing(installation(storage), pool)).await;
    })
    .await;
    sid_storage::testing::in_isolated_postgres(|backend| async move {
        common::adopt_operation_period(&backend).await;
        let pool = backend.pool().clone();
        let storage: Arc<dyn StorageBackend> = Arc::new(backend);
        without_a_host_obligation_nothing_is_owed(&installation(storage), &pool).await;
    })
    .await;
}

/// `at` with a host owing [`OwingHost`]'s work, its store read over `pool`.
fn owing(at: Installation, pool: sqlx::PgPool) -> Installation {
    Installation {
        admin: at.admin.with_installation_work(Some(Arc::new(OwingHost))),
        pool: Some(pool),
        ..at
    }
}
