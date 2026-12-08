// SPDX-License-Identifier: AGPL-3.0-only
//! A recipient site reports its own local application sessions to the
//! issuer that gave it the session, through the served RPC, on PostgreSQL
//! (port 54399): only the authenticated client of the session reports it,
//! the holder's session listing shows what was reported and nothing else,
//! and after the issuer ends the session the listing shows the site's
//! termination pending until the site confirms the addressed logout.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{as_client, error_reason, issue_admin_token, test_jwt};
use sid_authn::account_closure::AccountClosureService;
use sid_authn::backchannel_logout::BackChannelLogoutHandler;
use sid_authn::data_export::DataExportService;
use sid_authn::issuer::IssuerRegistry;
use sid_authn::revocation_cache::RevocationCache;
use sid_authn::revocation_cascade::RevocationCascadeService;
use sid_authn::work_runner::{RunnerConfig, WorkHandler, WorkRunner};
use sid_core::models::{
    AuditEntry, IssuedSubject, Profile, RevocationReason, Session, SessionId, logout_work_id,
};
use sid_plugin::StorageBackend;
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_proto::sid::v1::authn::{ApplicationSessionState, ApplicationTermination};
use sid_proto::sid::v1::identity_service_server::IdentityService;
use sid_proto::sid::v1::{ListSessionsRequest, ReportApplicationSessionRequest};
use sid_server::feature_flags::FeatureFlagService;
use sid_server::grpc::identity_service::IdentityServiceImpl;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tonic::{Code, Request};

const SITE: &str = "report-site";
const SITE_SECRET: &str = "report-site-secret";
const OTHER: &str = "other-site";
const OTHER_SECRET: &str = "other-site-secret";

/// A relying party answering every back-channel logout with 200, as one
/// that invalidated the session before answering (Back-Channel Logout 1.0
/// §2.8).
async fn confirming_rp() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 16 * 1024];
                let _ = stream.read(&mut buffer).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .await;
            });
        }
    });
    format!("http://{address}/logout")
}

/// A confidential client of `org`'s issuer authenticating with HTTP Basic,
/// its logout endpoint at `logout`.
fn site(
    client_id: &str,
    secret: &str,
    org: sid_core::models::OrgId,
    logout: Option<&str>,
) -> sid_core::models::OAuth2Client {
    let mut client = common::confidential_client();
    client.client_id = client_id.into();
    client.application_id = sid_core::models::ApplicationId::generate();
    client.client_secret_hash = Some(
        sid_authn::oauth2::OAuth2Server::hash_client_secret(secret)
            .unwrap()
            .into_bytes(),
    );
    client.org_id = Some(org);
    client.backchannel_logout_uri = logout.map(|u| u.parse().unwrap());
    client
}

struct World {
    storage: Arc<dyn StorageBackend>,
    auth: Arc<sid_server::grpc::auth_service::AuthServiceImpl>,
    identity: IdentityServiceImpl,
    cascade: Arc<RevocationCascadeService>,
    issuers: Arc<IssuerRegistry>,
    issuer: sid_core::models::OidcIssuer,
    profile: Profile,
    admin: String,
    _installation: sid_storage::testing::IsolatedPostgres,
}

async fn world() -> World {
    let (storage, installation) = common::own_pg_installation().await;
    common::adopt_operation_period(storage.as_ref()).await;
    let keys = common::test_key_manager();
    let org = sid_authn::instance_org::ensure(storage.as_ref(), "sid.example.com")
        .await
        .unwrap()
        .id;
    storage
        .ensure_system_project(AuditEntry::system("test", "system").into())
        .await
        .unwrap();
    let issuer = sid_authn::issuer::ensure_local_issuer(
        storage.as_ref(),
        keys.as_ref(),
        &url::Url::parse("https://sid.example.com").unwrap(),
        org,
    )
    .await
    .unwrap();
    let rp = confirming_rp().await;
    common::store_client(storage.as_ref(), &site(SITE, SITE_SECRET, org, Some(&rp)))
        .await
        .unwrap();
    common::store_client(storage.as_ref(), &site(OTHER, OTHER_SECRET, org, None))
        .await
        .unwrap();
    let profile = Profile::new(Some("report-holder"));
    storage
        .create_profile(&profile, AuditEntry::system("test", "profile").into())
        .await
        .unwrap();

    let jwt = test_jwt();
    let cache = Arc::new(sid_plugin::cache::InMemoryCacheBackend::new());
    let revocation = Arc::new(RevocationCache::new(
        Duration::from_secs(900),
        cache.clone(),
    ));
    let cascade = Arc::new(RevocationCascadeService::new(
        storage.clone(),
        revocation.clone(),
    ));
    let identity = IdentityServiceImpl::new(
        storage.clone(),
        jwt.shared_verifier(),
        revocation,
        FeatureFlagService::disabled(),
        cascade.clone(),
        Arc::new(AccountClosureService::new(storage.clone(), cascade.clone())),
        Arc::new(DataExportService::new(
            storage.clone(),
            "/tmp/sid-test-exports".to_string(),
        )),
    );
    World {
        auth: common::auth_service_over(storage.clone(), cache, None),
        identity,
        cascade,
        issuers: Arc::new(IssuerRegistry::new(storage.clone(), keys)),
        issuer,
        profile,
        admin: issue_admin_token(&jwt, sid_core::models::ProfileId::generate()),
        storage,
        _installation: installation,
    }
}

impl World {
    /// A session the issuer gave `SITE` for the holder.
    async fn issued(&self) -> Session {
        let mut session = Session::new(
            self.profile.id,
            None,
            jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
        );
        session.client_id = Some(SITE.into());
        session.issued = Some(IssuedSubject {
            issuer_id: self.issuer.id,
            sub: uuid::Uuid::now_v7(),
        });
        self.storage
            .create_session(&session, AuditEntry::system("test", "session").into())
            .await
            .unwrap();
        session
    }

    fn report(
        &self,
        sid: SessionId,
        local: &str,
        state: ApplicationSessionState,
    ) -> ReportApplicationSessionRequest {
        let now = jiff::Timestamp::now();
        ReportApplicationSessionRequest {
            issuer_handle: self.issuer.handle.to_string(),
            sid: sid.to_string(),
            application_session: local.into(),
            state: state as i32,
            observed_at: Some(prost_types::Timestamp {
                seconds: now.as_second(),
                nanos: 0,
            }),
            ..Default::default()
        }
    }

    async fn listed(&self) -> Vec<sid_proto::sid::v1::authn::ReportedApplicationSession> {
        let mut request = Request::new(ListSessionsRequest {
            profile_id: Some(self.profile.id.into()),
        });
        request.metadata_mut().insert(
            "authorization",
            format!("Bearer {}", self.admin).parse().unwrap(),
        );
        self.identity
            .list_sessions(request)
            .await
            .expect("the holder's sessions")
            .into_inner()
            .application_sessions
    }
}

/// The served report: the session's own confidential client reports a local
/// sign-in; a client naming itself without its secret, and another client of
/// the same issuer, change nothing. The listing shows the reported local
/// session under its session, and nothing for the other session the site
/// never reported. Ending the session at the issuer shows the site's
/// termination pending, then confirmed once the site answered the addressed
/// logout with 200. A later sign-in report of the ended session is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_site_reports_its_session_and_the_holder_sees_its_termination() {
    let w = world().await;
    let s1 = w.issued().await;
    let s2 = w.issued().await;

    w.auth
        .report_application_session(as_client(
            w.report(s1.id, "local-1", ApplicationSessionState::SignedIn),
            SITE,
            SITE_SECRET,
        ))
        .await
        .expect("the session's client reports it");

    let mut named_only = w.report(s1.id, "local-2", ApplicationSessionState::SignedIn);
    named_only.client_id = Some(SITE.into());
    let refused = w
        .auth
        .report_application_session(Request::new(named_only))
        .await
        .expect_err("naming the client authenticates nothing");
    assert_eq!(refused.code(), Code::Unauthenticated, "{refused:?}");

    let foreign = w
        .auth
        .report_application_session(as_client(
            w.report(s1.id, "local-3", ApplicationSessionState::SignedIn),
            OTHER,
            OTHER_SECRET,
        ))
        .await
        .expect_err("another client's report of the session");
    assert_eq!(foreign.code(), Code::NotFound, "{foreign:?}");
    assert_eq!(error_reason(&foreign).as_deref(), Some("SESSION_NOT_FOUND"));

    let listed = w.listed().await;
    assert_eq!(
        listed.len(),
        1,
        "only the reported local session: {listed:?}"
    );
    let reported = &listed[0];
    assert_eq!(reported.application_session, "local-1");
    assert_eq!(reported.client_id, SITE);
    assert_eq!(reported.session_id, Some(s1.id.into()));
    assert!(listed.iter().all(|r| r.session_id != Some(s2.id.into())));
    assert_eq!(reported.state, ApplicationSessionState::SignedIn as i32);
    assert_eq!(reported.termination, ApplicationTermination::None as i32);
    assert!(reported.received_at.is_some() && reported.observed_at.is_some());

    // The issuer ends S1; the logout it owes the site is not delivered yet.
    w.cascade
        .revoke_session(
            s1.id,
            RevocationReason::UserRequested,
            "holder",
            "session.revoke",
            sid_core::models::MutationPurpose::IssuedCredential,
        )
        .await
        .unwrap();
    let pending = w.listed().await;
    assert_eq!(pending.len(), 1);
    assert_eq!(
        pending[0].termination,
        ApplicationTermination::Pending as i32
    );

    let ended = w
        .auth
        .report_application_session(as_client(
            w.report(s1.id, "local-1", ApplicationSessionState::SignedIn),
            SITE,
            SITE_SECRET,
        ))
        .await
        .expect_err("a sign-in never revives an ended session");
    assert_eq!(ended.code(), Code::FailedPrecondition, "{ended:?}");

    // The site's logout is delivered and answered 200.
    let handler = common::crypto::with_tls(|| {
        BackChannelLogoutHandler::new(w.issuers.clone(), w.storage.clone())
    });
    let runner = WorkRunner::new(
        w.storage.clone(),
        "logout-runner",
        vec![Arc::new(handler) as Arc<dyn WorkHandler>],
        RunnerConfig {
            concurrency: 1,
            lease: Duration::from_secs(30),
            scan_interval: Duration::from_millis(50),
        },
    )
    .unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let running = tokio::spawn(runner.run(async move {
        stopped.await.unwrap_or(());
    }));
    let owed = logout_work_id(&s1.id.to_string(), SITE);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let state = w.storage.get_work(owed).await.unwrap().expect("owed").state;
        if state == sid_core::models::WorkState::Completed {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "not delivered: {state:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    stop.send(()).unwrap();
    running.await.unwrap();

    let confirmed = w.listed().await;
    assert_eq!(confirmed.len(), 1);
    assert_eq!(
        confirmed[0].termination,
        ApplicationTermination::Confirmed as i32
    );
    assert_eq!(confirmed[0].state, ApplicationSessionState::SignedIn as i32);
}
