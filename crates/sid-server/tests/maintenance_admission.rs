// SPDX-License-Identifier: AGPL-3.0-only
//! Calls admitted by their methods' maintenance purposes at the serving
//! guard, as the server runs it: BACKUP refuses changes and keeps reads and
//! sign-in, FULL keeps only the use of issued credentials, and a service
//! with a method that declares no purpose is never served.

use crate::common;

use std::sync::Arc;

use common::TestServices;
use common::mock_storage::MockStorage;
use sid_core::models::{AuditEntry, MaintenanceLevel, MaintenanceTransition};
use sid_infra::authn::access::{Access, AccessRules, MaintenanceProjection};
use sid_plugin::StorageBackend;
use sid_proto::sid::v1::auth_service_client::AuthServiceClient;
use sid_proto::sid::v1::auth_service_server::AuthServiceServer;
use sid_proto::sid::v1::identity_service_client::IdentityServiceClient;
use sid_proto::sid::v1::identity_service_server::IdentityServiceServer;
use sid_proto::sid::v1::{
    CreateProfileRequest, ListProfilesRequest, OAuth2IntrospectRequest, OpaqueLoginStartRequest,
};
use tonic::Code;
use tonic::transport::Channel;
use tonic_types::StatusExt;

/// The installation's services behind the guard with its maintenance
/// projection, and a channel to them.
async fn served(svc: &TestServices, projection: Arc<MaintenanceProjection>) -> Channel {
    let rules = AccessRules::from_descriptors(sid_proto::FILE_DESCRIPTOR_SET).unwrap();
    let access = Arc::new(
        Access::new(
            Arc::new(rules),
            svc.jwt.shared_verifier(),
            svc.revocation_cache.clone(),
            svc.storage.clone(),
            svc.revocation_cache.clone(),
        )
        .with_maintenance(projection),
    );
    let identity = access
        .guard(IdentityServiceServer::from_arc(svc.identity.clone()))
        .unwrap();
    let auth = access
        .guard(AuthServiceServer::from_arc(svc.auth.clone()))
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(identity)
            .add_service(auth)
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
    );
    Channel::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap()
}

/// Move the stored level to `level` and return the projection read after.
async fn at(storage: &dyn StorageBackend, level: MaintenanceLevel) -> Arc<MaintenanceProjection> {
    let current = storage.maintenance_state().await.unwrap();
    let moved = storage
        .set_maintenance_state(
            level,
            current.revision,
            None,
            AuditEntry::system("test", "maintenance").into(),
        )
        .await
        .unwrap();
    assert!(matches!(moved, MaintenanceTransition::Set(_)));
    MaintenanceProjection::load(storage).await.unwrap()
}

/// Whether `status` is the maintenance refusal.
fn is_maintenance(status: &tonic::Status) -> bool {
    status.code() == Code::Unavailable
        && status
            .get_error_details()
            .error_info()
            .is_some_and(|info| info.reason == "SERVICE_MAINTENANCE")
}

fn create_request() -> CreateProfileRequest {
    CreateProfileRequest {
        username: Some(format!("u{}", uuid::Uuid::now_v7().simple())),
        email: None,
        phone: None,
        given_name: None,
        family_name: None,
        middle_name: None,
        honorific_prefix: None,
        honorific_suffix: None,
        profile_type: 0,
        invite_code: None,
        referrer_id: None,
        utm: None,
    }
}

fn bearing<T>(token: &str, message: T) -> tonic::Request<T> {
    let mut request = tonic::Request::new(message);
    request
        .metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    request
}

/// Under BACKUP a change is refused as maintenance before any effect, while
/// a read and a sign-in step pass the guard; back at OFF the change is
/// served. Bug prevented: a profile created during a backup, or sign-in
/// locked out by it.
#[tokio::test]
async fn backup_refuses_changes_and_keeps_reads_and_sign_in() {
    let svc = TestServices::new(MockStorage::new());
    let token = common::administrator_token(&svc.jwt, svc.storage.as_ref()).await;
    let projection = at(svc.storage.as_ref(), MaintenanceLevel::Backup).await;
    let channel = served(&svc, projection.clone()).await;
    let mut identity = IdentityServiceClient::new(channel.clone());
    let mut auth = AuthServiceClient::new(channel);

    let refused = identity
        .create_profile(bearing(&token, create_request()))
        .await
        .unwrap_err();
    assert!(is_maintenance(&refused), "{refused:?}");

    let read = identity
        .list_profiles(bearing(&token, ListProfilesRequest::default()))
        .await;
    assert!(
        read.as_ref().err().is_none_or(|s| !is_maintenance(s)),
        "{read:?}"
    );
    let sign_in = auth
        .opaque_login_start(tonic::Request::new(OpaqueLoginStartRequest {
            principal: "alice@sid.example.com".into(),
            credential_request: vec![0; 32],
        }))
        .await;
    assert!(
        sign_in.as_ref().err().is_none_or(|s| !is_maintenance(s)),
        "{sign_in:?}"
    );

    at(svc.storage.as_ref(), MaintenanceLevel::Off).await;
    projection.apply(svc.storage.maintenance_state().await.unwrap());
    // Past the guard: whatever the service answers, it is not maintenance.
    let served = identity
        .create_profile(bearing(&token, create_request()))
        .await;
    assert!(
        served.as_ref().err().is_none_or(|s| !is_maintenance(s)),
        "{served:?}"
    );
}

/// Under FULL a read and a sign-in step are refused as maintenance; the use
/// of an issued credential (introspection) still passes the guard. Bug
/// prevented: full maintenance either leaving sign-in open or stopping
/// applications from checking the tokens they hold.
#[tokio::test]
async fn full_keeps_only_issued_credentials() {
    let svc = TestServices::new(MockStorage::new());
    let token = common::administrator_token(&svc.jwt, svc.storage.as_ref()).await;
    let projection = at(svc.storage.as_ref(), MaintenanceLevel::Full).await;
    let channel = served(&svc, projection).await;
    let mut identity = IdentityServiceClient::new(channel.clone());
    let mut auth = AuthServiceClient::new(channel);

    let read = identity
        .list_profiles(bearing(&token, ListProfilesRequest::default()))
        .await
        .unwrap_err();
    assert!(is_maintenance(&read), "{read:?}");
    let sign_in = auth
        .opaque_login_start(tonic::Request::new(OpaqueLoginStartRequest {
            principal: "alice@sid.example.com".into(),
            credential_request: vec![0; 32],
        }))
        .await
        .unwrap_err();
    assert!(is_maintenance(&sign_in), "{sign_in:?}");
    let introspect = auth
        .o_auth2_introspect(tonic::Request::new(OAuth2IntrospectRequest::default()))
        .await;
    assert!(
        introspect.as_ref().err().is_none_or(|s| !is_maintenance(s)),
        "{introspect:?}"
    );
}

/// A service with a method that declares no maintenance purpose is refused
/// at start-up once calls are admitted by purpose. Bug prevented: a method
/// added without a purpose served through every maintenance level.
#[tokio::test]
async fn a_service_without_purposes_is_not_served() {
    let svc = TestServices::new(MockStorage::new());
    let rules = AccessRules::from_descriptors(sid_proto::FILE_DESCRIPTOR_SET).unwrap();
    let access = Arc::new(
        Access::new(
            Arc::new(rules),
            svc.jwt.shared_verifier(),
            svc.revocation_cache.clone(),
            svc.storage.clone(),
            svc.revocation_cache.clone(),
        )
        .with_maintenance(MaintenanceProjection::new(
            sid_core::models::MaintenanceState::INITIAL,
        )),
    );
    let Err(why) = access.guard(Unannotated) else {
        panic!("a service without purposes must not be guarded");
    };
    assert!(why.contains("declares no maintenance purpose"), "{why}");
}

/// A service of the schema whose methods declare no maintenance purpose
/// (the attestation service, served by a binary of its own); the guard
/// needs only its name.
struct Unannotated;

impl tonic::server::NamedService for Unannotated {
    const NAME: &'static str = "sid.v1.attestation.AttestationService";
}
