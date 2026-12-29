// SPDX-License-Identifier: AGPL-3.0-only
//! The auth service behind the access guard as the server runs it.

use std::sync::Arc;

use async_trait::async_trait;
use sid_infra::authn::access::{
    Access, AccessRules, AdmittedOrigins, BrowserSessions, MaintenanceProjection,
};
use sid_proto::sid::v1::auth_service_client::AuthServiceClient;
use sid_proto::sid::v1::auth_service_server::AuthServiceServer;

use super::{SIGN_IN_ORIGIN, TestServices};

/// A client whose every call passes the guard.
pub type GuardedAuth = AuthServiceClient<tonic::transport::Channel>;

/// The installation's own pages: its sign-in page.
struct SignInPage;

#[async_trait]
impl AdmittedOrigins for SignInPage {
    async fn admits(&self, origin: &str) -> bool {
        origin == SIGN_IN_ORIGIN
    }
}

/// The auth service of `svc` behind the access guard, on a loopback port,
/// and a client of it.
pub async fn guarded(svc: &TestServices) -> GuardedAuth {
    guarded_at(svc, None).await
}

/// [`guarded`], admitting calls by the maintenance level `projection` holds.
pub async fn guarded_at(
    svc: &TestServices,
    projection: Option<Arc<MaintenanceProjection>>,
) -> GuardedAuth {
    let rules = AccessRules::from_descriptors(sid_proto::FILE_DESCRIPTOR_SET).unwrap();
    // As the server wires it: the sign-in page's cookie is known to the guard.
    let access = Access::new(
        Arc::new(rules),
        svc.jwt.shared_verifier(),
        svc.revocation_cache.clone(),
        svc.storage.clone(),
        svc.revocation_cache.clone(),
    )
    .with_browser_sessions(BrowserSessions {
        cookie: svc.auth.browser_cookie().clone(),
        origins: Arc::new(SignInPage),
    });
    let access = Arc::new(match projection {
        Some(projection) => access.with_maintenance(projection),
        None => access,
    });
    let service = access
        .guard(AuthServiceServer::from_arc(svc.auth.clone()))
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(service)
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
    );
    AuthServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap()
}
