// SPDX-License-Identifier: AGPL-3.0-only
//! A host decides whether a page may take the installation's local sign-in:
//! a hosted site's routing owner admits it only on the site's activated login
//! host. A local ceremony started from any other page is refused before
//! anything is spent; a native client keeps its own transport.

mod common;

use std::sync::Arc;

use common::mock_storage::MockStorage;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use sid_opaque_ke::ClientLogin;
use sid_pake_core::pallas_opaque::PallasCipherSuite;
use sid_proto::sid::v1::OpaqueLoginStartRequest;
use sid_proto::sid::v1::auth_service_server::AuthService;
use tonic::{Code, Request};

/// The site's activated login host, where its host admits the local sign-in.
const DELEGATED: &str = "https://login.acme.example";
/// The platform's shared host, where it does not.
const SHARED: &str = "https://sid.example.com";

/// A password sign-in start for an unknown principal, addressed to `issuer`
/// and sent by the page at `origin` (none for a native client).
fn login_start(
    issuer: &sid_core::models::OidcIssuer,
    origin: Option<&str>,
) -> Request<OpaqueLoginStartRequest> {
    let client =
        ClientLogin::<PallasCipherSuite>::start(&mut UnwrapErr(SysRng), b"any password").unwrap();
    let mut request = Request::new(OpaqueLoginStartRequest {
        principal: "someone".into(),
        credential_request: client.message.serialize().to_vec(),
    });
    if let Some(origin) = origin {
        request
            .metadata_mut()
            .insert("origin", origin.parse().unwrap());
    }
    request
        .extensions_mut()
        .insert(sid_authn::issuer::AddressedIssuer(issuer.clone()));
    request
}

/// The local sign-in starts only from the page the host admits: the shared
/// host's page is refused as a sign-in refusal, the delegated host's page and
/// a native client start. Bug prevented: a hosted Community on the shared
/// host, or a hosted EE without an active delegation, accepting a local
/// password sign-in its routing owner never admitted (login-flows §2.4, §3.6).
#[tokio::test]
async fn a_local_sign_in_starts_only_where_the_host_admits_it() {
    let storage: Arc<dyn sid_plugin::StorageBackend> = Arc::new(MockStorage::new());
    // The site's issuer, on its shared host's route.
    let issuer = sid_authn::issuer::ensure_local_issuer(
        storage.as_ref(),
        common::test_key_manager().as_ref(),
        &url::Url::parse(SHARED).unwrap(),
        common::test_org(),
    )
    .await
    .unwrap();
    let auth = common::auth_service_admitting(storage, Arc::new(common::LocalSignInAt(DELEGATED)));

    let refused = auth
        .opaque_login_start(login_start(&issuer, Some(SHARED)))
        .await
        .unwrap_err();
    assert_eq!(refused.code(), Code::PermissionDenied, "{refused:?}");
    assert_eq!(
        sid_infra::grpc_error::extract_error_info(&refused)
            .map(|(reason, _, _)| reason)
            .as_deref(),
        Some("SIGN_IN_REFUSED")
    );

    auth.opaque_login_start(login_start(&issuer, Some(DELEGATED)))
        .await
        .expect("the delegated host's page starts the sign-in");
    auth.opaque_login_start(login_start(&issuer, None))
        .await
        .expect("a native client keeps its own transport");
}
