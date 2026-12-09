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
use tonic_types::StatusExt as _;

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

/// The console's placement for these tests: the root of a sibling host.
const CONSOLE: &str = "https://admin.sid.example.com/";

/// The sign-in context of `continuation`, read through `issuer`'s route by
/// the page at `origin`.
async fn context_of(
    auth: &sid_server::grpc::auth_service::AuthServiceImpl,
    issuer: &sid_core::models::OidcIssuer,
    continuation: &str,
    origin: &str,
) -> Result<sid_proto::sid::v1::SignInContext, tonic::Status> {
    let mut request = Request::new(sid_proto::sid::v1::GetSignInContextRequest {
        continuation: continuation.to_owned(),
    });
    request
        .metadata_mut()
        .insert("origin", origin.parse().unwrap());
    request
        .extensions_mut()
        .insert(sid_authn::issuer::AddressedIssuer(issuer.clone()));
    auth.get_sign_in_context(request)
        .await
        .map(tonic::Response::into_inner)
}

/// A sign-in page sent from the console reads a direct sign-in's context:
/// the issuer and the branches it admits for that page, nothing of a client.
/// Only a page of the console where its settings place it now qualifies; a
/// continuation addressing the authorization endpoint is an authorization
/// request only, its refusal final even where it lies under the console's
/// placement. Bugs prevented: the console's signed-out users sent to a
/// sign-in page that could not read where to return; any page of the host,
/// or an unknown authorization request, accepted as a console return.
#[tokio::test]
async fn a_console_page_reads_its_direct_sign_in_context() {
    use sid_proto::sid::v1::SignInBranch;
    let storage: Arc<dyn sid_plugin::StorageBackend> = Arc::new(MockStorage::new());
    let issuer = sid_authn::issuer::ensure_local_issuer(
        storage.as_ref(),
        common::test_key_manager().as_ref(),
        &url::Url::parse(SHARED).unwrap(),
        common::test_org(),
    )
    .await
    .unwrap();
    storage
        .set_web_settings(
            &sid_core::models::WebSettings {
                console_url: Some(CONSOLE.into()),
                revision: 1,
                ..sid_core::models::WebSettings::default()
            },
            None,
            None,
            sid_core::models::AuditEntry::system("test", "web_settings").into(),
        )
        .await
        .unwrap();
    let auth = common::auth_service_with_console(
        storage.clone(),
        Arc::new(common::LocalSignInAt(DELEGATED)),
        common::test_web_settings(storage),
        None,
    );

    let deep_link = format!("{CONSOLE}users?tab=roles");
    let direct = context_of(&auth, &issuer, &deep_link, DELEGATED)
        .await
        .expect("a console page is a direct sign-in");
    assert_eq!(direct.issuer, issuer.canonical_url);
    assert_eq!(direct.client_name, "");
    assert!(direct.step_up.is_none());
    assert_eq!(direct.admitted_branches, [SignInBranch::Local as i32]);
    let shared = context_of(&auth, &issuer, &deep_link, SHARED)
        .await
        .unwrap();
    assert!(shared.admitted_branches.is_empty(), "{shared:?}");

    for refused in [
        format!("{CONSOLE}oauth2/authorize?client_id=sid_x&request_uri=urn:sid:request:none"),
        "https://sid.example.com/admin/users".to_owned(),
        "https://evil.example.com/users".to_owned(),
    ] {
        let status = context_of(&auth, &issuer, &refused, DELEGATED)
            .await
            .unwrap_err();
        assert_eq!(
            status.code(),
            Code::InvalidArgument,
            "{refused}: {status:?}"
        );
        let field = status
            .get_details_bad_request()
            .and_then(|bad| bad.field_violations.first().map(|v| v.field.clone()));
        assert_eq!(field.as_deref(), Some("continuation"), "{refused}");
    }
}

/// A sign-in page whose flow does or does not present the federated entry
/// beside the local sign-in.
struct PageFlow {
    federation_beside_local: bool,
}

#[tonic::async_trait]
impl sid_server::grpc::oidc_provider_service::SignInPage for PageFlow {
    async fn sign_in_page(
        &self,
        _sign_in: sid_server::grpc::oidc_provider_service::SignInChoice,
    ) -> Result<Option<url::Url>, tonic::Status> {
        Ok(None)
    }

    async fn consent_page(&self) -> Result<Option<url::Url>, tonic::Status> {
        Ok(None)
    }

    async fn federation_beside_local(&self) -> Result<bool, tonic::Status> {
        Ok(self.federation_beside_local)
    }
}

/// With the issuer's provisioned federated entry live, a page that takes the
/// local sign-in is offered the federated entry beside it only where its
/// entry's flow presents it there (an installation on its own surface); a
/// direct form, such as the platform's operator sign-in, stays the local
/// form alone; a page without the local sign-in, such as a hosted Community
/// site's on the shared host, has the federated entry as its one way in.
/// Bugs prevented: the platform's "continue with your StructuredID account"
/// button reappearing because a connection is live, and a hosted site's page
/// offering nothing at all.
#[tokio::test]
async fn the_federated_entry_is_beside_the_local_sign_in_only_where_presented() {
    use sid_proto::sid::v1::SignInBranch;
    let dir = tempfile::tempdir().unwrap();
    let storage: Arc<dyn sid_plugin::StorageBackend> = Arc::new(
        sid_storage::sqlite::SqliteBackend::new(dir.path().join("sid.db").to_str().unwrap())
            .await
            .unwrap(),
    );
    let keys = common::test_key_manager();
    let organization = sid_core::models::Organization::implicit_community("sid.example.com");
    storage
        .insert_instance_organization(
            &organization,
            sid_core::models::AuditEntry::system("test", "organization").into(),
        )
        .await
        .unwrap();
    let issuer = sid_authn::issuer::ensure_local_issuer(
        storage.as_ref(),
        keys.as_ref(),
        &url::Url::parse(SHARED).unwrap(),
        organization.id,
    )
    .await
    .unwrap();
    let connections = Arc::new(sid::entry_connections::EntryConnections::new(
        storage.clone(),
        keys.clone(),
        Arc::new(sid_authn::issuer::IssuerRegistry::new(
            storage.clone(),
            keys.clone(),
        )),
        sid::entry_connections::PlatformScope::default(),
    ));
    connections
        .provision(
            "provisioning",
            &issuer,
            sid::entry_connections::Provisioned {
                name: "StructuredID".to_owned(),
                issuer: "https://central.sid.example.com".to_owned(),
                source: None,
                client_id: "site-entry".to_owned(),
                client_secret: secrecy::SecretString::from(
                    "the-entry-secret-0123456789abcdef0123".to_owned(),
                ),
                use_return: None,
            },
        )
        .await
        .unwrap();
    let auth = |federation_beside_local: bool| {
        let auth = common::auth_service_with_console(
            storage.clone(),
            Arc::new(common::LocalSignInAt(DELEGATED)),
            common::test_web_settings(storage.clone()),
            Some(connections.clone()),
        );
        auth.bind_sign_in_page(Arc::new(PageFlow {
            federation_beside_local,
        }));
        auth
    };
    let console = "https://sid.example.com/admin/users";
    let branches = async |federation_beside_local: bool, origin: &str| {
        context_of(&auth(federation_beside_local), &issuer, console, origin)
            .await
            .unwrap()
            .admitted_branches
    };

    assert_eq!(
        branches(false, DELEGATED).await,
        [SignInBranch::Local as i32],
        "a direct form stays the local form alone"
    );
    assert_eq!(
        branches(true, DELEGATED).await,
        [SignInBranch::Local as i32, SignInBranch::Federation as i32],
        "an own surface presents the federated entry beside it"
    );
    for federation_beside_local in [false, true] {
        assert_eq!(
            branches(federation_beside_local, SHARED).await,
            [SignInBranch::Federation as i32],
            "the shared host's page enters through the federated entry"
        );
    }
}
