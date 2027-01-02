// SPDX-License-Identifier: AGPL-3.0-only
//! An issuer's public metadata and key set, served by the identity service as
//! gRPC and reached over HTTP through the transcoder, as relying parties and
//! gateways (Kong, Envoy) fetch them.

use crate::common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use common::TestServices;
use common::crypto::with_tls;
use common::mock_storage::MockStorage;
use serde_json::{Value, json};
use sid_core::models::{ApplicationPages, OidcIssuer, PagePurpose};
use sid_proto::sid::v1::oidc_provider_service_server::{
    OidcProviderService, OidcProviderServiceServer,
};
use sid_proto::sid::v1::{IssuerHandleRequest, JsonWebKeySet, ProviderMetadata};
use sid_server::grpc::oidc_provider_service::{OidcProviderServiceImpl, SignInChoice, SignInPage};
use tonic::{Code, Request};

#[path = "oidc_provider/own_application.rs"]
mod own_application;
#[path = "oidc_provider/own_return_registration.rs"]
mod own_return_registration;

fn provider_of(svc: &TestServices) -> OidcProviderServiceImpl {
    provider_signing_in_at(svc, None)
}

/// The provider sending a user who must sign in to `login_url`.
fn provider_signing_in_at(svc: &TestServices, login_url: Option<&str>) -> OidcProviderServiceImpl {
    provider_asking(
        svc,
        Arc::new(login_url.map(|url| url::Url::parse(url).unwrap())),
    )
}

/// The provider asking `page` where a user who must sign in goes.
fn provider_asking(svc: &TestServices, page: Arc<dyn SignInPage>) -> OidcProviderServiceImpl {
    OidcProviderServiceImpl::new(svc.auth.clone(), svc.project.clone(), page)
}

fn services() -> (TestServices, OidcProviderServiceImpl) {
    let svc = TestServices::new(MockStorage::new());
    let provider = provider_of(&svc);
    (svc, provider)
}

fn handle(svc: &TestServices) -> Request<IssuerHandleRequest> {
    Request::new(IssuerHandleRequest {
        issuer_handle: svc.issuer.handle.to_string(),
    })
}

/// Discovery lists `private_key_jwt` with the algorithms its assertions may
/// use (RFC 8414 §2 requires the list whenever the method is offered), and
/// never a symmetric or `none` algorithm.
#[tokio::test]
async fn metadata_offers_private_key_jwt_with_its_algorithms() {
    let (svc, provider) = services();
    let metadata: ProviderMetadata = provider
        .get_provider_metadata(handle(&svc))
        .await
        .unwrap()
        .into_inner();
    assert!(
        metadata
            .token_endpoint_auth_methods_supported
            .contains(&"private_key_jwt".to_owned())
    );
    let algorithms = &metadata.token_endpoint_auth_signing_alg_values_supported;
    assert!(algorithms.contains(&"EdDSA".to_owned()));
    assert!(
        !algorithms
            .iter()
            .any(|alg| alg == "none" || alg.starts_with("HS"))
    );
    // Revocation and introspection authenticate a client as the token
    // endpoint does, so they list the method and the same algorithms; left
    // out, RFC 8414 §2 would mean `client_secret_basic` only.
    for (methods, algs) in [
        (
            &metadata.revocation_endpoint_auth_methods_supported,
            &metadata.revocation_endpoint_auth_signing_alg_values_supported,
        ),
        (
            &metadata.introspection_endpoint_auth_methods_supported,
            &metadata.introspection_endpoint_auth_signing_alg_values_supported,
        ),
    ] {
        assert!(methods.contains(&"private_key_jwt".to_owned()));
        assert_eq!(algs, algorithms);
    }
    // Only an authenticated caller introspects (RFC 7662 §2.1).
    assert!(
        !metadata
            .introspection_endpoint_auth_methods_supported
            .contains(&"none".to_owned())
    );
}

/// The metadata names the stored issuer URL byte for byte and puts every
/// endpoint under it (OIDC Discovery 1.0 §4.3, RFC 8414 §3.3).
#[tokio::test]
async fn metadata_is_the_issuers_own() {
    let (svc, provider) = services();
    let metadata: ProviderMetadata = provider
        .get_provider_metadata(handle(&svc))
        .await
        .unwrap()
        .into_inner();
    let issuer = &svc.issuer.canonical_url;

    assert_eq!(&metadata.issuer, issuer);
    assert_eq!(
        metadata.authorization_endpoint,
        format!("{issuer}/oauth2/authorize")
    );
    assert_eq!(metadata.token_endpoint, format!("{issuer}/oauth2/token"));
    assert_eq!(
        metadata.userinfo_endpoint,
        Some(format!("{issuer}/userinfo"))
    );
    assert_eq!(metadata.jwks_uri, format!("{issuer}/jwks"));
    assert_eq!(
        metadata.end_session_endpoint,
        Some(format!("{issuer}/oauth2/end-session"))
    );
    assert_eq!(
        metadata.introspection_endpoint,
        Some(format!("{issuer}/oauth2/introspect"))
    );
    assert_eq!(
        metadata.revocation_endpoint,
        Some(format!("{issuer}/oauth2/revoke"))
    );
    assert_eq!(
        metadata.device_authorization_endpoint,
        Some(format!("{issuer}/oauth2/device"))
    );
    assert_eq!(
        metadata.registration_endpoint,
        Some(format!("{issuer}/oauth2/register"))
    );
    assert_eq!(metadata.subject_types_supported, ["public"]);
    // OIDC Discovery 1.0 §3: RS256 must be listed.
    assert_eq!(
        metadata.id_token_signing_alg_values_supported,
        ["RS256", "EdDSA"]
    );
    assert_eq!(metadata.code_challenge_methods_supported, ["S256"]);
    assert!(metadata.authorization_response_iss_parameter_supported);
}

/// An installation provisioned by a host whose selection generates no RSA
/// key holds an EdDSA issuer key only: its issuer publishes no ordinary OIDC
/// discovery (OIDC Discovery 1.0 §3 requires RS256 listed, and listing it
/// would promise an ID token it cannot sign), refused as a feature not
/// configured, while its key set still serves the key it holds. Bug
/// prevented: discovery advertising RS256 that issuance then refuses.
#[tokio::test]
async fn an_issuer_signing_no_rs256_publishes_no_discovery() {
    use sid_plugin::storage::StorageBackend;
    use tonic_types::StatusExt;
    let storage = MockStorage::new();
    sid_authn::issuer::ensure_local_issuer(
        &storage as &dyn StorageBackend,
        common::rustcrypto_key_manager().as_ref(),
        &url::Url::parse("https://sid.example.com").unwrap(),
        common::test_org(),
    )
    .await
    .expect("the issuer, provisioned with an EdDSA key only");
    let svc = TestServices::new(storage);
    let provider = provider_of(&svc);

    let refused = provider
        .get_provider_metadata(handle(&svc))
        .await
        .expect_err("no discovery without RS256");
    assert_eq!(refused.code(), Code::FailedPrecondition);
    let info = refused.get_error_details().error_info().unwrap().clone();
    assert_eq!(info.reason, "FEATURE_NOT_CONFIGURED");
    assert_eq!(info.metadata.get("feature").unwrap(), "oidc_discovery");

    let jwks: JsonWebKeySet = provider.get_jwks(handle(&svc)).await.unwrap().into_inner();
    assert_eq!(
        jwks.keys
            .iter()
            .map(|key| key.alg.as_str())
            .collect::<Vec<_>>(),
        ["EdDSA"]
    );
}

/// The key set holds this issuer's keys: its Ed25519 key as an OKP JWK and
/// its RSA key as an RSA JWK (RFC 7518 §6.3.1), each as the signer publishes
/// it, and HTTP caches are told how long to keep it.
#[tokio::test]
async fn jwks_holds_the_issuers_signing_key() {
    use sid_authn::jwt::Jwk;
    let (svc, provider) = services();
    let response = provider.get_jwks(handle(&svc)).await.unwrap();
    assert_eq!(
        response.metadata().get("cache-control").unwrap(),
        "public, max-age=3600, stale-while-revalidate=600"
    );
    let jwks: JsonWebKeySet = response.into_inner();

    let signer = svc.issuers.signer(&svc.issuer).await.unwrap();
    assert_eq!(jwks.keys.len(), signer.jwks().keys.len());
    assert_eq!(jwks.keys.len(), 2);
    for key in &jwks.keys {
        let expected = signer
            .jwks()
            .keys
            .iter()
            .find(|published| published.kid() == key.kid)
            .expect("the endpoint serves the signer's keys");
        assert_eq!(key.r#use, "sig");
        match expected {
            Jwk::Okp { x, .. } => {
                assert_eq!(
                    (key.kty.as_str(), key.alg.as_str(), key.crv.as_deref()),
                    ("OKP", "EdDSA", Some("Ed25519"))
                );
                assert_eq!(key.x.as_ref(), Some(x));
                assert!(key.n.is_none() && key.e.is_none());
            }
            Jwk::Rsa { n, e, .. } => {
                assert_eq!((key.kty.as_str(), key.alg.as_str()), ("RSA", "RS256"));
                assert_eq!((key.n.as_ref(), key.e.as_ref()), (Some(n), Some(e)));
                assert!(key.crv.is_none() && key.x.is_none());
            }
        }
    }
}

/// A handle this installation does not have is NOT_FOUND, never another
/// issuer's documents.
#[tokio::test]
async fn unknown_handle_is_not_found() {
    let (_, provider) = services();
    // A well-formed handle of no issuer, and text that is no handle at all.
    for handle in ["0123456789abcdef0123456789abcdef", "not-a-handle"] {
        let unknown = || {
            Request::new(IssuerHandleRequest {
                issuer_handle: handle.into(),
            })
        };
        assert_eq!(
            provider
                .get_provider_metadata(unknown())
                .await
                .unwrap_err()
                .code(),
            Code::NotFound,
            "{handle}"
        );
        assert_eq!(
            provider.get_jwks(unknown()).await.unwrap_err().code(),
            Code::NotFound,
            "{handle}"
        );
    }
}

/// GET `url` with a client carrying this build's TLS provider.
async fn get(url: String) -> reqwest::Response {
    with_tls(sid_plugin::client_builder)
        .build()
        .unwrap()
        .get(url)
        .send()
        .await
        .unwrap()
}

/// The provider behind the transcoder, as the server serves it (the same
/// transcoder, calling the provider in process): returns the HTTP base URL.
async fn over_http(provider: OidcProviderServiceImpl) -> String {
    // No browser call is addressed to an issuer here, so the route's registry
    // is empty.
    serving(
        tonic::service::Routes::new(OidcProviderServiceServer::new(provider)),
        Arc::new(sid_authn::issuer::IssuerRegistry::new(
            Arc::new(MockStorage::new()),
            common::test_key_manager(),
        )),
    )
    .await
}

/// `routes` behind the transcoder, browser calls addressed to an issuer of
/// `issuers`: returns the HTTP base URL.
async fn serving(
    routes: tonic::service::Routes,
    issuers: Arc<sid_authn::issuer::IssuerRegistry>,
) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let proxy = sid_server::serve::http_transcoder(Some("127.0.0.1:0"), None, None)
        .unwrap()
        .expect("a bind address gives a transcoder");
    // The server's own composition of what the transcoder calls.
    let routes = sid_server::serve::transcoder_upstream(
        routes,
        issuers,
        Vec::new(),
        std::sync::Arc::new(sid_infra::route::BrowserSurface::builtin().clone()),
    );
    // Bound before the task starts: a request queues until it is accepted.
    // Serves until the test's runtime ends.
    tokio::spawn(async move {
        sid_infra::http::serve_on(
            &proxy,
            routes,
            listener,
            std::future::pending(),
            Duration::from_secs(1),
        )
        .await
        .unwrap()
    });
    format!("http://{addr}")
}

/// Over HTTP both discovery locations answer the same document, with the
/// registered metadata names (OIDC Discovery 1.0 §3, RFC 8414 §2, §3).
#[tokio::test]
async fn discovery_over_http_uses_the_registered_names() {
    let (svc, provider) = services();
    let base = over_http(provider).await;
    let handle = svc.issuer.handle.to_string();
    let issuer = &svc.issuer.canonical_url;

    let oidc: Value = get(format!(
        "{base}/i/{handle}/.well-known/openid-configuration"
    ))
    .await
    .error_for_status()
    .unwrap()
    .json()
    .await
    .unwrap();
    let rfc8414: Value = get(format!(
        "{base}/.well-known/oauth-authorization-server/i/{handle}"
    ))
    .await
    .error_for_status()
    .unwrap()
    .json()
    .await
    .unwrap();

    assert_eq!(oidc, rfc8414);
    assert_eq!(oidc["issuer"], json!(issuer));
    assert_eq!(oidc["jwks_uri"], json!(format!("{issuer}/jwks")));
    assert_eq!(
        oidc["token_endpoint"],
        json!(format!("{issuer}/oauth2/token"))
    );
    assert_eq!(oidc["subject_types_supported"], json!(["public"]));
    assert_eq!(
        oidc["authorization_response_iss_parameter_supported"],
        json!(true)
    );
    assert!(
        oidc.get("jwksUri").is_none(),
        "a ProtoJSON name leaked: {oidc}"
    );
}

/// Services whose installation base issuer is root-addressed, as a server
/// start provisions it; the harness reads the stored issuer back.
async fn root_services() -> (TestServices, OidcProviderServiceImpl) {
    root_services_over(MockStorage::new()).await
}

/// [`root_services`] over `storage`.
async fn root_services_over(storage: MockStorage) -> (TestServices, OidcProviderServiceImpl) {
    sid_authn::issuer::ensure_base_issuer(
        &storage,
        common::test_key_manager().as_ref(),
        &url::Url::parse("https://sid.example.com").unwrap(),
        common::test_org(),
    )
    .await
    .unwrap();
    let svc = TestServices::new(storage);
    let provider = provider_of(&svc);
    (svc, provider)
}

/// The installation's root-addressed base issuer answers discovery at the
/// root, both locations naming it exactly, every advertised endpoint is a
/// served root path, and the same documents are not served under its
/// handle, where they would name another URL than the one fetched (OIDC
/// Discovery 1.0 §4.3, RFC 8414 §3.3).
#[tokio::test]
async fn the_root_issuer_is_discovered_at_the_root() {
    let (svc, provider) = root_services().await;
    assert_eq!(svc.issuer.canonical_url, "https://sid.example.com");
    let base = over_http(provider).await;

    let oidc: Value = get(format!("{base}/.well-known/openid-configuration"))
        .await
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let rfc8414: Value = get(format!("{base}/.well-known/oauth-authorization-server"))
        .await
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(oidc, rfc8414);
    assert_eq!(oidc["issuer"], json!("https://sid.example.com"));
    assert_eq!(
        oidc["token_endpoint"],
        json!("https://sid.example.com/oauth2/token")
    );

    for (name, endpoint) in oidc.as_object().unwrap() {
        if !(name.ends_with("_endpoint") || name == "jwks_uri") {
            continue;
        }
        let url = url::Url::parse(endpoint.as_str().unwrap()).unwrap();
        assert_ne!(
            get(format!("{base}{}", url.path())).await.status(),
            reqwest::StatusCode::NOT_FOUND,
            "{name}: {endpoint} is not served"
        );
    }
    let jwks: Value = get(format!("{base}/jwks"))
        .await
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    // The root issuer's EdDSA and RS256 keys.
    assert_eq!(jwks["keys"].as_array().unwrap().len(), 2);

    let handle = svc.issuer.handle.to_string();
    for path in [
        format!("/i/{handle}/.well-known/openid-configuration"),
        format!("/.well-known/oauth-authorization-server/i/{handle}"),
        format!("/i/{handle}/jwks"),
    ] {
        assert_eq!(
            get(format!("{base}{path}")).await.status(),
            reqwest::StatusCode::NOT_FOUND,
            "{path}"
        );
    }
}

/// Where the installation's base issuer is scoped (`/i/<handle>`), the root
/// route names no issuer: it never stands in for that one or another.
#[tokio::test]
async fn the_root_route_names_no_scoped_issuer() {
    let (svc, provider) = services();
    assert!(
        svc.issuer
            .canonical_url
            .ends_with(&format!("/i/{}", svc.issuer.handle))
    );
    let base = over_http(provider).await;
    for path in [
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
        "/jwks",
    ] {
        assert_eq!(
            get(format!("{base}{path}")).await.status(),
            reqwest::StatusCode::NOT_FOUND,
            "{path}"
        );
    }
}

/// The token endpoint of a root-addressed base issuer serves its clients at
/// the root path, and its handle path reaches no issuer: the client is
/// unknown there (RFC 6749 §5.2), never served by the root issuer.
#[tokio::test]
async fn the_root_issuers_token_endpoint_is_at_the_root() {
    let (svc, provider) = root_services_over(
        MockStorage::new().with_client(confidential_client("service", SERVICE_SECRET)),
    )
    .await;
    let base = over_http(provider).await;
    let grant = [("grant_type", "client_credentials")];
    let basic = Some(("service", SERVICE_SECRET));

    let issued = post_form(&format!("{base}/oauth2/token"), &grant, basic).await;
    assert_eq!(issued.status(), 200);
    let issued: Value = issued.json().await.unwrap();
    assert!(issued["access_token"].is_string(), "{issued}");

    let scoped = post_form(
        &format!("{base}/i/{}/oauth2/token", svc.issuer.handle),
        &grant,
        basic,
    )
    .await;
    assert_oauth_error(scoped, 401, "invalid_client").await;
}

/// Every endpoint the discovery document advertises is a route the
/// transcoder serves: a client following discovery never meets a path the
/// server does not have (RFC 8414 §2). A path no route answers is 404; a
/// served one answers its handler, or 405 for another method.
#[tokio::test]
async fn advertised_endpoints_are_served() {
    let (svc, provider) = services();
    let base = over_http(provider).await;
    let handle = svc.issuer.handle.to_string();
    let issuer = url::Url::parse(&svc.issuer.canonical_url).unwrap();

    let discovery: Value = get(format!(
        "{base}/i/{handle}/.well-known/openid-configuration"
    ))
    .await
    .error_for_status()
    .unwrap()
    .json()
    .await
    .unwrap();
    let endpoints: Vec<(&String, &str)> = discovery
        .as_object()
        .unwrap()
        .iter()
        .filter(|(name, _)| name.ends_with("_endpoint") || *name == "jwks_uri")
        .map(|(name, value)| (name, value.as_str().unwrap()))
        .collect();
    assert!(
        endpoints.iter().any(|(name, _)| *name == "token_endpoint"),
        "{discovery}"
    );
    // The probe tells a missing route apart.
    assert_eq!(
        get(format!("{base}/i/{handle}/oauth2/not-an-endpoint"))
            .await
            .status(),
        reqwest::StatusCode::NOT_FOUND
    );
    for (name, endpoint) in endpoints {
        let url = url::Url::parse(endpoint).unwrap();
        assert_eq!(url.origin(), issuer.origin(), "{name}: {endpoint}");
        let response = get(format!("{base}{}", url.path())).await;
        assert_ne!(
            response.status(),
            reqwest::StatusCode::NOT_FOUND,
            "{name}: {endpoint} is not served"
        );
    }
}

/// Over HTTP the key set is a JWK Set with the registered member names, and
/// carries the cache lifetime: an RSA key has `n` and `e` and no OKP
/// members, an OKP key the reverse (RFC 7517 §4).
#[tokio::test]
async fn jwks_over_http_is_a_jwk_set() {
    let (svc, provider) = services();
    // Newest generation first: the issuer's RS256 key, generation 2.
    let kid = svc.issuers.keys(&svc.issuer).await.unwrap()[1]
        .key_id
        .clone();
    let base = over_http(provider).await;

    let response = get(format!("{base}/i/{}/jwks", svc.issuer.handle))
        .await
        .error_for_status()
        .unwrap();
    assert_eq!(
        response.headers().get("cache-control").unwrap(),
        "public, max-age=3600, stale-while-revalidate=600"
    );
    let jwks: Value = response.json().await.unwrap();
    assert_eq!(jwks["keys"][0]["kid"], json!(kid));
    let keys = jwks["keys"].as_array().unwrap();
    for key in keys {
        assert_eq!(key["use"], json!("sig"));
        let members = |names: &[&str]| names.iter().all(|name| key.get(*name).is_some());
        let none = |names: &[&str]| names.iter().all(|name| key.get(*name).is_none());
        match key["kty"].as_str().unwrap() {
            "OKP" => assert!(members(&["crv", "x"]) && none(&["n", "e"]), "{key}"),
            "RSA" => {
                assert_eq!(key["alg"], json!("RS256"));
                assert!(members(&["n", "e"]) && none(&["crv", "x"]), "{key}");
            }
            other => panic!("unexpected kty {other}"),
        }
    }
    assert_eq!(keys.len(), 2);
}

// ── UserInfo ───────────────────────────────────────────────────────────

/// RFC 7638 thumbprint of the test ES256 key that signs DPoP proofs.
const TEST_JKT: &str = "IzldvVrK202QRbmgX2y6_CaeNdfk9cCd6-2B-mLPdBA";

/// A signed-in user: a profile with a verified primary email and its stored
/// session, behind the services.
struct SignedIn {
    svc: TestServices,
    provider: OidcProviderServiceImpl,
    profile: sid_core::models::Profile,
    session: sid_core::models::Session,
    /// The browser's `Cookie` header for this session, as the sign-in
    /// ceremony set it.
    cookie: String,
}

/// The `Cookie` header a browser sends for `secret`, held in the cookie of
/// `svc`'s issuer.
fn cookie_of(svc: &TestServices, secret: &sid_authn::browser_session::BrowserSecret) -> String {
    svc.auth
        .browser_cookie()
        .set(secret, 3600)
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

async fn signed_in() -> SignedIn {
    signed_in_on(false, None).await
}

/// A signed-in user of an authority whose base issuer is root-addressed when
/// `root` and whose host admits the local sign-in as `admission` decides,
/// when given.
async fn signed_in_on(
    root: bool,
    admission: Option<Arc<dyn sid_authn::login_policy::LocalSignInAdmission>>,
) -> SignedIn {
    signed_in_with(root, |storage| TestServices::admitting(storage, admission)).await
}

/// As [`signed_in_on`], at the authority `services` builds.
async fn signed_in_with(
    root: bool,
    services: impl FnOnce(MockStorage) -> TestServices,
) -> SignedIn {
    let mut profile = sid_core::models::Profile::new(Some("alice"));
    profile.given_name = Some("Alice".into());
    profile.family_name = Some("Smith".into());
    let mut session = sid_core::models::Session::new(
        profile.id,
        None,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    let secret = sid_authn::browser_session::BrowserSecret::generate();
    // As a sign-in stores it: the session's CSRF token, which the consent
    // interaction binds its values to.
    session.browser_csrf = Some(sid_authn::browser_session::BrowserCsrf::generate());
    let storage = MockStorage::new().with_profile(profile.clone());
    if root {
        sid_authn::issuer::ensure_base_issuer(
            &storage,
            common::test_key_manager().as_ref(),
            &url::Url::parse("https://sid.example.com").unwrap(),
            common::test_org(),
        )
        .await
        .unwrap();
    }
    let svc = services(storage);
    session.browser_secret_hash = Some(svc.auth.browser_cookie().session_hash(&secret));
    svc.storage
        .create_session(
            &session,
            sid_core::models::AuditEntry::system("test", "session").into(),
        )
        .await
        .unwrap();
    let now = jiff::Timestamp::now();
    svc.storage
        .create_profile_email(
            &sid_core::models::ProfileEmail {
                id: sid_core::models::ProfileEmailId::new(),
                profile_id: profile.id,
                email: "alice@sid.example.com".into(),
                label: sid_core::models::EmailLabel::Personal,
                custom_label: None,
                is_primary: true,
                verified: true,
                verified_at: Some(now),
                code_confirmed_at: None,
                created_at: now,
                updated_at: now,
            },
            sid_core::models::AuditEntry::system("test", "email").into(),
        )
        .await
        .unwrap();
    let provider = provider_of(&svc);
    let cookie = cookie_of(&svc, &secret);
    SignedIn {
        svc,
        provider,
        profile,
        session,
        cookie,
    }
}

impl SignedIn {
    /// An access token the issuer gives the test client for this session and
    /// its UserInfo resource, with `sub` = the ProfileId (the installation's
    /// own application).
    async fn token(&self, scopes: &[&str], jkt: Option<&str>) -> String {
        self.token_for(&self.endpoint(), scopes, jkt).await
    }

    /// An access token like [`Self::token`] for the resource `audience`.
    async fn token_for(&self, audience: &str, scopes: &[&str], jkt: Option<&str>) -> String {
        // The client the token is issued to is registered, as an issued
        // token's client always is: UserInfo answers only a subject its hop
        // still gives the Profile at that client.
        if self
            .svc
            .storage
            .get_oauth2_client("test-client")
            .await
            .unwrap()
            .is_none()
        {
            common::store_client(&*self.svc.storage, &common::test_client())
                .await
                .unwrap();
        }
        let signer = self.svc.issuers.signer(&self.svc.issuer).await.unwrap();
        let scopes: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
        let binding = jkt.map(sid_core::models::dpop::DPopBinding::new);
        self.svc
            .jwt
            .issuance()
            .access_token_signed_by(
                signer.as_ref(),
                sid_authn::jwt::TokenAudience::Resource {
                    indicator: audience,
                    client_id: "test-client",
                    grant: sid_authn::jwt::UserGrant::Delegated,
                },
                &self.profile.id.to_string(),
                None,
                &self.profile.roles,
                &self.session,
                &scopes,
                binding.as_ref(),
                None,
            )
            .unwrap()
    }

    fn endpoint(&self) -> String {
        format!("{}/userinfo", self.svc.issuer.canonical_url)
    }

    fn request(
        &self,
        authorization: Option<&str>,
        dpop: Option<&str>,
    ) -> Request<IssuerHandleRequest> {
        let mut request = handle(&self.svc);
        if let Some(value) = authorization {
            request
                .metadata_mut()
                .insert("authorization", value.parse().unwrap());
        }
        if let Some(proof) = dpop {
            request
                .metadata_mut()
                .insert("dpop", proof.parse().unwrap());
        }
        request
    }
}

/// A DPoP proof by the test ES256 key for `htm htu`, naming `token`.
fn dpop_proof(htm: &str, htu: &str, token: &str) -> String {
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    let jwk: jsonwebtoken::jwk::Jwk = serde_json::from_value(json!({
        "kty": "EC", "crv": "P-256",
        "x": "b0K7RgRe5HiYfkZuCqJFDTDaIAkBIkVOP3xIggAghyc",
        "y": "01y9J7CAYH9p1uB6va3wvUKXiyIlFK_fm2NJckH7xcQ",
    }))
    .unwrap();
    let mut header = Header::new(Algorithm::ES256);
    header.typ = Some("dpop+jwt".into());
    header.jwk = Some(jwk);
    let claims = json!({
        "jti": uuid::Uuid::now_v7().to_string(),
        "htm": htm,
        "htu": htu,
        "iat": jiff::Timestamp::now().as_second(),
        "ath": sid_authn::dpop::access_token_hash(token),
    });
    let key = EncodingKey::from_ec_pem(include_bytes!(
        "../../sid-authn/tests/fixtures/test_es256_private.pem"
    ))
    .unwrap();
    encode(&header, &claims, &key).unwrap()
}

fn challenges(status: &tonic::Status) -> Vec<String> {
    status
        .metadata()
        .get_all("www-authenticate")
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect()
}

/// UserInfo answers the holder's approved disclosure to the token's client
/// for the claims the scopes ask for, never the live Profile (consent-flow.md,
/// OIDC scope requests; OIDC Core 1.0 §5.3.2, §5.4). On a filled Profile:
/// without consent, or with `openid` alone, only `sub`; with consent, the
/// approved values, a claim not shared absent; and a later Profile edit
/// does not change what was approved. Before, UserInfo filled every scope's
/// claims from the current Profile whatever the holder chose.
#[tokio::test]
async fn user_info_answers_the_approved_disclosure_only() {
    use sid_core::models::{ClaimType, ConsentMode, ConsentRecord, DisclosedValue};
    let user = signed_in().await;
    let token = user.token(&["openid", "profile", "email"], None).await;
    let read = |token: String| {
        let request = user.request(Some(&format!("Bearer {token}")), None);
        async {
            user.provider
                .get_user_info(request)
                .await
                .unwrap()
                .into_inner()
        }
    };

    let before = read(token.clone()).await;
    assert_eq!(before.sub, user.profile.id.to_string());
    assert!(before.given_name.is_none() && before.email.is_none());
    assert!(before.preferred_username.is_none() && before.name.is_none());

    let mut consent = ConsentRecord::new(user.profile.id, "test-client");
    consent.grant_claim("given_name", ClaimType::Data, ConsentMode::Static);
    consent.grant_claim("email", ClaimType::Data, ConsentMode::Static);
    consent.grants[0].disclosed = Some(DisclosedValue {
        value: "Alice".into(),
        verified: None,
    });
    consent.grants[1].disclosed = Some(DisclosedValue {
        value: "alice@sid.example.com".into(),
        verified: Some(true),
    });
    consent.as_requested().unwrap().grant();
    user.svc
        .storage
        .create_consent(
            &consent,
            sid_core::models::AuditEntry::system("test", "consent").into(),
        )
        .await
        .unwrap();
    let mut renamed = user.profile.clone();
    renamed.given_name = Some("Alicia".into());
    user.svc
        .storage
        .update_profile(
            &renamed,
            sid_core::models::AuditEntry::system("test", "rename").into(),
        )
        .await
        .unwrap();

    let after = read(token).await;
    assert_eq!(
        after.given_name.as_deref(),
        Some("Alice"),
        "the approved value"
    );
    assert_eq!(after.email.as_deref(), Some("alice@sid.example.com"));
    assert_eq!(after.email_verified, Some(true));
    assert!(after.family_name.is_none(), "not shared");
    assert!(after.preferred_username.is_none() && after.phone_number.is_none());

    let openid_only = read(user.token(&["openid"], None).await).await;
    assert!(openid_only.given_name.is_none() && openid_only.email.is_none());
}

/// A Profile edit reaches UserInfo only through a subscription, as a whole
/// replacement: a subscribed name changed alone is delivered; beside a
/// changed snapshot field nothing is, and the recipient keeps the approved
/// snapshot until the holder reviews it (identity-model.md, recipient
/// disclosure; consent-flow.md, claim update propagation).
#[tokio::test]
async fn user_info_delivers_subscribed_changes_only_whole() {
    use sid_core::models::{ClaimType, ConsentMode, ConsentRecord, DisclosedValue};
    let name_after_rename = |shares: &'static [(&'static str, ConsentMode, &'static str)]| async move {
        let user = signed_in().await;
        let token = user.token(&["openid", "profile"], None).await;
        let mut consent = ConsentRecord::new(user.profile.id, "test-client");
        for (name, mode, value) in shares {
            consent.grant_claim(*name, ClaimType::Data, *mode);
            if let Some(grant) = consent.grants.last_mut() {
                grant.disclosed = Some(DisclosedValue {
                    value: (*value).into(),
                    verified: None,
                });
            }
        }
        consent.as_requested().unwrap().grant();
        user.svc
            .storage
            .create_consent(
                &consent,
                sid_core::models::AuditEntry::system("test", "consent").into(),
            )
            .await
            .unwrap();
        let mut renamed = user.profile.clone();
        renamed.given_name = Some("Alicia".into());
        user.svc
            .storage
            .update_profile(
                &renamed,
                sid_core::models::AuditEntry::system("test", "rename").into(),
            )
            .await
            .unwrap();
        let request = user.request(Some(&format!("Bearer {token}")), None);
        user.provider
            .get_user_info(request)
            .await
            .unwrap()
            .into_inner()
            .given_name
    };

    assert_eq!(
        name_after_rename(&[("given_name", ConsentMode::Subscribed, "Alice")])
            .await
            .as_deref(),
        Some("Alicia")
    );
    assert_eq!(
        name_after_rename(&[
            ("given_name", ConsentMode::Subscribed, "Alice"),
            ("family_name", ConsentMode::Static, "Before"),
        ])
        .await
        .as_deref(),
        Some("Alice")
    );
}

/// A delivery whose commit landed but whose reply was lost has an unknown
/// outcome: UserInfo answers the consent read again, the delivered value;
/// when the consent cannot be read again, it fails rather than disclose
/// from the copy read before the delivery.
#[tokio::test]
async fn a_lost_delivery_reply_answers_what_was_committed() {
    use sid_core::models::{ClaimType, ConsentMode, ConsentRecord, DisclosedValue};
    let after_lost_reply = |then_unreadable: bool| async move {
        let user = signed_in().await;
        let token = user.token(&["openid", "profile"], None).await;
        let mut consent = ConsentRecord::new(user.profile.id, "test-client");
        consent.grant_claim("given_name", ClaimType::Data, ConsentMode::Subscribed);
        consent.grants[0].disclosed = Some(DisclosedValue {
            value: "Alice".into(),
            verified: None,
        });
        consent.as_requested().unwrap().grant();
        user.svc
            .storage
            .create_consent(
                &consent,
                sid_core::models::AuditEntry::system("test", "consent").into(),
            )
            .await
            .unwrap();
        let mut renamed = user.profile.clone();
        renamed.given_name = Some("Alicia".into());
        user.svc
            .storage
            .update_profile(
                &renamed,
                sid_core::models::AuditEntry::system("test", "rename").into(),
            )
            .await
            .unwrap();
        user.svc
            .mock_storage
            .lose_next_delivery_reply(then_unreadable);
        let request = user.request(Some(&format!("Bearer {token}")), None);
        user.provider.get_user_info(request).await
    };

    let answered = after_lost_reply(false).await.unwrap().into_inner();
    assert_eq!(answered.given_name.as_deref(), Some("Alicia"));
    assert!(after_lost_reply(true).await.is_err());
}

/// Without a token both schemes are offered, without an error code
/// (RFC 6750 §3, RFC 9449 §7.1).
#[tokio::test]
async fn user_info_without_a_token_offers_both_schemes() {
    let user = signed_in().await;
    let err = user
        .provider
        .get_user_info(user.request(None, None))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);
    let offered = challenges(&err);
    assert_eq!(offered[0], "Bearer");
    assert!(offered[1].starts_with("DPoP algs=\""), "{offered:?}");
}

/// A sign-in token of the installation is not one this issuer signed for an
/// application: refused as an invalid token.
#[tokio::test]
async fn user_info_refuses_a_token_of_another_issuer() {
    let user = signed_in().await;
    let sign_in = common::issue_token(&user.svc.jwt, &user.profile, &["openid".to_string()]);
    let err = user
        .provider
        .get_user_info(user.request(Some(&format!("Bearer {sign_in}")), None))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);
    assert_eq!(challenges(&err), [r#"Bearer error="invalid_token""#]);
}

/// A token this issuer signed for another resource is not a UserInfo
/// credential: an application's access token is never forwarded to UserInfo
/// (RFC 9068 §4 audience check, RFC 6750 §3.1 `invalid_token`).
#[tokio::test]
async fn user_info_refuses_a_token_for_another_resource() {
    let user = signed_in().await;
    let orders = user
        .token_for("https://resources.example/orders", &["openid"], None)
        .await;
    let err = user
        .provider
        .get_user_info(user.request(Some(&format!("Bearer {orders}")), None))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);
    assert_eq!(challenges(&err), [r#"Bearer error="invalid_token""#]);
}

/// A token not issued for OpenID Connect is refused with insufficient_scope
/// (RFC 6750 §3.1).
#[tokio::test]
async fn user_info_needs_the_openid_scope() {
    let user = signed_in().await;
    let token = user.token(&["profile"], None).await;
    let err = user
        .provider
        .get_user_info(user.request(Some(&format!("Bearer {token}")), None))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
    assert_eq!(
        challenges(&err),
        [r#"Bearer error="insufficient_scope", scope="openid""#]
    );
}

/// A token whose session is gone answers nothing about the user.
#[tokio::test]
async fn user_info_refuses_an_ended_session() {
    let user = signed_in().await;
    let token = user.token(&["openid"], None).await;
    user.svc
        .storage
        .delete_session(
            user.session.id,
            &sid_core::models::SessionEnd::new(
                sid_core::models::RevocationReason::UserRequested,
                "test",
            ),
            sid_core::models::AuditEntry::system("test", "logout").into(),
        )
        .await
        .unwrap();
    let err = user
        .provider
        .get_user_info(user.request(Some(&format!("Bearer {token}")), None))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);
}

/// The native gRPC address of a UserInfo RPC: what its proof names.
fn user_info_rpc(method: &str) -> String {
    format!("https://sid.example.com/sid.v1.authn.OidcProviderService/{method}")
}

/// A key-bound token is accepted only under DPoP with its proof for this
/// request: as a bearer token it is refused; a gRPC call's proof names the
/// RPC, so the GetUserInfo proof does not open PostUserInfo, nor does the
/// REST endpoint's proof open the RPC (RFC 9449 §4.3, §7.1).
#[tokio::test]
async fn user_info_honours_the_key_binding() {
    let user = signed_in().await;
    let token = user.token(&["openid"], Some(TEST_JKT)).await;

    let err = user
        .provider
        .get_user_info(user.request(Some(&format!("Bearer {token}")), None))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);
    assert_eq!(challenges(&err), [r#"DPoP error="invalid_token""#]);

    let get_proof = dpop_proof("POST", &user_info_rpc("GetUserInfo"), &token);
    let info = user
        .provider
        .get_user_info(user.request(Some(&format!("DPoP {token}")), Some(&get_proof)))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(info.sub, user.profile.id.to_string());

    for (case, proof) in [
        (
            "another RPC's proof",
            dpop_proof("POST", &user_info_rpc("GetUserInfo"), &token),
        ),
        (
            "the REST endpoint's proof",
            dpop_proof("POST", &user.endpoint(), &token),
        ),
    ] {
        let err = user
            .provider
            .post_user_info(user.request(Some(&format!("DPoP {token}")), Some(&proof)))
            .await
            .unwrap_err();
        assert_eq!(
            challenges(&err),
            [r#"DPoP error="invalid_dpop_proof""#],
            "{case}"
        );
    }
}

/// When a proof's single use cannot be recorded, the request is not admitted
/// and the caller is told to retry: the proof itself was not found wrong.
#[tokio::test]
async fn user_info_without_the_replay_record_is_unavailable() {
    let user = signed_in().await;
    let token = user.token(&["openid"], Some(TEST_JKT)).await;
    let provider = provider_of(&user.svc);
    user.svc.mock_storage.fail_admissions("dpop-jti");
    let proof = dpop_proof("POST", &user_info_rpc("GetUserInfo"), &token);
    let err = provider
        .get_user_info(user.request(Some(&format!("DPoP {token}")), Some(&proof)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unavailable, "{err:?}");
}

/// Over HTTP, through the transcoder the server embeds, a proof names the
/// REST request as received at the configured origin: GET and POST each with
/// their own proof, never one for the other method or for the RPC, and never
/// a proof used twice (RFC 9449 §4.3, §11.1).
#[tokio::test]
async fn user_info_key_binding_over_http() {
    let user = signed_in().await;
    let token = user.token(&["openid"], Some(TEST_JKT)).await;
    let url = format!(
        "{}/i/{}/userinfo",
        over_http(provider_of(&user.svc)).await,
        user.svc.issuer.handle
    );
    let client = with_tls(sid_plugin::client_builder).build().unwrap();
    let call = |method: &str, proof: &str| {
        let request = match method {
            "GET" => client.get(&url),
            _ => client.post(&url).body(""),
        };
        request
            .header("authorization", format!("DPoP {token}"))
            .header("dpop", proof)
            .send()
    };

    for method in ["GET", "POST"] {
        let proof = dpop_proof(method, &user.endpoint(), &token);
        let response = call(method, &proof).await.unwrap();
        assert_eq!(response.status(), 200, "{method}");
        let replayed = call(method, &proof).await.unwrap();
        assert_eq!(replayed.status(), 401, "{method} replayed");
    }
    for (case, method, proof) in [
        (
            "a GET proof on POST",
            "POST",
            dpop_proof("GET", &user.endpoint(), &token),
        ),
        (
            "the RPC's proof",
            "GET",
            dpop_proof("POST", &user_info_rpc("GetUserInfo"), &token),
        ),
        (
            "a proof for the listener's own address",
            "GET",
            dpop_proof("GET", &url, &token),
        ),
    ] {
        let response = call(method, &proof).await.unwrap();
        assert_eq!(response.status(), 401, "{case}");
    }
}

/// Over HTTP, GET and POST answer the claims with their registered names,
/// and a refusal is a 401 carrying the challenge (RFC 6750 §3).
#[tokio::test]
async fn user_info_over_http() {
    use sid_core::models::{ClaimType, ConsentMode, ConsentRecord, DisclosedValue};
    let user = signed_in().await;
    // The holder shared the email with the test client.
    let mut consent = ConsentRecord::new(user.profile.id, "test-client");
    consent.grant_claim("email", ClaimType::Data, ConsentMode::Static);
    consent.grants[0].disclosed = Some(DisclosedValue {
        value: "alice@sid.example.com".into(),
        verified: Some(true),
    });
    consent.as_requested().unwrap().grant();
    user.svc
        .storage
        .create_consent(
            &consent,
            sid_core::models::AuditEntry::system("test", "consent").into(),
        )
        .await
        .unwrap();
    let token = user.token(&["openid", "email"], None).await;
    let url = format!(
        "{}/i/{}/userinfo",
        over_http(provider_of(&user.svc)).await,
        user.svc.issuer.handle
    );
    let client = with_tls(sid_plugin::client_builder).build().unwrap();

    for request in [client.get(&url), client.post(&url).body("")] {
        let response = request.bearer_auth(&token).send().await.unwrap();
        assert_eq!(response.status(), 200);
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["sub"], json!(user.profile.id.to_string()));
        assert_eq!(body["email_verified"], json!(true));
        assert!(body.get("given_name").is_none(), "{body}");
        assert!(body.get("emailVerified").is_none(), "{body}");
    }

    let refused = client.get(&url).send().await.unwrap();
    assert_eq!(refused.status(), 401);
    assert!(
        refused
            .headers()
            .get_all("www-authenticate")
            .iter()
            .any(|v| v == "Bearer"),
        "{:?}",
        refused.headers()
    );
}

// ── OAuth endpoints in their HTTP form ─────────────────────────────────

const SERVICE_SECRET: &str = "service-client-secret";
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// A confidential client `client_id` registered for HTTP Basic with `secret`
/// and the client_credentials grant.
fn confidential_client(client_id: &str, secret: &str) -> sid_core::models::OAuth2Client {
    let mut client = common::test_client();
    client.client_id = client_id.into();
    client.client_secret_hash = Some(
        sid_authn::oauth2::OAuth2Server::hash_client_secret(secret)
            .unwrap()
            .into_bytes(),
    );
    client.token_endpoint_auth_method =
        sid_core::models::TokenEndpointAuthMethod::ClientSecretBasic;
    client.grant_types = vec!["client_credentials".into()];
    client
}

const OTHER_SECRET: &str = "other-client-secret";

/// The installation's issuer behind the transcoder, with confidential clients
/// `service` and `other` registered for HTTP Basic and a public device client
/// `device-app`.
async fn oauth_endpoints() -> (TestServices, String) {
    let mut device = common::test_client();
    device.client_id = "device-app".into();
    device.grant_types = vec![DEVICE_GRANT.into()];
    let svc = TestServices::new(
        MockStorage::new()
            .with_client(confidential_client("service", SERVICE_SECRET))
            .with_client(confidential_client("other", OTHER_SECRET))
            .with_client(device),
    );
    let base = over_http(provider_of(&svc)).await;
    let endpoints = format!("{base}/i/{}/oauth2", svc.issuer.handle);
    (svc, endpoints)
}

/// POST `pairs` as `application/x-www-form-urlencoded` (RFC 6749 §3.2), with
/// HTTP Basic client authentication when given.
async fn post_form(
    url: &str,
    pairs: &[(&str, &str)],
    basic: Option<(&str, &str)>,
) -> reqwest::Response {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    let mut request = with_tls(sid_plugin::client_builder)
        .build()
        .unwrap()
        .post(url)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body);
    if let Some((id, secret)) = basic {
        request = request.basic_auth(id, Some(secret));
    }
    request.send().await.unwrap()
}

/// An RFC 6749 §5.2 error answer: `status`, a JSON body whose `error` is
/// `error`, and nothing of the gRPC error shape.
async fn assert_oauth_error(response: reqwest::Response, status: u16, error: &str) -> Value {
    assert_eq!(response.status(), status);
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"], json!(error), "{body}");
    assert!(
        body.get("code").is_none() && body.get("details").is_none(),
        "{body}"
    );
    body
}

/// The token endpoint speaks RFC 6749 over HTTP: a form in, §5.1 JSON out
/// with `no-store`, numbers as numbers; HTTP Basic authenticates the client
/// (§2.3.1) and its failure is a 401 with a Basic challenge (§5.2).
#[tokio::test]
async fn token_endpoint_over_http() {
    let (_svc, endpoints) = oauth_endpoints().await;
    let token_url = format!("{endpoints}/token");

    let issued = post_form(
        &token_url,
        &[("grant_type", "client_credentials")],
        Some(("service", SERVICE_SECRET)),
    )
    .await;
    assert_eq!(issued.status(), 200);
    assert_eq!(issued.headers().get("cache-control").unwrap(), "no-store");
    assert_eq!(issued.headers().get("pragma").unwrap(), "no-cache");
    assert!(
        issued.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("application/json")
    );
    let body: Value = issued.json().await.unwrap();
    assert!(body["access_token"].is_string(), "{body}");
    assert_eq!(body["token_type"], json!("Bearer"));
    assert!(body["expires_in"].is_u64(), "{body}");
    assert!(body.get("refresh_token").is_none(), "{body}");

    let refused = post_form(
        &token_url,
        &[("grant_type", "client_credentials")],
        Some(("service", "wrong")),
    )
    .await;
    let challenge = refused
        .headers()
        .get("www-authenticate")
        .expect("a Basic challenge")
        .to_str()
        .unwrap()
        .to_string();
    assert!(challenge.starts_with("Basic "), "{challenge}");
    assert_oauth_error(refused, 401, "invalid_client").await;

    let unsupported = post_form(&token_url, &[("grant_type", "password")], None).await;
    assert_oauth_error(unsupported, 400, "unsupported_grant_type").await;
}

/// A request with two `DPoP` headers is refused (RFC 9449 §4.3 step 1): both
/// reach the token endpoint through the transcoder, which must not keep one.
#[tokio::test]
async fn token_endpoint_refuses_two_dpop_headers_over_http() {
    let (svc, endpoints) = oauth_endpoints().await;
    // A proof valid on its own: a transcoder that forwarded only the first
    // header would let the request through.
    let valid = dpop_proof(
        "POST",
        &format!("{}/oauth2/token", svc.issuer.canonical_url),
        "unused",
    );
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "client_credentials")
        .finish();
    let response = with_tls(sid_plugin::client_builder)
        .build()
        .unwrap()
        .post(format!("{endpoints}/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("dpop", valid)
        .header("dpop", "d.e.f")
        .basic_auth("service", Some(SERVICE_SECRET))
        .body(body)
        .send()
        .await
        .unwrap();
    assert_oauth_error(response, 400, "invalid_dpop_proof").await;
}

/// The token endpoint reads only its form (RFC 6749 §3.2): another content
/// type, or a parameter sent twice, is `invalid_request`.
#[tokio::test]
async fn token_endpoint_reads_only_its_form() {
    let (_svc, endpoints) = oauth_endpoints().await;
    let token_url = format!("{endpoints}/token");

    let json_body = with_tls(sid_plugin::client_builder)
        .build()
        .unwrap()
        .post(&token_url)
        .header("content-type", "application/json")
        .body(r#"{"grant_type":"client_credentials"}"#)
        .send()
        .await
        .unwrap();
    assert_oauth_error(json_body, 400, "invalid_request").await;

    let repeated = post_form(
        &token_url,
        &[
            ("grant_type", "client_credentials"),
            ("grant_type", "client_credentials"),
        ],
        Some(("service", SERVICE_SECRET)),
    )
    .await;
    assert_oauth_error(repeated, 400, "invalid_request").await;
}

/// The device flow over HTTP: the device authorization endpoint answers
/// RFC 8628 §3.2 JSON with numbers as numbers, and the token endpoint's
/// device_code grant answers `authorization_pending` until the user decides
/// (RFC 8628 §3.5).
#[tokio::test]
async fn device_flow_over_http() {
    let (_svc, endpoints) = oauth_endpoints().await;

    let started = post_form(
        &format!("{endpoints}/device"),
        &[("client_id", "device-app"), ("scope", "openid")],
        None,
    )
    .await;
    assert_eq!(started.status(), 200);
    let started: Value = started.json().await.unwrap();
    let device_code = started["device_code"].as_str().unwrap().to_string();
    assert!(started["user_code"].is_string(), "{started}");
    assert!(started["verification_uri"].is_string(), "{started}");
    assert!(started["expires_in"].is_u64(), "{started}");
    assert!(started["interval"].is_u64(), "{started}");

    let pending = post_form(
        &format!("{endpoints}/token"),
        &[
            ("grant_type", DEVICE_GRANT),
            ("device_code", &device_code),
            ("client_id", "device-app"),
        ],
        None,
    )
    .await;
    assert_oauth_error(pending, 400, "authorization_pending").await;
}

const TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
const EXCHANGE_MACHINE: &str = "mu_http_exchange";
const EXCHANGE_SECRET: &str = "http-exchange-secret";

/// Token exchange over HTTP (RFC 8693): the answer names the issued token
/// type (§2.2.1), and the form's `requested_token_type` and `audience` reach
/// the grant: another token type is `invalid_request`, a named target
/// `invalid_target` (§2.2.2).
#[tokio::test]
async fn token_exchange_over_http() {
    use sid_core::models::machine_user::{
        MachineCredentialType, MachineOwner, MachineUser, MachineUserCredential,
    };
    use sid_core::models::{ImpersonationGrant, ImpersonationTargetType, ProjectId};

    let profile = common::test_profile();
    let machine = MachineUser::new(
        ProjectId::SYSTEM,
        EXCHANGE_MACHINE,
        "HTTP exchange bot",
        MachineOwner::System,
    );
    let credential = MachineUserCredential::new(
        machine.id,
        "kid_http_exchange",
        MachineCredentialType::ClientSecret,
        sid_authn::bearer_secret::verifier_of(EXCHANGE_SECRET),
    );
    let grant = ImpersonationGrant::new(
        machine.id,
        ImpersonationTargetType::User,
        profile.id.to_string(),
        vec!["openid".to_string()],
    );
    let svc = TestServices::new(
        MockStorage::new()
            .with_profile(profile.clone())
            .with_machine_user(machine)
            .with_machine_credential(credential)
            .with_impersonation_grant(grant),
    );
    let base = over_http(provider_of(&svc)).await;
    let token_url = format!("{base}/i/{}/oauth2/token", svc.issuer.handle);
    let exchange = |extra: &'static [(&'static str, &'static str)]| {
        let subject_token = common::issue_token(&svc.jwt, &profile, &["openid".to_string()]);
        let token_url = token_url.clone();
        async move {
            let mut pairs = vec![
                ("grant_type", TOKEN_EXCHANGE),
                ("client_id", EXCHANGE_MACHINE),
                ("client_secret", EXCHANGE_SECRET),
                ("subject_token", subject_token.as_str()),
                ("subject_token_type", ACCESS_TOKEN_TYPE),
                ("scope", "openid"),
            ];
            pairs.extend_from_slice(extra);
            post_form(&token_url, &pairs, None).await
        }
    };

    let issued = exchange(&[("requested_token_type", ACCESS_TOKEN_TYPE)]).await;
    assert_eq!(issued.status(), 200);
    let body: Value = issued.json().await.unwrap();
    assert_eq!(
        body["issued_token_type"],
        json!(ACCESS_TOKEN_TYPE),
        "{body}"
    );

    let other_type = exchange(&[(
        "requested_token_type",
        "urn:ietf:params:oauth:token-type:refresh_token",
    )])
    .await;
    assert_oauth_error(other_type, 400, "invalid_request").await;

    let named = exchange(&[("audience", "https://resources.example/orders")]).await;
    assert_oauth_error(named, 400, "invalid_target").await;
}

/// An access token the token endpoint issues to `service` for itself.
async fn service_token(endpoints: &str) -> String {
    let issued: Value = post_form(
        &format!("{endpoints}/token"),
        &[("grant_type", "client_credentials")],
        Some(("service", SERVICE_SECRET)),
    )
    .await
    .error_for_status()
    .unwrap()
    .json()
    .await
    .unwrap();
    issued["access_token"].as_str().unwrap().to_string()
}

/// Introspect `token` at `endpoints` as the client `basic` authenticates.
async fn introspect(
    endpoints: &str,
    token: &str,
    basic: Option<(&str, &str)>,
) -> reqwest::Response {
    post_form(
        &format!("{endpoints}/introspect"),
        &[("token", token)],
        basic,
    )
    .await
}

/// Introspection of a token this issuer does not vouch for is exactly
/// `{"active":false}` (RFC 7662 §2.2); revocation of an unknown token is a
/// 200 with nothing in it (RFC 7009 §2.2).
#[tokio::test]
async fn introspection_and_revocation_over_http() {
    let (_svc, endpoints) = oauth_endpoints().await;
    let service = Some(("service", SERVICE_SECRET));

    let introspected = introspect(&endpoints, "not-a-token", service).await;
    assert_eq!(introspected.status(), 200);
    let body: Value = introspected.json().await.unwrap();
    assert_eq!(body, json!({ "active": false }));

    let revoked = post_form(
        &format!("{endpoints}/revoke"),
        &[("token", "not-a-token")],
        service,
    )
    .await;
    assert_eq!(revoked.status(), 200);
    assert!(revoked.bytes().await.unwrap().is_empty());

    let no_token = post_form(&format!("{endpoints}/introspect"), &[], service).await;
    assert_oauth_error(no_token, 400, "invalid_request").await;
}

/// Introspection requires an authenticated client (RFC 7662 §2.1, §4) and
/// tells any other caller nothing about the token: a request naming no
/// client is `invalid_request`, as at the token endpoint; a public client
/// naming itself and a wrong secret are `invalid_client`.
#[tokio::test]
async fn introspection_needs_an_authenticated_client() {
    let (_svc, endpoints) = oauth_endpoints().await;
    let token = service_token(&endpoints).await;

    let anonymous = introspect(&endpoints, &token, None).await;
    assert_oauth_error(anonymous, 400, "invalid_request").await;

    let public = post_form(
        &format!("{endpoints}/introspect"),
        &[("token", &token), ("client_id", "device-app")],
        None,
    )
    .await;
    assert_oauth_error(public, 400, "invalid_client").await;

    let wrong = introspect(&endpoints, &token, Some(("service", "wrong"))).await;
    assert_oauth_error(wrong, 401, "invalid_client").await;
}

/// Give the client `other` the token inspector role on the resource the test
/// clients' tokens are for.
async fn other_inspects(svc: &TestServices) {
    common::grant_inspection(
        svc,
        sid_core::models::RoleAssignmentPrincipal::OAuthClient("other".into()),
        common::userinfo_resource(svc).await,
    )
    .await;
}

/// A token is active only to an inspector holding the inspection permission
/// on its resource, with its client, scope and times as JSON numbers (RFC
/// 7662 §2.2), although the inspector is not the token's client. To an
/// authenticated client without it, the token's own client included, it is
/// inactive (RFC 7662 §4).
#[tokio::test]
async fn introspection_answers_only_an_authorized_inspector() {
    let (svc, endpoints) = oauth_endpoints().await;
    let token = service_token(&endpoints).await;

    for (id, secret) in [("other", OTHER_SECRET), ("service", SERVICE_SECRET)] {
        let refused = introspect(&endpoints, &token, Some((id, secret))).await;
        assert_eq!(refused.status(), 200);
        assert_eq!(
            refused.json::<Value>().await.unwrap(),
            json!({ "active": false }),
            "{id}"
        );
    }

    other_inspects(&svc).await;
    let inspected = introspect(&endpoints, &token, Some(("other", OTHER_SECRET))).await;
    assert_eq!(inspected.status(), 200);
    assert_eq!(
        inspected.headers().get("cache-control").unwrap(),
        "no-store"
    );
    let body: Value = inspected.json().await.unwrap();
    assert_eq!(body["active"], json!(true), "{body}");
    assert_eq!(body["client_id"], json!("service"), "{body}");
    assert_eq!(body["sub"], json!("service"), "{body}");
    assert!(body["exp"].is_i64(), "{body}");
    assert!(body["iat"].is_i64(), "{body}");
}

/// Only the client a token was issued to revokes it (RFC 7009 §2.1): another
/// client is refused with `unauthorized_client` and the token stays active,
/// even one that may inspect it; the owner's revocation ends it.
#[tokio::test]
async fn revocation_is_for_the_tokens_client() {
    let (svc, endpoints) = oauth_endpoints().await;
    other_inspects(&svc).await;
    let token = service_token(&endpoints).await;
    let revoke = |basic| {
        let endpoints = endpoints.clone();
        let token = token.clone();
        async move { post_form(&format!("{endpoints}/revoke"), &[("token", &token)], basic).await }
    };
    let active = || async {
        introspect(&endpoints, &token, Some(("other", OTHER_SECRET)))
            .await
            .json::<Value>()
            .await
            .unwrap()["active"]
            .clone()
    };

    assert_oauth_error(revoke(None).await, 400, "invalid_request").await;
    assert_oauth_error(
        revoke(Some(("other", OTHER_SECRET))).await,
        400,
        "unauthorized_client",
    )
    .await;
    assert_eq!(active().await, json!(true));

    let revoked = revoke(Some(("service", SERVICE_SECRET))).await;
    assert_eq!(revoked.status(), 200);
    assert_eq!(active().await, json!(false));
}

// ── Dynamic registration (RFC 7591) and client management (RFC 7592) ──

const IAT: &str = "http-registration-initial-access-token";

/// The issuer behind the transcoder with an initial access token `IAT` that
/// admits clients under `https://*.sid.example.com/*`; returns the base of
/// the issuer's endpoints.
async fn registration_endpoints() -> (TestServices, String) {
    registration_endpoints_limited(10).await
}

/// [`registration_endpoints`], the token registering at most `max_clients`.
async fn registration_endpoints_limited(max_clients: u32) -> (TestServices, String) {
    registration_endpoints_over(registration_store(max_clients)).await
}

/// The registration endpoints of the services over `storage`.
async fn registration_endpoints_over(storage: MockStorage) -> (TestServices, String) {
    let svc = TestServices::new(storage);
    let base = over_http(provider_of(&svc)).await;
    let endpoints = format!("{base}/i/{}/oauth2", svc.issuer.handle);
    (svc, endpoints)
}

/// A store holding the system project and an initial access token
/// registering at most `max_clients`.
fn registration_store(max_clients: u32) -> MockStorage {
    use sha2::{Digest, Sha256};
    let iat = sid_core::models::InitialAccessToken {
        id: sid_core::models::InitialAccessTokenId::generate(),
        token_hash: Sha256::digest(IAT.as_bytes()).to_vec(),
        project_id: sid_core::models::ProjectId::SYSTEM,
        max_clients,
        clients_registered: 0,
        allowed_scopes: vec!["openid".into(), "profile".into()],
        allowed_grant_types: vec!["authorization_code".into(), "refresh_token".into()],
        allowed_redirect_patterns: vec!["https://*.sid.example.com/*".into()],
        expires_at: jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
        created_at: jiff::Timestamp::now(),
        created_by: sid_core::models::ProfileId::generate(),
        revoked: false,
    };
    MockStorage::new()
        .with_system_project()
        .with_initial_access_token(iat)
}

/// On an installation whose issuer signs EdDSA only (provisioned by a host
/// that generates no RSA key), a registration naming no ID token algorithm
/// asks for RS256 (OIDC Dynamic Client Registration 1.0 §2 default) and is
/// refused as invalid_client_metadata, never silently given EdDSA; one that
/// names EdDSA registers. Bug prevented: a client promised RS256 ID tokens
/// the issuer can never sign.
#[tokio::test]
async fn registration_agrees_only_an_algorithm_the_issuer_signs() {
    use sid_plugin::storage::StorageBackend;
    let storage = registration_store(10);
    sid_authn::issuer::ensure_local_issuer(
        &storage as &dyn StorageBackend,
        common::rustcrypto_key_manager().as_ref(),
        &url::Url::parse("https://sid.example.com").unwrap(),
        common::test_org(),
    )
    .await
    .expect("the issuer, provisioned with an EdDSA key only");
    let (_svc, endpoints) = registration_endpoints_over(storage).await;
    let register = |body| {
        let url = format!("{endpoints}/register");
        async move { json_request(reqwest::Method::POST, &url, Some(body), Some(IAT)).await }
    };

    let body = assert_oauth_error(register(metadata()).await, 400, "invalid_client_metadata").await;
    assert!(
        body["error_description"]
            .as_str()
            .is_some_and(|d| d.contains("RS256")),
        "{body}"
    );

    // A client registering no `openid` is never issued an ID token, so the
    // RS256 default it never uses refuses nothing.
    let mut oauth_only = metadata();
    oauth_only["scope"] = json!("profile");
    assert_eq!(register(oauth_only).await.status(), 201);

    let mut eddsa = metadata();
    eddsa["id_token_signed_response_alg"] = json!("EdDSA");
    let created = register(eddsa).await;
    assert_eq!(created.status(), 201);
    let body: Value = created.json().await.unwrap();
    assert_eq!(
        body["id_token_signed_response_alg"],
        json!("EdDSA"),
        "{body}"
    );
}

/// Send `body` as JSON with `method` to `url`, with `token` as a bearer.
async fn json_request(
    method: reqwest::Method,
    url: &str,
    body: Option<Value>,
    token: Option<&str>,
) -> reqwest::Response {
    let mut request = with_tls(sid_plugin::client_builder)
        .build()
        .unwrap()
        .request(method, url);
    if let Some(body) = body {
        request = request
            .header("content-type", "application/json")
            .body(body.to_string());
    }
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    request.send().await.unwrap()
}

fn metadata() -> Value {
    json!({
        "client_name": "CI pipeline",
        "redirect_uris": ["https://ci.sid.example.com/callback"],
        "scope": "openid profile",
        "contacts": ["ops@sid.example.com"],
        "post_logout_redirect_uris": ["https://ci.sid.example.com/signed-out"],
        "software_statement_ignored_extension": "x",
    })
}

/// Registration over HTTP (RFC 7591 §3): 201 with every registered value in
/// its RFC form, the credentials, and the management location under the
/// client's issuer; discovery names the endpoint (RFC 8414 §2).
#[tokio::test]
async fn registration_over_http() {
    let (svc, endpoints) = registration_endpoints().await;
    let issuer = &svc.issuer.canonical_url;

    let created = json_request(
        reqwest::Method::POST,
        &format!("{endpoints}/register"),
        Some(metadata()),
        Some(IAT),
    )
    .await;
    assert_eq!(created.status(), 201);
    assert_eq!(created.headers().get("cache-control").unwrap(), "no-store");
    let body: Value = created.json().await.unwrap();
    let client_id = body["client_id"].as_str().unwrap();
    assert!(body["client_secret"].is_string(), "{body}");
    assert_eq!(body["client_secret_expires_at"], json!(0));
    assert!(body["client_id_issued_at"].is_i64(), "{body}");
    assert!(body["registration_access_token"].is_string(), "{body}");
    assert_eq!(
        body["registration_client_uri"],
        json!(format!("{issuer}/oauth2/register/{client_id}"))
    );
    // RFC 7591 §2 defaults and the registered names.
    assert_eq!(body["grant_types"], json!(["authorization_code"]));
    assert_eq!(body["response_types"], json!(["code"]));
    assert_eq!(
        body["token_endpoint_auth_method"],
        json!("client_secret_basic")
    );
    assert_eq!(body["application_type"], json!("web"));
    assert_eq!(body["subject_type"], json!("public"));
    assert_eq!(body["scope"], json!("openid profile"));
    assert_eq!(
        body["post_logout_redirect_uris"],
        json!(["https://ci.sid.example.com/signed-out"])
    );
    assert!(body.get("clientSecret").is_none(), "{body}");

    let discovered: Value = get(format!(
        "{}/.well-known/openid-configuration",
        endpoints.trim_end_matches("/oauth2")
    ))
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(
        discovered["registration_endpoint"],
        json!(format!("{issuer}/oauth2/register"))
    );
}

/// Refusals over HTTP: metadata the issuer refuses is 400 with its RFC 7591
/// §3.2.2 code; no initial access token is 401 with a bare `Bearer`
/// challenge, a wrong one 401 with `invalid_token` (RFC 6750 §3); an unknown
/// issuer is 404. None registers a client.
#[tokio::test]
async fn registration_refusals_over_http() {
    let (svc, endpoints) = registration_endpoints().await;
    let register = |body, token| {
        let url = format!("{endpoints}/register");
        async move { json_request(reqwest::Method::POST, &url, Some(body), token).await }
    };

    let mut pairwise = metadata();
    pairwise["subject_type"] = json!("pairwise");
    assert_oauth_error(
        register(pairwise, Some(IAT)).await,
        400,
        "invalid_client_metadata",
    )
    .await;

    let mut outside = metadata();
    outside["redirect_uris"] = json!(["https://evil.example.org/callback"]);
    assert_oauth_error(
        register(outside, Some(IAT)).await,
        400,
        "invalid_redirect_uri",
    )
    .await;

    // A post-logout redirect outside the token's patterns, or one a redirect
    // URI could not be, is client metadata the issuer refuses.
    for uri in [
        "https://evil.example.org/signed-out",
        "http://ci.sid.example.com/signed-out",
    ] {
        let mut logout = metadata();
        logout["post_logout_redirect_uris"] = json!([uri]);
        let body = assert_oauth_error(
            register(logout, Some(IAT)).await,
            400,
            "invalid_client_metadata",
        )
        .await;
        assert!(
            body["error_description"]
                .as_str()
                .is_some_and(|d| d.contains("post-logout")),
            "{uri}: {body}"
        );
    }

    let mut malformed = metadata();
    malformed["redirect_uris"] = json!("https://ci.sid.example.com/callback");
    assert_oauth_error(
        register(malformed, Some(IAT)).await,
        400,
        "invalid_client_metadata",
    )
    .await;

    let anonymous = register(metadata(), None).await;
    assert_eq!(anonymous.status(), 401);
    assert_eq!(
        anonymous.headers().get("www-authenticate").unwrap(),
        "Bearer"
    );

    let wrong = register(metadata(), Some("not-the-token")).await;
    assert_eq!(
        wrong.headers().get("www-authenticate").unwrap(),
        r#"Bearer error="invalid_token""#
    );
    assert_oauth_error(wrong, 401, "invalid_token").await;

    let elsewhere = endpoints.replace(
        &svc.issuer.handle.to_string(),
        "0123456789abcdef0123456789abcdef",
    );
    let not_found = json_request(
        reqwest::Method::POST,
        &format!("{elsewhere}/register"),
        Some(metadata()),
        Some(IAT),
    )
    .await;
    assert_eq!(not_found.status(), 404);

    let clients = svc.storage.list_oauth2_clients(0, 100).await.unwrap();
    assert!(clients.iter().all(|c| !c.client_id.starts_with("dyn_")));
}

/// A token limited to one client registers one through the issuer's
/// endpoint; the next registration with the used-up token is 401
/// `invalid_token` (RFC 6750 §3.1), like any token that no longer registers,
/// registers nothing and leaves the count at its limit. Bug prevented: a
/// used-up token answered as an internal error (500).
#[tokio::test]
async fn a_used_up_token_registers_nothing() {
    let (svc, endpoints) = registration_endpoints_limited(1).await;
    let register = || {
        let url = format!("{endpoints}/register");
        async move { json_request(reqwest::Method::POST, &url, Some(metadata()), Some(IAT)).await }
    };

    assert_eq!(register().await.status(), 201);
    let refused = register().await;
    assert_eq!(
        refused.headers().get("www-authenticate").unwrap(),
        r#"Bearer error="invalid_token""#
    );
    assert_oauth_error(refused, 401, "invalid_token").await;

    let clients = svc.storage.list_oauth2_clients(0, 100).await.unwrap();
    assert_eq!(
        clients
            .iter()
            .filter(|c| c.client_id.starts_with("dyn_"))
            .count(),
        1
    );
    let iats = svc
        .storage
        .list_initial_access_tokens_by_project(sid_core::models::ProjectId::SYSTEM)
        .await
        .unwrap();
    assert_eq!(iats[0].clients_registered, 1);
}

/// Client management over HTTP (RFC 7592): read answers the metadata without
/// credentials; an update replaces the metadata and must name the client;
/// delete is 204, after which the token manages nothing (401, not 404).
#[tokio::test]
async fn client_management_over_http() {
    let (_svc, endpoints) = registration_endpoints().await;
    let created: Value = json_request(
        reqwest::Method::POST,
        &format!("{endpoints}/register"),
        Some(metadata()),
        Some(IAT),
    )
    .await
    .json()
    .await
    .unwrap();
    let uri = created["registration_client_uri"].as_str().unwrap();
    let rat = created["registration_access_token"].as_str().unwrap();
    let client_id = created["client_id"].as_str().unwrap();
    // The transcoder serves the issuer's path under the test base URL.
    let manage = format!("{endpoints}/register/{client_id}");
    assert!(
        uri.ends_with(&format!("/oauth2/register/{client_id}")),
        "{uri}"
    );

    let read = json_request(reqwest::Method::GET, &manage, None, Some(rat)).await;
    assert_eq!(read.status(), 200);
    let read: Value = read.json().await.unwrap();
    assert_eq!(read["client_name"], json!("CI pipeline"));
    assert!(read.get("client_secret").is_none(), "{read}");
    assert!(read.get("registration_access_token").is_none(), "{read}");

    // Contacts left out are removed (RFC 7592 §2.2).
    let mut replacement = metadata();
    replacement["client_id"] = json!(client_id);
    replacement["client_name"] = json!("Renamed");
    replacement.as_object_mut().unwrap().remove("contacts");
    let updated = json_request(
        reqwest::Method::PUT,
        &manage,
        Some(replacement.clone()),
        Some(rat),
    )
    .await;
    assert_eq!(updated.status(), 200);
    let updated: Value = updated.json().await.unwrap();
    assert_eq!(updated["client_name"], json!("Renamed"));
    assert!(updated.get("contacts").is_none(), "{updated}");

    // Management access is decided first (RFC 7592 §2.2): with a wrong
    // token a body naming another client is refused access, not told
    // about its metadata; with this client's token it is refused as
    // metadata and nothing changes.
    // Each refused body asks for another name: a refusal that still wrote
    // it would show below. A body naming another client and one leaving
    // client_id out are both judged only after access.
    replacement["client_name"] = json!("Must not be stored");
    let mut unnamed_body = replacement.clone();
    unnamed_body.as_object_mut().unwrap().remove("client_id");
    replacement["client_id"] = json!("dyn_someone_else");
    for body in [replacement.clone(), unnamed_body.clone()] {
        let forged = json_request(
            reqwest::Method::PUT,
            &manage,
            Some(body.clone()),
            Some("not-the-token"),
        )
        .await;
        assert_eq!(forged.status(), 401, "management access is refused first");
        let refused = json_request(reqwest::Method::PUT, &manage, Some(body), Some(rat)).await;
        assert_oauth_error(refused, 400, "invalid_client_metadata").await;
    }
    let kept: Value = json_request(reqwest::Method::GET, &manage, None, Some(rat))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(
        kept["client_name"],
        json!("Renamed"),
        "the client is unchanged"
    );

    let deleted = json_request(reqwest::Method::DELETE, &manage, None, Some(rat)).await;
    assert_eq!(deleted.status(), 204);
    let after = json_request(reqwest::Method::GET, &manage, None, Some(rat)).await;
    assert_eq!(after.status(), 401);
}

// ── Authorization endpoint and RP-Initiated Logout ─────────────────────

const REDIRECT_URI: &str = "https://app.sid.example.com/callback";
const LOGIN_URL: &str = "https://login.sid.example.com/sign-in";
const VERIFIER: &str = "a-verifier-long-enough-for-pkce-a-verifier-long-enough";

/// An HTTP client that shows redirects instead of following them.
fn no_redirects() -> reqwest::Client {
    with_tls(sid_plugin::client_builder)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// `base` with `pairs` as its query.
fn with_query<V: AsRef<str>>(base: &str, pairs: &[(&str, V)]) -> String {
    let mut url = url::Url::parse(base).unwrap();
    url.query_pairs_mut()
        .extend_pairs(pairs.iter().map(|(k, v)| (*k, v.as_ref())));
    url.into()
}

/// A code-flow authorization request of the test client, with `redirect_uri`.
fn authorize_query(redirect_uri: &str) -> Vec<(&'static str, String)> {
    vec![
        ("response_type", "code".into()),
        ("client_id", "test-client".into()),
        ("redirect_uri", redirect_uri.into()),
        ("scope", "openid".into()),
        ("state", "xyz".into()),
        ("nonce", "n-1".into()),
        (
            "code_challenge",
            sid_authn::oauth2::compute_s256_challenge(VERIFIER),
        ),
        ("code_challenge_method", "S256".into()),
    ]
}

/// A signed-in user (profile with a stored session), the test client, and the
/// issuer's authorization endpoint behind the transcoder.
struct Browser {
    user: SignedIn,
    authorize: String,
    end_session: String,
}

async fn browser(login_url: Option<&str>) -> Browser {
    browser_with(login_url, common::test_client()).await
}

/// A browser whose test client is `client`.
async fn browser_with(login_url: Option<&str>, client: sid_core::models::OAuth2Client) -> Browser {
    browser_of(signed_in().await, login_url, client).await
}

/// A browser of `user`, whose test client is `client` and who already
/// approved it: the tests of sign-in, cookies, resources and replicas reach
/// the code without a review. The consent tests use [`browser_reviewing`].
async fn browser_of(
    user: SignedIn,
    login_url: Option<&str>,
    client: sid_core::models::OAuth2Client,
) -> Browser {
    let page = Arc::new(login_url.map(|url| url::Url::parse(url).unwrap()));
    approved(browser_from(user, page, client).await).await
}

/// A browser whose provider asks `page` where a user who must sign in goes;
/// its user already approved the test client.
async fn browser_asking(page: Arc<dyn SignInPage>) -> Browser {
    approved(browser_from(signed_in().await, page, common::test_client()).await).await
}

/// `browser` once its user recorded consent to the test client, as the
/// consent review leaves it.
async fn approved(browser: Browser) -> Browser {
    common::consented(
        &*browser.user.svc.storage,
        browser.user.profile.id,
        "test-client",
    )
    .await;
    browser
}

/// A browser of a signed-in user who never approved the test client: an
/// authorization no stored consent covers goes to the consent page at
/// `login_url`'s `consent` sibling.
async fn browser_reviewing(login_url: &str) -> Browser {
    let page = Arc::new(Some(url::Url::parse(login_url).unwrap()));
    browser_from(signed_in().await, page, common::test_client()).await
}

async fn browser_from(
    user: SignedIn,
    page: Arc<dyn SignInPage>,
    client: sid_core::models::OAuth2Client,
) -> Browser {
    common::store_client(&*user.svc.storage, &client)
        .await
        .unwrap();
    common::open_userinfo_to_clients(&user.svc).await;
    let base = over_http(provider_asking(&user.svc, page)).await;
    let issuer = format!("{base}/i/{}", user.svc.issuer.handle);
    Browser {
        user,
        authorize: format!("{issuer}/oauth2/authorize"),
        end_session: format!("{issuer}/oauth2/end-session"),
    }
}

impl Browser {
    /// `url`, at the issuer's canonical URL, on the test server.
    fn local(&self, url: &str) -> String {
        let issuer = &self.user.svc.issuer.canonical_url;
        let local = self.authorize.trim_end_matches("/oauth2/authorize");
        assert!(url.starts_with(issuer.as_str()), "{url}");
        url.replacen(issuer.as_str(), local, 1)
    }

    /// Where a redirect to this issuer's authorization endpoint continues:
    /// the kept request's GET, carrying only the client and the reference.
    fn continuation(&self, location: &str) -> String {
        let url = url::Url::parse(location).unwrap();
        let query: std::collections::HashMap<String, String> =
            url.query_pairs().into_owned().collect();
        assert_eq!(query.len(), 2, "{location}");
        assert_eq!(query["client_id"], "test-client");
        assert!(
            query["request_uri"].starts_with("urn:ietf:params:oauth:request_uri:"),
            "{location}"
        );
        self.local(location)
    }

    /// GET `url` as this browser: its IdP session cookie, no redirects followed.
    async fn get(&self, url: &str) -> reqwest::Response {
        no_redirects()
            .get(url)
            .header("cookie", &self.user.cookie)
            .send()
            .await
            .unwrap()
    }

    /// POST the authorization request `form` from another site: no cookie
    /// (`SameSite=Lax`); returns where it continues.
    async fn post_cross_site(&self, form: &[(&str, String)]) -> String {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let posted = no_redirects()
            .post(&self.authorize)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(posted.status(), 303, "{:?}", posted.headers());
        self.continuation(posted.headers()["location"].to_str().unwrap())
    }
}

/// The query of a redirect's `location`, when it goes to `prefix`.
fn redirect_query(
    response: &reqwest::Response,
    prefix: &str,
) -> std::collections::HashMap<String, String> {
    assert_eq!(response.status(), 303, "{:?}", response.headers());
    let location = response.headers()["location"].to_str().unwrap();
    assert!(location.starts_with(prefix), "{location}");
    url::Url::parse(location)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

/// The `resource` parameter reaches the core over GET and a POSTed form
/// (RFC 8707 §2): a resource the client may use gets a code, one it may not,
/// or two distinct ones, send `invalid_target` to the client with its state.
#[tokio::test]
async fn authorize_selects_the_named_resource() {
    let browser = browser(None).await;
    let userinfo = sid_authn::issuer::userinfo_endpoint(&browser.user.svc.issuer.canonical_url);
    let with = |resources: &[&str]| {
        let mut query = authorize_query(REDIRECT_URI);
        query.extend(resources.iter().map(|r| ("resource", r.to_string())));
        query
    };

    let got = browser
        .get(&with_query(
            &browser.authorize,
            &with(&[&userinfo, &userinfo]),
        ))
        .await;
    assert!(redirect_query(&got, REDIRECT_URI).contains_key("code"));

    for refused in [
        vec!["https://resources.example/orders"],
        vec![userinfo.as_str(), "https://resources.example/orders"],
    ] {
        let got = browser
            .get(&with_query(&browser.authorize, &with(&refused)))
            .await;
        let query = redirect_query(&got, REDIRECT_URI);
        assert_eq!(query["error"], "invalid_target", "{refused:?}");
        assert_eq!(query["state"], "xyz");
    }

    let continued = browser
        .post_cross_site(&with(&["https://resources.example/orders"]))
        .await;
    assert_eq!(
        redirect_query(&browser.get(&continued).await, REDIRECT_URI)["error"],
        "invalid_target"
    );
}

/// A signed-in browser is redirected to the client with a code, the state
/// and the issuer (RFC 6749 §4.1.2, RFC 9207 §2), over GET and over a form
/// POSTed from the client's site (OIDC Core 1.0 §3.1.2.1). The POST arrives
/// without the `SameSite=Lax` cookie; it continues on this host by a GET that
/// carries it, and the user is not asked to sign in again. A continuation is
/// used once.
#[tokio::test]
async fn authorize_redirects_the_signed_in_user_with_a_code() {
    let browser = browser(None).await;
    let issuer = &browser.user.svc.issuer.canonical_url;

    let got = browser
        .get(&with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .await;
    let query = redirect_query(&got, REDIRECT_URI);
    assert!(query.contains_key("code"), "{query:?}");
    assert_eq!(query["state"], "xyz");
    assert_eq!(&query["iss"], issuer);

    let continued = browser
        .post_cross_site(&authorize_query(REDIRECT_URI))
        .await;
    let query = redirect_query(&browser.get(&continued).await, REDIRECT_URI);
    assert!(query.contains_key("code"), "{query:?}");
    assert_eq!(query["state"], "xyz");

    let again = browser.get(&continued).await;
    assert_eq!(again.status(), 400);
    assert!(again.headers().get("location").is_none());
}

/// The operation and continuation a redirect to the consent page names.
fn consent_redirect(
    browser: &Browser,
    response: &reqwest::Response,
) -> (sid_core::models::AuthorizationOperationId, String) {
    let query = redirect_query(response, "https://login.sid.example.com/consent?");
    let operation = sid_core::models::AuthorizationOperationId::parse(&query["operation"]).unwrap();
    (operation, browser.local(&query["rd"]))
}

/// The approval `browser`'s user makes on the consent page, recorded as the
/// consent service records it.
async fn decide(
    browser: &Browser,
    operation: sid_core::models::AuthorizationOperationId,
    decision: sid_core::models::AuthorizationDecision,
) {
    let storage = &browser.user.svc.storage;
    // What the review showed: the operation's claims from the Profile now.
    let pending = storage
        .authorization_operation(operation)
        .await
        .unwrap()
        .unwrap();
    let values = storage
        .get_profile_with_primary_contacts(pending.profile_id)
        .await
        .unwrap()
        .map(|found| {
            sid_core::models::consent::claim_values(
                &found.profile,
                found.email.as_ref(),
                found.phone.as_ref(),
                None,
                jiff::Timestamp::now(),
            )
        })
        .unwrap();
    // ... and the consent it was built on.
    let held = storage
        .get_consent_by_client(pending.profile_id, &pending.client_id)
        .await
        .unwrap();
    let outcome = storage
        .decide_authorization_operation(
            operation,
            browser.user.session.id,
            0,
            &decision,
            &pending.shown(&values),
            held.as_ref(),
            None,
            jiff::Timestamp::now(),
            sid_core::models::AuditEntry::system("test", "consent").into(),
        )
        .await
        .unwrap();
    assert!(
        matches!(outcome, sid_core::models::DecisionOutcome::Recorded(_)),
        "{outcome:?}"
    );
}

fn approval() -> sid_core::models::AuthorizationDecision {
    sid_core::models::AuthorizationDecision::Approve {
        choices: vec![],
        disclosed_only: vec![],
        absent: vec![],
        presented: vec![],
        attested: vec![],
        invitation: sid_core::models::InvitationDecision::NotDelivered,
    }
}

/// An authorization no stored consent covers is held for the user's decision
/// on the consent page, never answered with a code: the page gets the stored
/// operation and the issuer's continuation, nothing of the request. Under
/// `prompt=none` the client gets `consent_required` instead (OIDC Core 1.0
/// §3.1.2.6). Bug prevented: the sign-in page's visit counted as consent and
/// the issuer issued a code no one approved.
#[tokio::test]
async fn authorize_without_consent_goes_to_the_consent_page() {
    let browser = browser_reviewing(LOGIN_URL).await;
    let got = browser
        .get(&with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .await;
    let (operation, continuation) = consent_redirect(&browser, &got);
    let held = browser
        .user
        .svc
        .storage
        .authorization_operation(operation)
        .await
        .unwrap()
        .expect("the held operation");
    assert_eq!(
        held.status,
        sid_core::models::AuthorizationStatus::AwaitingConsent
    );
    assert_eq!(held.session_id, browser.user.session.id);
    assert_eq!(held.redirect_uri, REDIRECT_URI);
    // Undecided, it continues to nothing.
    assert_eq!(browser.get(&continuation).await.status(), 400);

    let mut silent = authorize_query(REDIRECT_URI);
    silent.push(("prompt", "none".into()));
    let query = redirect_query(
        &browser.get(&with_query(&browser.authorize, &silent)).await,
        REDIRECT_URI,
    );
    assert_eq!(query["error"], "consent_required");
}

/// An approval is continued at the issuer into exactly one code; the consent
/// it granted then covers the next request, which gets its code without a
/// review, while `prompt=consent` asks for a decision again. A repeated
/// continuation issues nothing (consent-flow.md, response loss).
#[tokio::test]
async fn an_approved_operation_issues_one_code_and_its_consent_is_reused() {
    let browser = browser_reviewing(LOGIN_URL).await;
    let got = browser
        .get(&with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .await;
    let (operation, continuation) = consent_redirect(&browser, &got);
    decide(&browser, operation, approval()).await;

    let query = redirect_query(&browser.get(&continuation).await, REDIRECT_URI);
    assert!(query.contains_key("code"), "{query:?}");
    assert_eq!(query["state"], "xyz");
    let again = browser.get(&continuation).await;
    assert_eq!(again.status(), 400);
    assert!(again.headers().get("location").is_none());

    let query = redirect_query(
        &browser
            .get(&with_query(
                &browser.authorize,
                &authorize_query(REDIRECT_URI),
            ))
            .await,
        REDIRECT_URI,
    );
    assert!(
        query.contains_key("code"),
        "consent was not reused: {query:?}"
    );

    let mut forced = authorize_query(REDIRECT_URI);
    forced.push(("prompt", "consent".into()));
    let reviewed = browser.get(&with_query(&browser.authorize, &forced)).await;
    consent_redirect(&browser, &reviewed);
}

/// The typed OAuth2Authorize passes the same gate and cannot hold a
/// decision: without consent it is refused CONSENT_REQUIRED, never answered
/// with a code because its caller says it showed a screen; once the user's
/// consent covers the request it gets its code.
#[tokio::test]
async fn the_typed_authorize_needs_consent_too() {
    use sid_proto::sid::v1::auth_service_server::AuthService;
    use tonic_types::StatusExt;
    let browser = browser_reviewing(LOGIN_URL).await;
    let svc = &browser.user.svc;
    let ask = || async {
        let token = common::fresh_token(svc, &browser.user.profile).await;
        let mut request = tonic::Request::new(sid_proto::sid::v1::OAuth2AuthorizeRequest {
            client_id: "test-client".into(),
            redirect_uri: REDIRECT_URI.into(),
            response_type: "code".into(),
            scope: Some("openid".into()),
            state: Some("xyz".into()),
            nonce: Some("n-1".into()),
            code_challenge: Some(sid_authn::oauth2::compute_s256_challenge(VERIFIER)),
            code_challenge_method: Some("S256".into()),
            issuer_handle: svc.issuer.handle.to_string(),
            ..Default::default()
        });
        request
            .metadata_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
        svc.auth.o_auth2_authorize(request).await
    };
    let refused = ask().await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
    assert_eq!(
        refused.get_details_error_info().unwrap().reason,
        "CONSENT_REQUIRED"
    );

    // Approved once on the consent page.
    let got = browser
        .get(&with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .await;
    let (operation, continuation) = consent_redirect(&browser, &got);
    decide(&browser, operation, approval()).await;
    redirect_query(&browser.get(&continuation).await, REDIRECT_URI);
    assert!(ask().await.is_ok());
}

/// A denial is answered `access_denied` at the validated callback, with the
/// request's state, and grants nothing.
#[tokio::test]
async fn a_denied_operation_answers_access_denied() {
    let browser = browser_reviewing(LOGIN_URL).await;
    let got = browser
        .get(&with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .await;
    let (operation, continuation) = consent_redirect(&browser, &got);
    decide(
        &browser,
        operation,
        sid_core::models::AuthorizationDecision::Deny,
    )
    .await;
    let query = redirect_query(&browser.get(&continuation).await, REDIRECT_URI);
    assert_eq!(query["error"], "access_denied");
    assert_eq!(query["state"], "xyz");
    assert!(
        browser
            .user
            .svc
            .storage
            .get_consent_by_client(browser.user.profile.id, "test-client")
            .await
            .unwrap()
            .is_none()
    );
}

/// Only the browser whose session reviewed the operation continues it, and
/// an approval whose consent was revoked before the continuation revives
/// nothing: both answer the same page, with no code.
#[tokio::test]
async fn a_continuation_is_the_reviewing_sessions_and_needs_current_consent() {
    let mut browser = browser_reviewing(LOGIN_URL).await;
    let got = browser
        .get(&with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .await;
    let (operation, continuation) = consent_redirect(&browser, &got);
    decide(&browser, operation, approval()).await;

    let reviewing = browser.user.cookie.clone();
    sign_in_again(&mut browser).await;
    let other = browser.get(&continuation).await;
    assert_eq!(other.status(), 400);
    assert!(other.headers().get("location").is_none());
    browser.user.cookie = reviewing;

    browser
        .user
        .svc
        .storage
        .revoke_consents_by_profile(
            browser.user.profile.id,
            sid_core::models::AuditEntry::system("test", "revoke").into(),
        )
        .await
        .unwrap();
    let revoked = browser.get(&continuation).await;
    assert_eq!(revoked.status(), 400);
    assert!(revoked.headers().get("location").is_none());
}

/// The consent interaction service of `browser`'s installation.
fn consent_service(browser: &Browser) -> sid_server::grpc::auth_flow_service::AuthFlowServiceImpl {
    sid_server::grpc::auth_flow_service::AuthFlowServiceImpl::new(browser.user.svc.auth.clone())
}

/// `message` as the sign-in page sends it: its Origin, the browser's IdP
/// session cookie, addressed to the browser's issuer.
fn from_sign_in_page<T>(browser: &Browser, message: T) -> tonic::Request<T> {
    let mut request = tonic::Request::new(message);
    request
        .metadata_mut()
        .insert("origin", "https://login.sid.example.com".parse().unwrap());
    request
        .metadata_mut()
        .insert("cookie", browser.user.cookie.parse().unwrap());
    request
        .extensions_mut()
        .insert(sid_authn::issuer::AddressedIssuer(
            browser.user.svc.issuer.clone(),
        ));
    request
}

fn wire(
    operation: sid_core::models::AuthorizationOperationId,
) -> sid_proto::sid::v1::ids::AuthorizationOperationId {
    operation.into()
}

/// The sign-in page reviews the operation, submits the approval with the
/// review's CSRF value, and follows the continuation it is given: the client
/// gets its code. Submitting the same approval again answers the committed
/// state; once the code is issued the state is completed and carries no
/// continuation (ux/branding-theming.md, authorization consent API).
#[tokio::test]
async fn the_consent_service_records_the_reviewed_decision() {
    use sid_proto::sid::v1::authn::auth_flow_service_server::AuthFlowService;
    use sid_proto::sid::v1::authn::{
        AuthorizationStep, ConsentDecision, GetConsentRequest, GetFlowStateRequest,
        SubmitConsentRequest,
    };
    let browser = browser_reviewing(LOGIN_URL).await;
    let got = browser
        .get(&with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .await;
    let (operation, _) = consent_redirect(&browser, &got);
    let service = consent_service(&browser);

    let review = service
        .get_consent(from_sign_in_page(
            &browser,
            GetConsentRequest {
                operation_id: Some(wire(operation)),
            },
        ))
        .await
        .unwrap();
    assert_eq!(review.metadata().get("cache-control").unwrap(), "no-store");
    let review = review.into_inner();
    assert_eq!(review.client_id, "test-client");
    assert_eq!(review.revision, 0);
    assert_eq!(review.identity_display_name, "Alice Smith");
    // Two MACs: the session, operation and revision; and the values shown.
    assert_eq!(review.csrf_token.len(), 64);

    let approve = SubmitConsentRequest {
        operation_id: Some(wire(operation)),
        revision: 0,
        csrf_token: review.csrf_token.clone(),
        decision: ConsentDecision::Approve as i32,
        choices: vec![],
        presented: vec![],
        attested: vec![],
        link_invitation: false,
    };
    let state = service
        .submit_consent(from_sign_in_page(&browser, approve.clone()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(state.step, AuthorizationStep::Approved as i32);
    let continuation = browser.local(state.continuation_uri.as_deref().unwrap());
    let again = service
        .submit_consent(from_sign_in_page(&browser, approve))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(again.step, AuthorizationStep::Approved as i32);

    let query = redirect_query(&browser.get(&continuation).await, REDIRECT_URI);
    assert!(query.contains_key("code"), "{query:?}");
    let done = service
        .get_flow_state(from_sign_in_page(
            &browser,
            GetFlowStateRequest {
                operation_id: Some(wire(operation)),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(done.step, AuthorizationStep::Completed as i32);
    assert!(done.continuation_uri.is_none());
}

/// Who a consent call over the transcoder comes from: the page's Origin and
/// the browser's cookie, either of which a call may lack.
#[derive(Clone, Copy)]
struct Caller<'a> {
    origin: Option<&'a str>,
    cookie: Option<&'a str>,
}

impl Caller<'_> {
    fn headers(&self, mut request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(origin) = self.origin {
            request = request.header("origin", origin);
        }
        if let Some(cookie) = self.cookie {
            request = request.header("cookie", cookie);
        }
        request
    }
}

/// The reason a refusal names (google.rpc.ErrorInfo).
fn refusal_reason(status: &tonic::Status) -> String {
    use tonic_types::StatusExt;
    status
        .get_details_error_info()
        .map(|info| info.reason)
        .unwrap_or_else(|| format!("{:?} without a reason", status.code()))
}

/// The consent method `method` called as the page's generated client calls
/// it: gRPC-Web under the API path of `base` (gRPC-Web protocol: a frame is a
/// flag byte, a 4-byte length and the payload; trailers carry flag 0x80).
/// Returns the answer with its `cache-control`, or the refusal's reason.
async fn consent_grpc_web<Q: prost::Message, A: prost::Message + Default>(
    base: &str,
    method: &str,
    caller: Caller<'_>,
    message: &Q,
) -> Result<(A, Option<String>), String> {
    use base64::Engine as _;
    let payload = message.encode_to_vec();
    let mut framed = vec![0u8];
    framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    framed.extend_from_slice(&payload);
    let response = caller
        .headers(
            no_redirects()
                .post(format!("{base}/api/sid.v1.authn.AuthFlowService/{method}"))
                .header("content-type", "application/grpc-web+proto")
                .header("x-grpc-web", "1"),
        )
        .body(framed)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{method}");
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .map(|v| v.to_str().unwrap().to_owned())
    };
    let cache = header("cache-control");
    let mut trailers: std::collections::HashMap<String, String> = ["grpc-status", "grpc-message"]
        .into_iter()
        .chain(["grpc-status-details-bin"])
        .filter_map(|name| Some((name.to_owned(), header(name)?)))
        .collect();
    let body = response.bytes().await.unwrap();
    let mut answer = None;
    let mut rest = &body[..];
    while rest.len() >= 5 {
        let len = u32::from_be_bytes(rest[1..5].try_into().unwrap()) as usize;
        let (frame, next) = rest[5..].split_at(len);
        if rest[0] & 0x80 == 0 {
            answer = Some(A::decode(frame).unwrap());
        } else {
            for line in std::str::from_utf8(frame).unwrap().split("\r\n") {
                if let Some((name, value)) = line.split_once(':') {
                    trailers.insert(name.trim().to_owned(), value.trim().to_owned());
                }
            }
        }
        rest = next;
    }
    let code: i32 = trailers["grpc-status"].parse().unwrap();
    if code == 0 {
        return Ok((answer.expect("an OK answer carries its message"), cache));
    }
    let details = trailers
        .get("grpc-status-details-bin")
        .map(|encoded| {
            base64::engine::general_purpose::STANDARD_NO_PAD
                .decode(encoded.trim_end_matches('='))
                .unwrap()
        })
        .unwrap_or_default();
    Err(refusal_reason(&tonic::Status::with_details(
        Code::from(code),
        trailers.get("grpc-message").cloned().unwrap_or_default(),
        details.into(),
    )))
}

/// The consent call at `path` of `base` over its annotated HTTP binding, its
/// ProtoJSON `body` sent as a page's script sends it. Returns the answer with
/// its `cache-control`, or the refusal's reason.
async fn consent_http(
    base: &str,
    path: &str,
    caller: Caller<'_>,
    body: Value,
) -> Result<(Value, Option<String>), String> {
    let response = caller
        .headers(no_redirects().post(format!("{base}{path}")))
        .json(&body)
        .send()
        .await
        .unwrap();
    let ok = response.status() == 200;
    let cache = response
        .headers()
        .get("cache-control")
        .map(|v| v.to_str().unwrap().to_owned());
    let answer: Value = response.json().await.unwrap();
    if ok {
        return Ok((answer, cache));
    }
    Err(answer["details"][0]["reason"]
        .as_str()
        .unwrap_or_else(|| panic!("a refusal without a reason: {answer}"))
        .to_owned())
}

/// How a consent call reaches the service through the transcoder.
#[derive(Clone, Copy, Debug)]
enum ConsentTransport {
    /// gRPC-Web under the API path, as the page's generated client calls.
    GeneratedClient,
    /// The annotated HTTP binding with a ProtoJSON body.
    AnnotatedHttp,
}

/// What a review answers, as either transport carries it.
#[derive(Debug, PartialEq)]
struct Reviewed {
    revision: u64,
    csrf: Vec<u8>,
    issuer: String,
    client_id: String,
    client_name: String,
    resource: String,
    scopes: Vec<String>,
    claims: usize,
    identity: String,
    expires_at: jiff::Timestamp,
    cache: Option<String>,
}

/// The state of an operation, as either transport carries it.
#[derive(Debug, PartialEq)]
struct Flow {
    step: sid_proto::sid::v1::authn::AuthorizationStep,
    continuation: Option<String>,
    cache: Option<String>,
}

/// The consent calls about one operation, at the transcoder's `base`.
struct ConsentCalls<'a> {
    base: &'a str,
    operation: sid_core::models::AuthorizationOperationId,
}

impl ConsentCalls<'_> {
    /// The annotated path of this operation's `verb`: a `bytes` path variable
    /// is base64 (ProtoJSON), URL-safe so it stays one segment.
    fn path(&self, verb: &str) -> String {
        use base64::Engine as _;
        let id =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(wire(self.operation).value);
        format!("/v1/auth/flows/{id}/{verb}")
    }

    fn flow_of_wire(
        (state, cache): (sid_proto::sid::v1::authn::FlowState, Option<String>),
    ) -> Flow {
        Flow {
            step: state.step(),
            continuation: state.continuation_uri,
            cache,
        }
    }

    fn flow_of_json((state, cache): (Value, Option<String>)) -> Flow {
        Flow {
            step: sid_proto::sid::v1::authn::AuthorizationStep::from_str_name(
                state["step"].as_str().unwrap(),
            )
            .unwrap(),
            continuation: state
                .get("continuationUri")
                .map(|uri| uri.as_str().unwrap().to_owned()),
            cache,
        }
    }

    async fn review(
        &self,
        transport: ConsentTransport,
        caller: Caller<'_>,
    ) -> Result<Reviewed, String> {
        use base64::Engine as _;
        use sid_proto::sid::v1::authn::{ConsentDetails, GetConsentRequest};
        match transport {
            ConsentTransport::GeneratedClient => {
                let (review, cache) = consent_grpc_web::<_, ConsentDetails>(
                    self.base,
                    "GetConsent",
                    caller,
                    &GetConsentRequest {
                        operation_id: Some(wire(self.operation)),
                    },
                )
                .await?;
                let expires = review.expires_at.unwrap();
                Ok(Reviewed {
                    revision: review.revision,
                    csrf: review.csrf_token,
                    issuer: review.issuer,
                    client_id: review.client_id,
                    client_name: review.client_name,
                    resource: review.resource,
                    scopes: review.scopes,
                    claims: review.claims.len(),
                    identity: review.identity_display_name,
                    expires_at: jiff::Timestamp::new(expires.seconds, expires.nanos).unwrap(),
                    cache,
                })
            }
            ConsentTransport::AnnotatedHttp => {
                let (review, cache) =
                    consent_http(self.base, &self.path("consent:review"), caller, json!({}))
                        .await?;
                let text = |name: &str| review[name].as_str().unwrap().to_owned();
                Ok(Reviewed {
                    revision: text("revision").parse().unwrap(),
                    csrf: base64::engine::general_purpose::STANDARD
                        .decode(text("csrfToken"))
                        .unwrap(),
                    issuer: text("issuer"),
                    client_id: text("clientId"),
                    client_name: text("clientName"),
                    resource: text("resource"),
                    scopes: review["scopes"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|s| s.as_str().unwrap().to_owned())
                        .collect(),
                    claims: review["claims"].as_array().unwrap().len(),
                    identity: text("identityDisplayName"),
                    expires_at: text("expiresAt").parse().unwrap(),
                    cache,
                })
            }
        }
    }

    async fn state(&self, transport: ConsentTransport, caller: Caller<'_>) -> Result<Flow, String> {
        use sid_proto::sid::v1::authn::GetFlowStateRequest;
        match transport {
            ConsentTransport::GeneratedClient => consent_grpc_web(
                self.base,
                "GetFlowState",
                caller,
                &GetFlowStateRequest {
                    operation_id: Some(wire(self.operation)),
                },
            )
            .await
            .map(Self::flow_of_wire),
            ConsentTransport::AnnotatedHttp => {
                consent_http(self.base, &self.path("state:read"), caller, json!({}))
                    .await
                    .map(Self::flow_of_json)
            }
        }
    }

    /// Approve revision 0 with the review's `csrf`.
    async fn approve(
        &self,
        transport: ConsentTransport,
        caller: Caller<'_>,
        csrf: &[u8],
    ) -> Result<Flow, String> {
        use base64::Engine as _;
        use sid_proto::sid::v1::authn::{ConsentDecision, SubmitConsentRequest};
        match transport {
            ConsentTransport::GeneratedClient => consent_grpc_web(
                self.base,
                "SubmitConsent",
                caller,
                &SubmitConsentRequest {
                    operation_id: Some(wire(self.operation)),
                    revision: 0,
                    csrf_token: csrf.to_vec(),
                    decision: ConsentDecision::Approve as i32,
                    choices: vec![],
                    presented: vec![],
                    attested: vec![],
                    link_invitation: false,
                },
            )
            .await
            .map(Self::flow_of_wire),
            ConsentTransport::AnnotatedHttp => consent_http(
                self.base,
                &self.path("consent"),
                caller,
                json!({
                    "revision": "0",
                    "csrfToken": base64::engine::general_purpose::STANDARD.encode(csrf),
                    "decision": ConsentDecision::Approve.as_str_name(),
                }),
            )
            .await
            .map(Self::flow_of_json),
        }
    }
}

/// The consent interaction answers the same over its annotated HTTP binding
/// and to the page's generated client: an operation's review and state read
/// both ways agree, a refusal names the same reason, and a decision made over
/// either is the committed state the other reads. Each operation gets one
/// decision. Bug prevented: a binding that parses, addresses or authenticates
/// the call differently from the client the page ships with.
#[tokio::test]
async fn the_consent_http_binding_answers_as_the_generated_client() {
    use ConsentTransport::{AnnotatedHttp, GeneratedClient};
    use sid_proto::sid::v1::authn::AuthorizationStep;
    use sid_proto::sid::v1::authn::auth_flow_service_server::AuthFlowServiceServer;
    let user = signed_in_on(true, None).await;
    common::store_client(&*user.svc.storage, &common::test_client())
        .await
        .unwrap();
    common::open_userinfo_to_clients(&user.svc).await;
    let base = serving(
        tonic::service::Routes::new(OidcProviderServiceServer::new(provider_signing_in_at(
            &user.svc,
            Some(LOGIN_URL),
        )))
        .add_service(AuthFlowServiceServer::new(
            sid_server::grpc::auth_flow_service::AuthFlowServiceImpl::new(user.svc.auth.clone()),
        )),
        user.svc.issuers.clone(),
    )
    .await;
    let browser = Browser {
        authorize: format!("{base}/oauth2/authorize"),
        end_session: format!("{base}/oauth2/end-session"),
        user,
    };
    // Two authorization requests of one session: an operation each.
    let mut operations = Vec::new();
    for _ in 0..2 {
        let got = browser
            .get(&with_query(
                &browser.authorize,
                &authorize_query(REDIRECT_URI),
            ))
            .await;
        operations.push(ConsentCalls {
            base: &base,
            operation: consent_redirect(&browser, &got).0,
        });
    }
    let [first, second] = &operations[..] else {
        unreachable!()
    };
    assert_ne!(first.operation, second.operation);
    let page = Caller {
        origin: Some("https://login.sid.example.com"),
        cookie: Some(&browser.user.cookie),
    };

    // Read both ways, an undecided operation is the same review and state.
    let review = first.review(GeneratedClient, page).await.unwrap();
    assert_eq!(first.review(AnnotatedHttp, page).await.unwrap(), review);
    assert_eq!(review.client_id, "test-client");
    assert_eq!(review.issuer, "https://sid.example.com");
    assert_eq!(review.cache.as_deref(), Some("no-store"));
    let waiting = first.state(GeneratedClient, page).await.unwrap();
    assert_eq!(first.state(AnnotatedHttp, page).await.unwrap(), waiting);
    assert_eq!(waiting.step, AuthorizationStep::AwaitingConsent);
    assert_eq!(waiting.continuation, None);

    // A caller the interaction refuses is refused the same way: another
    // site's page, a browser without the session, and a CSRF value that is
    // not the review's.
    let foreign = Caller {
        origin: Some("https://evil.example.com"),
        ..page
    };
    let signed_out = Caller {
        cookie: None,
        ..page
    };
    for (caller, reason) in [
        (foreign, "SIGN_IN_REFUSED"),
        (signed_out, "CONSENT_NOT_FOUND"),
    ] {
        for transport in [GeneratedClient, AnnotatedHttp] {
            assert_eq!(
                first.review(transport, caller).await.unwrap_err(),
                reason,
                "{transport:?}"
            );
            assert_eq!(
                first.state(transport, caller).await.unwrap_err(),
                reason,
                "{transport:?}"
            );
            assert_eq!(
                first
                    .approve(transport, caller, &review.csrf)
                    .await
                    .unwrap_err(),
                reason,
                "{transport:?}"
            );
        }
    }
    let forged = vec![0u8; review.csrf.len()];
    for transport in [GeneratedClient, AnnotatedHttp] {
        assert_eq!(
            first.approve(transport, page, &forged).await.unwrap_err(),
            "CSRF_TOKEN_INVALID",
            "{transport:?}"
        );
    }
    assert_eq!(first.state(AnnotatedHttp, page).await.unwrap(), waiting);

    // The first operation is approved over HTTP with the value the generated
    // client's review gave; the same approval repeated by the generated
    // client answers that committed state.
    let approved = first
        .approve(AnnotatedHttp, page, &review.csrf)
        .await
        .unwrap();
    assert_eq!(approved.step, AuthorizationStep::Approved);
    assert_eq!(approved.cache.as_deref(), Some("no-store"));
    assert_eq!(
        first
            .approve(GeneratedClient, page, &review.csrf)
            .await
            .unwrap(),
        approved
    );
    assert_eq!(first.state(GeneratedClient, page).await.unwrap(), approved);
    assert_eq!(first.state(AnnotatedHttp, page).await.unwrap(), approved);

    // The second, the other way round: reviewed over HTTP, approved by the
    // generated client, and read back over HTTP.
    let other = second.review(AnnotatedHttp, page).await.unwrap();
    assert_ne!(other.csrf, review.csrf);
    let other_approved = second
        .approve(GeneratedClient, page, &other.csrf)
        .await
        .unwrap();
    assert_eq!(other_approved.step, AuthorizationStep::Approved);
    assert_eq!(
        second.state(AnnotatedHttp, page).await.unwrap(),
        other_approved
    );

    // Each continuation gives its client the code, after which both read the
    // operation as completed, with nowhere to continue.
    for (calls, flow) in [(first, &approved), (second, &other_approved)] {
        let continuation = browser.local(flow.continuation.as_deref().unwrap());
        let query = redirect_query(&browser.get(&continuation).await, REDIRECT_URI);
        assert!(query.contains_key("code"), "{query:?}");
        let done = calls.state(GeneratedClient, page).await.unwrap();
        assert_eq!(calls.state(AnnotatedHttp, page).await.unwrap(), done);
        assert_eq!(done.step, AuthorizationStep::Completed);
        assert_eq!(done.continuation, None);
    }
}

/// The review shows what each claim request discloses: a request for an
/// attestation reads as one, so the user is never shown a value request and
/// asked to approve a different disclosure.
#[tokio::test]
async fn the_review_names_the_requested_claim_type() {
    use sid_core::models::{ClaimRequest, ClaimType};
    use sid_proto::sid::v1::authn::GetConsentRequest;
    use sid_proto::sid::v1::authn::auth_flow_service_server::AuthFlowService;
    use sid_proto::sid::v1::common::ClaimType as WireType;
    let page = Arc::new(Some(url::Url::parse(LOGIN_URL).unwrap()));
    let client = sid_core::models::OAuth2Client {
        claim_requests: vec![
            ClaimRequest::optional("email", ClaimType::Data),
            ClaimRequest::optional("passport", ClaimType::Attestation),
        ],
        ..common::test_client()
    };
    let browser = browser_from(signed_in().await, page, client).await;
    let got = browser
        .get(&with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .await;
    let (operation, _) = consent_redirect(&browser, &got);
    let review = consent_service(&browser)
        .get_consent(from_sign_in_page(
            &browser,
            GetConsentRequest {
                operation_id: Some(wire(operation)),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    let types: Vec<(String, i32)> = review
        .claims
        .iter()
        .map(|c| (c.name.clone(), c.r#type))
        .collect();
    assert_eq!(
        types,
        vec![
            ("email".to_owned(), WireType::Data as i32),
            ("passport".to_owned(), WireType::Attestation as i32),
        ]
    );
}

/// The choices approving `review` sharing the claims named in `shared` once
/// (STATIC) and leaving every other claim unshared.
fn choices_sharing(
    review: &sid_proto::sid::v1::authn::ConsentDetails,
    shared: &[&str],
) -> Vec<sid_proto::sid::v1::authn::ClaimChoice> {
    use sid_proto::sid::v1::authn::{ClaimChoice, ClaimSharing};
    review
        .claims
        .iter()
        .map(|claim| ClaimChoice {
            name: claim.name.clone(),
            sharing: if shared.contains(&claim.name.as_str()) {
                ClaimSharing::Static as i32
            } else {
                ClaimSharing::None as i32
            },
        })
        .collect()
}

/// A refused optional claim is the holder's decision: the same request then
/// completes without a review and discloses nothing for it, while a claim
/// asked for the first time needs the holder's decision again
/// (consent-flow.md, OIDC scope requests: the holder may omit a voluntary
/// field and complete sign-in).
#[tokio::test]
async fn a_refused_claim_is_not_asked_again_but_a_new_one_is() {
    use sid_proto::sid::v1::authn::auth_flow_service_server::AuthFlowService;
    use sid_proto::sid::v1::authn::{ConsentDecision, GetConsentRequest, SubmitConsentRequest};
    let browser = browser_reviewing(LOGIN_URL).await;
    let scoped = |scope: &str| {
        let mut query = authorize_query(REDIRECT_URI);
        for (name, value) in &mut query {
            if *name == "scope" {
                *value = scope.into();
            }
        }
        with_query(&browser.authorize, &query)
    };
    let email_request = scoped("openid email");
    let (operation, continuation) = consent_redirect(&browser, &browser.get(&email_request).await);
    let service = consent_service(&browser);
    let review = service
        .get_consent(from_sign_in_page(
            &browser,
            GetConsentRequest {
                operation_id: Some(wire(operation)),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(review.claims.iter().any(|c| c.name == "email"));
    service
        .submit_consent(from_sign_in_page(
            &browser,
            SubmitConsentRequest {
                operation_id: Some(wire(operation)),
                revision: review.revision,
                csrf_token: review.csrf_token.clone(),
                decision: ConsentDecision::Approve as i32,
                choices: choices_sharing(&review, &[]),
                presented: vec![],
                attested: vec![],
                link_invitation: false,
            },
        ))
        .await
        .unwrap();
    assert!(redirect_query(&browser.get(&continuation).await, REDIRECT_URI).contains_key("code"));

    // The same request: no review, and the refused email is not disclosed.
    assert!(redirect_query(&browser.get(&email_request).await, REDIRECT_URI).contains_key("code"));
    let consent = browser
        .user
        .svc
        .storage
        .get_consent_by_client(browser.user.profile.id, "test-client")
        .await
        .unwrap()
        .unwrap();
    assert!(consent.grants.iter().all(|g| !g.is_active()));

    // A claim asked for the first time needs a decision.
    consent_redirect(
        &browser,
        &browser.get(&scoped("openid email profile")).await,
    );
}

/// A claim the Profile has no value for is no refusal: the approval records
/// nothing for it, and once a value exists the same request needs the
/// holder's decision on it (consent-flow.md, OIDC scope requests).
#[tokio::test]
async fn an_absent_value_is_not_recorded_as_a_refusal() {
    use sid_proto::sid::v1::authn::auth_flow_service_server::AuthFlowService;
    use sid_proto::sid::v1::authn::{ConsentDecision, GetConsentRequest, SubmitConsentRequest};
    let browser = browser_reviewing(LOGIN_URL).await;
    let storage = browser.user.svc.storage.clone();
    let audit = || sid_core::models::AuditEntry::system("test", "email").into();
    for email in storage
        .list_profile_emails(browser.user.profile.id)
        .await
        .unwrap()
    {
        storage
            .delete_profile_email(email.id, audit())
            .await
            .unwrap();
    }
    let mut query = authorize_query(REDIRECT_URI);
    for (name, value) in &mut query {
        if *name == "scope" {
            *value = "openid email".into();
        }
    }
    let request = with_query(&browser.authorize, &query);
    let (operation, continuation) = consent_redirect(&browser, &browser.get(&request).await);
    let service = consent_service(&browser);
    let review = service
        .get_consent(from_sign_in_page(
            &browser,
            GetConsentRequest {
                operation_id: Some(wire(operation)),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    service
        .submit_consent(from_sign_in_page(
            &browser,
            SubmitConsentRequest {
                operation_id: Some(wire(operation)),
                revision: review.revision,
                csrf_token: review.csrf_token.clone(),
                decision: ConsentDecision::Approve as i32,
                choices: choices_sharing(&review, &[]),
                presented: vec![],
                attested: vec![],
                link_invitation: false,
            },
        ))
        .await
        .unwrap();
    assert!(redirect_query(&browser.get(&continuation).await, REDIRECT_URI).contains_key("code"));
    let consent = storage
        .get_consent_by_client(browser.user.profile.id, "test-client")
        .await
        .unwrap()
        .unwrap();
    assert!(
        consent.grants.iter().all(|g| g.claim_name != "email"),
        "an absent email recorded as a refusal: {:?}",
        consent.grants
    );

    let now = jiff::Timestamp::now();
    storage
        .create_profile_email(
            &sid_core::models::ProfileEmail {
                id: sid_core::models::ProfileEmailId::new(),
                profile_id: browser.user.profile.id,
                email: "alice@sid.example.com".into(),
                label: sid_core::models::EmailLabel::Personal,
                custom_label: None,
                is_primary: true,
                verified: true,
                verified_at: Some(now),
                code_confirmed_at: None,
                created_at: now,
                updated_at: now,
            },
            audit(),
        )
        .await
        .unwrap();
    consent_redirect(&browser, &browser.get(&request).await);
}

/// A decision submitted again after a lost reply answers the committed
/// approval, even when the Profile changed after it was recorded: the
/// recorded values stand and the retry is not made stale.
#[tokio::test]
async fn a_lost_reply_retry_answers_the_recorded_approval() {
    use sid_proto::sid::v1::authn::auth_flow_service_server::AuthFlowService;
    use sid_proto::sid::v1::authn::{
        AuthorizationStep, ConsentDecision, GetConsentRequest, SubmitConsentRequest,
    };
    let browser = browser_reviewing(LOGIN_URL).await;
    let mut query = authorize_query(REDIRECT_URI);
    for (name, value) in &mut query {
        if *name == "scope" {
            *value = "openid profile".into();
        }
    }
    let (operation, _) = consent_redirect(
        &browser,
        &browser.get(&with_query(&browser.authorize, &query)).await,
    );
    let service = consent_service(&browser);
    let review = service
        .get_consent(from_sign_in_page(
            &browser,
            GetConsentRequest {
                operation_id: Some(wire(operation)),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    let approve = SubmitConsentRequest {
        operation_id: Some(wire(operation)),
        revision: review.revision,
        csrf_token: review.csrf_token.clone(),
        decision: ConsentDecision::Approve as i32,
        choices: choices_sharing(&review, &["given_name"]),
        presented: vec![],
        attested: vec![],
        link_invitation: false,
    };
    service
        .submit_consent(from_sign_in_page(&browser, approve.clone()))
        .await
        .unwrap();

    let mut renamed = browser.user.profile.clone();
    renamed.given_name = Some("Alicia".into());
    browser
        .user
        .svc
        .storage
        .update_profile(
            &renamed,
            sid_core::models::AuditEntry::system("test", "rename").into(),
        )
        .await
        .unwrap();
    let again = service
        .submit_consent(from_sign_in_page(&browser, approve))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(again.step, AuthorizationStep::Approved as i32);
    let consent = browser
        .user
        .svc
        .storage
        .get_consent_by_client(browser.user.profile.id, "test-client")
        .await
        .unwrap()
        .unwrap();
    let given = consent
        .grants
        .iter()
        .find(|g| g.claim_name == "given_name")
        .unwrap();
    assert_eq!(given.disclosed.as_ref().unwrap().value, "Alice");
}

/// A Profile value changed after the review makes its decision stale: the
/// approval is refused as a concurrent change and records nothing; the
/// review read again shows the new value with a new CSRF value, and its
/// approval discloses exactly that value (identity-model.md, recipient
/// disclosure: a changed reviewed value requires a fresh review).
#[tokio::test]
async fn a_value_changed_after_the_review_makes_the_decision_stale() {
    use sid_proto::sid::v1::authn::auth_flow_service_server::AuthFlowService;
    use sid_proto::sid::v1::authn::{ConsentDecision, GetConsentRequest, SubmitConsentRequest};
    let browser = browser_reviewing(LOGIN_URL).await;
    let mut query = authorize_query(REDIRECT_URI);
    for (name, value) in &mut query {
        if *name == "scope" {
            *value = "openid profile".into();
        }
    }
    let got = browser.get(&with_query(&browser.authorize, &query)).await;
    let (operation, _) = consent_redirect(&browser, &got);
    let service = consent_service(&browser);
    let review = || async {
        service
            .get_consent(from_sign_in_page(
                &browser,
                GetConsentRequest {
                    operation_id: Some(wire(operation)),
                },
            ))
            .await
            .unwrap()
            .into_inner()
    };
    let shown = review().await;
    let given = |r: &sid_proto::sid::v1::authn::ConsentDetails| {
        r.claims
            .iter()
            .find(|c| c.name == "given_name")
            .and_then(|c| c.value.clone())
    };
    assert_eq!(given(&shown).as_deref(), Some("Alice"));

    let storage = &browser.user.svc.storage;
    let mut renamed = browser.user.profile.clone();
    renamed.given_name = Some("Alicia".into());
    storage
        .update_profile(
            &renamed,
            sid_core::models::AuditEntry::system("test", "rename").into(),
        )
        .await
        .unwrap();
    let submit = |r: &sid_proto::sid::v1::authn::ConsentDetails| SubmitConsentRequest {
        operation_id: Some(wire(operation)),
        revision: r.revision,
        csrf_token: r.csrf_token.clone(),
        decision: ConsentDecision::Approve as i32,
        choices: choices_sharing(r, &["given_name"]),
        presented: vec![],
        attested: vec![],
        link_invitation: false,
    };
    let stale = service
        .submit_consent(from_sign_in_page(&browser, submit(&shown)))
        .await
        .unwrap_err();
    assert_eq!(stale.code(), tonic::Code::Aborted, "{stale:?}");
    assert!(
        storage
            .get_consent_by_client(browser.user.profile.id, "test-client")
            .await
            .unwrap()
            .is_none()
    );

    let fresh = review().await;
    assert_eq!(given(&fresh).as_deref(), Some("Alicia"));
    assert_ne!(fresh.csrf_token, shown.csrf_token);
    service
        .submit_consent(from_sign_in_page(&browser, submit(&fresh)))
        .await
        .unwrap();
    let consent = storage
        .get_consent_by_client(browser.user.profile.id, "test-client")
        .await
        .unwrap()
        .unwrap();
    let shared: Vec<_> = consent.grants.iter().filter(|g| g.is_active()).collect();
    assert_eq!(shared.len(), 1);
    assert_eq!(
        shared[0].disclosed.as_ref().map(|d| d.value.as_str()),
        Some("Alicia")
    );
}

/// Only the holder's own decision lets a client with access to its resource
/// and no claim requests at all obtain a code: before it the request goes to
/// the review and `prompt=none` answers `consent_required`; after it the same
/// request completes without a review; after the holder revokes it, consent
/// is asked again (consent-flow.md, holder consent authority).
#[tokio::test]
async fn only_the_holders_decision_lets_a_client_without_claims_in() {
    let browser = browser_reviewing(LOGIN_URL).await;
    let request = with_query(&browser.authorize, &authorize_query(REDIRECT_URI));
    let mut silent_query = authorize_query(REDIRECT_URI);
    silent_query.push(("prompt", "none".into()));
    let silent = with_query(&browser.authorize, &silent_query);

    let (operation, continuation) = consent_redirect(&browser, &browser.get(&request).await);
    let refused = redirect_query(&browser.get(&silent).await, REDIRECT_URI);
    assert_eq!(refused["error"], "consent_required");
    assert!(!refused.contains_key("code"));

    decide(&browser, operation, approval()).await;
    assert!(redirect_query(&browser.get(&continuation).await, REDIRECT_URI).contains_key("code"));
    assert!(redirect_query(&browser.get(&request).await, REDIRECT_URI).contains_key("code"));
    assert!(redirect_query(&browser.get(&silent).await, REDIRECT_URI).contains_key("code"));

    browser
        .user
        .svc
        .storage
        .revoke_consents_by_profile(
            browser.user.profile.id,
            sid_core::models::AuditEntry::system("test", "revoke").into(),
        )
        .await
        .unwrap();
    consent_redirect(&browser, &browser.get(&request).await);
    let refused = redirect_query(&browser.get(&silent).await, REDIRECT_URI);
    assert_eq!(refused["error"], "consent_required");
}

/// A request the recorded consent already decides completes from that
/// consent alone: the Profile and its contacts are not read, so the usual
/// sign-in costs no extra Profile read and works while they are unreadable.
#[tokio::test]
async fn a_decided_request_reads_no_profile_values() {
    let browser = browser_reviewing(LOGIN_URL).await;
    let request = with_query(&browser.authorize, &authorize_query(REDIRECT_URI));
    let (operation, continuation) = consent_redirect(&browser, &browser.get(&request).await);
    decide(&browser, operation, approval()).await;
    assert!(redirect_query(&browser.get(&continuation).await, REDIRECT_URI).contains_key("code"));

    browser.user.svc.mock_storage.fail_contact_reads();
    assert!(redirect_query(&browser.get(&request).await, REDIRECT_URI).contains_key("code"));
}

/// A recorded consent covers only the scopes it granted: a request adding a
/// scope the client may ask for but the holder never approved goes to the
/// review, and `prompt=none` answers `consent_required`.
#[tokio::test]
async fn a_new_scope_needs_the_holders_decision() {
    let browser = browser_reviewing(LOGIN_URL).await;
    let storage = &browser.user.svc.storage;
    let client = storage
        .get_oauth2_client("test-client")
        .await
        .unwrap()
        .unwrap();
    let mut consent = sid_core::models::ConsentRecord::new(browser.user.profile.id, "test-client");
    consent.grant_scopes(
        client.default_resource.expect("the client's resource"),
        &["openid".into()],
    );
    consent.as_requested().unwrap().grant();
    storage
        .create_consent(
            &consent,
            sid_core::models::AuditEntry::system("test", "consent").into(),
        )
        .await
        .unwrap();
    assert!(
        redirect_query(
            &browser
                .get(&with_query(
                    &browser.authorize,
                    &authorize_query(REDIRECT_URI)
                ))
                .await,
            REDIRECT_URI
        )
        .contains_key("code")
    );

    let mut wider = authorize_query(REDIRECT_URI);
    for (name, value) in &mut wider {
        if *name == "scope" {
            *value = "openid profile".into();
        }
    }
    consent_redirect(
        &browser,
        &browser.get(&with_query(&browser.authorize, &wider)).await,
    );
    wider.push(("prompt", "none".into()));
    let refused = redirect_query(
        &browser.get(&with_query(&browser.authorize, &wider)).await,
        REDIRECT_URI,
    );
    assert_eq!(refused["error"], "consent_required");
}

/// The review names each form of a claim as the verified request asks it:
/// the bare value, the confirmation without the value and the value with its
/// verification are three different claims on the review, so the holder sees
/// which one is asked. The requirement says what is asked, not that a
/// verification exists. Bug prevented: an email and a verified email shown
/// to the holder as the same request.
#[tokio::test]
async fn the_review_tells_a_verified_value_from_a_bare_one() {
    use sid_core::models::{ClaimRequest, ClaimType};
    use sid_proto::sid::v1::authn::GetConsentRequest;
    use sid_proto::sid::v1::authn::auth_flow_service_server::AuthFlowService;
    use sid_proto::sid::v1::common::ClaimType as WireType;
    for (request, verified, kind) in [
        (
            ClaimRequest::optional("email", ClaimType::Data),
            false,
            WireType::Data,
        ),
        (
            ClaimRequest::optional("email", ClaimType::Data).verified(),
            true,
            WireType::Data,
        ),
        (
            ClaimRequest::optional("email", ClaimType::Attestation),
            false,
            WireType::Attestation,
        ),
    ] {
        let page = Arc::new(Some(url::Url::parse(LOGIN_URL).unwrap()));
        let client = sid_core::models::OAuth2Client {
            claim_requests: vec![request],
            ..common::test_client()
        };
        let browser = browser_from(signed_in().await, page, client).await;
        let got = browser
            .get(&with_query(
                &browser.authorize,
                &authorize_query(REDIRECT_URI),
            ))
            .await;
        let (operation, _) = consent_redirect(&browser, &got);
        let review = consent_service(&browser)
            .get_consent(from_sign_in_page(
                &browser,
                GetConsentRequest {
                    operation_id: Some(wire(operation)),
                },
            ))
            .await
            .unwrap()
            .into_inner();
        let claim = &review.claims[0];
        assert_eq!(claim.r#type, kind as i32);
        assert_eq!(claim.requires_verification, verified, "{kind:?}");
    }
}

/// An approval is read against the claim requests the review showed: an
/// administrator changing a request from the attestation to the value while
/// the review is open does not turn the approval of the attestation into a
/// grant of the value.
#[tokio::test]
async fn an_approval_grants_the_disclosure_the_review_showed() {
    use sid_core::models::{ClaimRequest, ClaimType};
    use sid_proto::sid::v1::authn::auth_flow_service_server::AuthFlowService;
    use sid_proto::sid::v1::authn::{
        ClaimChoice, ClaimSharing, ConsentDecision, GetConsentRequest, SubmitConsentRequest,
    };
    let page = Arc::new(Some(url::Url::parse(LOGIN_URL).unwrap()));
    let client = sid_core::models::OAuth2Client {
        claim_requests: vec![ClaimRequest::optional("email", ClaimType::Attestation)],
        ..common::test_client()
    };
    let browser = browser_from(signed_in().await, page, client).await;
    let got = browser
        .get(&with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .await;
    let (operation, _) = consent_redirect(&browser, &got);
    let service = consent_service(&browser);
    let review = service
        .get_consent(from_sign_in_page(
            &browser,
            GetConsentRequest {
                operation_id: Some(wire(operation)),
            },
        ))
        .await
        .unwrap()
        .into_inner();

    let storage = &browser.user.svc.storage;
    let mut changed = storage
        .get_oauth2_client("test-client")
        .await
        .unwrap()
        .unwrap();
    changed.claim_requests = vec![ClaimRequest::optional("email", ClaimType::Data)];
    assert!(
        storage
            .update_oauth2_client(
                &changed,
                sid_core::models::AuditEntry::system("test", "client").into()
            )
            .await
            .unwrap()
    );

    service
        .submit_consent(from_sign_in_page(
            &browser,
            SubmitConsentRequest {
                operation_id: Some(wire(operation)),
                revision: review.revision,
                csrf_token: review.csrf_token,
                decision: ConsentDecision::Approve as i32,
                choices: vec![ClaimChoice {
                    name: "email".into(),
                    sharing: ClaimSharing::Static as i32,
                }],
                presented: vec![],
                attested: vec![],
                link_invitation: false,
            },
        ))
        .await
        .unwrap();
    let consent = storage
        .get_consent_by_client(browser.user.profile.id, "test-client")
        .await
        .unwrap()
        .unwrap();
    let email = consent
        .grants
        .iter()
        .find(|g| g.claim_name == "email")
        .unwrap();
    assert!(email.is_active());
    assert_eq!(email.claim_type, ClaimType::Attestation);
    // The attestation discloses the verification, never the address.
    assert_eq!(
        email.disclosed,
        Some(sid_core::models::DisclosedValue {
            value: String::new(),
            verified: Some(true),
        })
    );
}

/// A refusal is kept in the form the request asked: refusing the email asked
/// with its verification stores that form, read back from the store, and a
/// later request for the bare email is reviewed again instead of being taken
/// as refused. Bug prevented: a refusal of one form of a claim answering a
/// request for the other.
#[tokio::test]
async fn a_refusal_of_a_verified_value_does_not_refuse_the_bare_one() {
    use sid_core::models::{ClaimRequest, ClaimType};
    use sid_proto::sid::v1::authn::auth_flow_service_server::AuthFlowService;
    use sid_proto::sid::v1::authn::{
        ClaimChoice, ClaimSharing, ConsentDecision, GetConsentRequest, SubmitConsentRequest,
    };
    let page = Arc::new(Some(url::Url::parse(LOGIN_URL).unwrap()));
    let client = sid_core::models::OAuth2Client {
        claim_requests: vec![ClaimRequest::optional("email", ClaimType::Data).verified()],
        ..common::test_client()
    };
    let browser = browser_from(signed_in().await, page, client).await;
    let got = browser
        .get(&with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .await;
    let (operation, _) = consent_redirect(&browser, &got);
    let service = consent_service(&browser);
    let review = service
        .get_consent(from_sign_in_page(
            &browser,
            GetConsentRequest {
                operation_id: Some(wire(operation)),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    service
        .submit_consent(from_sign_in_page(
            &browser,
            SubmitConsentRequest {
                operation_id: Some(wire(operation)),
                revision: review.revision,
                csrf_token: review.csrf_token,
                decision: ConsentDecision::Approve as i32,
                choices: vec![ClaimChoice {
                    name: "email".into(),
                    sharing: ClaimSharing::None as i32,
                }],
                presented: vec![],
                attested: vec![],
                link_invitation: false,
            },
        ))
        .await
        .unwrap();
    let storage = &browser.user.svc.storage;
    let consent = storage
        .get_consent_by_client(browser.user.profile.id, "test-client")
        .await
        .unwrap()
        .unwrap();
    let refused = consent
        .grants
        .iter()
        .find(|g| g.claim_name == "email")
        .unwrap();
    assert!(!refused.is_active(), "refused");
    assert!(refused.requires_verification, "in the verified form");

    // The client now asks for the bare email: the earlier refusal of the
    // verified form does not answer it, so the holder is asked again.
    let mut bare = storage
        .get_oauth2_client("test-client")
        .await
        .unwrap()
        .unwrap();
    bare.claim_requests = vec![ClaimRequest::optional("email", ClaimType::Data)];
    assert!(
        storage
            .update_oauth2_client(
                &bare,
                sid_core::models::AuditEntry::system("test", "client").into()
            )
            .await
            .unwrap()
    );
    let mut silent = authorize_query(REDIRECT_URI);
    silent.push(("prompt", "none".into()));
    let refused_silently = redirect_query(
        &browser.get(&with_query(&browser.authorize, &silent)).await,
        REDIRECT_URI,
    );
    assert_eq!(
        refused_silently["error"], "consent_required",
        "the bare email is reviewed again, not taken as refused"
    );
}

/// The assurance the relying party asked for is judged again when the issuer
/// continues: the operation keeps the request's `acr_values`, and a session
/// below it gets no code from an approval saved earlier.
#[tokio::test]
async fn the_continuation_keeps_the_requested_assurance() {
    let browser = browser_reviewing(LOGIN_URL).await;
    let mut query = authorize_query(REDIRECT_URI);
    query.push(("acr_values", "urn:sid:acr:basic".into()));
    let got = browser.get(&with_query(&browser.authorize, &query)).await;
    let (admitted, _) = consent_redirect(&browser, &got);
    let storage = &browser.user.svc.storage;
    let kept = storage
        .authorization_operation(admitted)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(kept.acr_values.as_deref(), Some("urn:sid:acr:basic"));

    // The same operation asking a level this Basic session does not hold, as
    // when an elevation lapsed during the review.
    let raised = sid_core::models::AuthorizationOperation {
        id: sid_core::models::AuthorizationOperationId::generate(),
        acr_values: Some("urn:sid:acr:standard".into()),
        ..kept
    };
    storage
        .create_authorization_operation(
            &raised,
            sid_core::models::AuditEntry::system("test", "operation").into(),
        )
        .await
        .unwrap();
    decide(&browser, raised.id, approval()).await;
    let issuer = browser.authorize.trim_end_matches("/oauth2/authorize");
    let continuation =
        sid::oauth::authorization::operation_continuation(issuer, "test-client", raised.id)
            .unwrap();
    let answered = browser.get(continuation.as_str()).await;
    let location = answered
        .headers()
        .get("location")
        .map(|l| l.to_str().unwrap().to_owned())
        .unwrap_or_default();
    assert!(!location.contains("code="), "{location}");
}

/// An approved operation that expired before the browser returned issues no
/// code: the reviewing session's cookie is still valid and the continuation
/// is the operation's own, yet the issuer answers the continuation without a
/// code once the operation's own deadline has passed.
/// Bug prevented: an approval completing a request whose operation already
/// lapsed, as long as the browser's session lives on.
#[tokio::test]
async fn an_approved_operation_that_expired_issues_no_code() {
    let browser = browser_reviewing(LOGIN_URL).await;
    let got = browser
        .get(&with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .await;
    let (admitted, _) = consent_redirect(&browser, &got);
    let storage = &browser.user.svc.storage;
    let kept = storage
        .authorization_operation(admitted)
        .await
        .unwrap()
        .unwrap();

    let issuer = browser.authorize.trim_end_matches("/oauth2/authorize");

    // Control: the same copy, still live when the browser returns, issues a
    // code, so the refusal below is the deadline's alone.
    let live = sid_core::models::AuthorizationOperation {
        id: sid_core::models::AuthorizationOperationId::generate(),
        ..kept.clone()
    };
    storage
        .create_authorization_operation(
            &live,
            sid_core::models::AuditEntry::system("test", "operation").into(),
        )
        .await
        .unwrap();
    decide(&browser, live.id, approval()).await;
    let continued =
        sid::oauth::authorization::operation_continuation(issuer, "test-client", live.id).unwrap();
    let issued = redirect_query(&browser.get(continued.as_str()).await, REDIRECT_URI);
    assert!(issued.contains_key("code"), "{issued:?}");

    // The same operation with a deadline that passes before the return.
    let lapsing = sid_core::models::AuthorizationOperation {
        id: sid_core::models::AuthorizationOperationId::generate(),
        expires_at: jiff::Timestamp::now() + jiff::SignedDuration::from_secs(2),
        ..kept
    };
    storage
        .create_authorization_operation(
            &lapsing,
            sid_core::models::AuditEntry::system("test", "operation").into(),
        )
        .await
        .unwrap();
    decide(&browser, lapsing.id, approval()).await;
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;

    let continuation =
        sid::oauth::authorization::operation_continuation(issuer, "test-client", lapsing.id)
            .unwrap();
    // Refused as any continuation the issuer is not waiting to complete: a
    // 400 with no redirect, so neither a code nor an error reaches the client.
    let answered = browser.get(continuation.as_str()).await;
    assert_eq!(answered.status(), 400);
    assert!(answered.headers().get("location").is_none());
}

/// The consent page reads its context by the continuation it was sent with,
/// as the sign-in page does by its own: the issuer confirms the operation it
/// holds for that client and names itself and the client, before and after
/// the decision. A continuation naming another client, an unknown operation,
/// the same path on another host or one addressed to another issuer is
/// refused like any request the issuer is not waiting to complete.
/// Bug prevented: a signed-in browser sent to the consent page got no
/// confirmed issuer for its calls, so the page showed the request as ended
/// and the review was never offered.
#[tokio::test]
async fn the_consent_page_reads_its_context_by_the_operations_continuation() {
    use sid::oauth::authorization::operation_continuation;
    let browser = browser_reviewing(LOGIN_URL).await;
    let got = browser
        .get(&with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .await;
    let (operation, _) = consent_redirect(&browser, &got);
    let svc = &browser.user.svc;
    let issuer = svc.issuer.canonical_url.clone();
    let rd = operation_continuation(&issuer, "test-client", operation)
        .unwrap()
        .to_string();

    for addressed in [None, Some(&svc.issuer)] {
        let context = sign_in_context(svc, &rd, addressed).await.unwrap();
        assert_eq!(context.issuer, issuer);
    }

    let unknown = sid_core::models::AuthorizationOperationId::generate();
    let elsewhere = issuer.replacen("https://", "https://other.", 1);
    for refused in [
        operation_continuation(&issuer, "another-client", operation).unwrap(),
        operation_continuation(&issuer, "test-client", unknown).unwrap(),
        operation_continuation(&elsewhere, "test-client", operation).unwrap(),
    ] {
        assert!(
            sign_in_context(svc, refused.as_str(), None).await.is_err(),
            "{refused}"
        );
    }

    // A decided operation is still the one this issuer holds: the page
    // follows it to its end.
    decide(&browser, operation, approval()).await;
    assert!(sign_in_context(svc, &rd, None).await.is_ok());
}

/// A submission without this review's CSRF value, one for another revision,
/// a call from another origin or without one, another session's call and an
/// approval naming a claim the review did not offer are refused, and none
/// records a decision.
#[tokio::test]
async fn the_consent_service_refuses_what_the_review_did_not_authorize() {
    use sid_infra::grpc_error::ErrorReason;
    use sid_proto::sid::v1::authn::auth_flow_service_server::AuthFlowService;
    use sid_proto::sid::v1::authn::{
        ClaimChoice, ClaimSharing, ConsentDecision, GetConsentRequest, SubmitConsentRequest,
    };
    use tonic_types::StatusExt;
    let mut browser = browser_reviewing(LOGIN_URL).await;
    let got = browser
        .get(&with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .await;
    let (operation, _) = consent_redirect(&browser, &got);
    let service = consent_service(&browser);
    let review = service
        .get_consent(from_sign_in_page(
            &browser,
            GetConsentRequest {
                operation_id: Some(wire(operation)),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    let submission = |csrf: Vec<u8>, revision: u64| SubmitConsentRequest {
        operation_id: Some(wire(operation)),
        revision,
        csrf_token: csrf,
        decision: ConsentDecision::Approve as i32,
        choices: vec![],
        presented: vec![],
        attested: vec![],
        link_invitation: false,
    };
    let reason = |status: tonic::Status| {
        status
            .get_details_error_info()
            .map(|info| info.reason)
            .unwrap_or_default()
    };

    let forged = service
        .submit_consent(from_sign_in_page(&browser, submission(vec![7; 32], 0)))
        .await
        .unwrap_err();
    assert_eq!(reason(forged), ErrorReason::CsrfTokenInvalid.as_str());
    let other_revision = service
        .submit_consent(from_sign_in_page(
            &browser,
            submission(review.csrf_token.clone(), 1),
        ))
        .await
        .unwrap_err();
    assert_eq!(
        reason(other_revision),
        ErrorReason::CsrfTokenInvalid.as_str()
    );

    let mut unoffered = submission(review.csrf_token.clone(), 0);
    unoffered.choices.push(ClaimChoice {
        name: "address".into(),
        sharing: ClaimSharing::Static as i32,
    });
    let unoffered = service
        .submit_consent(from_sign_in_page(&browser, unoffered))
        .await
        .unwrap_err();
    assert_eq!(unoffered.code(), tonic::Code::InvalidArgument);

    // The review asked about no invitation: none is accepted by it.
    assert_eq!(review.invitation, None);
    let mut unasked = submission(review.csrf_token.clone(), 0);
    unasked.link_invitation = true;
    let unasked = service
        .submit_consent(from_sign_in_page(&browser, unasked))
        .await
        .unwrap_err();
    assert_eq!(unasked.code(), tonic::Code::InvalidArgument);
    let named = unasked.get_details_bad_request().unwrap();
    assert_eq!(named.field_violations[0].field, "link_invitation");

    let mut foreign = from_sign_in_page(&browser, submission(review.csrf_token.clone(), 0));
    foreign
        .metadata_mut()
        .insert("origin", "https://evil.sid.example.com".parse().unwrap());
    assert!(service.submit_consent(foreign).await.is_err());
    let mut no_origin = from_sign_in_page(&browser, submission(review.csrf_token.clone(), 0));
    no_origin.metadata_mut().remove("origin");
    assert!(service.submit_consent(no_origin).await.is_err());

    sign_in_again(&mut browser).await;
    let another = service
        .submit_consent(from_sign_in_page(
            &browser,
            submission(review.csrf_token.clone(), 0),
        ))
        .await
        .unwrap_err();
    assert_eq!(reason(another), ErrorReason::ConsentNotFound.as_str());

    let held = browser
        .user
        .svc
        .storage
        .authorization_operation(operation)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        held.status,
        sid_core::models::AuthorizationStatus::AwaitingConsent
    );
}

/// An approval reviewed over the holder's consent and submitted after the
/// holder disconnected the site is refused, and the disconnected consent
/// does not reappear: the review's CSRF value binds the consent it was built
/// on, and the store commits an approval only over that consent
/// (consent-flow.md, decision, persistence and continuation: a delayed
/// submission never undoes a later change). Bug prevented: the delayed
/// approval recreated the deleted consent and granted it anew.
#[tokio::test]
async fn a_delayed_approval_never_restores_a_disconnected_consent() {
    use sid_proto::sid::v1::authn::auth_flow_service_server::AuthFlowService;
    use sid_proto::sid::v1::authn::{ConsentDecision, GetConsentRequest, SubmitConsentRequest};
    let browser = browser_reviewing(LOGIN_URL).await;
    let got = browser
        .get(&with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .await;
    let (operation, _) = consent_redirect(&browser, &got);
    let storage = &browser.user.svc.storage;
    let pending = storage
        .authorization_operation(operation)
        .await
        .unwrap()
        .unwrap();
    // The holder's consent the review is built on.
    let mut consent =
        sid_core::models::ConsentRecord::new(pending.profile_id, pending.client_id.clone());
    consent.grant_scopes(pending.resource_id, &pending.scopes);
    consent.as_requested().unwrap().grant();
    storage
        .create_consent(
            &consent,
            sid_core::models::AuditEntry::system("test", "consent").into(),
        )
        .await
        .unwrap();
    let service = consent_service(&browser);
    let review = service
        .get_consent(from_sign_in_page(
            &browser,
            GetConsentRequest {
                operation_id: Some(wire(operation)),
            },
        ))
        .await
        .unwrap()
        .into_inner();

    // The holder disconnects the site before the approval arrives.
    assert!(
        storage
            .delete_consent(
                consent.id,
                sid_core::models::AuditEntry::system("test", "disconnect").into(),
            )
            .await
            .unwrap()
    );
    let refused = service
        .submit_consent(from_sign_in_page(
            &browser,
            SubmitConsentRequest {
                operation_id: Some(wire(operation)),
                revision: 0,
                csrf_token: review.csrf_token.clone(),
                decision: ConsentDecision::Approve as i32,
                choices: vec![],
                presented: vec![],
                attested: vec![],
                link_invitation: false,
            },
        ))
        .await;
    assert!(refused.is_err(), "a delayed approval was recorded");
    assert!(
        storage
            .get_consent_by_client(pending.profile_id, &pending.client_id)
            .await
            .unwrap()
            .is_none(),
        "the disconnected consent reappeared"
    );
    let held = storage
        .authorization_operation(operation)
        .await
        .unwrap()
        .unwrap();
    // The disconnect superseded the request awaiting a decision.
    assert_eq!(held.status, sid_core::models::AuthorizationStatus::Expired);
}

/// A client requiring an attestation this installation cannot deliver: the
/// local Profile holds no verified passport, so the review shows the required
/// `passport_verified` without a value, and an approval sharing it once is
/// refused before anything is recorded; the operation still awaits a decision
/// and its continuation issues no code (consent-flow.md, holder consent and
/// claim types). Bug prevented: an unsupported disclosure recorded as an
/// approval, or a code issued for a sign-in missing a required claim.
#[tokio::test]
async fn an_attestation_the_installation_cannot_deliver_is_never_approved() {
    use sid_core::models::{ClaimRequest, ClaimType};
    use sid_proto::sid::v1::authn::auth_flow_service_server::AuthFlowService;
    use sid_proto::sid::v1::authn::{ConsentDecision, GetConsentRequest, SubmitConsentRequest};
    let page = Arc::new(Some(url::Url::parse(LOGIN_URL).unwrap()));
    let client = sid_core::models::OAuth2Client {
        claim_requests: vec![ClaimRequest::required(
            "passport_verified",
            ClaimType::Attestation,
        )],
        ..common::test_client()
    };
    let browser = browser_from(signed_in().await, page, client).await;
    let got = browser
        .get(&with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .await;
    let (operation, continuation) = consent_redirect(&browser, &got);
    let service = consent_service(&browser);
    let review = service
        .get_consent(from_sign_in_page(
            &browser,
            GetConsentRequest {
                operation_id: Some(wire(operation)),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    let passport = review
        .claims
        .iter()
        .find(|c| c.name == "passport_verified")
        .expect("the required attestation in the review");
    assert!(passport.value.is_none(), "{passport:?}");

    let refused = service
        .submit_consent(from_sign_in_page(
            &browser,
            SubmitConsentRequest {
                operation_id: Some(wire(operation)),
                revision: review.revision,
                csrf_token: review.csrf_token.clone(),
                decision: ConsentDecision::Approve as i32,
                choices: choices_sharing(&review, &["passport_verified"]),
                presented: vec![],
                attested: vec![],
                link_invitation: false,
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::InvalidArgument, "{refused:?}");

    let held = browser
        .user
        .svc
        .storage
        .authorization_operation(operation)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        held.status,
        sid_core::models::AuthorizationStatus::AwaitingConsent
    );
    assert!(held.decision.is_none());
    assert!(
        browser
            .user
            .svc
            .storage
            .get_consent_by_client(browser.user.profile.id, "test-client")
            .await
            .unwrap()
            .is_none(),
        "no approval recorded"
    );
    let resumed = browser.get(&continuation).await;
    let location = resumed
        .headers()
        .get("location")
        .map(|l| l.to_str().unwrap().to_owned())
        .unwrap_or_default();
    assert!(
        !(location.starts_with(REDIRECT_URI) && location.contains("code=")),
        "a code for a sign-in missing its required attestation: {location}"
    );
}

/// Sign `browser`'s user in again in the same browser, as the sign-in page's
/// ceremony does: a new session whose secret the new cookie holds.
async fn sign_in_again(browser: &mut Browser) -> sid_core::models::Session {
    let secret = sid_authn::browser_session::BrowserSecret::generate();
    let mut session = sid_core::models::Session::new(
        browser.user.profile.id,
        None,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    let svc = &browser.user.svc;
    session.browser_secret_hash = Some(svc.auth.browser_cookie().session_hash(&secret));
    svc.storage
        .create_session(
            &session,
            sid_core::models::AuditEntry::system("test", "session").into(),
        )
        .await
        .unwrap();
    browser.user.cookie = cookie_of(svc, &secret);
    session
}

/// A browser without a session goes to the sign-in page, told to return to a
/// continuation of this request that carries none of its parameters; back
/// there after signing in it gets its code without signing in again. Without
/// a sign-in page the client gets `login_required`.
#[tokio::test]
async fn authorize_sends_an_anonymous_user_to_sign_in() {
    let mut browser = browser(Some(LOGIN_URL)).await;
    let response = no_redirects()
        .get(with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .send()
        .await
        .unwrap();
    let query = redirect_query(&response, LOGIN_URL);
    let back = browser.continuation(&query["rd"]);

    sign_in_again(&mut browser).await;
    let query = redirect_query(&browser.get(&back).await, REDIRECT_URI);
    assert!(query.contains_key("code"), "{query:?}");
    assert_eq!(query["state"], "xyz");

    let browser = browser_without_login().await;
    let response = no_redirects()
        .get(with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .send()
        .await
        .unwrap();
    let query = redirect_query(&response, REDIRECT_URI);
    assert_eq!(query["error"], "login_required");
    assert_eq!(query["state"], "xyz");
    assert!(!query.contains_key("code"));
}

/// A sign-in page that opens after the provider was built, as a host's
/// interactive branch does once its provisioning step ran.
struct OpensLater(std::sync::OnceLock<url::Url>);

#[tonic::async_trait]
impl SignInPage for OpensLater {
    async fn sign_in_page(
        &self,
        _: &OidcIssuer,
        _: SignInChoice,
    ) -> Result<Option<url::Url>, tonic::Status> {
        Ok(self.0.get().cloned())
    }

    async fn consent_page(&self, _: &OidcIssuer) -> Result<Option<url::Url>, tonic::Status> {
        Ok(None)
    }
}

/// A source that cannot tell whether a page exists.
struct Unanswered;

#[tonic::async_trait]
impl SignInPage for Unanswered {
    async fn sign_in_page(
        &self,
        _: &OidcIssuer,
        _: SignInChoice,
    ) -> Result<Option<url::Url>, tonic::Status> {
        Err(tonic::Status::unavailable("the store did not answer"))
    }

    async fn consent_page(&self, _: &OidcIssuer) -> Result<Option<url::Url>, tonic::Status> {
        Err(tonic::Status::unavailable("the store did not answer"))
    }
}

/// Where a sign-in of [`TwoEntries`] through its trusted authority starts:
/// that authority's entry, no page of the issuer's UI.
const AUTHORITY_ENTRY: &str = "https://sid.example.com/auth/federation/start";

/// `page` of [`TwoEntries`]' own UI, addressed to `issuer`'s route as a host
/// sharing its origin with other issuers addresses it.
fn own_page(page: &str, issuer: &OidcIssuer) -> url::Url {
    let mut url = url::Url::parse(&format!("https://login.sid.example.com/{page}")).unwrap();
    url.query_pairs_mut()
        .append_pair("route", &format!("/i/{}", issuer.handle));
    url
}

/// An issuer whose ordinary sign-in is its own ceremony and which continues
/// at the authority it trusts for a request whose user chose that. Its own
/// pages are addressed to the issuer the request was made to.
struct TwoEntries;

#[tonic::async_trait]
impl SignInPage for TwoEntries {
    async fn sign_in_page(
        &self,
        issuer: &OidcIssuer,
        chosen: SignInChoice,
    ) -> Result<Option<url::Url>, tonic::Status> {
        Ok(Some(match chosen {
            SignInChoice::Ordinary => own_page("sign-in", issuer),
            SignInChoice::Authority => url::Url::parse(AUTHORITY_ENTRY).unwrap(),
        }))
    }

    async fn consent_page(&self, issuer: &OidcIssuer) -> Result<Option<url::Url>, tonic::Status> {
        Ok(Some(own_page("consent", issuer)))
    }
}

/// A browser with no IdP session asking the issuer of [`TwoEntries`].
async fn anonymous_at_two_entries() -> Browser {
    let mut browser = browser_asking(Arc::new(TwoEntries)).await;
    browser.user.cookie.clear();
    browser
}

/// The request's own choice decides where it signs in: one without a choice
/// reaches the issuer's own ceremony, one whose user chose the trusted
/// authority reaches that authority's entry, and a value the issuer does not
/// know states no choice. Both keep the same request for their return.
/// Bug prevented: an issuer with two sign-ins showing one page that offers
/// both to every request, whatever its user chose in the application; and an
/// application that cannot be entered while the authority is unavailable.
#[tokio::test]
async fn a_request_signs_in_where_its_user_chose() {
    let browser = anonymous_at_two_entries().await;
    let ask = |extra: Option<&'static str>| {
        let mut query = authorize_query(REDIRECT_URI);
        if let Some(value) = extra {
            query.push(("sign_in", value.into()));
        }
        no_redirects()
            .get(with_query(&browser.authorize, &query))
            .send()
    };

    let ordinary = ask(None).await.unwrap();
    let query = redirect_query(&ordinary, "https://login.sid.example.com/sign-in?");
    assert_eq!(
        query["route"],
        format!("/i/{}", browser.user.svc.issuer.handle)
    );
    browser.continuation(&query["rd"]);

    let through_authority = ask(Some("SIGN_IN_ENTRY_AUTHORITY")).await.unwrap();
    let query = redirect_query(&through_authority, AUTHORITY_ENTRY);
    browser.continuation(&query["rd"]);

    let unknown = ask(Some("SIGN_IN_ENTRY_UNSPECIFIED")).await.unwrap();
    redirect_query(&unknown, "https://login.sid.example.com/sign-in?");
}

/// The choice is the one the request arrived with: a request kept without it
/// and continued with the choice added to its continuation still signs in at
/// the issuer's own ceremony, and one kept with it keeps it.
/// Bug prevented: a browser adding the parameter on return to turn a kept
/// request into one for another sign-in.
#[tokio::test]
async fn a_kept_requests_choice_is_not_replaced_on_return() {
    let browser = anonymous_at_two_entries().await;

    let kept = browser
        .post_cross_site(&authorize_query(REDIRECT_URI))
        .await;
    let anonymous = |url: String| no_redirects().get(url).send();
    let altered = format!("{kept}&sign_in=SIGN_IN_ENTRY_AUTHORITY");
    redirect_query(
        &anonymous(altered).await.unwrap(),
        "https://login.sid.example.com/sign-in?",
    );

    let mut chosen = authorize_query(REDIRECT_URI);
    chosen.push(("sign_in", "SIGN_IN_ENTRY_AUTHORITY".into()));
    let kept = browser.post_cross_site(&chosen).await;
    redirect_query(&anonymous(kept).await.unwrap(), AUTHORITY_ENTRY);
}

/// The review of a request goes to the issuer's consent page on its own UI,
/// whichever sign-in the request chose: never to an address derived from
/// where sign-in starts.
/// Bug prevented: a request that signs in at another authority's entry
/// having its review sent to a `consent` sibling of that entry, which is no
/// page.
#[tokio::test]
async fn the_review_goes_to_the_issuers_consent_page_whatever_the_entry() {
    let browser = browser_from(
        signed_in().await,
        Arc::new(TwoEntries),
        common::test_client(),
    )
    .await;
    for chosen in [None, Some("SIGN_IN_ENTRY_AUTHORITY")] {
        let mut query = authorize_query(REDIRECT_URI);
        if let Some(value) = chosen {
            query.push(("sign_in", value.into()));
        }
        let got = browser.get(&with_query(&browser.authorize, &query)).await;
        let review = redirect_query(&got, "https://login.sid.example.com/consent?");
        assert_eq!(
            review["route"],
            format!("/i/{}", browser.user.svc.issuer.handle),
            "{chosen:?}"
        );
        assert!(review.contains_key("operation"), "{chosen:?}");
    }
}

/// A request to another issuer of the installation, one it keeps for a
/// recipient organization on the same host, signs in and is reviewed at that
/// issuer's own pages: the sign-in page completes only the pending sign-in of
/// the issuer it is addressed to. The installation's base issuer still sends
/// its requests to its own.
/// Bug prevented: a recipient issuer's request sent to a page addressed to
/// the base issuer, which refuses it as not its pending sign-in, so the user
/// sees an invalid sign-in link and never signs in.
#[tokio::test]
async fn a_request_to_another_issuer_signs_in_at_its_own_page() {
    let recipient = sid_core::models::OrgId::generate();
    let user = signed_in().await;
    // As the registration of a recipient's site provisions it: the
    // installation's issuer for that organization on the same origin, with
    // the UserInfo resource its client signs in for.
    let issuer = sid_authn::issuer::ensure_local_issuer(
        user.svc.storage.as_ref(),
        common::test_key_manager().as_ref(),
        &url::Url::parse("https://sid.example.com").unwrap(),
        recipient,
    )
    .await
    .unwrap();
    assert_ne!(issuer.handle, user.svc.issuer.handle);
    let userinfo = sid_authn::issuer::ensure_userinfo_resource(user.svc.storage.as_ref(), &issuer)
        .await
        .unwrap();
    // The recipient's client, signing in for that UserInfo.
    let client = sid_core::models::OAuth2Client {
        org_id: Some(recipient),
        default_resource: Some(userinfo.id),
        ..common::test_client()
    };
    // The user never approved the client: a signed-in request is reviewed.
    let browser = browser_from(user, Arc::new(TwoEntries), client).await;
    browser
        .user
        .svc
        .mock_storage
        .open_to_every_client(&userinfo);
    let authorize = browser.authorize.replacen(
        &format!("/i/{}/", browser.user.svc.issuer.handle),
        &format!("/i/{}/", issuer.handle),
        1,
    );
    let route = format!("/i/{}", issuer.handle);

    let anonymous = no_redirects()
        .get(with_query(&authorize, &authorize_query(REDIRECT_URI)))
        .send()
        .await
        .unwrap();
    let sign_in = redirect_query(&anonymous, "https://login.sid.example.com/sign-in?");
    assert_eq!(sign_in["route"], route);
    assert!(
        sign_in["rd"].starts_with(&issuer.canonical_url),
        "{}",
        sign_in["rd"]
    );

    // The session at the base issuer is none here: its cookie does not sign
    // the browser in at another issuer of the installation.
    let base_session = browser
        .get(&with_query(&authorize, &authorize_query(REDIRECT_URI)))
        .await;
    let sign_in = redirect_query(&base_session, "https://login.sid.example.com/sign-in?");
    assert_eq!(sign_in["route"], route);

    // Signed in at this issuer, the request is reviewed.
    let own = sid_authn::browser_session::BrowserCookie::for_issuer(&issuer.handle);
    let secret = sid_authn::browser_session::BrowserSecret::generate();
    let mut session = browser.user.session.clone();
    session.id = sid_core::models::SessionId::generate();
    session.browser_secret_hash = Some(own.session_hash(&secret));
    browser
        .user
        .svc
        .storage
        .create_session(
            &session,
            sid_core::models::AuditEntry::system("test", "session").into(),
        )
        .await
        .unwrap();
    let got = no_redirects()
        .get(with_query(&authorize, &authorize_query(REDIRECT_URI)))
        .header(
            "cookie",
            format!("{}={}", own.name(), secret.encode().as_str()),
        )
        .send()
        .await
        .unwrap();
    let review = redirect_query(&got, "https://login.sid.example.com/consent?");
    assert_eq!(review["route"], route);
}

/// The sign-in page is asked each time a user must sign in: a page that opens
/// after the endpoint was built takes the next anonymous user, who got
/// `login_required` before it opened. Bug prevented: an issuer whose sign-in
/// branch a provisioning step opened after the server started answered every
/// client `login_required` until it was restarted.
#[tokio::test]
async fn a_sign_in_page_opened_after_start_takes_the_next_user() {
    let page = Arc::new(OpensLater(std::sync::OnceLock::new()));
    let browser = browser_asking(page.clone()).await;
    let ask = || {
        no_redirects()
            .get(with_query(
                &browser.authorize,
                &authorize_query(REDIRECT_URI),
            ))
            .send()
    };

    let query = redirect_query(&ask().await.unwrap(), REDIRECT_URI);
    assert_eq!(query["error"], "login_required");

    page.0.set(url::Url::parse(LOGIN_URL).unwrap()).unwrap();
    let query = redirect_query(&ask().await.unwrap(), LOGIN_URL);
    browser.continuation(&query["rd"]);
}

/// A source that cannot answer refuses the request with a page: the client is
/// never told `login_required` while a sign-in page may exist.
#[tokio::test]
async fn an_unanswered_sign_in_page_refuses_the_request() {
    let browser = browser_asking(Arc::new(Unanswered)).await;
    let response = no_redirects()
        .get(with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 503);
    assert!(response.headers().get("location").is_none());
}

/// A Profile's own sign-in session is relied on only while it stands and
/// satisfies the installation's sign-in policy for that Profile now: the
/// session of another Profile, one that is not stored, and one below a
/// second factor the account enabled after signing in are not answered.
/// Bug prevented: a component relying on the wrong Profile's session, an
/// ended one, or one admitted before the account required more.
#[tokio::test]
async fn a_standing_session_is_judged_at_every_read() {
    let mut browser = browser(Some(LOGIN_URL)).await;
    let auth = browser.user.svc.auth.clone();
    let storage = browser.user.svc.storage.clone();
    let profile = browser.user.profile.id;
    let signed_in = sign_in_again(&mut browser).await;

    let standing = |profile, session| {
        let auth = auth.clone();
        async move {
            auth.standing_session(profile, session)
                .await
                .unwrap()
                .map(|s| s.id)
        }
    };
    assert_eq!(standing(profile, signed_in.id).await, Some(signed_in.id));
    assert_eq!(
        standing(sid_core::models::ProfileId::generate(), signed_in.id).await,
        None,
        "another Profile's"
    );
    assert_eq!(
        standing(profile, sid_core::models::SessionId::generate()).await,
        None,
        "not stored"
    );

    // A second factor enabled after the password sign-in: that session no
    // longer satisfies the account's protection.
    let totp = sid_core::models::Credential::new(
        profile,
        sid_core::models::CredentialType::Totp,
        sid_core::models::CredentialData::new(vec![7; 32]),
        None,
    );
    storage
        .create_credential(
            &totp,
            sid_core::models::AuditEntry::system("test", "totp").into(),
        )
        .await
        .unwrap();
    assert_eq!(
        standing(profile, signed_in.id).await,
        None,
        "below the account's protection"
    );
}

/// The sign-in context of `authorization_request`, read as the sign-in page
/// reads it: through the issuer path the request names, when `addressed`.
async fn sign_in_context(
    svc: &TestServices,
    authorization_request: &str,
    addressed: Option<&sid_core::models::OidcIssuer>,
) -> Result<sid_proto::sid::v1::SignInContext, tonic::Status> {
    use sid_proto::sid::v1::auth_service_server::AuthService;
    let mut request = tonic::Request::new(sid_proto::sid::v1::GetSignInContextRequest {
        continuation: authorization_request.to_owned(),
    });
    if let Some(issuer) = addressed {
        request
            .extensions_mut()
            .insert(sid_authn::issuer::AddressedIssuer(issuer.clone()));
    }
    svc.auth
        .get_sign_in_context(request)
        .await
        .map(tonic::Response::into_inner)
}

/// The context names the branches the issuer admits for the page reading it:
/// its own sign-in page is offered the local sign-in, a read without that
/// page's Origin none, and no federated entry without a live provisioned
/// connection. URL hints play no part. Bug prevented: a sign-in page that
/// could only guess its issuer's branches from URL hints.
#[tokio::test]
async fn the_sign_in_context_names_the_admitted_branches() {
    use sid_proto::sid::v1::SignInBranch;
    let browser = browser(Some(LOGIN_URL)).await;
    let response = no_redirects()
        .get(with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .send()
        .await
        .unwrap();
    let rd = redirect_query(&response, LOGIN_URL)["rd"].clone();
    let svc = &browser.user.svc;
    let read = |origin: Option<&'static str>| {
        use sid_proto::sid::v1::auth_service_server::AuthService;
        let mut request = tonic::Request::new(sid_proto::sid::v1::GetSignInContextRequest {
            continuation: rd.clone(),
        });
        if let Some(origin) = origin {
            request
                .metadata_mut()
                .insert("origin", origin.parse().unwrap());
        }
        request
            .extensions_mut()
            .insert(sid_authn::issuer::AddressedIssuer(svc.issuer.clone()));
        async move { svc.auth.get_sign_in_context(request).await }
    };

    let from_page = read(Some(common::SIGN_IN_ORIGIN))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        from_page.admitted_branches,
        vec![SignInBranch::Local as i32]
    );
    let elsewhere = read(None).await.unwrap().into_inner();
    assert!(elsewhere.admitted_branches.is_empty(), "{elsewhere:?}");
}

/// The sign-in page reads the context of the request it was sent to
/// complete: the issuer the request addressed and the client's name. Reading
/// consumes nothing: twice gives the same answer, and the kept request still
/// continues to its code after the user signs in.
#[tokio::test]
async fn the_sign_in_page_reads_the_kept_requests_context() {
    let mut browser = browser(Some(LOGIN_URL)).await;
    let response = no_redirects()
        .get(with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .send()
        .await
        .unwrap();
    let rd = redirect_query(&response, LOGIN_URL)["rd"].clone();
    let svc = &browser.user.svc;
    for _ in 0..2 {
        let context = sign_in_context(svc, &rd, Some(&svc.issuer)).await.unwrap();
        assert_eq!(context.issuer, svc.issuer.canonical_url);
        assert_eq!(context.client_name, common::test_client().client_name);
    }

    let back = browser.continuation(&rd);
    sign_in_again(&mut browser).await;
    let query = redirect_query(&browser.get(&back).await, REDIRECT_URI);
    assert!(query.contains_key("code"), "{query:?}");
}

/// Register `pages` for the application of the browser's test client.
async fn register_pages(svc: &TestServices, frontend: &str, paths: &[(PagePurpose, &str)]) {
    let client = svc.storage.get_oauth2_client("test-client").await;
    let id = client.unwrap().unwrap().application_id;
    let mut app = svc.storage.get_application(id).await.unwrap().unwrap();
    let paths = paths.iter().map(|(p, path)| (*p, (*path).to_owned()));
    app.pages = Some(ApplicationPages::register(frontend, paths, app.pages.as_ref()).unwrap());
    let audit = sid_core::models::AuditEntry::system("test", "pages");
    assert!(
        svc.storage
            .update_application(&app, audit.into())
            .await
            .unwrap()
    );
}

/// From an application's authorization request to the mailed reset: the user
/// signs in on the page the application registered, the page's ceremonies are
/// admitted from that frontend, its context names the registration page, and
/// a reset continuing the request opens the application's reset page. The
/// public client id alone selects the same page, and an application that
/// registers none for the action is refused alike for a held address and an
/// unknown one, with nothing started. Bug prevented: a user of an embedded
/// product mailed to the identity provider's own pages.
#[tokio::test]
async fn an_applications_own_pages_serve_its_sign_in_and_reset() {
    use sid_proto::sid::v1::auth_service_server::AuthService;
    use sid_proto::sid::v1::{RequestMagicLinkRequest, RequestPasswordResetRequest};
    const FRONTEND: &str = "https://shop.sid.example.com";
    let browser = browser(Some(LOGIN_URL)).await;
    let svc = &browser.user.svc;
    register_pages(
        svc,
        &format!("{FRONTEND}/auth/"),
        &[
            (PagePurpose::SignIn, "/login"),
            (PagePurpose::Registration, "/join"),
            (PagePurpose::PasswordReset, "/reset/new"),
        ],
    )
    .await;
    common::configure_email_provider(svc.storage.as_ref()).await;
    let held = "alice@sid.example.com";
    common::bind_mailbox(svc.storage.as_ref(), browser.user.profile.id, held, held).await;

    let authorize = with_query(&browser.authorize, &authorize_query(REDIRECT_URI));
    let response = no_redirects().get(authorize).send().await.unwrap();
    let sign_in = format!("{FRONTEND}/auth/login");
    let rd = redirect_query(&response, &sign_in)["rd"].clone();
    let context = sign_in_context(svc, &rd, Some(&svc.issuer)).await.unwrap();
    let join = format!("{FRONTEND}/auth/join");
    assert_eq!(context.registration_url.as_deref(), Some(join.as_str()));

    // The issuer a request is addressed to, and the page it came from.
    fn from_page<T>(svc: &TestServices, origin: &'static str, message: T) -> tonic::Request<T> {
        let mut request = tonic::Request::new(message);
        let issuer = sid_authn::issuer::AddressedIssuer(svc.issuer.clone());
        request.extensions_mut().insert(issuer);
        request
            .metadata_mut()
            .insert("origin", origin.parse().unwrap());
        request
    }
    let request = |principal: &str, client_id: &str, continuation: &str| {
        let message = RequestPasswordResetRequest {
            principal: principal.into(),
            client_id: client_id.into(),
            continuation: continuation.into(),
            captcha_token: String::new(),
        };
        svc.auth
            .request_password_reset(from_page(svc, FRONTEND, message))
    };
    request(held, "", &rd).await.unwrap();
    request(held, "test-client", "").await.unwrap();
    let owed =
        [sid_core::models::WorkKind::new(sid_core::models::PASSWORD_RESET_EMAIL_KIND).unwrap()];
    let claim = || {
        let lease = std::time::Duration::from_secs(60);
        svc.storage.claim_work(&owed, "test", 10, lease)
    };
    let mails = claim().await.unwrap();
    assert_eq!(mails.len(), 2);
    for mail in mails {
        let id = uuid::Uuid::from_slice(&mail.payload).unwrap();
        let id = sid_core::models::ResetSessionId(id);
        let reset = svc.storage.get_reset_session(id).await.unwrap().unwrap();
        assert_eq!(
            reset.page.url.as_str(),
            format!("{FRONTEND}/auth/reset/new")
        );
        assert!(reset.page.registration().is_some());
    }

    // No page for the action: refused before anyone is looked up.
    register_pages(
        svc,
        &format!("{FRONTEND}/auth/"),
        &[(PagePurpose::SignIn, "/login")],
    )
    .await;
    for principal in [held, "nobody@sid.example.com"] {
        let refused = request(principal, "test-client", "").await.unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
        assert_eq!(
            common::error_reason(&refused).as_deref(),
            Some("FEATURE_NOT_CONFIGURED"),
            "{principal}"
        );
    }
    let unknown = request(held, "no-such-client", "").await.unwrap_err();
    assert_eq!(unknown.code(), tonic::Code::InvalidArgument);
    assert!(claim().await.unwrap().is_empty());

    // A frontend no application registered runs no ceremony here.
    let link = RequestMagicLinkRequest {
        principal: held.into(),
        ..Default::default()
    };
    let foreign = from_page(svc, "https://evil.example.net", link);
    assert!(svc.auth.request_magic_link(foreign).await.is_err());
}

/// At the root-addressed base issuer, a browser without a session is sent to
/// sign in with a continuation at the root authorization endpoint, and the
/// sign-in page reads that kept request's context. Bug prevented: the kept
/// request found only under `/i/<handle>`, refusing every sign-in at a root
/// issuer.
#[tokio::test]
async fn the_root_issuers_sign_in_reads_its_kept_request() {
    let (svc, _) = root_services().await;
    common::store_client(&*svc.storage, &common::test_client())
        .await
        .unwrap();
    common::open_userinfo_to_clients(&svc).await;
    let base = over_http(provider_signing_in_at(&svc, Some(LOGIN_URL))).await;
    let response = no_redirects()
        .get(with_query(
            &format!("{base}/oauth2/authorize"),
            &authorize_query(REDIRECT_URI),
        ))
        .send()
        .await
        .unwrap();
    let rd = redirect_query(&response, LOGIN_URL)["rd"].clone();
    assert!(
        rd.starts_with("https://sid.example.com/oauth2/authorize?"),
        "{rd}"
    );
    let context = sign_in_context(&svc, &rd, None).await.unwrap();
    assert_eq!(context.issuer, "https://sid.example.com");
    assert_eq!(context.client_name, common::test_client().client_name);
}

/// The sign-in page of a kept request whose client requires a method the
/// browser's live session lacks is offered that session's step-up: the
/// enrolled methods able to meet the requirement and the session's CSRF
/// token, in an answer no cache keeps. The same read without the session's
/// cookie, or from another origin, says nothing about factors. Bug
/// prevented: a signed-in user sent through a whole new sign-in for one
/// missing factor, or factor information answered to an anonymous reader.
#[tokio::test]
async fn the_sign_in_page_is_offered_the_live_sessions_step_up() {
    use sid_proto::sid::v1::auth_service_server::AuthService;

    let mut client = common::test_client();
    client.required_amr = vec!["otp".into()];
    let browser = browser_with(Some(LOGIN_URL), client).await;
    let svc = &browser.user.svc;
    let profile = browser.user.profile.id;
    let totp = sid_core::models::Credential::new(
        profile,
        sid_core::models::CredentialType::Totp,
        sid_core::models::CredentialData::new(
            common::sealed_totp_seed(profile, b"JBSWY3DPEHPK3PXP").await,
        ),
        None,
    );
    svc.storage
        .create_credential(
            &totp,
            sid_core::models::AuditEntry::system("test", "totp").into(),
        )
        .await
        .unwrap();
    let response = browser
        .get(&with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .await;
    let rd = redirect_query(&response, LOGIN_URL)["rd"].clone();
    let read = |request: tonic::Request<sid_proto::sid::v1::GetSignInContextRequest>| async move {
        svc.auth.get_sign_in_context(request).await.unwrap()
    };
    let message = || sid_proto::sid::v1::GetSignInContextRequest {
        continuation: rd.clone(),
    };

    let answered = read(from_sign_in_page(&browser, message())).await;
    assert_eq!(
        answered
            .metadata()
            .get("cache-control")
            .map(|v| v.to_str().unwrap()),
        Some("no-store")
    );
    let offer = answered.into_inner().step_up.expect("a step-up offer");
    assert_eq!(
        offer.allowed_methods,
        [sid_proto::sid::v1::StepUpMethod::Totp as i32]
    );
    assert_eq!(
        offer.browser_csrf,
        sid_authn::browser_session::BrowserCsrf::encode(
            browser.user.session.browser_csrf.as_ref().unwrap()
        )
    );

    let mut anonymous = from_sign_in_page(&browser, message());
    anonymous.metadata_mut().remove("cookie");
    assert!(read(anonymous).await.into_inner().step_up.is_none());
    let mut elsewhere = from_sign_in_page(&browser, message());
    elsewhere
        .metadata_mut()
        .insert("origin", "https://evil.example.com".parse().unwrap());
    assert!(read(elsewhere).await.into_inner().step_up.is_none());
}

/// A host's admission of the local sign-in on one page origin, which the
/// test withdraws.
struct AdmittedAt {
    origin: &'static str,
    admitted: std::sync::atomic::AtomicBool,
}

#[tonic::async_trait]
impl sid_authn::login_policy::LocalSignInAdmission for AdmittedAt {
    async fn admits(
        &self,
        _issuer: &sid_core::models::OidcIssuer,
        page: &url::Origin,
    ) -> Result<bool, sid_authn::login_policy::LoginPolicyUnavailable> {
        Ok(self.admitted.load(std::sync::atomic::Ordering::SeqCst)
            && page.ascii_serialization() == self.origin)
    }
}

/// The same kept request read by a page on an origin the host admits for the
/// local sign-in, such as a site's delegated login host, is offered the live
/// session's step-up with that session's CSRF token; once the admission is
/// withdrawn, the same page is offered neither. Bug prevented: a user signed
/// in on the delegated host sent through a whole new sign-in, because only
/// the configured sign-in page was offered the step-up.
#[tokio::test]
async fn an_admitted_page_is_offered_the_live_sessions_step_up() {
    use sid_proto::sid::v1::auth_service_server::AuthService;
    const DELEGATED: &str = "https://login.acme.example";

    let admission = Arc::new(AdmittedAt {
        origin: DELEGATED,
        admitted: std::sync::atomic::AtomicBool::new(true),
    });
    let mut client = common::test_client();
    client.required_amr = vec!["otp".into()];
    let user = signed_in_on(false, Some(admission.clone())).await;
    let browser = browser_of(user, Some(LOGIN_URL), client).await;
    let svc = &browser.user.svc;
    let profile = browser.user.profile.id;
    let totp = sid_core::models::Credential::new(
        profile,
        sid_core::models::CredentialType::Totp,
        sid_core::models::CredentialData::new(
            common::sealed_totp_seed(profile, b"JBSWY3DPEHPK3PXP").await,
        ),
        None,
    );
    svc.storage
        .create_credential(
            &totp,
            sid_core::models::AuditEntry::system("test", "totp").into(),
        )
        .await
        .unwrap();
    let response = browser
        .get(&with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .await;
    let rd = redirect_query(&response, LOGIN_URL)["rd"].clone();
    let delegated = || {
        let mut request = from_sign_in_page(
            &browser,
            sid_proto::sid::v1::GetSignInContextRequest {
                continuation: rd.clone(),
            },
        );
        request
            .metadata_mut()
            .insert("origin", DELEGATED.parse().unwrap());
        request
            .extensions_mut()
            .insert(sid_authn::issuer::AddressedIssuer(svc.issuer.clone()));
        request
    };

    let offer = svc
        .auth
        .get_sign_in_context(delegated())
        .await
        .unwrap()
        .into_inner()
        .step_up
        .expect("the admitted page is offered the step-up");
    assert_eq!(
        offer.browser_csrf,
        sid_authn::browser_session::BrowserCsrf::encode(
            browser.user.session.browser_csrf.as_ref().unwrap()
        )
    );

    admission
        .admitted
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let withdrawn = svc
        .auth
        .get_sign_in_context(delegated())
        .await
        .unwrap()
        .into_inner();
    assert!(withdrawn.step_up.is_none(), "{withdrawn:?}");
}

/// A passkey record registered by `key` for `profile`, stored as its active
/// WebAuthn credential.
async fn enroll_passkey(
    svc: &TestServices,
    profile: sid_core::models::ProfileId,
    key: &mut sid_authn::webauthn::soft_authenticator::SoftAuthenticator,
) {
    let server = sid_authn::webauthn::WebAuthnServer::new(
        "sid.example.com",
        &url::Url::parse("https://sid.example.com").unwrap(),
        Arc::new(sid_plugin::InProcessCeremonyState::new()),
        common::test_key_manager(),
    )
    .unwrap();
    let start = server
        .registration_start::<sid_core::models::ProfileId>(
            sid_core::models::WebAuthnUserHandle([1; 16]),
            "alice",
            &[],
        )
        .await
        .unwrap();
    let response =
        sid_authn::webauthn::RegistrationResponse::parse(&key.register(&start.options)).unwrap();
    let data = server.registration_finish(&response).await.unwrap().data;
    let passkey = sid_core::models::Credential::new(
        profile,
        sid_core::models::CredentialType::WebAuthn,
        sid_core::models::CredentialData::new(data),
        None,
    );
    svc.storage
        .create_credential(
            &passkey,
            sid_core::models::AuditEntry::system("test", "passkey").into(),
        )
        .await
        .unwrap();
}

/// The step-up offered for a client requiring `required` when the browser's
/// account holds the passkey `key` and no other factor.
async fn offer_with_passkey(
    required: &str,
    key: &mut sid_authn::webauthn::soft_authenticator::SoftAuthenticator,
) -> Option<sid_proto::sid::v1::StepUpOffer> {
    use sid_proto::sid::v1::auth_service_server::AuthService;

    let mut client = common::test_client();
    client.required_amr = vec![required.into()];
    let browser = browser_with(Some(LOGIN_URL), client).await;
    let svc = &browser.user.svc;
    enroll_passkey(svc, browser.user.profile.id, key).await;
    let response = browser
        .get(&with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .await;
    let rd = redirect_query(&response, LOGIN_URL)["rd"].clone();
    svc.auth
        .get_sign_in_context(from_sign_in_page(
            &browser,
            sid_proto::sid::v1::GetSignInContextRequest { continuation: rd },
        ))
        .await
        .unwrap()
        .into_inner()
        .step_up
}

/// A passkey step-up is offered for a key method only when an enrolled
/// passkey records that method: a synced passkey (`swk`) cannot meet a
/// client requiring a hardware key (`hwk`), while it meets proof of
/// possession, and a device-bound key meets `hwk`. Bug prevented: offering a
/// step-up whose completion records `swk`, which the continued request
/// refuses again, offering the same step-up in a loop.
#[tokio::test]
async fn a_passkey_step_up_is_offered_only_for_the_key_methods_it_records() {
    use sid_authn::webauthn::soft_authenticator::SoftAuthenticator;
    let webauthn = [sid_proto::sid::v1::StepUpMethod::Webauthn as i32];

    let mut synced = SoftAuthenticator::new("https://sid.example.com", "sid.example.com");
    assert_eq!(offer_with_passkey("hwk", &mut synced).await, None);

    let mut synced = SoftAuthenticator::new("https://sid.example.com", "sid.example.com");
    let offer = offer_with_passkey("pop", &mut synced)
        .await
        .expect("an offer");
    assert_eq!(offer.allowed_methods, webauthn);

    let mut device = SoftAuthenticator::new("https://sid.example.com", "sid.example.com");
    device.behavior.transports = vec!["usb"];
    device.behavior.backup_eligible = false;
    device.behavior.backed_up = false;
    device.behavior.attachment = "cross-platform";
    let offer = offer_with_passkey("hwk", &mut device)
        .await
        .expect("an offer");
    assert_eq!(offer.allowed_methods, webauthn);
}

/// A sign-in page's call `message` from the configured sign-in origin,
/// presenting `cookie` and, when given, the CSRF token `csrf`.
fn page_call<T>(
    browser: &Browser,
    message: T,
    cookie: &str,
    csrf: Option<&str>,
) -> tonic::Request<T> {
    let mut request = tonic::Request::new(message);
    let metadata = request.metadata_mut();
    metadata.insert("origin", "https://login.sid.example.com".parse().unwrap());
    metadata.insert("cookie", cookie.parse().unwrap());
    if let Some(csrf) = csrf {
        metadata.insert("x-csrf-token", csrf.parse().unwrap());
    }
    request
        .extensions_mut()
        .insert(sid_authn::issuer::AddressedIssuer(
            browser.user.svc.issuer.clone(),
        ));
    request
}

/// An own Corporate return, admitted on evidence of a password alone, for
/// an account whose client requires proof of possession and which holds the
/// passkey `key`: its pending sign-in's cookie (the `Cookie` header) and the
/// continuation it returns to, with the assignment it resolved.
async fn own_return_owing_passkey(
    key: &mut sid_authn::webauthn::soft_authenticator::SoftAuthenticator,
) -> (
    Browser,
    String,
    String,
    sid_core::models::PrincipalAssignmentFence,
) {
    let browser = browser_requiring("pop").await;
    enroll_passkey(&browser.user.svc, browser.user.profile.id, key).await;
    let (cookie, rd, assignment) = own_return(
        &browser,
        "entry-own-return",
        sid_proto::sid::v1::StepUpMethod::Webauthn,
    )
    .await;
    (browser, cookie, rd, assignment)
}

/// A browser whose application client requires the method `required`.
async fn browser_requiring(required: &str) -> Browser {
    let mut client = common::test_client();
    client.required_amr = vec![required.into()];
    browser_with(Some(LOGIN_URL), client).await
}

/// The own Corporate return `operation` of `browser`'s account, admitted on
/// evidence of a password alone and pending for `owed`: its pending
/// sign-in's cookie (the `Cookie` header), the continuation it returns to
/// and the assignment it resolved.
async fn own_return(
    browser: &Browser,
    operation: &str,
    owed: sid_proto::sid::v1::StepUpMethod,
) -> (String, String, sid_core::models::PrincipalAssignmentFence) {
    let response = browser
        .get(&with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .await;
    let rd = redirect_query(&response, LOGIN_URL)["rd"].clone();
    let (cookie, assignment) =
        own_return_to(browser, (&rd, Some("test-client")), operation, owed).await;
    (cookie, rd, assignment)
}

/// As [`own_return`], returning to the continuation `rd` under the login
/// requirements of its application `client`, or of the organization for a
/// page no application decides.
async fn own_return_to(
    browser: &Browser,
    (rd, client): (&str, Option<&str>),
    operation: &str,
    owed: sid_proto::sid::v1::StepUpMethod,
) -> (String, sid_core::models::PrincipalAssignmentFence) {
    let svc = &browser.user.svc;
    let profile = browser.user.profile.clone();
    let assignment = common::federated_assignment(svc.storage.as_ref(), profile.id).await;
    let evidence = sid_core::models::session::SessionAuthentication {
        assurance_level: sid_core::models::session::AuthLevel::Basic,
        elevation: None,
        authenticated_at: jiff::Timestamp::now(),
        amr: vec!["pwd".to_string()],
    };
    let pending = svc
        .auth
        .complete_admitted_sign_in(
            &svc.issuer,
            &tonic::Request::new(()),
            &profile,
            assignment,
            None,
            &evidence,
            client,
            Some(sid_server::grpc::auth_service::AdmittedCompletion {
                operation,
                deadline: jiff::Timestamp::now() + jiff::SignedDuration::from_mins(10),
                continuation: rd,
                own_profile: true,
                disclosure: None,
                repeat_only: false,
                held_from: None,
                invitation: None,
            }),
        )
        .await
        .expect("the pending sign-in, not a step-up asked of the returning issuer");
    // One step: a factor to give, or the passkey to register.
    assert_eq!(
        [pending.second_factors, pending.enrollable_factors].concat(),
        [owed as i32]
    );
    let sid_authn::sign_in_delivery::Delivery::Cookie(set) = &pending.signed_in.delivery else {
        panic!("the browser gets the pending sign-in's cookie");
    };
    let cookie = set.split(';').next().unwrap().to_owned();
    (cookie, assignment)
}

/// The pending sign-in's offer as the page at `rd` reads it with `cookie`.
async fn pending_offer(
    browser: &Browser,
    cookie: &str,
    rd: &str,
) -> Option<sid_proto::sid::v1::StepUpOffer> {
    use sid_proto::sid::v1::auth_service_server::AuthService;
    browser
        .user
        .svc
        .auth
        .get_sign_in_context(page_call(
            browser,
            sid_proto::sid::v1::GetSignInContextRequest {
                continuation: rd.to_owned(),
            },
            cookie,
            None,
        ))
        .await
        .unwrap()
        .into_inner()
        .pending_sign_in
}

/// The passkey step-up of the pending sign-in `cookie` names, its CSRF token
/// `csrf`, answered by `key`.
async fn complete_with_passkey(
    browser: &Browser,
    cookie: &str,
    csrf: &str,
    key: &mut sid_authn::webauthn::soft_authenticator::SoftAuthenticator,
) -> Result<tonic::Response<sid_proto::sid::v1::CompleteStepUpResponse>, tonic::Status> {
    use sid_proto::sid::v1::auth_service_server::AuthService;
    use sid_proto::sid::v1::{
        CompleteStepUpRequest, RequestStepUpRequest, StepUpMethod, complete_step_up_request,
        step_up_challenge,
    };
    let svc = &browser.user.svc;
    let challenge = svc
        .auth
        .request_step_up(page_call(
            browser,
            RequestStepUpRequest {
                method: StepUpMethod::Webauthn as i32,
            },
            cookie,
            Some(csrf),
        ))
        .await?
        .into_inner();
    let Some(step_up_challenge::Challenge::WebauthnOptions(options)) = challenge.challenge else {
        panic!("a passkey challenge");
    };
    svc.auth
        .complete_step_up(page_call(
            browser,
            CompleteStepUpRequest {
                method: StepUpMethod::Webauthn as i32,
                challenge_id: challenge.challenge_id,
                proof: Some(complete_step_up_request::Proof::WebauthnAssertion(
                    key.assert(&options),
                )),
            },
            cookie,
            Some(csrf),
        ))
        .await
}

/// A passkey challenge belongs to the pending sign-in that asked it: another
/// pending sign-in presenting that challenge and an assertion over it, with
/// its own cookie and CSRF token, is refused, gets no cookie and creates no
/// session, and the challenge stays its owner's, which still completes with
/// the same assertion. Bug prevented: an assertion obtained for one sign-in
/// (another browser, another operation) completing a different one.
#[tokio::test]
async fn a_passkey_challenge_completes_only_its_own_sign_in() {
    use sid_authn::webauthn::soft_authenticator::SoftAuthenticator;
    use sid_proto::sid::v1::auth_service_server::AuthService;
    use sid_proto::sid::v1::{
        CompleteStepUpRequest, RequestStepUpRequest, StepUpMethod, complete_step_up_request,
        step_up_challenge,
    };
    let mut key = SoftAuthenticator::new("https://sid.example.com", "sid.example.com");
    let (browser, owner, owner_rd, _) = own_return_owing_passkey(&mut key).await;
    let (other, other_rd, _) =
        own_return(&browser, "entry-other-return", StepUpMethod::Webauthn).await;
    assert_ne!(owner, other);
    let svc = &browser.user.svc;
    let profile = browser.user.profile.id;
    let owner_csrf = pending_offer(&browser, &owner, &owner_rd)
        .await
        .expect("the owner's offer")
        .browser_csrf;
    let other_csrf = pending_offer(&browser, &other, &other_rd)
        .await
        .expect("the other sign-in's offer")
        .browser_csrf;

    let challenge = svc
        .auth
        .request_step_up(page_call(
            &browser,
            RequestStepUpRequest {
                method: StepUpMethod::Webauthn as i32,
            },
            &owner,
            Some(&owner_csrf),
        ))
        .await
        .unwrap()
        .into_inner();
    let Some(step_up_challenge::Challenge::WebauthnOptions(options)) = challenge.challenge else {
        panic!("a passkey challenge");
    };
    let completion = CompleteStepUpRequest {
        method: StepUpMethod::Webauthn as i32,
        challenge_id: challenge.challenge_id,
        proof: Some(complete_step_up_request::Proof::WebauthnAssertion(
            key.assert(&options),
        )),
    };

    let before = full_sessions(svc, profile).await;
    let refused = svc
        .auth
        .complete_step_up(page_call(
            &browser,
            completion.clone(),
            &other,
            Some(&other_csrf),
        ))
        .await
        .expect_err("another sign-in cannot use the challenge");
    assert!(
        refused.metadata().get("set-cookie").is_none(),
        "{refused:?}"
    );
    assert_eq!(full_sessions(svc, profile).await, before, "no session");

    let completed = svc
        .auth
        .complete_step_up(page_call(&browser, completion, &owner, Some(&owner_csrf)))
        .await
        .expect("the owner still completes with its challenge");
    assert!(completed.metadata().get("set-cookie").is_some());
    assert_eq!(full_sessions(svc, profile).await, before + 1);
}

/// Regression: an own Corporate return whose evidence lacks the factor the
/// account's own protection asks (here a passkey a client's `pop` needs) was
/// refused, and the returning issuer was asked for a level it cannot attest
/// for this account: the entry looped. The issuer keeps the sign-in pending;
/// its page reads the offer with that cookie (again on a reload, never for
/// another continuation or the continuation alone), completes it with the
/// account's passkey, and the session records the evidence and the passkey.
#[tokio::test]
async fn an_own_return_owing_its_passkey_completes_at_this_issuer() {
    use sid_authn::webauthn::soft_authenticator::SoftAuthenticator;
    let mut key = SoftAuthenticator::new("https://sid.example.com", "sid.example.com");
    let (browser, cookie, rd, assignment) = own_return_owing_passkey(&mut key).await;
    let svc = &browser.user.svc;
    let profile = browser.user.profile.id;

    let offer = pending_offer(&browser, &cookie, &rd)
        .await
        .expect("the pending sign-in is offered to its own page");
    assert_eq!(
        offer.allowed_methods,
        [sid_proto::sid::v1::StepUpMethod::Webauthn as i32]
    );
    let reloaded = pending_offer(&browser, &cookie, &rd)
        .await
        .expect("a reload reads the same pending sign-in");
    assert_eq!(reloaded, offer, "the read consumed nothing");

    let other = browser
        .get(&with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .await;
    let other_rd = redirect_query(&other, LOGIN_URL)["rd"].clone();
    assert_ne!(other_rd, rd);
    assert_eq!(
        pending_offer(&browser, &cookie, &other_rd).await,
        None,
        "another continuation learns nothing of it"
    );
    assert_eq!(
        pending_offer(
            &browser,
            &format!("{}=unknown", svc.auth.browser_cookie().name()),
            &rd
        )
        .await,
        None,
        "the continuation alone learns nothing of it"
    );

    let before = full_sessions(svc, profile).await;
    let completed = complete_with_passkey(&browser, &cookie, &offer.browser_csrf, &mut key)
        .await
        .expect("the account's passkey completes the pending sign-in");
    let set = completed
        .metadata()
        .get("set-cookie")
        .expect("the session's cookie")
        .to_str()
        .unwrap()
        .to_owned();
    assert_ne!(set.split(';').next().unwrap(), cookie);
    let body = completed.into_inner();
    for method in ["pwd", "pop"] {
        assert!(body.amr.iter().any(|m| m == method), "{:?}", body.amr);
    }
    assert_eq!(
        full_sessions(svc, profile).await,
        before + 1,
        "one new session"
    );

    // The return repeated after its completion starts nothing new: no
    // further challenge, no second session.
    let replayed = svc
        .auth
        .complete_admitted_sign_in(
            &svc.issuer,
            &tonic::Request::new(()),
            &browser.user.profile,
            assignment,
            None,
            &sid_core::models::session::SessionAuthentication {
                assurance_level: sid_core::models::session::AuthLevel::Basic,
                elevation: None,
                authenticated_at: jiff::Timestamp::now(),
                amr: vec!["pwd".to_string()],
            },
            Some("test-client"),
            Some(sid_server::grpc::auth_service::AdmittedCompletion {
                operation: "entry-own-return",
                deadline: jiff::Timestamp::now() + jiff::SignedDuration::from_mins(10),
                continuation: &rd,
                own_profile: true,
                disclosure: None,
                repeat_only: false,
                held_from: None,
                invitation: None,
            }),
        )
        .await;
    assert!(replayed.is_err(), "a completed return is not started again");
    assert_eq!(full_sessions(svc, profile).await, before + 1);
    assert!(
        svc.storage
            .list_sessions(&profile)
            .await
            .unwrap()
            .iter()
            .all(|s| !s.awaits_second_factor()),
        "the pending context ended with it"
    );
}

/// Regression: a return to a page of the host whose sign-in still owes the
/// account's passkey was sent to the sign-in page, which could not read the
/// context of that very return, so the account never finished it. The factor
/// is offered to the sign-in's own cookie and page only; a failed assertion
/// leaves the sign-in waiting, the passkey completes it once, and the page
/// then confirms the return for the new session.
#[tokio::test]
async fn a_return_to_a_host_page_owing_its_passkey_completes_at_this_issuer() {
    use sid_authn::webauthn::soft_authenticator::SoftAuthenticator;
    use sid_proto::sid::v1::StepUpMethod;
    let mut key = SoftAuthenticator::new("https://sid.example.com", "sid.example.com");
    let browser = browser_with(Some(LOGIN_URL), common::test_client()).await;
    let svc = &browser.user.svc;
    let profile = browser.user.profile.id;
    enroll_passkey(svc, profile, &mut key).await;
    let page = |value: &str| {
        let host = common::HOST_PAGE;
        let issuer = &svc.issuer.canonical_url;
        format!("{issuer}{}?{}={value}", host.path, host.parameter)
    };
    let rd = page("kept");
    let (cookie, _) = own_return_to(
        &browser,
        (&rd, None),
        "entry-host-return",
        StepUpMethod::Webauthn,
    )
    .await;

    let offer = pending_offer(&browser, &cookie, &rd)
        .await
        .expect("the pending sign-in is offered to its own page");
    assert_eq!(offer.allowed_methods, [StepUpMethod::Webauthn as i32]);
    assert_eq!(pending_offer(&browser, &cookie, &page("other")).await, None);
    let stranger = format!("{}=unknown", svc.auth.browser_cookie().name());
    assert_eq!(pending_offer(&browser, &stranger, &rd).await, None);
    let elsewhere = sid_core::models::OidcIssuer {
        canonical_url: "https://sid.example.com/i/00000000000000000000000000000000".into(),
        ..svc.issuer.clone()
    };
    for (refused, issuer) in [
        (
            format!("{}/other?r=kept", svc.issuer.canonical_url),
            &svc.issuer,
        ),
        (format!("{rd}&next=x"), &svc.issuer),
        (rd.clone(), &elsewhere),
    ] {
        let status = sign_in_context(svc, &refused, Some(issuer))
            .await
            .expect_err("no page a sign-in at this issuer returns to");
        assert_eq!(status.code(), tonic::Code::InvalidArgument, "{refused}");
    }

    let before = full_sessions(svc, profile).await;
    key.behavior.corrupt_signature = true;
    complete_with_passkey(&browser, &cookie, &offer.browser_csrf, &mut key)
        .await
        .expect_err("a failed assertion completes nothing");
    assert_eq!(full_sessions(svc, profile).await, before);
    let offer = pending_offer(&browser, &cookie, &rd)
        .await
        .expect("still waiting for the factor");

    key.behavior.corrupt_signature = false;
    let completed = complete_with_passkey(&browser, &cookie, &offer.browser_csrf, &mut key)
        .await
        .expect("the account's passkey completes the pending sign-in");
    let set = completed.metadata().get("set-cookie").unwrap();
    let session = set.to_str().unwrap().split(';').next().unwrap().to_owned();
    assert_eq!(full_sessions(svc, profile).await, before + 1);
    // Read again with the session, the page is still a return of this issuer.
    assert_eq!(pending_offer(&browser, &session, &rd).await, None);

    complete_with_passkey(&browser, &cookie, &offer.browser_csrf, &mut key)
        .await
        .expect_err("a completed sign-in is not completed again");
    assert_eq!(full_sessions(svc, profile).await, before + 1);
}

/// A TOTP step-up of the pending sign-in `cookie` names, its CSRF token
/// `csrf`, with `code`.
async fn complete_with_totp(
    browser: &Browser,
    cookie: &str,
    csrf: &str,
    code: String,
) -> Result<tonic::Response<sid_proto::sid::v1::CompleteStepUpResponse>, tonic::Status> {
    use sid_proto::sid::v1::auth_service_server::AuthService;
    use sid_proto::sid::v1::{CompleteStepUpRequest, StepUpMethod, complete_step_up_request};
    browser
        .user
        .svc
        .auth
        .complete_step_up(page_call(
            browser,
            CompleteStepUpRequest {
                method: StepUpMethod::Totp as i32,
                challenge_id: None,
                proof: Some(complete_step_up_request::Proof::TotpCode(code)),
            },
            cookie,
            Some(csrf),
        ))
        .await
}

/// Regression: a pending own return completed by TOTP judged its codes
/// without the account's sign-in attempt budget, so its holder could guess
/// without limit and complete after the account was locked out. Wrong codes
/// count against the budget, and a locked-out account completes nothing,
/// the right code included.
#[tokio::test]
async fn pending_own_return_codes_spend_the_sign_in_budget() {
    let seed = sid_authn::generate_secret();
    let browser = browser_requiring("otp").await;
    let svc = &browser.user.svc;
    let profile = browser.user.profile.id;
    let totp = sid_core::models::Credential::new(
        profile,
        sid_core::models::CredentialType::Totp,
        sid_core::models::CredentialData::new(common::sealed_totp_seed(profile, &seed).await),
        None,
    );
    svc.storage
        .create_credential(
            &totp,
            sid_core::models::AuditEntry::system("test", "totp").into(),
        )
        .await
        .unwrap();
    let (cookie, rd, _) = own_return(
        &browser,
        "entry-own-return-totp",
        sid_proto::sid::v1::StepUpMethod::Totp,
    )
    .await;
    let offer = pending_offer(&browser, &cookie, &rd)
        .await
        .expect("offered");

    for _ in 0..5 {
        assert!(
            complete_with_totp(&browser, &cookie, &offer.browser_csrf, "000000".into())
                .await
                .is_err()
        );
    }
    let before = full_sessions(svc, profile).await;
    let refused = complete_with_totp(
        &browser,
        &cookie,
        &offer.browser_csrf,
        sid_authn::generate_current_totp(&seed),
    )
    .await
    .expect_err("a locked-out account completes nothing");
    assert_eq!(
        refused.code(),
        tonic::Code::ResourceExhausted,
        "{refused:?}"
    );
    assert_eq!(full_sessions(svc, profile).await, before);
}

/// How many full sessions (no pending contexts) `profile` holds.
async fn full_sessions(svc: &common::TestServices, profile: sid_core::models::ProfileId) -> usize {
    svc.storage
        .list_sessions(&profile)
        .await
        .unwrap()
        .iter()
        .filter(|s| !s.awaits_second_factor())
        .count()
}

/// An assignment released while the pending sign-in waits for its factor
/// issues no session: the completion commits only while the association it
/// resolved still holds.
#[tokio::test]
async fn a_released_assignment_completes_no_pending_own_return() {
    use sid_authn::webauthn::soft_authenticator::SoftAuthenticator;
    let mut key = SoftAuthenticator::new("https://sid.example.com", "sid.example.com");
    let (browser, cookie, rd, assignment) = own_return_owing_passkey(&mut key).await;
    let svc = &browser.user.svc;
    let profile = browser.user.profile.id;
    let offer = pending_offer(&browser, &cookie, &rd)
        .await
        .expect("offered");
    assert!(
        svc.storage
            .unbind_principal(
                assignment.principal,
                profile,
                sid_core::models::AuditEntry::system("principal.release", "test").into()
            )
            .await
            .unwrap()
    );

    let before = full_sessions(svc, profile).await;
    let refused = complete_with_passkey(&browser, &cookie, &offer.browser_csrf, &mut key).await;
    assert!(refused.is_err(), "a released assignment issues no session");
    assert_eq!(
        full_sessions(svc, profile).await,
        before,
        "no session was issued"
    );
}

/// The assignment released after the step-up's challenge was issued and
/// before its answer: the answer, a valid assertion over that challenge,
/// still issues no session. Bug prevented: only the challenge request
/// checked the association, so an assertion finished after the release
/// completed the own return.
#[tokio::test]
async fn an_assignment_released_after_the_challenge_completes_nothing() {
    use sid_authn::webauthn::soft_authenticator::SoftAuthenticator;
    use sid_proto::sid::v1::auth_service_server::AuthService;
    use sid_proto::sid::v1::{
        CompleteStepUpRequest, RequestStepUpRequest, StepUpMethod, complete_step_up_request,
        step_up_challenge,
    };
    let mut key = SoftAuthenticator::new("https://sid.example.com", "sid.example.com");
    let (browser, cookie, rd, assignment) = own_return_owing_passkey(&mut key).await;
    let svc = &browser.user.svc;
    let profile = browser.user.profile.id;
    let csrf = pending_offer(&browser, &cookie, &rd)
        .await
        .expect("offered")
        .browser_csrf;
    let challenge = svc
        .auth
        .request_step_up(page_call(
            &browser,
            RequestStepUpRequest {
                method: StepUpMethod::Webauthn as i32,
            },
            &cookie,
            Some(&csrf),
        ))
        .await
        .expect("the challenge is issued while the assignment holds")
        .into_inner();
    let Some(step_up_challenge::Challenge::WebauthnOptions(options)) = challenge.challenge else {
        panic!("a passkey challenge");
    };
    assert!(
        svc.storage
            .unbind_principal(
                assignment.principal,
                profile,
                sid_core::models::AuditEntry::system("principal.release", "test").into()
            )
            .await
            .unwrap()
    );

    let before = full_sessions(svc, profile).await;
    let refused = svc
        .auth
        .complete_step_up(page_call(
            &browser,
            CompleteStepUpRequest {
                method: StepUpMethod::Webauthn as i32,
                challenge_id: challenge.challenge_id,
                proof: Some(complete_step_up_request::Proof::WebauthnAssertion(
                    key.assert(&options),
                )),
            },
            &cookie,
            Some(&csrf),
        ))
        .await
        .expect_err("a released assignment issues no session");
    assert!(
        refused.metadata().get("set-cookie").is_none(),
        "{refused:?}"
    );
    assert_eq!(full_sessions(svc, profile).await, before, "no session");
}

/// A request that does not match what the issuer kept is refused before the
/// page asks for anything, as an invalid `authorization_request`: a forged or
/// missing reference, another client, another issuer's handle or host, a call
/// addressed to another issuer, and no URL at all.
#[tokio::test]
async fn a_sign_in_context_must_match_the_kept_request() {
    use tonic_types::StatusExt;

    let browser = browser(Some(LOGIN_URL)).await;
    let response = no_redirects()
        .get(with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .send()
        .await
        .unwrap();
    let rd = redirect_query(&response, LOGIN_URL)["rd"].clone();
    let svc = &browser.user.svc;
    let issuer = svc.issuer.canonical_url.clone();
    let reference = url::Url::parse(&rd)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "request_uri")
        .unwrap()
        .1
        .into_owned();
    let other_handle = sid_core::models::IssuerHandle::generate();
    let authorize_at = |base: &str, client: &str, request_uri: &str| {
        with_query(
            &format!("{base}/oauth2/authorize"),
            &[("client_id", client), ("request_uri", request_uri)],
        )
    };
    let mut other_issuer = svc.issuer.clone();
    other_issuer.handle = other_handle.clone();

    let cases = [
        (
            authorize_at(
                &issuer,
                "test-client",
                "urn:ietf:params:oauth:request_uri:forged",
            ),
            None,
        ),
        (
            with_query(
                &format!("{issuer}/oauth2/authorize"),
                &[("client_id", "test-client")],
            ),
            None,
        ),
        (authorize_at(&issuer, "another-client", &reference), None),
        (
            authorize_at(
                &issuer.replace(&svc.issuer.handle.to_string(), &other_handle.to_string()),
                "test-client",
                &reference,
            ),
            None,
        ),
        (
            authorize_at(
                &issuer.replacen("://", "://elsewhere.", 1),
                "test-client",
                &reference,
            ),
            None,
        ),
        (rd.clone(), Some(&other_issuer)),
        ("not a url".to_owned(), None),
    ];
    for (request, addressed) in cases {
        let refused = sign_in_context(svc, &request, addressed).await.unwrap_err();
        assert_eq!(refused.code(), tonic::Code::InvalidArgument, "{request}");
        let field = refused
            .get_details_bad_request()
            .and_then(|bad| bad.field_violations.first().map(|v| v.field.clone()));
        assert_eq!(field.as_deref(), Some("continuation"), "{request}");
    }

    // The refused reads took nothing: the genuine request is still there.
    assert!(sign_in_context(svc, &rd, None).await.is_ok());
}

/// A user who declined to sign in for a kept request sends its client
/// `access_denied` at the registered redirect URI, with the request's state
/// and the issuer (RFC 6749 §4.1.2.1, RFC 9207 §2). The request is over: it
/// is declined once and no longer continues to a code. A request the issuer
/// does not hold is declined nowhere.
#[tokio::test]
async fn a_declined_sign_in_tells_the_client_once() {
    let mut browser = browser(Some(LOGIN_URL)).await;
    let response = no_redirects()
        .get(with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .send()
        .await
        .unwrap();
    let rd = redirect_query(&response, LOGIN_URL)["rd"].clone();
    let svc = &browser.user.svc;

    let declined = svc.auth.declined_sign_in(&rd).await.unwrap();
    assert!(declined.as_str().starts_with(REDIRECT_URI), "{declined}");
    let query: std::collections::HashMap<_, _> = declined.query_pairs().into_owned().collect();
    assert_eq!(query["error"], "access_denied");
    assert_eq!(query["state"], "xyz");
    assert_eq!(query["iss"], svc.issuer.canonical_url);
    assert!(!query.contains_key("code"));

    let again = svc.auth.declined_sign_in(&rd).await.unwrap_err();
    assert_eq!(again.code(), tonic::Code::InvalidArgument);
    assert!(sign_in_context(svc, &rd, None).await.is_err());
    let forged = with_query(
        &format!("{}/oauth2/authorize", svc.issuer.canonical_url),
        &[
            ("client_id", "test-client"),
            ("request_uri", "urn:ietf:params:oauth:request_uri:forged"),
        ],
    );
    let refused = svc.auth.declined_sign_in(&forged).await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::InvalidArgument);

    let back = browser.continuation(&rd);
    sign_in_again(&mut browser).await;
    let response = browser.get(&back).await;
    assert!(
        !response.status().is_redirection()
            || !response
                .headers()
                .get("location")
                .and_then(|l| l.to_str().ok())
                .is_some_and(|l| l.contains("code=")),
        "a declined request continued to a code"
    );
}

async fn browser_without_login() -> Browser {
    browser(None).await
}

/// An unregistered redirect URI, an unknown client, an unknown issuer or a
/// repeated parameter is shown, never redirected (RFC 6749 §3.1, §4.1.2.1).
#[tokio::test]
async fn authorize_shows_what_it_cannot_redirect() {
    let browser = browser(Some(LOGIN_URL)).await;

    let evil = browser
        .get(&with_query(
            &browser.authorize,
            &authorize_query("https://evil.example.com/callback"),
        ))
        .await;
    assert_eq!(evil.status(), 400);
    assert!(evil.headers().get("location").is_none());

    let mut unknown_client = authorize_query(REDIRECT_URI);
    unknown_client[1].1 = "nobody".into();
    let unknown = no_redirects()
        .get(with_query(&browser.authorize, &unknown_client))
        .send()
        .await
        .unwrap();
    assert_eq!(unknown.status(), 400);
    assert!(unknown.headers().get("location").is_none());

    let elsewhere = browser.authorize.replace(
        &browser.user.svc.issuer.handle.to_string(),
        "0123456789abcdef0123456789abcdef",
    );
    let not_found = no_redirects()
        .get(with_query(&elsewhere, &authorize_query(REDIRECT_URI)))
        .send()
        .await
        .unwrap();
    assert_eq!(not_found.status(), 404);
    assert!(not_found.headers().get("location").is_none());

    let repeated = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(authorize_query(REDIRECT_URI))
        .append_pair("state", "again")
        .finish();
    let posted = no_redirects()
        .post(&browser.authorize)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(repeated)
        .send()
        .await
        .unwrap();
    assert_eq!(posted.status(), 400);
    assert!(posted.headers().get("location").is_none());

    // A POST whose redirect URI is not registered is not kept either.
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(authorize_query("https://evil.example.com/callback"))
        .finish();
    let posted = no_redirects()
        .post(&browser.authorize)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(posted.status(), 400);
    assert!(posted.headers().get("location").is_none());
}

/// A signed-in user whose session lacks a method the client requires signs in
/// again (OIDC Core 1.0 §3.1.2.3), sent back to this request afterwards;
/// without a sign-in page the client gets `login_required` (§3.1.2.6). No code
/// is issued either way.
#[tokio::test]
async fn authorize_sends_a_user_below_the_clients_requirement_to_sign_in_again() {
    let mut client = common::test_client();
    client.required_amr = vec!["hwk".into()];

    let browser = browser_with(Some(LOGIN_URL), client.clone()).await;
    let response = browser
        .get(&with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .await;
    let query = redirect_query(&response, LOGIN_URL);
    browser.continuation(&query["rd"]);

    let browser = browser_with(None, client).await;
    let response = browser
        .get(&with_query(
            &browser.authorize,
            &authorize_query(REDIRECT_URI),
        ))
        .await;
    let query = redirect_query(&response, REDIRECT_URI);
    assert_eq!(query["error"], "login_required");
    assert_eq!(query["state"], "xyz");
    assert!(!query.contains_key("code"), "{query:?}");
}

/// Once the client and its redirect URI are established, a refusal of the
/// request itself goes back to the client with its code, the state and the
/// issuer (RFC 6749 §4.1.2.1, RFC 9207 §2): a public client without PKCE is
/// `invalid_request` (RFC 7636 §4.4.1), another response type
/// `unsupported_response_type`.
#[tokio::test]
async fn authorize_returns_a_refused_request_to_the_client() {
    let browser = browser(Some(LOGIN_URL)).await;

    let without_pkce: Vec<_> = authorize_query(REDIRECT_URI)
        .into_iter()
        .filter(|(name, _)| !name.starts_with("code_challenge"))
        .collect();
    let mut token_response = authorize_query(REDIRECT_URI);
    token_response[0].1 = "token".into();

    for (query, error) in [
        (without_pkce, "invalid_request"),
        (token_response, "unsupported_response_type"),
    ] {
        let response = browser.get(&with_query(&browser.authorize, &query)).await;
        let answer = redirect_query(&response, REDIRECT_URI);
        assert_eq!(answer["error"], error, "{answer:?}");
        assert_eq!(answer["state"], "xyz");
        assert_eq!(answer["iss"], browser.user.svc.issuer.canonical_url);
        assert!(!answer.contains_key("code"), "{answer:?}");
    }
}

/// `authorize_query` with `extra` parameters appended.
fn query_with(extra: &[(&'static str, &str)]) -> Vec<(&'static str, String)> {
    let mut query = authorize_query(REDIRECT_URI);
    query.extend(extra.iter().map(|(k, v)| (*k, v.to_string())));
    query
}

/// `prompt=none` shows nothing: a browser without a session sends the client
/// `login_required` even with a sign-in page, and a signed-in one gets its
/// code (OIDC Core 1.0 §3.1.2.1, §3.1.2.6).
#[tokio::test]
async fn authorize_prompt_none_never_shows_sign_in() {
    let browser = browser(Some(LOGIN_URL)).await;
    let url = with_query(&browser.authorize, &query_with(&[("prompt", "none")]));

    let anonymous = no_redirects().get(&url).send().await.unwrap();
    let query = redirect_query(&anonymous, REDIRECT_URI);
    assert_eq!(query["error"], "login_required");
    assert_eq!(query["state"], "xyz");

    let signed_in = redirect_query(&browser.get(&url).await, REDIRECT_URI);
    assert!(signed_in.contains_key("code"), "{signed_in:?}");
}

/// `prompt=login` and `max_age=0` need an authentication after the request:
/// the signed-in browser goes to sign-in, and only a sign-in after the request
/// completes it, once, without another round; returning with the old session
/// goes to sign-in again. `max_age` covering the session's authentication
/// gives a code at once (OIDC Core 1.0 §3.1.2.1).
#[tokio::test]
async fn authorize_fresh_authentication_ends_without_a_loop() {
    for fresh in [("prompt", "login"), ("max_age", "0")] {
        let mut browser = browser(Some(LOGIN_URL)).await;
        let url = with_query(&browser.authorize, &query_with(&[fresh]));

        let first = redirect_query(&browser.get(&url).await, LOGIN_URL);
        let back = browser.continuation(&first["rd"]);
        // Back with the old session: still not fresh, a new continuation.
        let again = redirect_query(&browser.get(&back).await, LOGIN_URL);
        assert_ne!(again["rd"], first["rd"], "{fresh:?}");
        let back = browser.continuation(&again["rd"]);

        sign_in_again(&mut browser).await;
        let done = redirect_query(&browser.get(&back).await, REDIRECT_URI);
        assert!(done.contains_key("code"), "{fresh:?}: {done:?}");
    }

    let browser = browser(Some(LOGIN_URL)).await;
    let url = with_query(&browser.authorize, &query_with(&[("max_age", "3600")]));
    assert!(redirect_query(&browser.get(&url).await, REDIRECT_URI).contains_key("code"));
}

/// `prompt=select_account` shows the signed-in browser the sign-in page to
/// choose its account before any code, and the request continued from that
/// page completes once with the session it has, without a new sign-in or
/// another round. A new request asking it again is shown the page again
/// (OIDC Core 1.0 §3.1.2.1).
/// Bug prevented: a signed-in browser getting a code without the selection
/// it was asked for, or looping on the selection page.
#[tokio::test]
async fn authorize_select_account_is_offered_once_per_request() {
    let browser = browser(Some(LOGIN_URL)).await;
    let url = with_query(
        &browser.authorize,
        &query_with(&[("prompt", "select_account")]),
    );

    let offered = redirect_query(&browser.get(&url).await, LOGIN_URL);
    let back = browser.continuation(&offered["rd"]);
    let done = redirect_query(&browser.get(&back).await, REDIRECT_URI);
    assert!(done.contains_key("code"), "{done:?}");

    let again = redirect_query(&browser.get(&url).await, LOGIN_URL);
    assert_ne!(again["rd"], offered["rd"]);
}

/// An invalid `prompt` is the client's `invalid_request`, sent back to it once
/// the client is established.
#[tokio::test]
async fn authorize_refuses_an_invalid_prompt() {
    let browser = browser(Some(LOGIN_URL)).await;
    for prompt in ["none login", "create"] {
        let url = with_query(&browser.authorize, &query_with(&[("prompt", prompt)]));
        let query = redirect_query(&browser.get(&url).await, REDIRECT_URI);
        assert_eq!(query["error"], "invalid_request", "{prompt}");
        assert!(!query.contains_key("code"));
    }
}

/// A cookie whose session has ended, expired or is provisional authorizes
/// nothing: the browser signs in. A session is found only by its own secret.
#[tokio::test]
async fn authorize_needs_a_live_full_session() {
    let url = |browser: &Browser| with_query(&browser.authorize, &authorize_query(REDIRECT_URI));

    let signed_out = browser(Some(LOGIN_URL)).await;
    signed_out
        .user
        .svc
        .storage
        .delete_session(
            signed_out.user.session.id,
            &sid_core::models::SessionEnd::new(
                sid_core::models::RevocationReason::UserRequested,
                "user",
            ),
            sid_core::models::AuditEntry::system("test", "sign-out").into(),
        )
        .await
        .unwrap();
    redirect_query(&signed_out.get(&url(&signed_out)).await, LOGIN_URL);

    for limited in [
        |s: &mut sid_core::models::Session| {
            s.expires_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1)
        },
        |s: &mut sid_core::models::Session| s.is_provisional = true,
    ] {
        let mut browser = browser(Some(LOGIN_URL)).await;
        let secret = sid_authn::browser_session::BrowserSecret::generate();
        let mut session = browser.user.session.clone();
        session.id = sid_core::models::SessionId::generate();
        let svc = &browser.user.svc;
        session.browser_secret_hash = Some(svc.auth.browser_cookie().session_hash(&secret));
        limited(&mut session);
        svc.storage
            .create_session(
                &session,
                sid_core::models::AuditEntry::system("test", "session").into(),
            )
            .await
            .unwrap();
        browser.user.cookie = cookie_of(svc, &secret);
        redirect_query(&browser.get(&url(&browser)).await, LOGIN_URL);
    }

    let mut browser = browser(Some(LOGIN_URL)).await;
    browser.user.cookie = cookie_of(
        &browser.user.svc,
        &sid_authn::browser_session::BrowserSecret::generate(),
    );
    redirect_query(&browser.get(&url(&browser)).await, LOGIN_URL);
}

/// A continuation reference that was never issued, belongs to another
/// client, or is not one at all is shown, never followed.
#[tokio::test]
async fn authorize_refuses_a_forged_continuation() {
    let browser = browser(Some(LOGIN_URL)).await;
    let continued = browser
        .post_cross_site(&authorize_query(REDIRECT_URI))
        .await;
    let other_client = continued.replace("client_id=test-client", "client_id=other-client");
    for url in [
        with_query(
            &browser.authorize,
            &[
                ("client_id", "test-client"),
                ("request_uri", "urn:ietf:params:oauth:request_uri:forged"),
            ],
        ),
        with_query(
            &browser.authorize,
            &[
                ("client_id", "test-client"),
                ("request_uri", "https://evil.example.com/r"),
            ],
        ),
        other_client,
    ] {
        let response = browser.get(&url).await;
        assert_eq!(response.status(), 400, "{url}");
        assert!(response.headers().get("location").is_none(), "{url}");
    }
}

/// An accepted authorization records the session's activity; a refused one
/// does not.
#[tokio::test]
async fn authorize_records_activity_only_on_accepted_use() {
    let browser = browser(Some(LOGIN_URL)).await;
    let last = || async {
        browser
            .user
            .svc
            .storage
            .get_session(browser.user.session.id)
            .await
            .unwrap()
            .unwrap()
            .last_activity_at
    };
    assert_eq!(last().await, None);

    let refused = with_query(&browser.authorize, &query_with(&[("prompt", "none login")]));
    redirect_query(&browser.get(&refused).await, REDIRECT_URI);
    assert_eq!(last().await, None);

    let before = jiff::Timestamp::now();
    let accepted = with_query(&browser.authorize, &authorize_query(REDIRECT_URI));
    assert!(redirect_query(&browser.get(&accepted).await, REDIRECT_URI).contains_key("code"));
    assert!(last().await.is_some_and(|at| at >= before));
}

/// Behind a load balancer: a form POSTed to one replica continues on the
/// other, whose authorization endpoint finds the kept request and the
/// browser's session in the shared stores.
#[tokio::test]
async fn authorize_continues_on_another_replica() {
    let (a, b) = TestServices::replicas(MockStorage::new()).await;
    common::store_client(&*a.storage, &common::test_client())
        .await
        .unwrap();
    common::open_userinfo_to_clients(&a).await;
    let profile = sid_core::models::Profile::new(Some("replica"));
    a.storage
        .create_profile(
            &profile,
            sid_core::models::AuditEntry::system("test", "profile").into(),
        )
        .await
        .unwrap();
    common::consented(&*a.storage, profile.id, "test-client").await;
    let secret = sid_authn::browser_session::BrowserSecret::generate();
    let mut session = sid_core::models::Session::new(
        profile.id,
        None,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    session.browser_secret_hash = Some(a.auth.browser_cookie().session_hash(&secret));
    a.storage
        .create_session(
            &session,
            sid_core::models::AuditEntry::system("test", "session").into(),
        )
        .await
        .unwrap();

    let at = |base: String| format!("{base}/i/{}/oauth2/authorize", a.issuer.handle);
    let authorize_a = at(over_http(provider_signing_in_at(&a, Some(LOGIN_URL))).await);
    let authorize_b = at(over_http(provider_signing_in_at(&b, Some(LOGIN_URL))).await);

    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(authorize_query(REDIRECT_URI))
        .finish();
    let posted = no_redirects()
        .post(&authorize_a)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(posted.status(), 303);
    let location = posted.headers()["location"].to_str().unwrap();
    let continued = location.replacen(
        &format!("{}/oauth2/authorize", a.issuer.canonical_url),
        &authorize_b,
        1,
    );

    let answer = no_redirects()
        .get(&continued)
        .header("cookie", cookie_of(&a, &secret))
        .send()
        .await
        .unwrap();
    let query = redirect_query(&answer, REDIRECT_URI);
    assert!(query.contains_key("code"), "{query:?}");
}

/// Behind a load balancer: the operation one replica holds is reviewed and
/// decided through the other's consent service, and the browser continuing
/// it on both at once gets exactly one code, from whichever completes first;
/// the other answers the expired page (consent-flow.md, concurrent resumes
/// issue at most one code).
#[tokio::test]
async fn a_consent_decided_on_one_replica_issues_one_code_across_both() {
    use sid_proto::sid::v1::authn::auth_flow_service_server::AuthFlowService;
    use sid_proto::sid::v1::authn::{ConsentDecision, GetConsentRequest, SubmitConsentRequest};
    let (a, b) = TestServices::replicas(MockStorage::new()).await;
    let client = common::test_client();
    common::store_client(&*a.storage, &client).await.unwrap();
    common::open_userinfo_to_clients(&a).await;
    let profile = sid_core::models::Profile::new(Some("replica"));
    a.storage
        .create_profile(
            &profile,
            sid_core::models::AuditEntry::system("test", "profile").into(),
        )
        .await
        .unwrap();
    let secret = sid_authn::browser_session::BrowserSecret::generate();
    let mut session = sid_core::models::Session::new(
        profile.id,
        None,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    session.browser_secret_hash = Some(a.auth.browser_cookie().session_hash(&secret));
    session.browser_csrf = Some(sid_authn::browser_session::BrowserCsrf::generate());
    a.storage
        .create_session(
            &session,
            sid_core::models::AuditEntry::system("test", "session").into(),
        )
        .await
        .unwrap();
    let cookie = cookie_of(&a, &secret);

    let at = |base: String| format!("{base}/i/{}/oauth2/authorize", a.issuer.handle);
    let authorize_a = at(over_http(provider_signing_in_at(&a, Some(LOGIN_URL))).await);
    let authorize_b = at(over_http(provider_signing_in_at(&b, Some(LOGIN_URL))).await);

    let got = no_redirects()
        .get(with_query(&authorize_a, &authorize_query(REDIRECT_URI)))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    let query = redirect_query(&got, "https://login.sid.example.com/consent?");
    let operation = sid_core::models::AuthorizationOperationId::parse(&query["operation"]).unwrap();
    let continuation = |replica: &str| {
        query["rd"].replacen(
            &format!("{}/oauth2/authorize", a.issuer.canonical_url),
            replica,
            1,
        )
    };

    /// `message` from the sign-in page with `cookie`, addressed to `issuer`.
    fn on<T>(message: T, cookie: &str, issuer: &sid_core::models::OidcIssuer) -> tonic::Request<T> {
        let mut request = tonic::Request::new(message);
        request
            .metadata_mut()
            .insert("origin", "https://login.sid.example.com".parse().unwrap());
        request
            .metadata_mut()
            .insert("cookie", cookie.parse().unwrap());
        request
            .extensions_mut()
            .insert(sid_authn::issuer::AddressedIssuer(issuer.clone()));
        request
    }
    let service = sid_server::grpc::auth_flow_service::AuthFlowServiceImpl::new(b.auth.clone());
    let review = service
        .get_consent(on(
            GetConsentRequest {
                operation_id: Some(operation.into()),
            },
            &cookie,
            &b.issuer,
        ))
        .await
        .unwrap()
        .into_inner();
    service
        .submit_consent(on(
            SubmitConsentRequest {
                operation_id: Some(operation.into()),
                revision: review.revision,
                csrf_token: review.csrf_token,
                decision: ConsentDecision::Approve as i32,
                choices: vec![],
                presented: vec![],
                attested: vec![],
                link_invitation: false,
            },
            &cookie,
            &b.issuer,
        ))
        .await
        .unwrap();

    let (to_a, to_b) = (continuation(&authorize_a), continuation(&authorize_b));
    let (first, second) = tokio::join!(
        no_redirects().get(&to_a).header("cookie", &cookie).send(),
        no_redirects().get(&to_b).header("cookie", &cookie).send(),
    );
    let answers = [first.unwrap(), second.unwrap()];
    let codes = answers
        .iter()
        .filter(|r| {
            r.status() == 303 && r.headers()["location"].to_str().unwrap().contains("code=")
        })
        .count();
    assert_eq!(codes, 1, "{answers:?}");
    assert!(answers.iter().any(|r| r.status() == 400), "{answers:?}");
}

impl Browser {
    /// The application session the test client got from this browser's IdP
    /// session by a code, stored, and the ID token naming it.
    async fn application_session(&self) -> (sid_core::models::Session, String) {
        let svc = &self.user.svc;
        let mut session = sid_core::models::Session::new(
            self.user.profile.id,
            None,
            jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
        )
        .with_grant_authentication(&self.user.session.grant_authentication());
        session.client_id = Some("test-client".into());
        svc.storage
            .create_session(
                &session,
                sid_core::models::AuditEntry::system("test", "session").into(),
            )
            .await
            .unwrap();
        let signer = svc.issuers.signer(&svc.issuer).await.unwrap();
        let id_token = svc
            .jwt
            .issuance()
            .id_token_signed_by(
                signer.as_ref(),
                sid_authn::jwt::IdTokenRecipient {
                    client_id: "test-client",
                    // The test client agreed the registration default.
                    algorithm: sid_core::models::SigningAlgorithm::Rs256,
                },
                &self.user.profile.id.to_string(),
                &session,
                None,
                sid_authn::oauth2::IdTokenSource::default(),
            )
            .unwrap();
        (session, id_token)
    }

    async fn exists(&self, id: sid_core::models::SessionId) -> bool {
        self.user
            .svc
            .storage
            .get_session(id)
            .await
            .unwrap()
            .is_some()
    }

    /// POST `form` to the end-session endpoint as this browser.
    async fn post_end_session(&self, form: &[(&str, &str)]) -> reqwest::Response {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        no_redirects()
            .post(&self.end_session)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("cookie", &self.user.cookie)
            .body(body)
            .send()
            .await
            .unwrap()
    }
}

/// Whether `response` clears an IdP session cookie, whichever issuer's.
fn clears_the_cookie(response: &reqwest::Response) -> bool {
    response.headers().get_all("set-cookie").iter().any(|v| {
        let v = v.to_str().unwrap();
        v.starts_with("__Host-sid_session")
            && v.split_once('=')
                .is_some_and(|(_, rest)| rest.starts_with(';'))
            && v.ends_with("Max-Age=0")
    })
}

/// The confirmation value of a confirmation page, after checking it cannot
/// be framed or post elsewhere.
async fn confirmation_of(response: reqwest::Response) -> String {
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["x-frame-options"], "DENY");
    assert!(
        response.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'")
    );
    let html = response.text().await.unwrap();
    html.split("name=\"confirmation\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("no confirmation form: {html}"))
        .to_string()
}

/// The issuer a browser authorizes at reads and clears only the session
/// cookie its own handle names: the same secret under another issuer's name
/// is no session, and ending single sign-on clears that one cookie.
/// Bug prevented: the browser endpoints using one cookie for every issuer on
/// a host, so ending one issuer's session signed the browser out of another.
#[tokio::test]
async fn authorize_and_end_session_use_the_addressed_issuers_cookie() {
    use sid_authn::browser_session::BrowserCookie;
    let mut browser = browser(None).await;
    let cookie = BrowserCookie::for_issuer(&browser.user.svc.issuer.handle);
    let other = BrowserCookie::for_issuer(&sid_core::models::IssuerHandle::generate());
    let own = browser.user.cookie.clone();
    assert!(own.starts_with(&format!("{}=", cookie.name())), "{own}");

    let query = redirect_query(
        &browser
            .get(&with_query(
                &browser.authorize,
                &authorize_query(REDIRECT_URI),
            ))
            .await,
        REDIRECT_URI,
    );
    assert!(query.contains_key("code"), "{query:?}");

    browser.user.cookie = own.replacen(cookie.name(), other.name(), 1);
    let query = redirect_query(
        &browser
            .get(&with_query(
                &browser.authorize,
                &authorize_query(REDIRECT_URI),
            ))
            .await,
        REDIRECT_URI,
    );
    assert_eq!(query["error"], "login_required", "{query:?}");

    browser.user.cookie = own;
    let (_, id_token) = browser.application_session().await;
    let ended = browser
        .get(&with_query(
            &browser.end_session,
            &[
                ("id_token_hint", id_token.as_str()),
                ("client_id", "test-client"),
            ],
        ))
        .await;
    assert_eq!(ended.status(), 200);
    let cleared: Vec<String> = ended
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    assert_eq!(cleared, [cookie.clear()]);
}

/// A valid `id_token_hint` whose application session reuses this browser's
/// IdP session ends both and clears the cookie; the application's access
/// tokens stop. An unregistered post_logout_redirect_uri is not followed
/// (RP-Initiated Logout 1.0 §2, §3); an unknown issuer is 404.
#[tokio::test]
async fn end_session_with_the_browsers_hint_ends_single_sign_on() {
    let browser = browser(None).await;
    let (application, id_token) = browser.application_session().await;

    let ended = browser
        .get(&with_query(
            &browser.end_session,
            &[
                ("id_token_hint", id_token.as_str()),
                ("client_id", "test-client"),
                ("post_logout_redirect_uri", "https://evil.example.com/"),
            ],
        ))
        .await;
    assert_eq!(ended.status(), 200);
    assert!(ended.headers().get("location").is_none());
    assert!(clears_the_cookie(&ended));
    assert!(!browser.exists(browser.user.session.id).await);
    assert!(!browser.exists(application.id).await);
    assert!(
        browser
            .user
            .svc
            .revocation_cache
            .is_revoked("unrelated-jti", &application.id.to_string())
            .await
            .unwrap(),
        "the application's access tokens still pass"
    );

    let elsewhere = browser.end_session.replace(
        &browser.user.svc.issuer.handle.to_string(),
        "0123456789abcdef0123456789abcdef",
    );
    assert_eq!(browser.get(&elsewhere).await.status(), 404);
}

/// A valid hint from a browser without that IdP session ends only the
/// application's own session: single sign-on and the cookie stay, and this
/// browser is offered to end its own IdP session by confirming.
#[tokio::test]
async fn end_session_with_another_browsers_hint_ends_only_the_application() {
    let first = browser(None).await;
    let (application, id_token) = first.application_session().await;

    let anonymous = no_redirects()
        .post(&first.end_session)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!("id_token_hint={id_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(anonymous.status(), 200);
    assert!(!clears_the_cookie(&anonymous));
    assert!(!first.exists(application.id).await);
    assert!(first.exists(first.user.session.id).await);

    // Another browser session of the same user: its SSO is not the hint's.
    let mut other = browser(None).await;
    let (application, id_token) = other.application_session().await;
    sign_in_again(&mut other).await;
    let response = other
        .post_end_session(&[("id_token_hint", &id_token)])
        .await;
    assert!(!clears_the_cookie(&response));
    confirmation_of(response).await;
    assert!(!other.exists(application.id).await);
    assert!(other.exists(other.user.session.id).await);
}

/// Without a valid hint nothing ends until the user confirms: the page's form
/// ends the browser's IdP session and clears the cookie; its value works once
/// and only in the browser it was given to. An invalid hint (another
/// issuer's token, another client, not an ID token) is no hint.
#[tokio::test]
async fn end_session_without_a_valid_hint_needs_confirmation() {
    let browser = browser(None).await;
    let (application, id_token) = browser.application_session().await;
    let access = browser.user.token(&["openid"], None).await;

    for hint in [
        vec![],
        vec![("id_token_hint", "not-a-token")],
        vec![("id_token_hint", access.as_str())],
        vec![
            ("id_token_hint", id_token.as_str()),
            ("client_id", "other-client"),
        ],
    ] {
        let page = browser.get(&with_query(&browser.end_session, &hint)).await;
        assert!(!clears_the_cookie(&page), "{hint:?}");
        confirmation_of(page).await;
        assert!(browser.exists(browser.user.session.id).await, "{hint:?}");
        assert!(browser.exists(application.id).await, "{hint:?}");
    }

    let confirmation = confirmation_of(browser.get(&browser.end_session).await).await;
    // Posted without the cookie: from another browser it ends nothing.
    let elsewhere = no_redirects()
        .post(&browser.end_session)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!("confirmation={confirmation}"))
        .send()
        .await
        .unwrap();
    assert!(!clears_the_cookie(&elsewhere));
    assert!(browser.exists(browser.user.session.id).await);

    let confirmation = confirmation_of(browser.get(&browser.end_session).await).await;
    let confirmed = browser
        .post_end_session(&[("confirmation", &confirmation)])
        .await;
    assert!(clears_the_cookie(&confirmed));
    assert!(!browser.exists(browser.user.session.id).await);
    assert!(!browser.exists(application.id).await);

    // Used once: a second post finds no session and ends nothing more.
    let again = browser
        .post_end_session(&[("confirmation", &confirmation)])
        .await;
    assert!(!clears_the_cookie(&again));
}

const SIGNED_OUT: &str = "https://app.sid.example.com/signed-out";

/// A browser whose test client registered [`SIGNED_OUT`] as its post-logout
/// redirect URI.
async fn browser_returning() -> Browser {
    let mut client = common::test_client();
    client.post_logout_redirect_uris = vec![SIGNED_OUT.into()];
    browser_with(None, client).await
}

/// The `href` of a page's return link, unescaped, if it has one.
fn return_link(html: &str) -> Option<String> {
    html.split("<a href=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .map(|href| href.replace("&amp;", "&"))
}

/// A valid hint whose client registered exactly the requested URI returns the
/// browser there with the relying party's `state`, after single sign-on ended
/// and the cookie was cleared (RP-Initiated Logout 1.0 §3).
#[tokio::test]
async fn end_session_returns_to_a_registered_uri_with_state() {
    let browser = browser_returning().await;
    let (application, id_token) = browser.application_session().await;

    let ended = browser
        .get(&with_query(
            &browser.end_session,
            &[
                ("id_token_hint", id_token.as_str()),
                ("post_logout_redirect_uri", SIGNED_OUT),
                ("state", "s 1&x"),
            ],
        ))
        .await;
    let query = redirect_query(&ended, SIGNED_OUT);
    assert_eq!(query.len(), 1, "{query:?}");
    assert_eq!(query["state"], "s 1&x");
    assert!(clears_the_cookie(&ended));
    assert!(!browser.exists(browser.user.session.id).await);
    assert!(!browser.exists(application.id).await);
}

/// Only an exact registered URI named by a valid hint is followed: a variant
/// of it, the client's redirect URI, or a URI with only `client_id` (no hint
/// proves the client asked) gets a page, never a redirect (RP-Initiated
/// Logout 1.0 §2, §3). The request still does what it would without it.
#[tokio::test]
async fn end_session_follows_no_unproven_return() {
    let browser = browser_returning().await;
    let (_, id_token) = browser.application_session().await;

    for uri in [
        "https://app.sid.example.com/signed-out/",
        "https://app.sid.example.com/signed-out?x=1",
        "https://app.sid.example.com/callback",
    ] {
        let page = browser
            .get(&with_query(
                &browser.end_session,
                &[
                    ("id_token_hint", id_token.as_str()),
                    ("client_id", "other-client"),
                    ("post_logout_redirect_uri", uri),
                ],
            ))
            .await;
        assert!(page.headers().get("location").is_none(), "{uri}");
        assert!(browser.exists(browser.user.session.id).await, "{uri}");
    }

    let only_client = browser
        .get(&with_query(
            &browser.end_session,
            &[
                ("client_id", "test-client"),
                ("post_logout_redirect_uri", SIGNED_OUT),
            ],
        ))
        .await;
    assert!(only_client.headers().get("location").is_none());
    let html = only_client.text().await.unwrap();
    assert_eq!(return_link(&html), None, "{html}");
    assert!(browser.exists(browser.user.session.id).await);

    let variant = browser
        .get(&with_query(
            &browser.end_session,
            &[
                ("id_token_hint", id_token.as_str()),
                (
                    "post_logout_redirect_uri",
                    "https://app.sid.example.com/callback",
                ),
            ],
        ))
        .await;
    assert_eq!(variant.status(), 200);
    assert!(variant.headers().get("location").is_none());
    assert!(clears_the_cookie(&variant));
}

/// When the browser keeps its IdP session, the confirmation page links back
/// to the registered URI with `state`, and confirming returns there too after
/// ending the IdP session; the return is kept server-side, not in the form.
#[tokio::test]
async fn end_session_confirmation_returns_to_the_registered_uri() {
    let mut browser = browser_returning().await;
    let (application, id_token) = browser.application_session().await;
    let current = sign_in_again(&mut browser).await;

    let target = format!("{SIGNED_OUT}?state=a%22b%3Cc");
    let page = browser
        .post_end_session(&[
            ("id_token_hint", &id_token),
            ("post_logout_redirect_uri", SIGNED_OUT),
            ("state", "a\"b<c"),
        ])
        .await;
    assert!(!clears_the_cookie(&page));
    assert!(!browser.exists(application.id).await);
    let html = page.text().await.unwrap();
    assert!(!html.contains("a\"b<c"), "unescaped state: {html}");
    assert_eq!(
        return_link(&html).as_deref(),
        Some(target.as_str()),
        "{html}"
    );
    let confirmation = html
        .split("name=\"confirmation\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap()
        .to_string();

    let confirmed = browser
        .post_end_session(&[("confirmation", &confirmation)])
        .await;
    let query = redirect_query(&confirmed, SIGNED_OUT);
    assert_eq!(query["state"], "a\"b<c");
    assert!(clears_the_cookie(&confirmed));
    assert!(!browser.exists(current.id).await);
}

/// A deactivated client returns nobody: its registered URI is not followed.
#[tokio::test]
async fn end_session_returns_nobody_to_an_inactive_client() {
    let mut client = common::test_client();
    client.post_logout_redirect_uris = vec![SIGNED_OUT.into()];
    client.active = false;
    let browser = browser_with(None, client).await;
    let (_, id_token) = browser.application_session().await;

    let ended = browser
        .get(&with_query(
            &browser.end_session,
            &[
                ("id_token_hint", id_token.as_str()),
                ("post_logout_redirect_uri", SIGNED_OUT),
            ],
        ))
        .await;
    assert_eq!(ended.status(), 200);
    assert!(ended.headers().get("location").is_none());
}

/// Logging out an older session never clears a newer account's cookie: the
/// confirmation of the old session posted with the new cookie ends nothing.
#[tokio::test]
async fn an_older_sessions_confirmation_does_not_end_a_newer_one() {
    let mut browser = browser(None).await;
    let old = confirmation_of(browser.get(&browser.end_session).await).await;
    let old_session = browser.user.session.id;
    sign_in_again(&mut browser).await;

    let response = browser.post_end_session(&[("confirmation", &old)]).await;
    assert!(!clears_the_cookie(&response));
    assert!(browser.exists(old_session).await);
    confirmation_of(response).await;
}

/// The confirmed end-session POST of a signed-in browser at `svc`.
async fn end_session_at(
    svc: &TestServices,
    secret: &sid_authn::browser_session::BrowserSecret,
) -> reqwest::Response {
    let base = over_http(provider_of(svc)).await;
    let end_session = format!("{base}/i/{}/oauth2/end-session", svc.issuer.handle);
    let page = no_redirects()
        .get(&end_session)
        .header("cookie", cookie_of(svc, secret))
        .send()
        .await
        .unwrap();
    let confirmation = confirmation_of(page).await;
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("confirmation", &confirmation)
        .finish();
    no_redirects()
        .post(&end_session)
        .header("content-type", "application/x-www-form-urlencoded")
        .header("cookie", cookie_of(svc, secret))
        .body(body)
        .send()
        .await
        .unwrap()
}

/// A signed-in browser's session over `cache`.
async fn signed_in_over(
    cache: std::sync::Arc<dyn sid_plugin::cache::CacheBackend>,
) -> (TestServices, sid_authn::browser_session::BrowserSecret) {
    let profile = sid_core::models::Profile::new(Some("alice"));
    let secret = sid_authn::browser_session::BrowserSecret::generate();
    let mut session = sid_core::models::Session::new(
        profile.id,
        None,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    let svc = TestServices::with_cache(MockStorage::new().with_profile(profile), cache);
    session.browser_secret_hash = Some(svc.auth.browser_cookie().session_hash(&secret));
    svc.storage
        .create_session(
            &session,
            sid_core::models::AuditEntry::system("test", "session").into(),
        )
        .await
        .unwrap();
    (svc, secret)
}

/// The revocation is committed in the store, so logout signs out with the
/// shared cache down.
#[tokio::test]
async fn end_session_needs_no_cache() {
    let (svc, secret) = signed_in_over(std::sync::Arc::new(common::DownCache)).await;
    let response = end_session_at(&svc, &secret).await;
    assert!(
        !response.status().is_server_error(),
        "{}",
        response.status()
    );
    assert!(clears_the_cookie(&response));
}

/// When the revocation cannot be recorded, logout is an error to retry,
/// never a "Signed out" that left the tokens live, and it clears no cookie.
#[tokio::test]
async fn end_session_without_revocation_state_fails() {
    let (svc, secret) = signed_in_over(std::sync::Arc::new(
        sid_plugin::cache::InMemoryCacheBackend::new(),
    ))
    .await;
    svc.mock_storage.fail_admissions("revoked-session");
    let response = end_session_at(&svc, &secret).await;
    assert!(response.status().is_server_error(), "{}", response.status());
    assert!(!clears_the_cookie(&response));
}
