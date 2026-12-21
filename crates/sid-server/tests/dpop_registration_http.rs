// SPDX-License-Identifier: AGPL-3.0-only
//! A dynamically registered client's DPoP declaration from registration to
//! the token endpoint, over HTTP on a real storage engine: the registration,
//! its read and its update report `dpop_bound_access_tokens` as in effect,
//! and the token endpoint requires, accepts or refuses a `DPoP` header by it.

#![cfg(feature = "http")]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sid_authn::issuer::IssuerRegistry;
use sid_authn::revocation_cache::RevocationCache;
use sid_core::models::{AuditEntry, OidcIssuer, Profile, ResourceAccess};
use sid_plugin::StorageBackend;
use sid_plugin::cache::CacheBackend;
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_proto::sid::v1::o_auth2_authorize_response::Result as AuthzResult;
use sid_proto::sid::v1::oidc_provider_service_server::OidcProviderServiceServer;
use sid_proto::sid::v1::*;
use sid_server::feature_flags::FeatureFlagService;
use sid_server::grpc::auth_service::AuthServiceImpl;
use sid_server::grpc::oidc_provider_service::OidcProviderServiceImpl;
use sid_server::grpc::project_service::ProjectServiceImpl;
use sid_storage::sqlite::SqliteBackend;
use tonic::Request;

use common::oauth_client::{CODE_CHALLENGE, CODE_VERIFIER, REDIRECT_URI};

/// The initial access token a registrant presents.
const IAT: &str = "dpop-registration-initial-access-token";

/// JWK thumbprint of the test ES256 key.
const TEST_JKT: &str = "IzldvVrK202QRbmgX2y6_CaeNdfk9cCd6-2B-mLPdBA";

/// An installation on SQLite serving its issuer over HTTP, with an initial
/// access token for registrations and a holder who is signed in.
struct Served {
    storage: Arc<dyn StorageBackend>,
    auth: Arc<AuthServiceImpl>,
    issuer: OidcIssuer,
    userinfo: sid_core::models::ProtectedResource,
    profile: Profile,
    /// The base of the issuer's HTTP endpoints.
    base: String,
    /// The bearer of the holder's sign-in session, which authorizes grants.
    sign_in: String,
    _dir: tempfile::TempDir,
}

async fn served() -> Served {
    let dir = tempfile::tempdir().expect("data directory");
    let sqlite = Arc::new(
        SqliteBackend::new(dir.path().join("sid.db").to_str().expect("UTF-8 path"))
            .await
            .expect("SQLite store"),
    );
    let storage: Arc<dyn StorageBackend> = sqlite.clone();
    let cache: Arc<dyn CacheBackend> = Arc::new(sid_plugin::cache::InMemoryCacheBackend::new());
    common::adopt_operation_period(storage.as_ref()).await;
    storage
        .ensure_system_project(AuditEntry::system("project.ensure_system", "system").into())
        .await
        .unwrap();
    let org = sid_authn::instance_org::ensure(storage.as_ref(), "sid.example.com")
        .await
        .unwrap()
        .id;
    let issuer = sid_authn::issuer::ensure_local_issuer(
        storage.as_ref(),
        common::test_key_manager().as_ref(),
        &url::Url::parse("https://sid.example.com").unwrap(),
        org,
    )
    .await
    .unwrap();
    let userinfo = sid_authn::issuer::ensure_userinfo_resource(storage.as_ref(), &issuer)
        .await
        .unwrap();

    let profile = Profile::new(Some("holder"));
    storage
        .create_profile(&profile, AuditEntry::system("test", "profile").into())
        .await
        .unwrap();
    storage
        .create_initial_access_token(
            &sid_core::models::InitialAccessToken {
                id: sid_core::models::InitialAccessTokenId::generate(),
                token_hash: Sha256::digest(IAT.as_bytes()).to_vec(),
                project_id: sid_core::models::ProjectId::SYSTEM,
                max_clients: 10,
                clients_registered: 0,
                allowed_scopes: vec!["openid".into()],
                allowed_grant_types: vec!["authorization_code".into(), "refresh_token".into()],
                allowed_redirect_patterns: vec!["https://*.sid.example.com/*".into()],
                expires_at: jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
                created_at: jiff::Timestamp::now(),
                created_by: profile.id,
                revoked: false,
            },
            AuditEntry::system("test", "initial access token").into(),
        )
        .await
        .unwrap();

    let jwt = common::test_jwt();
    let revocation = Arc::new(RevocationCache::new(
        Duration::from_secs(900),
        cache.clone(),
    ));
    let issuers = Arc::new(IssuerRegistry::new(
        storage.clone(),
        common::test_key_manager(),
    ));
    let flags = FeatureFlagService::disabled();
    let auth = common::auth_service(
        storage.clone(),
        cache,
        common::AuthOptions {
            opaque_router: common::stored_opaque_router(storage.as_ref()).await,
            jwt: jwt.clone(),
            oauth2: Arc::new(sid_authn::oauth2::OAuth2Server::new(*jwt.issuance())),
            webauthn: common::test_webauthn(storage.clone()),
            revocation_cache: revocation.clone(),
            feature_flags: flags.clone(),
            magic_link: None,
            zkpp: None,
            issuers: issuers.clone(),
            org,
            cascade: Arc::new(
                sid_authn::revocation_cascade::RevocationCascadeService::new(
                    storage.clone(),
                    revocation.clone(),
                ),
            ),
            security_policy: None,
            history_keys: Arc::new(sqlite.history_keys()),
            browser_cookie: None,
            without_sign_in_page: false,
            login_policy: None,
        },
    );
    let project = Arc::new(ProjectServiceImpl::new(
        storage.clone(),
        jwt.shared_verifier(),
        revocation,
        issuer.clone(),
        issuers,
        None,
    ));
    let provider = OidcProviderServiceImpl::new(auth.clone(), project, Arc::new(None::<url::Url>));
    // The server's own composition of what the transcoder calls, so every
    // call carries the HTTP request it was made from, which a proof names.
    let base = over_http(sid_server::serve::transcoder_upstream(
        tonic::service::Routes::new(OidcProviderServiceServer::new(provider)),
        Arc::new(IssuerRegistry::new(
            storage.clone(),
            common::test_key_manager(),
        )),
        Vec::new(),
        Arc::new(sid_infra::route::BrowserSurface::builtin().clone()),
    ))
    .await;

    let session = common::authenticated_session(&profile, sid_core::models::AuthLevel::Basic, 0);
    storage
        .create_session(&session, AuditEntry::system("test", "session").into())
        .await
        .unwrap();
    let sign_in =
        common::issue_token_with_session(&jwt, &profile, &["openid".to_string()], session).0;

    Served {
        storage,
        auth,
        base: format!("{base}/i/{}", issuer.handle),
        issuer,
        userinfo,
        profile,
        sign_in,
        _dir: dir,
    }
}

/// `routes` behind the transcoder a server embeds; returns the base URL.
async fn over_http(routes: impl structured_proxy::upstream::Upstream) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let proxy = sid_server::serve::http_transcoder(Some("127.0.0.1:0"), None, None)
        .unwrap()
        .expect("a bind address gives a transcoder");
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

fn http() -> reqwest::Client {
    common::crypto::with_tls(sid_plugin::client_builder)
        .build()
        .unwrap()
}

/// A DPoP proof for `POST htu`, signed with the test ES256 key.
fn proof(htu: &str) -> String {
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    let jwk: jsonwebtoken::jwk::Jwk = serde_json::from_value(json!({
        "kty": "EC",
        "crv": "P-256",
        "x": "b0K7RgRe5HiYfkZuCqJFDTDaIAkBIkVOP3xIggAghyc",
        "y": "01y9J7CAYH9p1uB6va3wvUKXiyIlFK_fm2NJckH7xcQ",
    }))
    .unwrap();
    let mut header = Header::new(Algorithm::ES256);
    header.typ = Some("dpop+jwt".to_string());
    header.jwk = Some(jwk);
    let claims = json!({
        "jti": uuid::Uuid::now_v7().to_string(),
        "htm": "POST",
        "htu": htu,
        "iat": jiff::Timestamp::now().as_second(),
    });
    let key = EncodingKey::from_ec_pem(include_bytes!(
        "../../sid-authn/tests/fixtures/test_es256_private.pem"
    ))
    .unwrap();
    encode(&header, &claims, &key).unwrap()
}

impl Served {
    /// A registration management call as JSON, with `token` as its bearer.
    async fn manage(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
        token: &str,
    ) -> reqwest::Response {
        let mut request = http()
            .request(method, format!("{}/oauth2/{path}", self.base))
            .bearer_auth(token);
        if let Some(body) = body {
            request = request
                .header("content-type", "application/json")
                .body(body.to_string());
        }
        request.send().await.unwrap()
    }

    /// What an administrator does for a registered client before it signs
    /// anyone in: approves it and gives it the UserInfo resource. The
    /// holder's consent to it is recorded as the consent page records it.
    async fn approve(&self, client_id: &str) {
        self.storage
            .set_resource_access(
                &ResourceAccess {
                    client_id: client_id.into(),
                    resource_id: self.userinfo.id,
                    scopes: self.userinfo.scopes.clone(),
                    created_at: jiff::Timestamp::now(),
                },
                AuditEntry::system("test", "resource-access").into(),
            )
            .await
            .unwrap();
        let mut client = self
            .storage
            .get_oauth2_client(client_id)
            .await
            .unwrap()
            .expect("the registered client");
        client.active = true;
        client.default_resource = Some(self.userinfo.id);
        assert!(
            self.storage
                .update_oauth2_client(&client, AuditEntry::system("test", "approve").into())
                .await
                .unwrap()
        );
        common::consented(self.storage.as_ref(), self.profile.id, client_id).await;
    }

    /// An authorization code for `client_id`, authorized by the holder's
    /// sign-in session.
    async fn code(&self, client_id: &str) -> String {
        let mut request = Request::new(OAuth2AuthorizeRequest {
            client_id: client_id.to_string(),
            redirect_uri: REDIRECT_URI.to_string(),
            response_type: "code".to_string(),
            scope: Some("openid".to_string()),
            code_challenge: Some(CODE_CHALLENGE.to_string()),
            code_challenge_method: Some("S256".to_string()),
            state: Some("test-state".to_string()),
            nonce: Some("test-nonce".to_string()),
            issuer_handle: self.issuer.handle.to_string(),
            ..Default::default()
        });
        request.metadata_mut().insert(
            "authorization",
            format!("Bearer {}", self.sign_in).parse().unwrap(),
        );
        match self
            .auth
            .o_auth2_authorize(request)
            .await
            .expect("the sign-in session authorizes")
            .into_inner()
            .result
        {
            Some(AuthzResult::AuthorizationCode(code)) => code,
            other => panic!("expected an authorization code, got {other:?}"),
        }
    }

    /// The token endpoint's answer to the client redeeming `code`, with the
    /// `DPoP` header `dpop` when given.
    async fn redeem(
        &self,
        client: (&str, &str),
        code: &str,
        dpop: Option<&str>,
    ) -> reqwest::Response {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", REDIRECT_URI),
                ("code_verifier", CODE_VERIFIER),
            ])
            .finish();
        let mut request = http()
            .post(format!("{}/oauth2/token", self.base))
            .header("content-type", "application/x-www-form-urlencoded")
            .basic_auth(client.0, Some(client.1))
            .body(body);
        if let Some(dpop) = dpop {
            request = request.header("dpop", dpop);
        }
        request.send().await.unwrap()
    }

    /// The `htu` a proof for the token endpoint names: the request as it is
    /// received, at the installation's public origin under the issuer's
    /// handle.
    fn token_endpoint(&self) -> String {
        format!(
            "https://sid.example.com/i/{}/oauth2/token",
            self.issuer.handle
        )
    }
}

async fn refused_as(answered: reqwest::Response, error: &str) {
    assert_eq!(answered.status(), 400);
    let body: Value = answered.json().await.unwrap();
    assert_eq!(body["error"], json!(error), "{body}");
}

/// A client registers over HTTP declaring that it always sends a DPoP proof.
/// Its registration and its read report `true`, and the token endpoint
/// refuses its request without a proof. It then withdraws the declaration by
/// an update, which reports `false`: now a `DPoP` header that is present and
/// empty is still refused, never answered with a Bearer token, and a valid
/// proof binds the token to its key. No refused request consumes the code.
#[tokio::test]
async fn a_registered_declaration_reaches_the_token_endpoint() {
    let served = served().await;
    let metadata = json!({
        "client_name": "Registered",
        "redirect_uris": [REDIRECT_URI],
        "grant_types": ["authorization_code", "refresh_token"],
        "scope": "openid",
        "dpop_bound_access_tokens": true,
    });

    let created = served
        .manage(
            reqwest::Method::POST,
            "register",
            Some(metadata.clone()),
            IAT,
        )
        .await;
    assert_eq!(created.status(), 201);
    let created: Value = created.json().await.unwrap();
    assert_eq!(
        created["dpop_bound_access_tokens"],
        json!(true),
        "{created}"
    );
    let client_id = created["client_id"].as_str().unwrap().to_owned();
    let secret = created["client_secret"].as_str().unwrap().to_owned();
    let rat = created["registration_access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let client = (client_id.as_str(), secret.as_str());
    let manage = format!("register/{client_id}");

    let read = served
        .manage(reqwest::Method::GET, &manage, None, &rat)
        .await;
    assert_eq!(read.status(), 200);
    let read: Value = read.json().await.unwrap();
    assert_eq!(read["dpop_bound_access_tokens"], json!(true), "{read}");

    served.approve(&client_id).await;
    let code = served.code(&client_id).await;

    // Declared bound: a request without a proof gets nothing.
    refused_as(
        served.redeem(client, &code, None).await,
        "invalid_dpop_proof",
    )
    .await;

    // The client withdraws its declaration; the answer reports what is in
    // effect now.
    let mut replacement = metadata;
    replacement["client_id"] = json!(client_id);
    replacement["dpop_bound_access_tokens"] = json!(false);
    let updated = served
        .manage(reqwest::Method::PUT, &manage, Some(replacement), &rat)
        .await;
    assert_eq!(updated.status(), 200);
    let updated: Value = updated.json().await.unwrap();
    assert_eq!(
        updated["dpop_bound_access_tokens"],
        json!(false),
        "{updated}"
    );

    // A header that is present and empty is not a request without one: it
    // is refused and no token is issued. Over HTTP the embedded transcoder
    // refuses the empty value before the request reaches the endpoint, with
    // the answer the endpoint gives the same value arriving as gRPC metadata
    // (dpop_token.rs): RFC 9449 §5, RFC 6749 §5.2 `invalid_dpop_proof`.
    let empty = served.redeem(client, &code, Some("")).await;
    assert_eq!(empty.status(), 400);
    let empty: Value = empty.json().await.unwrap();
    assert!(empty.get("access_token").is_none(), "{empty}");
    assert_eq!(empty["error"], json!("invalid_dpop_proof"), "{empty}");

    // A valid proof binds the token to its key; the code is still unused.
    let issued = served
        .redeem(client, &code, Some(&proof(&served.token_endpoint())))
        .await;
    let status = issued.status();
    let issued: Value = issued.json().await.unwrap();
    assert_eq!(status, 200, "{issued}");
    assert_eq!(issued["token_type"], json!("DPoP"), "{issued}");
    let payload = issued["access_token"]
        .as_str()
        .unwrap()
        .split('.')
        .nth(1)
        .unwrap();
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
    assert_eq!(claims["cnf"]["jkt"], json!(TEST_JKT));
}
