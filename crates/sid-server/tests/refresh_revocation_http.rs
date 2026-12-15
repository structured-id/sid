// SPDX-License-Identifier: AGPL-3.0-only
//! Revoking a refresh token at the served revocation endpoint, on a real
//! storage engine: the grant ends in one transition, the sign-in session it
//! came from stays usable, a grant made afterwards survives a repeat of the
//! revocation, and the ended session owes its relying party one logout.

#![cfg(feature = "http")]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use sid_authn::issuer::IssuerRegistry;
use sid_authn::revocation_cache::RevocationCache;
use sid_core::models::{AuditEntry, LOGOUT_DELIVERY_KIND, OidcIssuer, Profile, ResourceAccess};
use sid_plugin::cache::CacheBackend;
use sid_plugin::{StorageBackend, WorkStore};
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

const CLIENT: &str = "test-client";

/// An installation on SQLite serving its issuer over HTTP, with a relying
/// party that registered a back-channel logout endpoint and a holder who
/// approved it and is signed in.
struct Served {
    sqlite: Arc<SqliteBackend>,
    auth: Arc<AuthServiceImpl>,
    issuer: OidcIssuer,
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

    // The relying party: the test client of this organization, with a
    // back-channel logout endpoint and the UserInfo resource as its target.
    let mut client = common::test_client();
    client.org_id = Some(org);
    client.default_resource = Some(userinfo.id);
    client.backchannel_logout_uri = Some("https://app.sid.example.com/logout".into());
    common::store_client(storage.as_ref(), &client)
        .await
        .unwrap();
    storage
        .set_resource_access(
            &ResourceAccess {
                client_id: CLIENT.into(),
                resource_id: userinfo.id,
                scopes: userinfo.scopes.clone(),
                created_at: jiff::Timestamp::now(),
            },
            AuditEntry::system("test", "resource-access").into(),
        )
        .await
        .unwrap();

    let profile = Profile::new(Some("holder"));
    storage
        .create_profile(&profile, AuditEntry::system("test", "profile").into())
        .await
        .unwrap();
    common::consented(storage.as_ref(), profile.id, CLIENT).await;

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
    let base = over_http(tonic::service::Routes::new(OidcProviderServiceServer::new(
        provider,
    )))
    .await;

    // The holder's sign-in session: the parent of every grant made below.
    let session = common::authenticated_session(&profile, sid_core::models::AuthLevel::Basic, 0);
    storage
        .create_session(&session, AuditEntry::system("test", "session").into())
        .await
        .unwrap();
    let sign_in =
        common::issue_token_with_session(&jwt, &profile, &["openid".to_string()], session).0;

    Served {
        sqlite,
        auth,
        base: format!("{base}/i/{}", issuer.handle),
        issuer,
        sign_in,
        _dir: dir,
    }
}

/// `routes` behind the transcoder a server embeds; returns the base URL.
async fn over_http(routes: tonic::service::Routes) -> String {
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

/// What the token endpoint answered a grant: its access and refresh token.
struct Tokens {
    access: String,
    refresh: String,
}

impl Served {
    /// POST `pairs` as a form to the issuer's OAuth endpoint `name`.
    async fn post(&self, name: &str, pairs: &[(&str, &str)]) -> reqwest::Response {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish();
        http()
            .post(format!("{}/oauth2/{name}", self.base))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .unwrap()
    }

    /// A new grant of the relying party, authorized by the holder's sign-in
    /// session and redeemed at the token endpoint.
    async fn grant(&self) -> Tokens {
        let mut request = Request::new(OAuth2AuthorizeRequest {
            client_id: CLIENT.to_string(),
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
        let code = match self
            .auth
            .o_auth2_authorize(request)
            .await
            .expect("the sign-in session authorizes")
            .into_inner()
            .result
        {
            Some(AuthzResult::AuthorizationCode(code)) => code,
            other => panic!("expected an authorization code, got {other:?}"),
        };
        let answered = self
            .post(
                "token",
                &[
                    ("grant_type", "authorization_code"),
                    ("code", &code),
                    ("redirect_uri", REDIRECT_URI),
                    ("client_id", CLIENT),
                    ("code_verifier", CODE_VERIFIER),
                ],
            )
            .await;
        tokens(answered).await
    }

    /// The token endpoint's answer to a refresh with `refresh`.
    async fn refresh(&self, refresh: &str) -> reqwest::Response {
        self.post(
            "token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh),
                ("client_id", CLIENT),
            ],
        )
        .await
    }

    /// The revocation endpoint's answer to the relying party revoking `token`.
    async fn revoke(&self, token: &str) -> reqwest::Response {
        self.post(
            "revoke",
            &[
                ("token", token),
                ("token_type_hint", "refresh_token"),
                ("client_id", CLIENT),
            ],
        )
        .await
    }

    /// The status UserInfo answers the access token `access` with.
    async fn user_info(&self, access: &str) -> u16 {
        http()
            .get(format!("{}/userinfo", self.base))
            .header("authorization", format!("Bearer {access}"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    }

    /// How many back-channel logouts the installation owes.
    async fn logouts_owed(&self) -> usize {
        self.sqlite
            .export_work()
            .await
            .unwrap()
            .iter()
            .filter(|work| work.record.kind.as_str() == LOGOUT_DELIVERY_KIND)
            .count()
    }

    /// How many audit records carry `action`.
    async fn audited(&self, action: &str) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_records WHERE action = ?")
            .bind(action)
            .fetch_one(self.sqlite.pool())
            .await
            .unwrap()
    }
}

async fn tokens(answered: reqwest::Response) -> Tokens {
    assert_eq!(answered.status(), 200);
    let body: Value = answered.json().await.unwrap();
    Tokens {
        access: body["access_token"].as_str().expect("access token").into(),
        refresh: body["refresh_token"]
            .as_str()
            .expect("refresh token")
            .into(),
    }
}

/// The relying party revokes its current refresh token after a rotation, does
/// not see the answer, signs the holder in again and repeats the revocation.
/// The first request ends the grant: its access tokens are refused and
/// neither refresh token renews. The holder's sign-in session still
/// authorizes a new grant, which the repeated revocation leaves usable. The
/// ended session owes one logout across both requests, and the revocation is
/// audited as `token.revoke`, never as a reused token.
#[tokio::test]
async fn a_revoked_grant_ends_once_and_leaves_the_sign_in() {
    let served = served().await;

    let first = served.grant().await;
    let rotated = tokens(served.refresh(&first.refresh).await).await;
    assert_eq!(served.user_info(&first.access).await, 200);
    assert_eq!(served.user_info(&rotated.access).await, 200);
    assert_eq!(served.logouts_owed().await, 0);

    // The revocation whose answer the relying party does not use.
    assert_eq!(served.revoke(&rotated.refresh).await.status(), 200);

    // The sign-in session is still good for a new grant of the same client.
    let later = served.grant().await;

    // The relying party repeats the request it got no answer to.
    let repeated = served.revoke(&rotated.refresh).await;
    assert_eq!(repeated.status(), 200);
    assert!(repeated.bytes().await.unwrap().is_empty());

    for (name, access) in [("first", &first.access), ("rotated", &rotated.access)] {
        assert_eq!(
            served.user_info(access).await,
            401,
            "the revoked grant's {name} access token still authorizes"
        );
    }
    for (name, refresh) in [
        ("current", &rotated.refresh),
        ("predecessor", &first.refresh),
    ] {
        let refused = served.refresh(refresh).await;
        assert_eq!(refused.status(), 400, "{name}");
        let body: Value = refused.json().await.unwrap();
        assert_eq!(body["error"], "invalid_grant", "{name}: {body}");
    }

    assert_eq!(
        served.user_info(&later.access).await,
        200,
        "the grant made after the revocation ended with its repeat"
    );
    tokens(served.refresh(&later.refresh).await).await;

    assert_eq!(
        served.logouts_owed().await,
        1,
        "the ended session owes its relying party exactly one logout"
    );
    assert_eq!(served.audited("token.revoke").await, 1);
    assert_eq!(served.audited("token.reuse").await, 0);
}
