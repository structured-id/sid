// SPDX-License-Identifier: AGPL-3.0-only
//! An installation over a given storage engine, serving its issuer over HTTP
//! to a relying party, with a holder who is signed in: what a test of a grant
//! needs to see it stored and read back by a real store.

#![cfg(feature = "http")]

use crate::common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use sid_authn::issuer::IssuerRegistry;
use sid_authn::revocation_cache::RevocationCache;
use sid_core::models::{
    AuditEntry, OAuth2Client, OidcIssuer, Profile, ProtectedResource, ResourceAccess,
};
use sid_plugin::StorageBackend;
use sid_plugin::cache::CacheBackend;
use sid_plugin::history_keys::HistoryKeyStore;
use sid_proto::sid::v1::OAuth2AuthorizeRequest;
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_proto::sid::v1::o_auth2_authorize_response::Result as AuthzResult;
use sid_proto::sid::v1::oidc_provider_service_server::OidcProviderServiceServer;
use sid_server::feature_flags::FeatureFlagService;
use sid_server::grpc::auth_service::AuthServiceImpl;
use sid_server::grpc::oidc_provider_service::OidcProviderServiceImpl;
use sid_server::grpc::project_service::ProjectServiceImpl;
use tonic::Request;

use common::oauth_client::{CODE_CHALLENGE, CODE_VERIFIER, REDIRECT_URI};

/// The relying party's client id ([`common::test_client`]).
pub(crate) const CLIENT: &str = "test-client";

pub(crate) struct ServedIssuer {
    pub(crate) storage: Arc<dyn StorageBackend>,
    pub(crate) auth: Arc<AuthServiceImpl>,
    pub(crate) issuer: OidcIssuer,
    pub(crate) userinfo: ProtectedResource,
    pub(crate) profile: Profile,
    pub(crate) issuers: Arc<IssuerRegistry>,
    pub(crate) jwt: Arc<sid_authn::jwt::JwtService>,
    pub(crate) revocation: Arc<RevocationCache>,
    /// The holder's browser: its `Cookie` header after the sign-in.
    pub(crate) cookie: String,
    /// The base of the issuer's HTTP endpoints.
    base: String,
    /// The bearer of the holder's sign-in session, which authorizes grants.
    sign_in: String,
}

/// Serve the issuer of an installation over `storage` with the relying party
/// `client`, whose target is UserInfo, and `profile`, which `storage` holds,
/// signed in.
pub(crate) async fn serve(
    storage: Arc<dyn StorageBackend>,
    history_keys: Arc<dyn HistoryKeyStore>,
    mut client: OAuth2Client,
    profile: Profile,
) -> ServedIssuer {
    let cache: Arc<dyn CacheBackend> = Arc::new(sid_plugin::cache::InMemoryCacheBackend::new());
    common::adopt_operation_period(storage.as_ref()).await;
    storage
        .ensure_system_project(AuditEntry::system("project.ensure_system", "system").into())
        .await
        .unwrap();
    let org = sid_authn::instance_org::ensure(storage.as_ref())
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

    client.org_id = Some(org);
    client.default_resource = Some(userinfo.id);
    common::store_client(storage.as_ref(), &client)
        .await
        .unwrap();
    storage
        .set_resource_access(
            &ResourceAccess {
                client_id: client.client_id.clone(),
                resource_id: userinfo.id,
                scopes: userinfo.scopes.clone(),
                created_at: jiff::Timestamp::now(),
            },
            AuditEntry::system("test", "resource-access").into(),
        )
        .await
        .unwrap();

    let jwt = common::test_jwt();
    let revocation = Arc::new(RevocationCache::new(
        Duration::from_secs(900),
        cache.clone(),
    ));
    // An installation whose base issuer `storage` already holds is served at
    // its root, any other at the path of its issuer.
    let issuers = Arc::new(
        IssuerRegistry::new(storage.clone(), common::test_key_manager()).with_base_issuer(&issuer),
    );
    let path = url::Url::parse(&issuer.canonical_url).unwrap();
    let path = path.path().trim_end_matches('/');
    let auth = common::auth_service(
        storage.clone(),
        cache,
        common::AuthOptions {
            opaque_router: common::stored_opaque_router(storage.as_ref()).await,
            jwt: jwt.clone(),
            oauth2: Arc::new(sid_authn::oauth2::OAuth2Server::new(*jwt.issuance())),
            webauthn: Some(common::test_webauthn(storage.clone())),
            revocation_cache: revocation.clone(),
            feature_flags: FeatureFlagService::disabled(),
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
            history_keys,
            browser_cookie: None,
            without_sign_in_page: false,
            login_policy: None,
        },
    );
    let project = Arc::new(ProjectServiceImpl::new(
        storage.clone(),
        jwt.shared_verifier(),
        revocation.clone(),
        issuer.clone(),
        issuers.clone(),
        None,
    ));
    let page = url::Url::parse(&format!("{}/sign-in", common::SIGN_IN_ORIGIN)).unwrap();
    let provider = OidcProviderServiceImpl::new(auth.clone(), project, Arc::new(Some(page)));
    let base = over_http(tonic::service::Routes::new(OidcProviderServiceServer::new(
        provider,
    )))
    .await;

    // The holder's sign-in session: the parent of every grant made below.
    let mut session =
        common::authenticated_session(&profile, sid_core::models::AuthLevel::Basic, 0);
    let secret = sid_authn::browser_session::BrowserSecret::generate();
    session.browser_csrf = Some(sid_authn::browser_session::BrowserCsrf::generate());
    let browser = sid_authn::browser_session::BrowserCookie::for_issuer(&issuer.handle);
    session.browser_secret_hash = Some(browser.session_hash(&secret));
    let set = browser.set(&secret, 3600);
    let cookie = set.split(';').next().unwrap().to_owned();
    storage
        .create_session(&session, AuditEntry::system("test", "session").into())
        .await
        .unwrap();
    let sign_in =
        common::issue_token_with_session(&jwt, &profile, &["openid".to_string()], session).0;

    ServedIssuer {
        storage,
        auth,
        base: format!("{base}{path}"),
        issuers,
        jwt,
        revocation,
        cookie,
        issuer,
        userinfo,
        profile,
        sign_in,
    }
}

/// `routes` behind the transcoder a server embeds; returns the base URL.
pub(crate) async fn over_http(routes: tonic::service::Routes) -> String {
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

/// An HTTP client that shows redirects instead of following them.
pub(crate) fn http() -> reqwest::Client {
    common::crypto::with_tls(sid_plugin::client_builder)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// What the token endpoint answered a grant: its access and refresh token.
pub(crate) struct Tokens {
    pub(crate) access: String,
    pub(crate) refresh: String,
}

impl ServedIssuer {
    /// POST `pairs` as a form to the issuer's OAuth endpoint `name`.
    pub(crate) async fn post(&self, name: &str, pairs: &[(&str, &str)]) -> reqwest::Response {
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

    /// Where the holder's browser is sent by the relying party's
    /// authorization request for `scope` with the `extra` parameters.
    pub(crate) async fn browse(&self, scope: &str, extra: &[(&str, &str)]) -> url::Url {
        let mut asked = url::Url::parse(&self.issuer.canonical_url).unwrap();
        let authorize = format!("{}/oauth2/authorize", asked.path().trim_end_matches('/'));
        asked.set_path(&authorize);
        asked
            .query_pairs_mut()
            .extend_pairs([
                ("response_type", "code"),
                ("client_id", CLIENT),
                ("redirect_uri", REDIRECT_URI),
                ("scope", scope),
                ("state", "test-state"),
                ("nonce", "test-nonce"),
                ("code_challenge", CODE_CHALLENGE),
                ("code_challenge_method", "S256"),
            ])
            .extend_pairs(extra);
        self.follow(asked.as_str()).await
    }

    /// Where the holder's browser is sent from `url` of the issuer.
    pub(crate) async fn follow(&self, url: &str) -> url::Url {
        let served = url
            .strip_prefix(&self.issuer.canonical_url)
            .expect("a URL of the issuer");
        let mut request = http().get(format!("{}{served}", self.base));
        // A browser without a cookie sends no header.
        if !self.cookie.is_empty() {
            request = request.header("cookie", &self.cookie);
        }
        let answered = request.send().await.unwrap();
        let status = answered.status();
        let location = answered.headers().get("location").cloned();
        assert_eq!(status, 303, "{url}: {}", answered.text().await.unwrap());
        url::Url::parse(location.unwrap().to_str().unwrap()).unwrap()
    }

    /// The answer to the relying party asking for `scope` with the holder's
    /// sign-in session.
    pub(crate) async fn authorize(
        &self,
        scope: &str,
    ) -> Result<Option<AuthzResult>, tonic::Status> {
        let mut request = Request::new(OAuth2AuthorizeRequest {
            client_id: CLIENT.to_string(),
            redirect_uri: REDIRECT_URI.to_string(),
            response_type: "code".to_string(),
            scope: Some(scope.to_string()),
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
        self.auth
            .o_auth2_authorize(request)
            .await
            .map(|answered| answered.into_inner().result)
    }

    /// The code of a sign-in for `scope` that owes no decision.
    pub(crate) async fn code(&self, scope: &str) -> String {
        match self.authorize(scope).await {
            Ok(Some(AuthzResult::AuthorizationCode(code))) => code,
            other => panic!("expected an authorization code, got {other:?}"),
        }
    }

    /// The token endpoint's answer to the relying party redeeming `code`.
    pub(crate) async fn redeem(&self, code: &str) -> reqwest::Response {
        self.post(
            "token",
            &[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", REDIRECT_URI),
                ("client_id", CLIENT),
                ("code_verifier", CODE_VERIFIER),
            ],
        )
        .await
    }

    /// A new grant of the relying party for `scope`, authorized by the
    /// holder's sign-in session and redeemed at the token endpoint.
    pub(crate) async fn grant(&self, scope: &str) -> Tokens {
        tokens(self.redeem(&self.code(scope).await).await).await
    }

    /// The token endpoint's answer to a refresh with `refresh`.
    pub(crate) async fn refresh(&self, refresh: &str) -> reqwest::Response {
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

    /// UserInfo's answer to the access token `access`.
    pub(crate) async fn user_info(&self, access: &str) -> reqwest::Response {
        http()
            .get(format!("{}/userinfo", self.base))
            .header("authorization", format!("Bearer {access}"))
            .send()
            .await
            .unwrap()
    }
}

pub(crate) async fn tokens(answered: reqwest::Response) -> Tokens {
    let status = answered.status();
    let body: Value = answered.json().await.unwrap();
    assert_eq!(status, 200, "{}", body["error"]);
    Tokens {
        access: body["access_token"].as_str().expect("access token").into(),
        refresh: body["refresh_token"]
            .as_str()
            .expect("refresh token")
            .into(),
    }
}
