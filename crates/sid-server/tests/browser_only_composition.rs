// SPDX-License-Identifier: AGPL-3.0-only
//! Installations a host composes in one process from the settings, store and
//! cache it gives each of them. Composed to end their sign-ins in browser
//! sessions only, they hold no bearer key pair, accept no session token and
//! offer no token exchange, while their services still accept their own
//! account API's tokens and refuse a neighbour's. The installations read
//! nothing of their own from the process environment.
#![cfg(feature = "storage-pg")]

use std::collections::HashMap;
use std::sync::Arc;

use sid_core::models::{AuditEntry, Profile, ProfileStatus, Session};
use sid_proto::sid::v1::OAuth2TokenRequest;
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_server::init::{CeComponents, CeHost, HostStore, OwnTokens, Settings};
use tonic::Request;
use tonic::codegen::http;

fn database_url() -> String {
    std::env::var("SID_TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://sid:sid_dev@localhost:54399/sid".into())
}

/// The role an installation's store is opened with: it may read and change
/// the rows of its schema, and create nothing there.
struct DataRole {
    name: String,
    url: String,
}

/// A schema of its own, migrated by the host as the database's owner (the
/// engine's tables and the history evaluator's), and a role granted only its
/// rows, as a host serving several installations opens each one's store.
async fn prepared_schema() -> (String, DataRole) {
    let schema = format!("composed_{}", uuid::Uuid::new_v4().simple());
    let owner = sid_storage::PostgresBackend::connect(&database_url(), Some(schema.clone()), None)
        .await
        .unwrap();
    sid_storage::migrator::run_migrations(owner.pool(), Some(&schema))
        .await
        .unwrap();
    sid_storage::PgHistoryKeyStore::new(owner.pool().clone())
        .migrate()
        .await
        .unwrap();
    let name = format!("composed_role_{}", uuid::Uuid::new_v4().simple());
    let password = uuid::Uuid::new_v4().simple().to_string();
    for statement in [
        format!("CREATE ROLE \"{name}\" LOGIN NOINHERIT PASSWORD '{password}'"),
        format!("GRANT USAGE ON SCHEMA \"{schema}\" TO \"{name}\""),
        format!(
            "GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA \"{schema}\" TO \"{name}\""
        ),
        format!(
            "GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA \"{schema}\" TO \"{name}\""
        ),
        format!("GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA \"{schema}\" TO \"{name}\""),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(owner.pool())
            .await
            .unwrap();
    }
    let mut url = url::Url::parse(&database_url()).unwrap();
    url.set_username(&name).unwrap();
    url.set_password(Some(&password)).unwrap();
    (
        schema,
        DataRole {
            name,
            url: url.into(),
        },
    )
}

/// Remove `role` and what it was granted.
async fn drop_role(role: &DataRole) {
    let owner = sid_storage::PostgresBackend::connect(&database_url(), None, Some(1))
        .await
        .unwrap();
    for statement in [
        format!("DROP OWNED BY \"{}\"", role.name),
        format!("DROP ROLE \"{}\"", role.name),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(owner.pool())
            .await
            .unwrap();
    }
}

/// An installation at `issuer`, over a store of its own schema the host
/// prepared and opened through `role`, with its data under `data`.
async fn installation(issuer: &str, data: &std::path::Path) -> (CeComponents, DataRole) {
    let (schema, role) = prepared_schema().await;
    let backend = sid_storage::PostgresBackend::connect(&role.url, Some(schema), None)
        .await
        .unwrap();
    // The login origin is the issuer's here, named as the deployment names it.
    let origin = url::Url::parse(issuer).unwrap();
    let settings = HashMap::from([
        ("SID_ISSUER".to_owned(), issuer.to_owned()),
        (
            "SID_RP_ID".to_owned(),
            origin.host_str().unwrap().to_owned(),
        ),
        (
            "SID_RP_ORIGIN".to_owned(),
            origin.origin().ascii_serialization(),
        ),
        ("SID_DATA_DIR".to_owned(), data.to_str().unwrap().to_owned()),
        ("SID_NATS_URL".to_owned(), "in-process".to_owned()),
    ]);
    let components = sid_server::init::init_ce_with(CeHost {
        own_tokens: OwnTokens::BrowserOnly,
        settings: Settings::of(settings),
        store: Some(HostStore::Postgres(backend)),
        cache: Some(Arc::new(sid_plugin::cache::InMemoryCacheBackend::new())),
        ..Default::default()
    })
    .await
    .unwrap();
    (components, role)
}

/// A standalone installation reached only at an IP address names no relying
/// party, since an IP address is no RP ID (WebAuthn Level 3 §4). It starts,
/// tells its pages of no passkeys, issues under that address, and opened
/// again is the same installation, with no domain made up for it.
/// Bug prevented: an autonomous installation refused to start until its
/// operator invented a domain for passkeys.
#[tokio::test(flavor = "multi_thread")]
async fn an_installation_at_an_ip_address_runs_without_passkeys() {
    const ISSUER: &str = "https://192.0.2.10";
    sid_crypto::tls::aws_lc::provider()
        .install_default()
        .expect("no TLS provider is installed yet");
    sid_crypto::jwt::install_jwt_provider().unwrap();
    let data = tempfile::tempdir().unwrap();
    let (schema, role) = prepared_schema().await;
    let mut organizations = Vec::new();
    for _ in 0..2 {
        let backend = sid_storage::PostgresBackend::connect(&role.url, Some(schema.clone()), None)
            .await
            .unwrap();
        let c = sid_server::init::init_ce_with(CeHost {
            settings: Settings::of(HashMap::from([
                ("SID_ISSUER".to_owned(), ISSUER.to_owned()),
                (
                    "SID_DATA_DIR".to_owned(),
                    data.path().to_str().unwrap().to_owned(),
                ),
                ("SID_NATS_URL".to_owned(), "in-process".to_owned()),
            ])),
            store: Some(HostStore::Postgres(backend)),
            cache: Some(Arc::new(sid_plugin::cache::InMemoryCacheBackend::new())),
            ..Default::default()
        })
        .await
        .expect("the installation starts with no relying party");
        assert_eq!(c.issuer, ISSUER);
        assert_eq!(base_issuer(&c).await.canonical_url, ISSUER);
        assert_eq!(c.public_settings.current().sign_in_methods, ["opaque"]);
        organizations.push(c.organization.id);
    }
    assert_eq!(organizations[0], organizations[1]);
    drop_role(&role).await;
}

/// A stored active account of `c` with a stored session.
async fn account(c: &CeComponents) -> (Profile, Session) {
    let mut account = Profile::new(Some("browser-only"));
    account.status = ProfileStatus::Active;
    c.storage
        .create_profile(&account, AuditEntry::system("test", "account").into())
        .await
        .unwrap();
    let session = Session::new(
        account.id,
        None,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    c.storage
        .create_session(&session, AuditEntry::system("test", "session").into())
        .await
        .unwrap();
    (account, session)
}

/// The base issuer record of `c`.
async fn base_issuer(c: &CeComponents) -> sid_core::models::OidcIssuer {
    c.storage
        .list_oidc_issuers()
        .await
        .unwrap()
        .into_iter()
        .find(|i| i.canonical_url == c.issuer)
        .expect("the installation has its base issuer")
}

/// The account API's token for `account` in `session`, as `c`'s issuer signs
/// it for the account's own pages.
async fn account_api_token(c: &CeComponents, account: &Profile, session: &Session) -> String {
    let issuer = base_issuer(c).await;
    c.oauth2
        .issuance()
        .access_token_signed_by(
            c.issuers.signer(&issuer).await.unwrap().as_ref(),
            sid_authn::jwt::TokenAudience::Resource {
                indicator: sid_authn::system_integration::account_api_indicator(&c.issuer)
                    .unwrap()
                    .as_str(),
                client_id: "account-pages",
                grant: sid_authn::jwt::UserGrant::AccountApi,
            },
            &account.id.to_string(),
            None,
            &account.roles,
            session,
            &["openid".to_string()],
            None,
            None,
        )
        .unwrap()
}

/// Bug prevented: a host that serves several installations from one process
/// kept a key pair per installation and accepted bearer tokens signed with
/// it, or read an installation's settings from the process, so one
/// installation's token or configuration could act at its neighbour.
/// The hosting process's address, the peer its installations' forms trust.
const HOST_PEER_IP: &str = "10.0.0.9";

/// `request` as a host hands it over: with the connection it arrived on, from
/// the host, and the client the host resolved in `X-Real-IP`.
fn by_host(mut request: http::Request<tonic::body::Body>) -> http::Request<tonic::body::Body> {
    request
        .headers_mut()
        .insert("x-real-ip", http::HeaderValue::from_static("203.0.113.7"));
    request
        .extensions_mut()
        .insert(tonic::transport::server::TcpConnectInfo {
            local_addr: Some("10.0.0.5:8080".parse().unwrap()),
            remote_addr: Some(format!("{HOST_PEER_IP}:51234").parse().unwrap()),
        });
    request
}

#[test]
fn composed_installations_keep_their_own_settings_and_tokens() {
    // Installation settings the process holds but no installation was given:
    // each refuses to start where it is read, so an installation reading
    // them from the process instead of its own settings fails to compose.
    for (name, value) in [
        ("SID_ZKPP_ENABLED", "maybe"),
        ("SID_ZKPP_SKIP_PROOF", "maybe"),
        ("SID_CAPTCHA_PROVIDER", "unknown"),
        ("SID_ISSUER", "not a url"),
        // The deployment's edge: the hosting process forwards each call as
        // the trusted peer, reporting the client it resolved.
        ("SID_EDGE_TRUSTED_PROXIES", HOST_PEER_IP),
        ("SID_EDGE_CLIENT_HEADER", "x-real-ip"),
    ] {
        // SAFETY: the test's only thread so far; the runtime starts below.
        unsafe { std::env::set_var(name, value) };
    }
    sid_crypto::tls::aws_lc::provider()
        .install_default()
        .expect("no TLS provider is installed yet");
    sid_crypto::jwt::install_jwt_provider().unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (data_a, data_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        // Bug prevented: composing over the host's store created the history
        // evaluator's tables itself, which a role granted only its rows may
        // not do, so no hosted installation could start.
        let (a, role_a) = installation("https://a.sid.example.com", data_a.path()).await;
        let (b, role_b) = installation("https://b.sid.example.com", data_b.path()).await;

        // Each runs at the issuer its settings name, with no bearer signer
        // and no key pair written for one.
        assert_eq!(a.issuer, "https://a.sid.example.com");
        assert_eq!(b.issuer, "https://b.sid.example.com");
        for (c, data) in [(&a, &data_a), (&b, &data_b)] {
            // The host keeps the audit partitions of a store it opened: the
            // installation's role creates and drops no table.
            assert_eq!(c.audit_storage, sid::AuditStorage::Host);
            assert!(c.jwt.is_none());
            assert!(!data.path().join("jwt_private.pem").exists());
            assert!(!data.path().join("jwt_public.pem").exists());
        }

        let (account, session) = account(&a).await;

        // A session token signed for A's issuer by any key is refused.
        let (private, public) = sid_authn::jwt::generate_signing_key_pem().unwrap();
        let foreign = sid_authn::jwt::JwtService::new(
            private.as_bytes(),
            public.as_bytes(),
            a.issuer.clone(),
        )
        .unwrap()
        .issue_access_token(
            &account.id.to_string(),
            Some(&account.id.to_string()),
            &account.roles,
            &session,
            &["openid".to_string()],
            None,
            None,
        )
        .unwrap();
        assert!(
            sid_authn::caller::authenticate_token(&foreign, &a.tokens, a.revocation_cache.as_ref())
                .await
                .is_err()
        );

        // A's account API token authenticates its caller at A, and is
        // refused at its neighbour B.
        let token = account_api_token(&a, &account, &session).await;
        let verified =
            sid_authn::caller::authenticate_token(&token, &a.tokens, a.revocation_cache.as_ref())
                .await
                .expect("the installation accepts its account API token");
        assert_eq!(verified.source, sid_authn::caller::TokenSource::AccountApi);
        assert!(
            sid_authn::caller::authenticate_token(&token, &b.tokens, b.revocation_cache.as_ref())
                .await
                .is_err(),
            "a neighbour's account API token is refused"
        );

        // The exchange of an own bearer token is not offered: answered as
        // any grant the server does not support (RFC 6749 §5.2), before any
        // client is authenticated.
        let err = a
            .auth_svc
            .o_auth2_token(Request::new(OAuth2TokenRequest {
                grant_type: "urn:ietf:params:oauth:grant-type:token-exchange".to_string(),
                client_id: Some("mu_unknown".to_string()),
                client_secret: Some("not-a-secret".to_string()),
                subject_token: Some(token),
                subject_token_type: Some(
                    "urn:ietf:params:oauth:token-type:access_token".to_string(),
                ),
                issuer_handle: base_issuer(&a).await.handle.to_string(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        let oauth_error = tonic_types::StatusExt::get_details_error_info(&err)
            .and_then(|info| info.metadata.get("oauthError").cloned());
        assert_eq!(
            oauth_error.as_deref(),
            Some("unsupported_grant_type"),
            "{err:?}"
        );

        // Assembled with no listener, each serves a request the application
        // hands its HTTP form, as itself; stopped, it leaves nothing of it
        // running.
        for (c, issuer) in [
            (a, "https://a.sid.example.com"),
            (b, "https://b.sid.example.com"),
        ] {
            let store = Arc::downgrade(&c.storage);
            let services = sid_server::serve::CeServices::new(&c, Default::default())
                .await
                .unwrap();
            let hosted = sid_server::serve::assemble_attached(
                c,
                services,
                Some(sid_infra::http::listening_on("127.0.0.1:0")),
            )
            .unwrap();
            let response = tower::ServiceExt::oneshot(
                hosted.http.clone().expect("an HTTP form was configured"),
                by_host(
                    http::Request::get("/.well-known/openid-configuration")
                        .body(tonic::body::Body::empty())
                        .unwrap(),
                ),
            )
            .await
            .unwrap();
            assert_eq!(response.status(), http::StatusCode::OK);
            let body = http_body_util::BodyExt::collect(response.into_body())
                .await
                .unwrap()
                .to_bytes();
            let discovery: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(discovery["issuer"], issuer, "{discovery}");
            // A gRPC-Web call the host hands over with the connection it
            // arrived on resolves its client from that connection and the
            // trusted peer's report. Bug prevented: the form ignoring the
            // host's connection, so a browser's session read was refused with
            // "no connection information to resolve the client address from".
            let call = http::Request::post("/sid.v1.authn.AuthService/GetBrowserSession")
                .header("content-type", "application/grpc-web+proto")
                .header("x-grpc-web", "1")
                .body(tonic::body::Body::new(http_body_util::Full::new(
                    tonic::codegen::Bytes::from_static(&[0, 0, 0, 0, 0]),
                )))
                .unwrap();
            let answered = tower::ServiceExt::oneshot(
                hosted.http.clone().expect("an HTTP form was configured"),
                by_host(call),
            )
            .await
            .unwrap();
            // An address that does not resolve is an internal refusal, its
            // cause masked; a resolved one reads the (absent) session.
            let status = answered
                .headers()
                .get("grpc-status")
                .map(|s| s.to_str().unwrap().to_owned());
            assert_ne!(
                status.as_deref(),
                Some("13"),
                "{:?}",
                answered.headers().get("grpc-message")
            );
            hosted.stop().await.unwrap();
            // Bug prevented: a background task the stop did not end kept the
            // installation's store, so a host composing and removing
            // installations accumulated their tasks and connection pools.
            let released = async {
                while store.upgrade().is_some() {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            };
            tokio::time::timeout(std::time::Duration::from_secs(5), released)
                .await
                .expect("a stopped installation keeps nothing of its store");
        }
        drop_role(&role_a).await;
        drop_role(&role_b).await;
    });
}
