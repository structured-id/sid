// SPDX-License-Identifier: AGPL-3.0-only
//! An installation composed to end its sign-ins in browser sessions only
//! holds no bearer key pair, accepts no session token and offers no token
//! exchange, while its services still accept the account API's tokens. The
//! installation is opened from its settings as a host opens it; the test
//! sets process settings, so it is the only test of its binary.
#![cfg(feature = "storage-pg")]

use sid_core::models::{AuditEntry, Profile, ProfileStatus, Session};
use sid_proto::sid::v1::OAuth2TokenRequest;
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_server::init::{CeHost, OwnTokens};
use tonic::Request;

/// Bug prevented: a host that serves several installations from one process
/// kept a key pair per installation and accepted bearer tokens signed with
/// it, so a neighbouring installation's own session token could act here
/// once the keys or the issuer matched.
#[test]
fn a_browser_only_installation_issues_and_accepts_no_session_token() {
    let data = tempfile::tempdir().unwrap();
    let settings = [
        (
            "SID_DATABASE_URL",
            std::env::var("SID_TEST_DATABASE_URL")
                .unwrap_or_else(|_| "postgres://sid:sid_dev@localhost:54399/sid".into()),
        ),
        // A schema of this run's own: the installation is opened from empty.
        (
            "SID_STORAGE_POSTGRESQL_SCHEMA",
            format!("browser_only_{}", uuid::Uuid::new_v4().simple()),
        ),
        ("SID_DATA_DIR", data.path().to_str().unwrap().to_owned()),
        ("SID_ISSUER", "https://sid.example.com".to_owned()),
        ("SID_NATS_URL", "in-process".to_owned()),
        // The Cluster KEK the installation DEK is wrapped under.
        ("SID_KEK_SOURCE", "env".to_owned()),
        ("SID_CLUSTER_KEK", "07".repeat(32)),
        ("SID_CLUSTER_KEK_VERSION", "1".to_owned()),
    ];
    for (name, value) in settings {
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
        let c = sid_server::init::init_ce_with(CeHost {
            own_tokens: OwnTokens::BrowserOnly,
            ..Default::default()
        })
        .await
        .unwrap();

        // No bearer signer, and no key pair written for one.
        assert!(c.jwt.is_none());
        assert!(!data.path().join("jwt_private.pem").exists());
        assert!(!data.path().join("jwt_public.pem").exists());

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

        // A session token signed for this issuer by any key is refused.
        let (private, public) = sid_authn::jwt::generate_signing_key_pem().unwrap();
        let foreign = sid_authn::jwt::JwtService::new(
            private.as_bytes(),
            public.as_bytes(),
            c.issuer.clone(),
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
            sid_authn::caller::authenticate_token(&foreign, &c.tokens, c.revocation_cache.as_ref())
                .await
                .is_err()
        );

        // The account API's token, as the installation's issuer signs it for
        // the account's own pages, still authenticates its caller.
        let issuer = c
            .storage
            .list_oidc_issuers()
            .await
            .unwrap()
            .into_iter()
            .find(|i| i.canonical_url == c.issuer)
            .expect("the installation has its base issuer");
        let account_api = c
            .oauth2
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
                &session,
                &["openid".to_string()],
                None,
                None,
            )
            .unwrap();
        let verified = sid_authn::caller::authenticate_token(
            &account_api,
            &c.tokens,
            c.revocation_cache.as_ref(),
        )
        .await
        .expect("the installation accepts its account API token");
        assert_eq!(verified.source, sid_authn::caller::TokenSource::AccountApi);

        // The exchange of an own bearer token is not offered: answered as
        // any grant the server does not support (RFC 6749 §5.2), before any
        // client is authenticated.
        let err = c
            .auth_svc
            .o_auth2_token(Request::new(OAuth2TokenRequest {
                grant_type: "urn:ietf:params:oauth:grant-type:token-exchange".to_string(),
                client_id: Some("mu_unknown".to_string()),
                client_secret: Some("not-a-secret".to_string()),
                subject_token: Some(account_api),
                subject_token_type: Some(
                    "urn:ietf:params:oauth:token-type:access_token".to_string(),
                ),
                issuer_handle: issuer.handle.to_string(),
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
    });
}
