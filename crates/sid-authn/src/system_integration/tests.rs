use super::*;
use jiff::Timestamp;
use sid_core::models::{
    IssuerAuthority, IssuerHandle, IssuerId, IssuerSigningKey, MutationContext, Organization,
};
use sid_plugin::{ClientResourceRegistry, IssuerStore};
use sid_storage::sqlite::SqliteBackend;

const INSTALLATION: &str = "https://sid.example.com";

fn ctx() -> MutationContext {
    AuditEntry::system("test", "account").into()
}

fn keys(kid: &str) -> ClientKeySet {
    ClientKeySet::try_from(serde_json::json!({"keys": [{
        "kty": "OKP", "crv": "Ed25519",
        "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", "kid": kid,
    }]}))
    .unwrap()
}

fn settings(url: &str, kid: &str) -> AccountSettings {
    AccountSettings::new(url, keys(kid)).unwrap()
}

/// A store with the installation organization and its local issuer.
async fn store() -> (SqliteBackend, OidcIssuer) {
    let storage = SqliteBackend::new_in_memory().await.unwrap();
    let org = Organization::implicit_community();
    storage
        .insert_instance_organization(&org, ctx())
        .await
        .unwrap();
    let now = Timestamp::from_millisecond(Timestamp::now().as_millisecond()).unwrap();
    let handle = IssuerHandle::generate();
    let issuer = OidcIssuer {
        id: IssuerId::generate(),
        canonical_url: format!("{INSTALLATION}/i/{handle}"),
        handle,
        authority: IssuerAuthority::Local,
        recipient_org: org.id,
        created_at: now,
    };
    let key = IssuerSigningKey {
        issuer_id: issuer.id,
        generation: 1,
        key_id: "kid".into(),
        public_key: sid_core::models::IssuerPublicKey::Ed25519([1; 32]),
        sealed_private_key: vec![1],
        created_at: now,
        published_at: Some(now),
        activated_at: Some(now),
    };
    storage
        .insert_oidc_issuer(&issuer, &[key], ctx())
        .await
        .unwrap();
    (storage, issuer)
}

/// The integration is a system application holding a `private_key_jwt` web
/// client with the BFF's keys and exact callback, the account API under the
/// installation's issuer, and access to it with the account scope only.
#[tokio::test]
async fn the_integration_is_provisioned_in_the_registry() {
    let (storage, issuer) = store().await;
    let account = settings("https://account.sid.example.com", "bff-1");
    let integration = ensure_account_integration(&storage, &issuer, INSTALLATION, &account)
        .await
        .unwrap();

    assert_eq!(
        integration.application.system,
        Some(SystemIntegration::Account)
    );
    let client = &integration.client;
    assert_eq!(
        client.token_endpoint_auth_method,
        TokenEndpointAuthMethod::PrivateKeyJwt
    );
    assert!(!client.is_public());
    assert!(client.client_secret_hash.is_none(), "no secret leaves SID");
    assert_eq!(client.jwks.as_ref(), Some(account.keys()));
    assert_eq!(
        client.redirect_uris,
        ["https://account.sid.example.com/auth/callback"]
    );
    // The issuer tells the UI host when a session it issued ends
    // (Back-Channel Logout 1.0 §2.2), naming that session.
    assert_eq!(
        client.backchannel_logout_uri.as_deref(),
        Some("https://account.sid.example.com/auth/backchannel-logout")
    );
    assert!(client.backchannel_logout_session_required);
    assert_eq!(client.org_id, Some(issuer.recipient_org));
    assert_eq!(client.default_resource, Some(integration.resource.id));
    assert_eq!(integration.resource.issuer_id, issuer.id);
    assert_eq!(
        integration.resource.indicator.as_str(),
        "https://sid.example.com/account"
    );
    assert_eq!(
        integration.access.as_ref().unwrap().scopes,
        ["account.read", "account.write"]
    );
    assert!(integration.is_ready());
}

/// Restarts and replicas starting together keep one integration and its
/// identifiers.
#[tokio::test]
async fn provisioning_is_idempotent_and_concurrent_safe() {
    let (storage, issuer) = store().await;
    let account = settings("https://account.sid.example.com", "bff-1");
    let (a, b) = tokio::join!(
        ensure_account_integration(&storage, &issuer, INSTALLATION, &account),
        ensure_account_integration(&storage, &issuer, INSTALLATION, &account),
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(a.application.id, b.application.id);
    assert_eq!(a.client.client_id, b.client.client_id);
    let again = ensure_account_integration(&storage, &issuer, INSTALLATION, &account)
        .await
        .unwrap();
    assert_eq!(again.client.client_id, a.client.client_id);
    assert_eq!(again.resource.id, a.resource.id);
    let clients = storage.list_oauth2_clients(0, 100).await.unwrap();
    assert_eq!(clients.len(), 1, "one client, whatever the starts");
}

/// A moved account URL and a rotated key change the callback and keys, never
/// the client's identity.
#[tokio::test]
async fn settings_changes_keep_the_client_identity() {
    let (storage, issuer) = store().await;
    let first = ensure_account_integration(
        &storage,
        &issuer,
        INSTALLATION,
        &settings("https://account.sid.example.com", "bff-1"),
    )
    .await
    .unwrap();
    let moved = settings("https://me.sid.example.com", "bff-2");
    let second = ensure_account_integration(&storage, &issuer, INSTALLATION, &moved)
        .await
        .unwrap();
    assert_eq!(second.client.client_id, first.client.client_id);
    let stored = storage
        .get_oauth2_client(&first.client.client_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.redirect_uris,
        ["https://me.sid.example.com/auth/callback"]
    );
    assert_eq!(
        stored.backchannel_logout_uri.as_deref(),
        Some("https://me.sid.example.com/auth/backchannel-logout")
    );
    assert!(stored.backchannel_logout_session_required);
    assert!(stored.jwks.unwrap().key("bff-2").is_some());
}

/// The shared keeping of a host's own UI client: reapplying unchanged
/// settings writes nothing and keeps the client's identity; changed settings
/// update only the client they are applied to, as another host's UI client
/// (an operator UI beside the account UI) keeps its own.
#[tokio::test]
async fn a_ui_client_is_kept_to_its_own_settings_only() {
    let (storage, issuer) = store().await;
    let account = ensure_account_integration(
        &storage,
        &issuer,
        INSTALLATION,
        &settings("https://account.sid.example.com", "bff-1"),
    )
    .await
    .unwrap();
    let operator = settings("https://ops.sid.example.com", "ops-1");
    let now = Timestamp::now();
    let app = Application {
        id: ApplicationId::generate(),
        project_id: ProjectId::SYSTEM,
        name: "Operator".to_owned(),
        system: None,
        operated_by_organization: false,
        pages: None,
        revision: 0,
        created_at: now,
        updated_at: now,
    };
    let client = ui_web_client(
        &issuer,
        &app,
        &operator,
        UiClientTerms {
            resource: account.resource.id,
            scopes: SIGN_IN_SCOPES.iter().map(|s| (*s).to_owned()).collect(),
            show_federation_button: false,
        },
    );
    storage
        .create_application(&app, Some(&client), None, ctx())
        .await
        .unwrap();
    assert_eq!(
        client.redirect_uris,
        ["https://ops.sid.example.com/auth/callback"]
    );
    assert!(!client.show_federation_button);

    // The operator UI's own part: its registered callback stays, its
    // federated entry is held off.
    let upkeep = UiClientUpkeep {
        callback: CallbackUpkeep::KeepRegistered,
        federation_button: FederationButtonUpkeep::Hold(false),
    };

    // Unchanged settings: nothing written.
    let kept = keep_ui_client_current(&storage, &client.client_id, &operator, upkeep, "test.keep")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(kept.revision, client.revision);

    // A rotated key with the presentation unchanged and the callback kept:
    // the key is changed all the same, only on this client, under the same
    // identity. Bug prevented: a host whose own part did not change keeping
    // the old key.
    let rotated = AccountSettings::apart(
        "https://ops.sid.example.com",
        "https://moved.sid.example.com",
        keys("ops-2"),
    )
    .unwrap();
    let changed =
        keep_ui_client_current(&storage, &client.client_id, &rotated, upkeep, "test.keep")
            .await
            .unwrap()
            .unwrap();
    assert_eq!(changed.client_id, client.client_id);
    assert_eq!(changed.revision, client.revision + 1);
    assert_eq!(changed.redirect_uris, client.redirect_uris);
    assert_eq!(
        changed.backchannel_logout_uri.as_deref(),
        Some("https://moved.sid.example.com/auth/backchannel-logout")
    );
    assert!(changed.jwks.unwrap().key("ops-2").is_some());
    let other = storage
        .get_oauth2_client(&account.client.client_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(other.revision, account.client.revision);
    assert!(other.jwks.unwrap().key("bff-1").is_some());

    // A client that is gone is reported, not recreated.
    assert!(
        keep_ui_client_current(&storage, "sid_gone", &operator, upkeep, "test.keep")
            .await
            .unwrap()
            .is_none()
    );
}

/// An administrator's disabling is not undone by the next start.
#[tokio::test]
async fn a_disabled_integration_stays_disabled() {
    let (storage, issuer) = store().await;
    let account = settings("https://account.sid.example.com", "bff-1");
    let integration = ensure_account_integration(&storage, &issuer, INSTALLATION, &account)
        .await
        .unwrap();
    let mut disabled = integration.client.clone();
    disabled.active = false;
    assert!(
        storage
            .update_oauth2_client(&disabled, ctx())
            .await
            .unwrap()
    );

    let restarted = ensure_account_integration(&storage, &issuer, INSTALLATION, &account)
        .await
        .unwrap();
    assert!(!restarted.client.active);
    assert!(!restarted.is_ready());
}

/// A start interrupted before the access was granted is completed by the
/// next one; until then the integration is not ready.
#[tokio::test]
async fn an_interrupted_provisioning_is_completed() {
    let (storage, issuer) = store().await;
    let account = settings("https://account.sid.example.com", "bff-1");
    let integration = ensure_account_integration(&storage, &issuer, INSTALLATION, &account)
        .await
        .unwrap();
    storage
        .remove_resource_access(
            &integration.client.client_id,
            integration.resource.id,
            ctx(),
        )
        .await
        .unwrap();
    let partial = account_integration(&storage).await.unwrap().unwrap();
    assert!(!partial.is_ready());

    let completed = ensure_account_integration(&storage, &issuer, INSTALLATION, &account)
        .await
        .unwrap();
    assert!(completed.is_ready());
}

/// An account UI under a mount keeps its pages there, while the UI host's
/// sign-in endpoints stay at the origin's root, where the adapter's routes
/// are declared: a callback under the mount would be served the UI's shell.
#[test]
fn the_adapter_endpoints_are_at_the_account_origin() {
    for account in [
        "https://sid.example.com/account/",
        "https://sid.example.com/account",
    ] {
        let account = settings(account, "k");
        assert_eq!(account.callback(), "https://sid.example.com/auth/callback");
        assert_eq!(
            account.backchannel_logout(),
            "https://sid.example.com/auth/backchannel-logout"
        );
        assert_eq!(
            account.sign_in_page().as_str(),
            "https://sid.example.com/account/login"
        );
    }
}

/// An account cabinet client served apart from the shared pages registers its
/// endpoints under its own application mount, which a host already serving
/// another application's `/auth/callback` at its root needs; the pages, and
/// so every page the issuer or a mail links to, stay where they were.
#[test]
fn a_client_served_apart_keeps_the_pages_and_mounts_its_endpoints() {
    for application in [
        "https://ops.sid.example.com/account/",
        "https://ops.sid.example.com/account",
    ] {
        let account =
            AccountSettings::apart("https://sid.example.com/account/", application, keys("k"))
                .unwrap();
        assert_eq!(
            account.callback(),
            "https://ops.sid.example.com/account/auth/callback"
        );
        assert_eq!(
            account.backchannel_logout(),
            "https://ops.sid.example.com/account/auth/backchannel-logout"
        );
        assert_eq!(
            account.sign_in_page().as_str(),
            "https://sid.example.com/account/login"
        );
        assert_eq!(
            account.password_reset_page().as_str(),
            "https://sid.example.com/account/reset/new"
        );
    }
    for bad in [
        "http://ops.sid.example.com/account/",
        "https://ops.sid.example.com/account/?x=1",
        "https://user@ops.sid.example.com/account/",
    ] {
        assert!(
            AccountSettings::apart("https://sid.example.com/account/", bad, keys("k")).is_err(),
            "{bad}"
        );
    }
}

/// The account URL supplies the exact callback: it is https (or http on a
/// loopback host) and carries nothing a request could vary.
#[test]
fn the_account_url_is_checked() {
    assert!(AccountSettings::new("https://account.sid.example.com", keys("k")).is_ok());
    assert!(AccountSettings::new("http://localhost:8084", keys("k")).is_ok());
    for bad in [
        "http://account.sid.example.com",
        "https://account.sid.example.com/?next=x",
        "https://account.sid.example.com/#f",
        "https://user@account.sid.example.com",
        "account.sid.example.com",
    ] {
        assert!(AccountSettings::new(bad, keys("k")).is_err(), "{bad}");
    }
}

/// The issuer sends a user who must sign in to the account UI's own sign-in
/// route under the configured mount, with or without a trailing slash: the
/// page is derived from the account URL, never configured beside it.
#[test]
fn the_sign_in_page_is_the_account_ui_route() {
    for (account, page) in [
        (
            "https://sid.example.com/account/",
            "https://sid.example.com/account/login",
        ),
        (
            "https://sid.example.com/account",
            "https://sid.example.com/account/login",
        ),
        (
            "https://account.sid.example.com",
            "https://account.sid.example.com/login",
        ),
    ] {
        assert_eq!(
            settings(account, "k").sign_in_page().as_str(),
            page,
            "{account}"
        );
    }
}
