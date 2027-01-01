// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use crate::test_support::{foreign_key_manager, key_manager};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use sid_storage::sqlite::SqliteBackend;

/// An installation: storage with its organization.
async fn installation() -> (SqliteBackend, OrgId) {
    let storage = SqliteBackend::new_in_memory()
        .await
        .expect("in-memory SQLite");
    let org = crate::instance_org::ensure(&storage).await.unwrap().id;
    (storage, org)
}

fn base() -> Url {
    Url::parse("https://id.sid.example.com").unwrap()
}

#[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
struct Claims {
    iss: String,
    sub: String,
    aud: String,
    exp: i64,
}

fn claims_for(issuer: &OidcIssuer) -> Claims {
    Claims {
        iss: issuer.canonical_url.clone(),
        sub: "subject".into(),
        aud: "client".into(),
        exp: jiff::Timestamp::now().as_second() + 60,
    }
}

/// Verify `token` against `jwks` for `issuer`, as a relying party does.
fn verify(token: &str, jwks: &JwkSet, issuer: &str) -> jsonwebtoken::errors::Result<Claims> {
    let kid = decode_header(token)?.kid.unwrap_or_default();
    let Some(jwk) = jwks.keys.iter().find(|k| k.kid() == kid) else {
        return Err(jsonwebtoken::errors::ErrorKind::InvalidKeyFormat.into());
    };
    let (key, algorithm) = match jwk {
        Jwk::Okp { x, .. } => (DecodingKey::from_ed_components(x)?, Algorithm::EdDSA),
        Jwk::Rsa { n, e, .. } => (DecodingKey::from_rsa_components(n, e)?, Algorithm::RS256),
    };
    let mut validation = Validation::new(algorithm);
    validation.set_issuer(&[issuer]);
    validation.set_audience(&["client"]);
    decode::<Claims>(token, &key, &validation).map(|d| d.claims)
}

/// The installation's issuer is created once and read back unchanged by
/// every later start: its URL is `{base}/i/{handle}`.
#[tokio::test]
async fn provisioning_is_stable_across_starts() {
    let (storage, org) = installation().await;
    let keys = key_manager();
    let first = ensure_local_issuer(&storage, keys.as_ref(), &base(), org)
        .await
        .unwrap();
    let again = ensure_local_issuer(&storage, keys.as_ref(), &base(), org)
        .await
        .unwrap();
    assert_eq!(first, again);
    assert_eq!(first.recipient_org, org);
    assert_eq!(first.authority, IssuerAuthority::Local);
    assert_eq!(
        first.canonical_url,
        format!("https://id.sid.example.com/i/{}", first.handle)
    );
    // An EdDSA key for the issuer's own tokens and an RS256 key for the ID
    // tokens of clients that agree it, both signing from creation.
    let stored = storage.oidc_issuer_signing_keys(first.id).await.unwrap();
    assert_eq!(
        stored
            .iter()
            .map(|key| (key.generation, key.algorithm()))
            .collect::<Vec<_>>(),
        [(1, SigningAlgorithm::EdDSA), (2, SigningAlgorithm::Rs256)]
    );
    assert!(stored.iter().all(|key| key.activated_at.is_some()));
}

/// A later start with a different public URL keeps the stored issuer: the
/// URL is identity and changes only by explicit migration.
#[tokio::test]
async fn a_changed_base_url_does_not_rewrite_the_issuer() {
    let (storage, org) = installation().await;
    let keys = key_manager();
    let first = ensure_local_issuer(&storage, keys.as_ref(), &base(), org)
        .await
        .unwrap();
    let moved = Url::parse("https://login.sid.example.com").unwrap();
    let later = ensure_local_issuer(&storage, keys.as_ref(), &moved, org)
        .await
        .unwrap();
    assert_eq!(later.canonical_url, first.canonical_url);
}

/// An installation's base issuer is its root origin, not `/i/<handle>`
/// (auth/oidc-issuer-model.md, stable issuer identity); its record still
/// holds a handle, and a later start reads it back unchanged.
#[tokio::test]
async fn the_base_issuer_is_the_root_origin() {
    let (storage, org) = installation().await;
    let keys = key_manager();
    let first = ensure_base_issuer(&storage, keys.as_ref(), &base(), org)
        .await
        .unwrap();
    assert_eq!(first.canonical_url, "https://id.sid.example.com");
    assert_eq!(first.handle.as_str().len(), 32);
    let again = ensure_base_issuer(&storage, keys.as_ref(), &base(), org)
        .await
        .unwrap();
    assert_eq!(first, again);
}

/// An issuer already stored keeps its URL whichever form a later start asks
/// for: a scoped base issuer is not silently moved to the root, and a root
/// one not moved under `/i/`.
#[tokio::test]
async fn a_stored_issuer_keeps_its_form() {
    let (storage, org) = installation().await;
    let keys = key_manager();
    let scoped = ensure_local_issuer(&storage, keys.as_ref(), &base(), org)
        .await
        .unwrap();
    let reopened = ensure_base_issuer(&storage, keys.as_ref(), &base(), org)
        .await
        .unwrap();
    assert_eq!(reopened.canonical_url, scoped.canonical_url);

    let (storage, org) = installation().await;
    let root = ensure_base_issuer(&storage, keys.as_ref(), &base(), org)
        .await
        .unwrap();
    let reopened = ensure_local_issuer(&storage, keys.as_ref(), &base(), org)
        .await
        .unwrap();
    assert_eq!(reopened.canonical_url, root.canonical_url);
}

/// A key's times are taken as the stores keep them, to the microsecond and
/// never rounded up, so an answer built before the commit equals the key read
/// back after it on a clock with nanoseconds.
/// Bug prevented: a CreateKey answer differing from its listing on Linux.
#[test]
fn key_times_are_kept_to_the_microsecond() {
    let at = jiff::Timestamp::from_nanosecond(1_796_631_000_123_456_789).unwrap();
    assert_eq!(
        stored_instant(at),
        jiff::Timestamp::from_microsecond(1_796_631_000_123_456).unwrap()
    );
    let exact = jiff::Timestamp::from_microsecond(1_796_631_000_123_456).unwrap();
    assert_eq!(stored_instant(exact), exact);
}

/// An issuer is entered at its admitted mount: on a shared host, a scoped
/// issuer at its addressed mount there whatever its canonical URL, never
/// its canonical URL rewritten; a root-addressed issuer, and any issuer of
/// an installation on no shared host, at its canonical URL. Bug prevented:
/// a hosted site whose issuer is configured on another host registering and
/// certifying its canonical address, while Central returns the browser to
/// the shared host's mount, so its entry never matched.
#[test]
fn an_issuer_is_entered_at_its_admitted_mount() {
    let issuer = |url: &str, handle: &str| OidcIssuer {
        id: IssuerId::generate(),
        handle: IssuerHandle::parse(handle).unwrap(),
        canonical_url: url.into(),
        authority: IssuerAuthority::Local,
        recipient_org: OrgId::generate(),
        created_at: jiff::Timestamp::now(),
    };
    let handle = "0123456789abcdef0123456789abcdef";
    let elsewhere = issuer(&format!("https://acme.sid.example.com/i/{handle}"), handle);
    let shared = Url::parse("https://sid.example.com:8443").unwrap().origin();
    assert_eq!(
        entry_mount(&elsewhere, Some(&shared)),
        format!("https://sid.example.com:8443/i/{handle}")
    );
    assert_eq!(entry_mount(&elsewhere, None), elsewhere.canonical_url);
    let base = issuer("https://sid.example.com", handle);
    assert_eq!(entry_mount(&base, Some(&shared)), base.canonical_url);
}

/// Another issuer of an installation is addressed where the installation's
/// own issuer is: under a scoped issuer's location, not below its own path,
/// and under a root-addressed issuer's URL. Bug prevented: a hosted site
/// registering a federation site created that recipient's issuer at
/// `{host}/i/{site}/i/{recipient}`, an address no dispatch serves, so the
/// site's client got an issuer without discovery.
#[test]
fn an_installations_issuers_share_its_issuers_location() {
    let issuer = |url: &str| OidcIssuer {
        id: IssuerId::generate(),
        handle: IssuerHandle::generate(),
        canonical_url: url.into(),
        authority: IssuerAuthority::Local,
        recipient_org: OrgId::generate(),
        created_at: jiff::Timestamp::now(),
    };
    let mut scoped = issuer("https://sid.example.com:8443");
    scoped.canonical_url = format!("https://sid.example.com:8443/i/{}", scoped.handle);
    let location = issuer_location(&scoped).unwrap();
    assert_eq!(location.as_str(), "https://sid.example.com:8443/");
    let next = IssuerHandle::generate();
    assert_eq!(
        issuer_url(&location, &next).unwrap(),
        format!("https://sid.example.com:8443/i/{next}")
    );
    let root = issuer("https://sid.example.com");
    assert_eq!(
        issuer_location(&root).unwrap().as_str(),
        "https://sid.example.com/"
    );
}

/// The root form follows the issuer URL rules: no trailing slash, and plain
/// `http` only on a loopback host.
#[test]
fn the_base_issuer_url_follows_the_issuer_rules() {
    assert_eq!(
        base_issuer_url(&Url::parse("https://id.sid.example.com/").unwrap()).unwrap(),
        "https://id.sid.example.com"
    );
    assert!(base_issuer_url(&Url::parse("http://id.sid.example.com").unwrap()).is_err());
    assert_eq!(
        base_issuer_url(&Url::parse("http://127.0.0.1:8080").unwrap()).unwrap(),
        "http://127.0.0.1:8080"
    );
}

/// Replicas starting together agree on one issuer and its first keys, one
/// per algorithm.
#[tokio::test]
async fn concurrent_provisioning_yields_one_issuer() {
    let (storage, org) = installation().await;
    let (keys, base) = (key_manager(), base());
    let (a, b) = tokio::join!(
        ensure_local_issuer(&storage, keys.as_ref(), &base, org),
        ensure_local_issuer(&storage, keys.as_ref(), &base, org),
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(a, b);
    assert_eq!(
        storage.oidc_issuer_signing_keys(a.id).await.unwrap().len(),
        2
    );
}

/// Every issuer has one registered UserInfo resource: its indicator is the
/// issuer's UserInfo endpoint, it supports the OIDC scopes, and replicas
/// provisioning it together agree on one. No client gets access to it by
/// its existence (auth/oauth-resource-model.md: explicitly selected).
#[tokio::test]
async fn the_userinfo_resource_is_provisioned_once() {
    let (storage, org) = installation().await;
    let keys = key_manager();
    let issuer = ensure_local_issuer(&storage, keys.as_ref(), &base(), org)
        .await
        .unwrap();
    let (a, b) = tokio::join!(
        ensure_userinfo_resource(&storage, &issuer),
        ensure_userinfo_resource(&storage, &issuer),
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(a.id, b.id);
    assert_eq!(
        a.indicator.as_str(),
        format!("{}/userinfo", issuer.canonical_url)
    );
    assert_eq!(
        a.indicator.as_str(),
        userinfo_endpoint(&issuer.canonical_url)
    );
    assert_eq!(a.issuer_id, issuer.id);
    assert!(a.is_target());
    for scope in ["openid", "profile", "email", "phone", "address"] {
        assert!(a.scopes.iter().any(|s| s == scope), "{scope}");
    }
    let again = ensure_userinfo_resource(&storage, &issuer).await.unwrap();
    assert_eq!(again.id, a.id);
    assert!(
        storage
            .list_resource_access_by_resource(a.id)
            .await
            .unwrap()
            .is_empty()
    );
}

/// The issuer's SCIM directory resource is registered once, at the SCIM base
/// URL, with the SCIM actions as its scopes, beside (not instead of) the
/// UserInfo resource; no client gains access by it.
#[tokio::test]
async fn the_scim_resource_is_provisioned_once() {
    let (storage, org) = installation().await;
    let keys = key_manager();
    let issuer = ensure_local_issuer(&storage, keys.as_ref(), &base(), org)
        .await
        .unwrap();
    let userinfo = ensure_userinfo_resource(&storage, &issuer).await.unwrap();
    let (a, b) = tokio::join!(
        ensure_scim_resource(&storage, &issuer),
        ensure_scim_resource(&storage, &issuer),
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(a.id, b.id);
    assert_ne!(a.id, userinfo.id);
    assert_eq!(
        a.indicator.as_str(),
        format!("{}/scim/v2", issuer.canonical_url)
    );
    assert_eq!(a.issuer_id, issuer.id);
    assert_eq!(
        a.scopes,
        sid_core::models::SCIM_ACTIONS.map(String::from).to_vec()
    );
    assert_eq!(
        ensure_scim_resource(&storage, &issuer).await.unwrap().id,
        a.id
    );
    assert!(
        storage
            .list_resource_access_by_resource(a.id)
            .await
            .unwrap()
            .is_empty()
    );
}

/// Another API of the issuer is registered the same way as the built-in
/// ones: once, at its endpoint, with its scopes, under one system
/// application; replicas registering it together agree on one, and a later
/// call reads it back.
#[tokio::test]
async fn a_further_issuer_api_is_provisioned_once() {
    let (storage, org) = installation().await;
    let keys = key_manager();
    let issuer = ensure_local_issuer(&storage, keys.as_ref(), &base(), org)
        .await
        .unwrap();
    let endpoint = format!("{}/ee/organization-ca", issuer.canonical_url);
    let register = || {
        ensure_issuer_resource(
            &storage,
            &issuer,
            "Organization CA API",
            &endpoint,
            &["organization_ca.read", "organization_ca.prepare"],
            "organization_ca_api_resource.created",
        )
    };
    let (a, b) = tokio::join!(register(), register());
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(a.id, b.id);
    assert_eq!(a.indicator.as_str(), endpoint);
    assert_eq!(a.issuer_id, issuer.id);
    assert_eq!(
        a.scopes,
        vec!["organization_ca.read", "organization_ca.prepare"]
    );
    assert_eq!(register().await.unwrap().id, a.id);
    assert!(
        storage
            .list_resource_access_by_resource(a.id)
            .await
            .unwrap()
            .is_empty()
    );
    // An endpoint that is no resource indicator is refused, not stored.
    assert!(
        ensure_issuer_resource(&storage, &issuer, "Bad", "not a url", &[], "bad.created")
            .await
            .is_err()
    );
}

/// An API registered by an earlier release takes the actions this release
/// adds, once, so a token for it can carry them; replicas doing it together
/// agree. An ensure with fewer actions keeps the stored ones: a replica of an
/// older release in a rolling update never strips what newer ones serve.
#[tokio::test]
async fn a_registered_api_takes_the_actions_a_release_adds() {
    let (storage, org) = installation().await;
    let keys = key_manager();
    let issuer = ensure_local_issuer(&storage, keys.as_ref(), &base(), org)
        .await
        .unwrap();
    let endpoint = format!("{}/ee/corporate-profiles", issuer.canonical_url);
    let ensure = |actions: &'static [&'static str]| {
        ensure_issuer_resource(
            &storage,
            &issuer,
            "Corporate Profile API",
            &endpoint,
            actions,
            "corporate_profile_api_resource.created",
        )
    };
    let earlier = ensure(&["profile.provision", "profile.propose"])
        .await
        .unwrap();

    const LATER: &[&str] = &["profile.provision", "profile.propose", "profile.confirm"];
    let (a, b) = tokio::join!(ensure(LATER), ensure(LATER));
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(a.id, earlier.id, "the same resource, not a second one");
    assert_eq!(b.id, earlier.id);
    assert_eq!(a.scopes, LATER);
    assert_eq!(b.scopes, LATER);
    let stored = storage
        .get_protected_resource(earlier.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.scopes, LATER);
    assert_eq!(stored.revision, earlier.revision + 1, "updated once");

    let older = ensure(&["profile.provision"]).await.unwrap();
    assert_eq!(older.scopes, LATER, "an older release strips nothing");
    assert_eq!(
        storage
            .get_protected_resource(earlier.id)
            .await
            .unwrap()
            .unwrap()
            .revision,
        stored.revision
    );
}

/// A replica of an earlier release registers the resource between this
/// ensure's read and its create, which then conflicts: the resource read
/// back is that earlier one, and it still takes this release's actions under
/// its own id. Bug prevented: the registration read back after a create
/// conflict returned as it was, missing the actions this release serves.
#[tokio::test]
async fn a_resource_another_release_created_first_takes_these_actions() {
    use sid_core::models::{ProtectedResource, ResourceId, ResourceIndicator, ResourceState};
    let (storage, org) = installation().await;
    let keys = key_manager();
    let issuer = ensure_local_issuer(&storage, keys.as_ref(), &base(), org)
        .await
        .unwrap();
    let indicator =
        ResourceIndicator::parse(&format!("{}/ee/corporate-profiles", issuer.canonical_url))
            .unwrap();
    let now = jiff::Timestamp::now()
        .round(jiff::Unit::Millisecond)
        .unwrap();
    let earlier = ProtectedResource {
        id: ResourceId::generate(),
        application_id: None,
        issuer_id: issuer.id,
        indicator: indicator.clone(),
        scopes: vec!["profile.provision".into()],
        state: ResourceState::Active,
        revision: 0,
        created_at: now,
        updated_at: now,
    };
    let ensured = ensure_resource(
        &storage,
        &issuer,
        &indicator,
        &["profile.provision", "profile.confirm"],
        "Corporate Profile API",
        || async {
            // The other replica's registration lands first.
            let app = sid_core::models::Application {
                id: sid_core::models::ApplicationId::generate(),
                project_id: sid_core::models::ProjectId::SYSTEM,
                name: "Corporate Profile API".into(),
                system: None,
                operated_by_organization: false,
                pages: None,
                revision: 0,
                created_at: now,
                updated_at: now,
            };
            let mut earlier = earlier.clone();
            earlier.application_id = Some(app.id);
            storage
                .ensure_system_project(AuditEntry::system("test", "system").into())
                .await
                .unwrap();
            storage
                .create_application(
                    &app,
                    None,
                    Some(&earlier),
                    AuditEntry::system("test", "earlier").into(),
                )
                .await
                .unwrap();
            Err(SidError::Conflict("registered meanwhile".into()))
        },
    )
    .await
    .unwrap();
    assert_eq!(ensured.id, earlier.id, "the resource registered first");
    assert_eq!(ensured.scopes, ["profile.provision", "profile.confirm"]);
}

/// OIDC Discovery 1.0 §3: an issuer is https without query or fragment;
/// plain http only on a loopback host (local development).
#[test]
fn issuer_url_follows_the_discovery_rules() {
    let handle = IssuerHandle::generate();
    let url = |base: &str| issuer_url(&Url::parse(base).unwrap(), &handle);
    assert_eq!(
        url("https://sid.example.com/").unwrap(),
        format!("https://sid.example.com/i/{handle}")
    );
    assert_eq!(
        url("https://sid.example.com/auth").unwrap(),
        format!("https://sid.example.com/auth/i/{handle}")
    );
    assert!(url("http://localhost:8080").is_ok());
    assert!(url("http://127.0.0.1").is_ok());
    for bad in [
        "http://sid.example.com",
        "https://sid.example.com/?x=1",
        "https://sid.example.com/#f",
        "ftp://sid.example.com",
    ] {
        assert!(url(bad).is_err(), "accepted {bad}");
    }
}

/// A token signed for the issuer verifies with that issuer's published keys
/// and names its key.
#[tokio::test]
async fn signer_output_verifies_with_the_issuers_jwks() {
    let (storage, org) = installation().await;
    let keys = key_manager();
    let issuer = ensure_local_issuer(&storage, keys.as_ref(), &base(), org)
        .await
        .unwrap();
    let signer = IssuerSigner::load(&storage, keys.as_ref(), issuer.clone())
        .await
        .unwrap();
    // Built once: `exp` comes from the clock, and a second rebuilt for the
    // comparison could differ from the signed one.
    let claims = claims_for(&issuer);
    let token = signer.sign(None, &claims).unwrap();

    let header = decode_header(&token).unwrap();
    assert_eq!(header.alg, Algorithm::EdDSA);
    let okp = signer
        .jwks()
        .keys
        .iter()
        .find(|key| matches!(key, Jwk::Okp { .. }))
        .unwrap();
    assert_eq!(header.kid.as_deref(), Some(okp.kid()));
    // An RS256 signature names the RSA key and verifies with it.
    let rsa_signed = signer
        .sign_as(SigningAlgorithm::Rs256, None, &claims)
        .unwrap();
    assert_eq!(decode_header(&rsa_signed).unwrap().alg, Algorithm::RS256);
    assert_eq!(
        verify(&rsa_signed, signer.jwks(), &issuer.canonical_url).unwrap(),
        claims
    );
    assert_eq!(
        verify(&token, signer.jwks(), &issuer.canonical_url).unwrap(),
        claims
    );
    // A logout token carries its explicit type (Back-Channel Logout 1.0 §2.4).
    let typed = signer
        .sign(Some("logout+jwt"), &claims_for(&issuer))
        .unwrap();
    assert_eq!(
        decode_header(&typed).unwrap().typ.as_deref(),
        Some("logout+jwt")
    );
}

/// Two installations' issuers have unrelated keys: a token of one does not
/// verify under the other's keys, even under the other's issuer name.
#[tokio::test]
async fn another_issuers_keys_do_not_verify() {
    let keys = key_manager();
    let (storage_a, org_a) = installation().await;
    let (storage_b, org_b) = installation().await;
    let a = ensure_local_issuer(&storage_a, keys.as_ref(), &base(), org_a)
        .await
        .unwrap();
    let b = ensure_local_issuer(&storage_b, keys.as_ref(), &base(), org_b)
        .await
        .unwrap();
    assert_ne!(a.canonical_url, b.canonical_url);
    let signer_a = IssuerSigner::load(&storage_a, keys.as_ref(), a.clone())
        .await
        .unwrap();
    let signer_b = IssuerSigner::load(&storage_b, keys.as_ref(), b.clone())
        .await
        .unwrap();

    let token = signer_a.sign(None, &claims_for(&a)).unwrap();
    assert!(verify(&token, signer_b.jwks(), &a.canonical_url).is_err());
    assert!(verify(&token, signer_a.jwks(), &b.canonical_url).is_err());
}

/// Without the master key its private key was sealed under, the issuer
/// cannot sign: loading fails and no replacement key is created.
#[tokio::test]
async fn a_key_that_cannot_be_opened_fails_closed() {
    let (storage, org) = installation().await;
    let issuer = ensure_local_issuer(&storage, key_manager().as_ref(), &base(), org)
        .await
        .unwrap();
    let foreign = foreign_key_manager();
    assert!(
        IssuerSigner::load(&storage, foreign.as_ref(), issuer.clone())
            .await
            .is_err()
    );
    // Provisioning under the foreign key keeps the stored issuer and its two
    // first keys, adding none.
    let again = ensure_local_issuer(&storage, foreign.as_ref(), &base(), org)
        .await
        .unwrap();
    assert_eq!(again, issuer);
    assert_eq!(
        storage
            .oidc_issuer_signing_keys(issuer.id)
            .await
            .unwrap()
            .len(),
        2
    );
}

/// A registry over the installation's storage and key manager.
async fn registry() -> (IssuerRegistry, OidcIssuer) {
    let (storage, org) = installation().await;
    let keys = key_manager();
    let issuer = ensure_local_issuer(&storage, keys.as_ref(), &base(), org)
        .await
        .unwrap();
    (IssuerRegistry::new(Arc::new(storage), keys), issuer)
}

/// The resource the test access tokens are for.
const ORDERS: &str = "https://resources.example/orders";

/// Access-token claims as an issuer puts them in a token that `client-1`
/// requested for the Orders resource.
fn access_claims(iss: &str) -> crate::jwt::AccessTokenClaims {
    let now = jiff::Timestamp::now().as_second();
    crate::jwt::AccessTokenClaims {
        sub: "subject".into(),
        pid: None,
        iss: iss.into(),
        aud: vec![ORDERS.into()],
        client_id: Some("client-1".into()),
        exp: now + 60,
        iat: now,
        auth_time: now,
        acr: "urn:sid:acr:basic".into(),
        scope: "openid".into(),
        roles: String::new(),
        sid: "session".into(),
        amr: vec![],
        jti: "jti".into(),
        cnf: None,
        act: None,
        credential_kind: Some(crate::jwt::IssuedCredential::Delegated),
    }
}

/// A request names its issuer by the handle in its path: only a stored
/// handle resolves; any other text, well-formed or not, resolves to nothing
/// and never to another issuer.
#[tokio::test]
async fn only_stored_handles_resolve() {
    let (registry, issuer) = registry().await;
    assert_eq!(
        registry.by_handle(issuer.handle.as_str()).await.unwrap(),
        Some(issuer)
    );
    let unknown = IssuerHandle::generate();
    assert_eq!(registry.by_handle(unknown.as_str()).await.unwrap(), None);
    for malformed in ["", "../etc", "0123456789ABCDEF0123456789ABCDEF"] {
        assert_eq!(registry.by_handle(malformed).await.unwrap(), None);
    }
}

/// The empty handle names the installation's base issuer only when that one
/// is root-addressed and the registry was told it; its own handle names it
/// too. A scoped base issuer leaves the empty handle naming nothing.
#[tokio::test]
async fn the_empty_handle_names_only_a_root_base_issuer() {
    let (storage, org) = installation().await;
    let keys = key_manager();
    let root = ensure_base_issuer(&storage, keys.as_ref(), &base(), org)
        .await
        .unwrap();
    let storage = Arc::new(storage);
    let plain = IssuerRegistry::new(storage.clone(), keys.clone());
    assert_eq!(plain.by_handle("").await.unwrap(), None);
    let registry = IssuerRegistry::new(storage, keys.clone()).with_base_issuer(&root);
    assert_eq!(registry.by_handle("").await.unwrap(), Some(root.clone()));
    assert_eq!(
        registry.by_handle(root.handle.as_str()).await.unwrap(),
        Some(root)
    );

    let (storage, org) = installation().await;
    let scoped = ensure_local_issuer(&storage, keys.as_ref(), &base(), org)
        .await
        .unwrap();
    let registry = IssuerRegistry::new(Arc::new(storage), keys).with_base_issuer(&scoped);
    assert_eq!(registry.by_handle("").await.unwrap(), None);
}

/// An issuer URL selects by its organization segment alone: its root the
/// base issuer, `…/i/{handle}` the scoped issuer of that segment, at any host.
/// A malformed segment, a longer path, a query or what is not a URL selects
/// nothing; it never falls back to the base issuer.
#[test]
fn an_issuer_url_selects_by_its_organization_segment() {
    let handle = IssuerHandle::generate();
    for host in ["https://id.sid.example.com", "https://login.acme.example"] {
        assert_eq!(select_issuer(host), Some(IssuerSelector::Root), "{host}");
        assert_eq!(
            select_issuer(&format!("{host}/i/{handle}")),
            Some(IssuerSelector::Scoped(handle.clone())),
            "{host}"
        );
    }
    assert_eq!(
        IssuerSelector::Scoped(handle.clone()).wire(),
        handle.as_str()
    );
    assert_eq!(IssuerSelector::Root.wire(), "");
    for malformed in [
        "https://id.sid.example.com/i/not-a-handle".to_owned(),
        format!("https://id.sid.example.com/i/{handle}/jwks"),
        format!("https://id.sid.example.com/i/{handle}?x=1"),
        format!("https://id.sid.example.com/i/{handle}#f"),
        "not a url".to_owned(),
    ] {
        assert_eq!(select_issuer(&malformed), None, "{malformed}");
    }
}

/// The key is opened once per generation, not on every token: two requests
/// get the same signer.
#[tokio::test]
async fn the_signer_is_opened_once_per_key_generation() {
    let (registry, issuer) = registry().await;
    let a = registry.signer(&issuer).await.unwrap();
    let b = registry.signer(&issuer).await.unwrap();
    assert!(Arc::ptr_eq(&a, &b));
    assert_eq!(a.issuer(), &issuer);
}

/// The verifier of an issuer accepts its own tokens and nothing signed with
/// another issuer's key or naming another issuer, even when the `kid`
/// matches.
#[tokio::test]
async fn the_verifier_accepts_only_its_issuers_tokens() {
    let (registry, issuer) = registry().await;
    let (other_registry, other) = self::registry().await;
    let signer = registry.signer(&issuer).await.unwrap();
    let other_signer = other_registry.signer(&other).await.unwrap();
    let verifier = registry.verifier(&issuer).await.unwrap();
    assert_eq!(verifier.issuer(), issuer.canonical_url);

    let own = signer
        .sign(Some(AT_JWT), &access_claims(&issuer.canonical_url))
        .unwrap();
    assert_eq!(
        verifier.validate_access_token(&own).unwrap().iss,
        issuer.canonical_url
    );

    // Another issuer's key, claiming this issuer.
    let forged = other_signer
        .sign(Some(AT_JWT), &access_claims(&issuer.canonical_url))
        .unwrap();
    assert!(verifier.validate_access_token(&forged).is_err());

    // This issuer's key, naming another issuer.
    let misnamed = signer
        .sign(Some(AT_JWT), &access_claims(&other.canonical_url))
        .unwrap();
    assert!(verifier.validate_access_token(&misnamed).is_err());
}

const AT_JWT: &str = crate::jwt::ACCESS_TOKEN_TYP;

/// Only a token of the access-token purpose is one (RFC 9068 §2.1, §4): typed
/// `at+jwt` (also as `application/at+jwt`, in any case), with an audience
/// and the requesting `client_id`. The client need not be an audience
/// (auth/oauth-resource-model.md). The same claims untyped or under another
/// type, a token naming no client and one naming no audience are refused.
#[tokio::test]
async fn the_verifier_accepts_only_access_tokens_of_a_client() {
    let (registry, issuer) = registry().await;
    let signer = registry.signer(&issuer).await.unwrap();
    let verifier = registry.verifier(&issuer).await.unwrap();
    let claims = || access_claims(&issuer.canonical_url);

    for typ in [AT_JWT, "application/at+jwt", "AT+JWT"] {
        let token = signer.sign(Some(typ), &claims()).unwrap();
        assert!(verifier.validate_access_token(&token).is_ok(), "{typ}");
    }
    for typ in [None, Some("JWT"), Some("logout+jwt")] {
        let token = signer.sign(typ, &claims()).unwrap();
        assert!(verifier.validate_access_token(&token).is_err(), "{typ:?}");
    }

    let mut no_client = claims();
    no_client.client_id = None;
    let token = signer.sign(Some(AT_JWT), &no_client).unwrap();
    assert!(verifier.validate_access_token(&token).is_err());

    let mut no_audience = claims();
    no_audience.aud = vec![];
    let token = signer.sign(Some(AT_JWT), &no_audience).unwrap();
    assert!(verifier.validate_access_token(&token).is_err());
}

/// A resource accepts a token only when it is the token's audience: a valid
/// token of the same issuer for another resource is refused there
/// (auth/oauth-resource-model.md, verification).
#[tokio::test]
async fn a_resource_accepts_only_tokens_for_itself() {
    let (registry, issuer) = registry().await;
    let signer = registry.signer(&issuer).await.unwrap();
    let verifier = registry.verifier(&issuer).await.unwrap();
    let token = signer
        .sign(Some(AT_JWT), &access_claims(&issuer.canonical_url))
        .unwrap();
    assert_eq!(
        verifier
            .validate_access_token_for(&token, ORDERS)
            .unwrap()
            .client_id
            .as_deref(),
        Some("client-1")
    );
    assert!(
        verifier
            .validate_access_token_for(&token, "https://resources.example/wiki")
            .is_err()
    );
    // The requesting client is no audience of its own.
    assert!(
        verifier
            .validate_access_token_for(&token, "client-1")
            .is_err()
    );
}

/// `client-1`, which agreed EdDSA for its ID tokens.
fn client_1() -> crate::jwt::IdTokenRecipient<'static> {
    crate::jwt::IdTokenRecipient {
        client_id: "client-1",
        algorithm: SigningAlgorithm::EdDSA,
    }
}

/// A logout token is issued by the client's issuer and carries what the RP
/// matches: the subject it knows, its client id as audience, the ended
/// session, the logout event, a unique `jti` and an expiry
/// (Back-Channel Logout 1.0 §2.4).
#[tokio::test]
async fn logout_tokens_are_issued_by_the_issuer() {
    let (registry, issuer) = registry().await;
    let signer = registry.signer(&issuer).await.unwrap();
    let verifier = registry.verifier(&issuer).await.unwrap();

    let token =
        crate::jwt::logout_token_signed_by(signer.as_ref(), "subject", client_1(), Some("sid-1"))
            .unwrap();
    let claims = verifier
        .validate_logout_token(&token, "client-1", SigningAlgorithm::EdDSA)
        .unwrap();
    assert_eq!(claims.iss, issuer.canonical_url);
    assert_eq!(claims.sub, "subject");
    assert_eq!(claims.aud, "client-1");
    assert_eq!(claims.sid.as_deref(), Some("sid-1"));
    assert!(claims.exp > claims.iat);
    assert_eq!(
        decode_header(&token).unwrap().typ.as_deref(),
        Some("logout+jwt")
    );

    let without_session =
        crate::jwt::logout_token_signed_by(signer.as_ref(), "subject", client_1(), None).unwrap();
    let other = verifier
        .validate_logout_token(&without_session, "client-1", SigningAlgorithm::EdDSA)
        .unwrap();
    assert!(other.sid.is_none());
    assert_ne!(other.jti, claims.jti);
}

/// A relying party accepts only a logout token for itself, explicitly typed,
/// without a `nonce` (Back-Channel Logout 1.0 §2.6): another client's token,
/// an ID token's type or a token carrying a nonce is refused, even when this
/// issuer signed it.
#[tokio::test]
async fn a_logout_token_is_for_its_client_alone() {
    let (registry, issuer) = registry().await;
    let signer = registry.signer(&issuer).await.unwrap();
    let verifier = registry.verifier(&issuer).await.unwrap();
    let token =
        crate::jwt::logout_token_signed_by(signer.as_ref(), "subject", client_1(), Some("sid-1"))
            .unwrap();
    assert!(
        verifier
            .validate_logout_token(&token, "client-2", SigningAlgorithm::EdDSA)
            .is_err()
    );

    let now = jiff::Timestamp::now().as_second();
    let claims = |extra: serde_json::Value| {
        let mut claims = serde_json::json!({
            "iss": issuer.canonical_url,
            "sub": "subject",
            "aud": "client-1",
            "iat": now,
            "exp": now + 60,
            "jti": "jti",
            "sid": "sid-1",
            "events": { crate::jwt::BACKCHANNEL_LOGOUT_EVENT: {} },
        });
        claims
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        claims
    };
    for typ in [None, Some("JWT"), Some("at+jwt")] {
        let untyped = signer.sign(typ, &claims(serde_json::json!({}))).unwrap();
        assert!(
            verifier
                .validate_logout_token(&untyped, "client-1", SigningAlgorithm::EdDSA)
                .is_err(),
            "{typ:?}"
        );
    }
    let with_nonce = signer
        .sign(
            Some("logout+jwt"),
            &claims(serde_json::json!({ "nonce": "n" })),
        )
        .unwrap();
    assert!(
        verifier
            .validate_logout_token(&with_nonce, "client-1", SigningAlgorithm::EdDSA)
            .is_err()
    );
    let plain = signer
        .sign(Some("logout+jwt"), &claims(serde_json::json!({})))
        .unwrap();
    assert!(
        verifier
            .validate_logout_token(&plain, "client-1", SigningAlgorithm::EdDSA)
            .is_ok()
    );
}

/// A token without the logout event is not a logout token, even when this
/// issuer signed it.
#[tokio::test]
async fn a_token_without_the_logout_event_is_refused() {
    let (registry, issuer) = registry().await;
    let signer = registry.signer(&issuer).await.unwrap();
    let now = jiff::Timestamp::now().as_second();
    let token = signer
        .sign(
            Some("logout+jwt"),
            &serde_json::json!({
                "iss": issuer.canonical_url,
                "sub": "subject",
                "aud": "client-1",
                "iat": now,
                "exp": now + 60,
                "jti": "jti",
                "events": {},
            }),
        )
        .unwrap();
    assert!(
        registry
            .verifier(&issuer)
            .await
            .unwrap()
            .validate_logout_token(&token, "client-1", SigningAlgorithm::EdDSA)
            .is_err()
    );
}

/// An ID token claims as the issuer gives `client-1` for session `sid-1`,
/// expiring at `exp`.
fn id_claims(iss: &str, exp: i64) -> crate::jwt::IdTokenClaims {
    serde_json::from_value(serde_json::json!({
        "sub": "subject",
        "iss": iss,
        "aud": "client-1",
        "exp": exp,
        "iat": exp - 60,
        "auth_time": exp - 60,
        "acr": "urn:sid:acr:basic",
        "sid": "sid-1",
    }))
    .unwrap()
}

/// `id_token_hint` accepts this issuer's ID tokens, expired ones too
/// (RP-Initiated Logout 1.0 §2); another issuer's, an access token, a logout
/// token and an ID token naming no session are refused.
#[tokio::test]
async fn id_token_hints_are_this_issuers_id_tokens() {
    let (registry, issuer) = registry().await;
    let (other_registry, other) = self::registry().await;
    let signer = registry.signer(&issuer).await.unwrap();
    let verifier = registry.verifier(&issuer).await.unwrap();
    let now = jiff::Timestamp::now().as_second();

    let live = signer
        .sign(None, &id_claims(&issuer.canonical_url, now + 60))
        .unwrap();
    let claims = verifier.validate_id_token_hint(&live).unwrap();
    assert_eq!(claims.aud, "client-1");
    assert_eq!(claims.sid.as_deref(), Some("sid-1"));
    // An ID token of a client that agreed RS256 is a hint as well.
    let rs256 = signer
        .sign_as(
            SigningAlgorithm::Rs256,
            None,
            &id_claims(&issuer.canonical_url, now + 60),
        )
        .unwrap();
    assert!(verifier.validate_id_token_hint(&rs256).is_ok());
    let expired = signer
        .sign(None, &id_claims(&issuer.canonical_url, now - 3600))
        .unwrap();
    assert!(verifier.validate_id_token_hint(&expired).is_ok());

    let foreign = other_registry
        .signer(&other)
        .await
        .unwrap()
        .sign(None, &id_claims(&issuer.canonical_url, now + 60))
        .unwrap();
    let access = signer
        .sign(Some(AT_JWT), &access_claims(&issuer.canonical_url))
        .unwrap();
    let logout =
        crate::jwt::logout_token_signed_by(signer.as_ref(), "subject", client_1(), Some("sid-1"))
            .unwrap();
    let mut sessionless = id_claims(&issuer.canonical_url, now + 60);
    sessionless.sid = None;
    let sessionless = signer.sign(None, &sessionless).unwrap();
    for refused in [foreign, access, logout, sessionless] {
        assert!(verifier.validate_id_token_hint(&refused).is_err());
    }
}

/// A client accepts the ID token of its own code redemption (OIDC Core 1.0
/// §3.1.3.7): this issuer's, live, for this client, carrying the nonce the
/// client sent, in the algorithm it agreed. Another client's, an expired one,
/// one with another nonce or none, one in the other algorithm of the same
/// issuer, and an access token are refused.
#[tokio::test]
async fn an_id_token_is_the_clients_own() {
    let rs256 = SigningAlgorithm::Rs256;
    let (registry, issuer) = registry().await;
    let signer = registry.signer(&issuer).await.unwrap();
    let verifier = registry.verifier(&issuer).await.unwrap();
    let now = jiff::Timestamp::now().as_second();
    let with_nonce = |mut claims: crate::jwt::IdTokenClaims, nonce: Option<&str>| {
        claims.nonce = nonce.map(str::to_owned);
        signer.sign_as(rs256, None, &claims).unwrap()
    };

    let own = with_nonce(id_claims(&issuer.canonical_url, now + 60), Some("n-1"));
    let claims = verifier
        .validate_id_token(&own, "client-1", "n-1", rs256)
        .unwrap();
    assert_eq!(claims.sub, "subject");
    // The same claims signed EdDSA are valid for a client that agreed EdDSA,
    // and refused for one that agreed RS256.
    let mut eddsa_claims = id_claims(&issuer.canonical_url, now + 60);
    eddsa_claims.nonce = Some("n-1".into());
    let eddsa = signer.sign(None, &eddsa_claims).unwrap();
    assert!(
        verifier
            .validate_id_token(&eddsa, "client-1", "n-1", SigningAlgorithm::EdDSA)
            .is_ok()
    );
    assert!(
        verifier
            .validate_id_token(&eddsa, "client-1", "n-1", rs256)
            .is_err()
    );

    let mut other_client = id_claims(&issuer.canonical_url, now + 60);
    other_client.aud = "client-2".into();
    let refused = [
        with_nonce(other_client, Some("n-1")),
        with_nonce(id_claims(&issuer.canonical_url, now - 3600), Some("n-1")),
        with_nonce(id_claims(&issuer.canonical_url, now + 60), Some("n-2")),
        with_nonce(id_claims(&issuer.canonical_url, now + 60), None),
        signer
            .sign(Some(AT_JWT), &access_claims(&issuer.canonical_url))
            .unwrap(),
    ];
    for token in refused {
        assert!(
            verifier
                .validate_id_token(&token, "client-1", "n-1", rs256)
                .is_err()
        );
    }
}

/// A host whose selected operations generate no RSA key (RustCrypto) opens
/// its installation all the same: the issuer gets its EdDSA key only, signs
/// EdDSA and no RS256, and a request for an RS256 key is refused alone.
/// Bug prevented: an embedded engine that cannot open without aws-lc, or an
/// issuer that claims RS256 with no key to sign it.
#[tokio::test]
async fn a_host_without_rsa_generation_signs_eddsa_only() {
    let (storage, org) = installation().await;
    let keys = crate::test_support::rustcrypto_key_manager();
    let issuer = ensure_local_issuer(&storage, keys.as_ref(), &base(), org)
        .await
        .expect("the installation opens without RSA generation");
    let stored = storage.oidc_issuer_signing_keys(issuer.id).await.unwrap();
    assert_eq!(
        stored
            .iter()
            .map(IssuerSigningKey::algorithm)
            .collect::<Vec<_>>(),
        [SigningAlgorithm::EdDSA]
    );
    let registry = IssuerRegistry::new(Arc::new(storage), keys);
    let signer = registry.signer(&issuer).await.unwrap();
    assert!(signer.signs(SigningAlgorithm::EdDSA));
    assert!(!signer.signs(SigningAlgorithm::Rs256));
    let refused = registry
        .create_key_with(&issuer, SigningAlgorithm::Rs256, |_| {
            sid_core::models::MutationContext::from(AuditEntry::system("test", "key"))
        })
        .await
        .expect_err("no RSA key without the host's generation");
    assert!(matches!(refused, SidError::Validation(_)), "{refused:?}");
}

/// The host's aws-lc selection gives a new issuer both keys, and its signer
/// signs both algorithms.
#[tokio::test]
async fn a_host_with_rsa_generation_signs_both() {
    let (storage, org) = installation().await;
    let keys = key_manager();
    let issuer = ensure_local_issuer(&storage, keys.as_ref(), &base(), org)
        .await
        .unwrap();
    let signer = IssuerRegistry::new(Arc::new(storage), keys)
        .signer(&issuer)
        .await
        .unwrap();
    assert!(signer.signs(SigningAlgorithm::EdDSA));
    assert!(signer.signs(SigningAlgorithm::Rs256));
}

/// A key manager whose RSA generation fails, around a working one.
struct FailingRsa(Arc<dyn KeyManager>);

struct Refuses;

impl sid_crypto::rsa_key::RsaKeyGeneration for Refuses {
    fn generate_rsa_2048(
        &self,
    ) -> Result<sid_crypto::rsa_key::GeneratedRsaKey, sid_crypto::CryptoError> {
        Err(sid_crypto::CryptoError::Entropy)
    }
}

#[async_trait::async_trait]
impl KeyManager for FailingRsa {
    async fn encrypt(
        &self,
        plaintext: &[u8],
        context: &str,
    ) -> sid_keys::KeyManagerResult<sid_keys::EncryptedField> {
        self.0.encrypt(plaintext, context).await
    }
    async fn decrypt(
        &self,
        field: &sid_keys::EncryptedField,
        context: &str,
    ) -> sid_keys::KeyManagerResult<Vec<u8>> {
        self.0.decrypt(field, context).await
    }
    fn current_key_version(&self) -> u32 {
        self.0.current_key_version()
    }
    fn rsa_key_generation(&self) -> Option<&dyn sid_crypto::rsa_key::RsaKeyGeneration> {
        Some(&Refuses)
    }
}

/// A generation the host's operation attempts and fails fails the issuer's
/// creation: it is that operation's error, never taken for RSA being off,
/// and nothing is stored. Bug prevented: an entropy failure quietly creating
/// an issuer without RS256.
#[tokio::test]
async fn a_failed_rsa_generation_is_an_error_not_its_absence() {
    let (storage, org) = installation().await;
    let keys = FailingRsa(key_manager());
    ensure_local_issuer(&storage, &keys, &base(), org)
        .await
        .expect_err("the failed generation fails the creation");
    assert!(
        storage
            .oidc_issuer_for(IssuerAuthority::Local, org)
            .await
            .unwrap()
            .is_none(),
        "no issuer stored"
    );
}

/// A stored RSA key whose public modulus and exponent match but whose
/// private part is damaged is refused when its signer is opened: the host's
/// provider reads the whole key, not only the components DER names. Bug
/// prevented: an issuer taking a key that cannot sign as its RS256 key.
#[tokio::test]
async fn an_rsa_key_with_a_damaged_private_part_is_refused_at_opening() {
    let (storage, org) = installation().await;
    let keys = key_manager();
    let handle = IssuerHandle::generate();
    let issuer = OidcIssuer {
        id: sid_core::models::IssuerId::generate(),
        canonical_url: issuer_url(&base(), &handle).unwrap(),
        handle,
        authority: IssuerAuthority::Local,
        recipient_org: org,
        created_at: jiff::Timestamp::now(),
    };
    let eddsa = new_signing_key(keys.as_ref(), &issuer, 1, SigningAlgorithm::EdDSA, true)
        .await
        .unwrap();
    let generated = sid_crypto::rsa_key::generate_rsa_2048().unwrap();
    // The last octet belongs to the CRT coefficient: the structure and the
    // public components stay as they were.
    let mut damaged = generated.pkcs8_der.to_vec();
    let last = damaged.len() - 1;
    damaged[last] ^= 0x01;
    assert_eq!(
        sid_crypto::rsa_key::rsa_public_components(&damaged).unwrap(),
        (generated.modulus.clone(), generated.exponent.clone())
    );
    let public_key = IssuerPublicKey::Rsa {
        modulus: generated.modulus,
        exponent: generated.exponent,
    };
    let created_at = stored_instant(jiff::Timestamp::now());
    let rsa = IssuerSigningKey {
        issuer_id: issuer.id,
        generation: 2,
        key_id: key_id(&public_key),
        public_key,
        sealed_private_key: crate::sealed_secret::seal(
            keys.as_ref(),
            &IssuerSigningKey::sealing_context(issuer.id, 2),
            &damaged,
        )
        .await
        .unwrap(),
        created_at,
        published_at: Some(created_at),
        activated_at: Some(created_at),
    };
    storage
        .insert_oidc_issuer(
            &issuer,
            &[eddsa, rsa],
            AuditEntry::system("oidc_issuer.created", issuer.id.to_string()).into(),
        )
        .await
        .unwrap();
    let refused = IssuerRegistry::new(Arc::new(storage), keys)
        .signer(&issuer)
        .await
        .expect_err("a damaged private key is no key of the issuer");
    assert!(matches!(refused, SidError::Internal(_)), "{refused:?}");
}

/// The private key is never stored in the clear.
#[tokio::test]
async fn the_stored_private_key_is_sealed() {
    let (storage, org) = installation().await;
    let keys = key_manager();
    let issuer = ensure_local_issuer(&storage, keys.as_ref(), &base(), org)
        .await
        .unwrap();
    let stored = storage.oidc_issuer_signing_keys(issuer.id).await.unwrap();
    assert!(crate::sealed_secret::is_sealed(
        &stored[0].sealed_private_key
    ));
}
