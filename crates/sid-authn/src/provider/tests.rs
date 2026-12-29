// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;

use sid_core::models::OrgId;
use sid_plugin::IssuerStore as _;
use sid_storage::sqlite::SqliteBackend;
use url::Url;

use super::*;
use crate::issuer::ensure_local_issuer;
use crate::test_support::{foreign_key_manager, key_manager, rustcrypto_key_manager};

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

/// What a composition serving only the code flow, refresh and revocation
/// declares.
const NARROW: Served<'static> = Served {
    grant_types: &["authorization_code", "refresh_token"],
    scopes: &["openid", "profile"],
    token_auth_methods: &["client_secret_basic", "private_key_jwt"],
    userinfo: true,
    end_session: false,
    introspection: None,
    revocation: Some(AuthenticatedEndpoint {
        auth_methods: &["client_secret_basic", "private_key_jwt"],
    }),
    device_authorization: false,
    registration: false,
    dpop: false,
    backchannel_logout: false,
};

/// Discovery names exactly the endpoints the serving composition declares,
/// and lists RS256 first among the ID token algorithms the issuer signs.
/// Bug prevented: a composition advertising an endpoint it does not serve,
/// or an algorithm order differing between compositions.
#[tokio::test]
async fn discovery_names_only_the_declared_endpoints() {
    let (storage, org) = installation().await;
    let keys = key_manager();
    let issuer = ensure_local_issuer(&storage, keys.as_ref(), &base(), org)
        .await
        .unwrap();
    let registry = IssuerRegistry::new(Arc::new(storage), keys);
    let signer = registry.signer(&issuer).await.unwrap();
    let url = &issuer.canonical_url;

    let narrow = metadata(&signer, &NARROW).unwrap();
    assert_eq!(narrow.issuer, *url);
    assert_eq!(
        narrow.id_token_signing_alg_values_supported,
        ["RS256", "EdDSA"]
    );
    assert_eq!(narrow.jwks_uri, format!("{url}/jwks"));
    assert_eq!(
        narrow.revocation_endpoint,
        Some(format!("{url}/oauth2/revoke"))
    );
    assert_eq!(
        narrow.revocation_endpoint_auth_signing_alg_values_supported,
        CLIENT_ASSERTION_ALGORITHMS
    );
    assert_eq!(narrow.end_session_endpoint, None);
    assert_eq!(narrow.introspection_endpoint, None);
    assert!(
        narrow
            .introspection_endpoint_auth_methods_supported
            .is_empty()
    );
    assert!(
        narrow
            .introspection_endpoint_auth_signing_alg_values_supported
            .is_empty()
    );
    assert_eq!(narrow.device_authorization_endpoint, None);
    assert_eq!(narrow.registration_endpoint, None);
    assert!(narrow.dpop_signing_alg_values_supported.is_empty());
    assert!(!narrow.backchannel_logout_supported);
    assert!(narrow.authorization_response_iss_parameter_supported);

    let full = metadata(
        &signer,
        &Served {
            end_session: true,
            introspection: Some(AuthenticatedEndpoint {
                auth_methods: &["client_secret_basic"],
            }),
            device_authorization: true,
            registration: true,
            dpop: true,
            backchannel_logout: true,
            ..NARROW
        },
    )
    .unwrap();
    assert_eq!(
        full.end_session_endpoint,
        Some(format!("{url}/oauth2/end-session"))
    );
    assert_eq!(
        full.introspection_endpoint,
        Some(format!("{url}/oauth2/introspect"))
    );
    // A secret alone signs nothing, so no assertion algorithm is listed.
    assert!(
        full.introspection_endpoint_auth_signing_alg_values_supported
            .is_empty()
    );
    assert_eq!(
        full.device_authorization_endpoint,
        Some(format!("{url}/oauth2/device"))
    );
    assert_eq!(
        full.registration_endpoint,
        Some(format!("{url}/oauth2/register"))
    );
    assert!(!full.dpop_signing_alg_values_supported.is_empty());
    assert!(full.backchannel_logout_supported && full.backchannel_logout_session_supported);
}

/// Every advertised endpoint is under the issuer URL whatever its path
/// depth, and the issuer is copied byte for byte (no trailing slash added or
/// removed).
#[tokio::test]
async fn every_endpoint_is_under_the_issuer() {
    let (storage, org) = installation().await;
    let keys = key_manager();
    let deep = Url::parse("https://sid.example.com/auth").unwrap();
    let issuer = ensure_local_issuer(&storage, keys.as_ref(), &deep, org)
        .await
        .unwrap();
    let registry = IssuerRegistry::new(Arc::new(storage), keys);
    let signer = registry.signer(&issuer).await.unwrap();
    let m = metadata(
        &signer,
        &Served {
            end_session: true,
            introspection: Some(AuthenticatedEndpoint {
                auth_methods: &["private_key_jwt"],
            }),
            device_authorization: true,
            registration: true,
            ..NARROW
        },
    )
    .unwrap();
    let url = &issuer.canonical_url;
    assert_eq!(m.issuer, *url);
    let optional = [
        &m.userinfo_endpoint,
        &m.end_session_endpoint,
        &m.introspection_endpoint,
        &m.revocation_endpoint,
        &m.device_authorization_endpoint,
        &m.registration_endpoint,
    ]
    .map(|endpoint| endpoint.as_ref().expect("declared, so advertised"));
    for endpoint in [&m.authorization_endpoint, &m.token_endpoint, &m.jwks_uri]
        .into_iter()
        .chain(optional)
    {
        assert!(
            endpoint.starts_with(&format!("{url}/")),
            "{endpoint} is not under {url}"
        );
    }
}

/// An issuer that signs no RS256 publishes no Discovery: listing RS256
/// would promise signing the issuer cannot do, and OIDC Discovery 1.0 §3
/// requires it. Bug prevented: Discovery of an EdDSA-only issuer.
#[tokio::test]
async fn an_issuer_without_rs256_publishes_no_discovery() {
    let (storage, org) = installation().await;
    let keys = rustcrypto_key_manager();
    let issuer = ensure_local_issuer(&storage, keys.as_ref(), &base(), org)
        .await
        .unwrap();
    let registry = IssuerRegistry::new(Arc::new(storage), keys);
    let signer = registry.signer(&issuer).await.unwrap();
    assert_eq!(metadata(&signer, &NARROW), Err(NoRs256));
    assert_eq!(id_token_algorithms(&signer), Err(NoRs256));
}

/// The holder's grants: `given_name` and `email` shared with their reviewed
/// values (the email unverified when approved), and a `family_name` grant
/// recorded without a reviewed value.
fn approved() -> Vec<ReleasedClaim> {
    use sid_core::models::{ConsentMode, DisclosedValue};
    let mut consent =
        sid_core::models::ConsentRecord::new(sid_core::models::ProfileId::generate(), "rp");
    consent.grant_claim("given_name", ClaimType::Data, ConsentMode::Static);
    consent.grant_claim("email", ClaimType::Data, ConsentMode::Static);
    consent.grant_claim("family_name", ClaimType::Data, ConsentMode::Static);
    consent.grants[0].disclosed = Some(DisclosedValue {
        value: "Alice".into(),
        verified: None,
    });
    consent.grants[1].disclosed = Some(DisclosedValue {
        value: "alice@sid.example.com".into(),
        verified: Some(false),
    });
    consent
        .grants
        .into_iter()
        .filter_map(sid_core::models::ClaimGrant::released)
        .collect()
}

/// An email the holder approved is released only to a token whose scopes
/// ask for it: for `openid profile` UserInfo carries the approved name and
/// no email, even when the client registered a SID requirement for the email
/// (that affects the review and the SID result, not this endpoint;
/// auth/consent-flow.md, UserInfo for the identity already selected). Bug
/// prevented: UserInfo widened by the client's current registration.
#[test]
fn an_approved_email_is_released_only_to_its_scope() {
    let grants = approved();
    let profile = released("s".into(), "openid profile", &grants);
    assert_eq!(profile.given_name.as_deref(), Some("Alice"));
    assert_eq!((profile.email, profile.email_verified), (None, None));

    let email = released("s".into(), "openid email", &grants);
    assert_eq!(email.email.as_deref(), Some("alice@sid.example.com"));
    assert_eq!(email.email_verified, Some(false));
    assert_eq!(email.given_name, None);
}

/// UserInfo delivers only what the holder approved, for the claims the
/// token's scopes ask for (OIDC Core 1.0 §5.4): `openid` alone asks for
/// none, a grant without a reviewed value is left out, and with nothing
/// shared the answer is the `sub` alone.
#[test]
fn userinfo_releases_the_approved_values_only() {
    let grants = approved();
    let none = released("s".into(), "openid", &grants);
    assert_eq!(none.sub, "s");
    assert!(none.given_name.is_none() && none.email.is_none());

    let all = released("s".into(), "openid profile email phone", &grants);
    assert_eq!(all.given_name.as_deref(), Some("Alice"));
    assert!(
        all.family_name.is_none(),
        "granted without a reviewed value"
    );
    assert!(all.preferred_username.is_none() && all.phone_number.is_none());

    let nothing = released("s".into(), "openid profile email", &[]);
    assert_eq!(nothing.sub, "s");
    assert!(nothing.given_name.is_none() && nothing.email.is_none());
}

/// The JWK Set is read from the stored public keys: an issuer whose signing
/// keys this installation cannot open (a restore without its master key)
/// still publishes every key, newest first, so relying parties keep
/// verifying tokens signed before. Bug prevented: JWKS built by opening the
/// private keys, failing with them.
#[tokio::test]
async fn the_key_set_is_published_without_opening_a_signing_key() {
    let (storage, org) = installation().await;
    let issuer = ensure_local_issuer(&storage, key_manager().as_ref(), &base(), org)
        .await
        .unwrap();
    let stored = storage.oidc_issuer_signing_keys(issuer.id).await.unwrap();
    let registry = IssuerRegistry::new(Arc::new(storage), foreign_key_manager());
    registry
        .signer(&issuer)
        .await
        .expect_err("the keys of another master secret do not open");

    let published = published_key_set(&registry, &issuer).await.unwrap();
    let kids: Vec<&str> = published.keys.iter().map(|k| k.kid.as_str()).collect();
    let expected: Vec<&str> = stored.iter().rev().map(|k| k.key_id.as_str()).collect();
    assert_eq!(kids, expected);
    let rsa = &published.keys[0];
    assert_eq!((rsa.kty.as_str(), rsa.alg.as_str()), ("RSA", "RS256"));
    assert!(rsa.n.is_some() && rsa.e.is_some() && rsa.x.is_none());
    let okp = &published.keys[1];
    assert_eq!(
        (okp.kty.as_str(), okp.alg.as_str(), okp.crv.as_deref()),
        ("OKP", "EdDSA", Some("Ed25519"))
    );
    assert!(published.keys.iter().all(|k| k.r#use == "sig"));
}
