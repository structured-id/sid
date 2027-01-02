// SPDX-License-Identifier: AGPL-3.0-only
//! OIDC issuers of this installation.
//!
//! Tokens for an organization's applications are issued under that
//! organization's logical issuer: its stored canonical URL is `iss`, and they
//! are signed with the issuer's own key, never the installation's session key.
//! The issuer and its first key are created once, by whichever replica starts
//! first, and read back by every later start.

use std::sync::Arc;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use dashmap::DashMap;
use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::EncodePrivateKey;
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header, encode,
};
use rand::TryRng;
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use sid_core::models::{
    AuditEntry, IssuerAuthority, IssuerHandle, IssuerId, IssuerPublicKey, IssuerSigningKey,
    OidcIssuer, OrgId, SigningAlgorithm,
};
use sid_core::{Error as SidError, Result as SidResult};
use sid_keys::KeyManager;
use sid_plugin::{ClientResourceRegistry, IssuerStore, StorageBackend};
use url::Url;
use zeroize::Zeroizing;

use crate::jwt::{
    ACCESS_TOKEN_TYP, AccessTokenClaims, BACKCHANNEL_LOGOUT_EVENT, Jwk, JwkSet, LogoutTokenClaims,
};
use crate::sealed_secret;

/// The issuer URL of `handle` under `base`, the deployment's public URL:
/// `{base}/i/{handle}`, the form of a scoped issuer.
///
/// OIDC Discovery 1.0 §3 and RFC 8414 §2: an issuer is an `https` URL
/// without query or fragment. Plain `http` is accepted only on a loopback
/// host, for local development.
pub fn issuer_url(base: &Url, handle: &IssuerHandle) -> SidResult<String> {
    Ok(format!("{}/i/{}", base_url(base)?, handle.as_str()))
}

/// The issuer URL of an installation's base issuer: `base` itself, its
/// configured root origin (auth/oidc-issuer-model.md, stable issuer identity),
/// under the same rules as [`issuer_url`].
pub fn base_issuer_url(base: &Url) -> SidResult<String> {
    base_url(base)
}

/// Which issuer of an installation an issuer URL selects: the base issuer
/// at the installation's root, or a scoped issuer by its organization
/// segment `/i/{handle}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssuerSelector {
    Root,
    Scoped(IssuerHandle),
}

impl IssuerSelector {
    /// The selector as the installation's RPCs take it (`issuer_handle`,
    /// `GetOidcIssuerRequest.handle`): empty for the root-addressed base
    /// issuer, the handle otherwise.
    pub fn wire(&self) -> &str {
        match self {
            Self::Root => "",
            Self::Scoped(handle) => handle.as_str(),
        }
    }
}

/// The issuer `issuer`, an issuer URL, selects in its installation's
/// registry: `…/i/{handle}` that scoped issuer, any other URL the
/// root-addressed base issuer. The host is not compared: admitted domains and
/// the address a receiver reaches the installation at may differ from it, and
/// whether a URL is exactly the selected issuer is decided against the
/// registry's answer (oidc-issuer-model, issuer membership at the receiver).
/// A malformed segment, a longer path after it, a query, a fragment or what
/// is not a URL is `None`, never the base issuer.
pub fn select_issuer(issuer: &str) -> Option<IssuerSelector> {
    let url = Url::parse(issuer).ok()?;
    if !url.has_host() || url.query().is_some() || url.fragment().is_some() {
        return None;
    }
    match issuer.rsplit_once("/i/") {
        Some((location, segment)) if Url::parse(location).is_ok_and(|l| l.has_host()) => {
            Some(IssuerSelector::Scoped(IssuerHandle::parse(segment).ok()?))
        }
        _ => Some(IssuerSelector::Root),
    }
}

/// Whether `issuer` has the scoped form `…/i/{its handle}`; otherwise its
/// URL is its installation's root origin.
pub fn is_scoped(issuer: &OidcIssuer) -> bool {
    issuer
        .canonical_url
        .strip_suffix(issuer.handle.as_str())
        .is_some_and(|rest| rest.ends_with("/i/"))
}

/// The location the issuers of `issuer`'s installation are addressed under
/// (auth/oidc-issuer-model.md, stable issuer identity): a scoped issuer's URL
/// without its `/i/{handle}`, a root-addressed issuer's URL itself. Another
/// issuer the installation creates is `{location}/i/{handle}`, never below
/// the installation's own issuer path.
pub fn issuer_location(issuer: &OidcIssuer) -> SidResult<Url> {
    let location = if is_scoped(issuer) {
        issuer
            .canonical_url
            .strip_suffix(issuer.handle.as_str())
            .and_then(|rest| rest.strip_suffix("/i/"))
            .unwrap_or(&issuer.canonical_url)
    } else {
        &issuer.canonical_url
    };
    Url::parse(location).map_err(|e| {
        SidError::Validation(format!(
            "issuer {} is not addressed at a URL: {e}",
            issuer.id
        ))
    })
}

/// The address `issuer` is entered at, its admitted endpoint mount: on a
/// shared host (`shared`, the exact origin the installation is served on)
/// a scoped issuer's addressed mount there, `{shared}/i/{handle}`, whatever
/// its canonical URL; otherwise its canonical URL. The entry address is no
/// protocol identity: the canonical `iss` stays the issuer's URL wherever
/// the issuer is entered.
pub fn entry_mount(issuer: &OidcIssuer, shared: Option<&url::Origin>) -> String {
    match shared {
        Some(origin) if is_scoped(issuer) => {
            format!("{}/i/{}", origin.ascii_serialization(), issuer.handle)
        }
        _ => issuer.canonical_url.clone(),
    }
}

/// `base` without a trailing slash, when it is a valid issuer location.
fn base_url(base: &Url) -> SidResult<String> {
    let loopback = matches!(base.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    match base.scheme() {
        "https" => {}
        "http" if loopback => {}
        other => {
            return Err(SidError::Validation(format!(
                "issuer URL must use https, not {other}"
            )));
        }
    }
    if base.query().is_some() || base.fragment().is_some() {
        return Err(SidError::Validation(
            "issuer URL must not have a query or fragment".into(),
        ));
    }
    Ok(base.as_str().trim_end_matches('/').to_owned())
}

/// Where an issuer's canonical URL lives under the deployment's base URL;
/// the provisioning owner chooses it (auth/oidc-issuer-model.md, stable
/// issuer identity and current entry addresses).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IssuerAddress {
    /// The configured root origin: an installation's base issuer, standalone
    /// CE/EE or platform EE.
    Root,
    /// `/i/<handle>` under it: a hosted organization, an additional contour
    /// or a recipient this installation issues to.
    Scoped,
}

/// The issuer this installation's authority keeps for `org`, scoped under
/// `base` (`{base}/i/{handle}`), created with its first signing key on first
/// use. A later call keeps the stored one, whatever `base` it is given: the
/// issuer URL changes only by migration.
pub async fn ensure_local_issuer(
    storage: &dyn IssuerStore,
    keys: &dyn KeyManager,
    base: &Url,
    org: OrgId,
) -> SidResult<OidcIssuer> {
    ensure_issuer(storage, keys, base, org, IssuerAddress::Scoped).await
}

/// The installation's base issuer for its own organization `org`, at the
/// root origin `base` itself, created with its first signing key on the
/// first start. Its record still holds a handle, its registry and cookie
/// discriminator. A later start keeps the stored issuer and its URL, whatever
/// `base` it is given and whichever form it was created in: the issuer URL
/// changes only by migration.
pub async fn ensure_base_issuer(
    storage: &dyn IssuerStore,
    keys: &dyn KeyManager,
    base: &Url,
    org: OrgId,
) -> SidResult<OidcIssuer> {
    ensure_issuer(storage, keys, base, org, IssuerAddress::Root).await
}

async fn ensure_issuer(
    storage: &dyn IssuerStore,
    keys: &dyn KeyManager,
    base: &Url,
    org: OrgId,
    address: IssuerAddress,
) -> SidResult<OidcIssuer> {
    if let Some(issuer) = storage.oidc_issuer_for(IssuerAuthority::Local, org).await? {
        return Ok(issuer);
    }
    let handle = IssuerHandle::generate();
    let canonical_url = match address {
        IssuerAddress::Root => base_issuer_url(base)?,
        IssuerAddress::Scoped => issuer_url(base, &handle)?,
    };
    let issuer = OidcIssuer {
        id: sid_core::models::IssuerId::generate(),
        canonical_url,
        handle,
        authority: IssuerAuthority::Local,
        recipient_org: org,
        created_at: jiff::Timestamp::now(),
    };
    // The first key of each algorithm signs from the start: EdDSA for the
    // issuer's own tokens, RS256 for ID tokens of clients that expect it,
    // when the host's selected operations generate RSA keys. A generation
    // that fails fails the issuer's creation; it is not taken for its absence.
    let mut first_keys =
        vec![new_signing_key(keys, &issuer, 1, SigningAlgorithm::EdDSA, true).await?];
    if keys.rsa_key_generation().is_some() {
        first_keys.push(new_signing_key(keys, &issuer, 2, SigningAlgorithm::Rs256, true).await?);
    }
    // Replicas starting together race here: the first insert is kept and
    // every one of them reads that one back below.
    storage
        .insert_oidc_issuer(
            &issuer,
            &first_keys,
            AuditEntry::system("oidc_issuer.created", issuer.id.to_string()).into(),
        )
        .await?;
    storage
        .oidc_issuer_for(IssuerAuthority::Local, org)
        .await?
        .ok_or_else(|| SidError::Storage("oidc issuer missing right after it was stored".into()))
}

/// The UserInfo endpoint of the issuer at `issuer_url`, advertised in its
/// discovery document; also the resource indicator of its UserInfo resource.
pub fn userinfo_endpoint(issuer_url: &str) -> String {
    format!("{issuer_url}/userinfo")
}

/// The token endpoint of the issuer at `issuer_url`, advertised in its
/// discovery document; also the audience of client assertions for it
/// (RFC 7523 §3).
pub fn token_endpoint(issuer_url: &str) -> String {
    format!("{issuer_url}/oauth2/token")
}

/// Scopes the UserInfo resource understands (OIDC Core 1.0 §5.4).
const USERINFO_SCOPES: [&str; 5] = ["openid", "profile", "email", "phone", "address"];

/// The registered UserInfo resource of `issuer`, created on first use in the
/// system project. An OIDC-only client selects it explicitly as its token
/// target; its existence gives no client access (auth/oauth-resource-model.md).
pub async fn ensure_userinfo_resource(
    storage: &dyn StorageBackend,
    issuer: &OidcIssuer,
) -> SidResult<sid_core::models::ProtectedResource> {
    ensure_issuer_resource(
        storage,
        issuer,
        "OIDC UserInfo",
        &userinfo_endpoint(&issuer.canonical_url),
        &USERINFO_SCOPES,
        "userinfo_resource.created",
    )
    .await
}

/// The SCIM 2.0 base URL of the issuer at `issuer_url` (RFC 7644 §3.13):
/// also the resource indicator of its SCIM directory resource.
pub fn scim_endpoint(issuer_url: &str) -> String {
    format!("{issuer_url}/scim/v2")
}

/// The registered SCIM directory resource of `issuer`, created on first use
/// in the system project. Provisioning connectors hold their roles on it, and
/// a connector's token targets it; its scopes are the SCIM actions.
pub async fn ensure_scim_resource(
    storage: &dyn StorageBackend,
    issuer: &OidcIssuer,
) -> SidResult<sid_core::models::ProtectedResource> {
    ensure_issuer_resource(
        storage,
        issuer,
        "SCIM directory",
        &scim_endpoint(&issuer.canonical_url),
        &sid_core::models::SCIM_ACTIONS,
        "scim_resource.created",
    )
    .await
}

/// The authorization API of the issuer at `issuer_url`: the resource
/// indicator a permission checker's own token targets (D054).
pub fn authorization_api_endpoint(issuer_url: &str) -> String {
    format!("{issuer_url}/authz")
}

/// The registered authorization API resource of `issuer`, created on first
/// use in the system project. A service asking about others' permissions
/// authenticates with a token for it; its existence grants nobody anything,
/// the checker role on each target resource does.
pub async fn ensure_authorization_api_resource(
    storage: &dyn StorageBackend,
    issuer: &OidcIssuer,
) -> SidResult<sid_core::models::ProtectedResource> {
    ensure_issuer_resource(
        storage,
        issuer,
        "Authorization API",
        &authorization_api_endpoint(&issuer.canonical_url),
        &[
            sid_core::models::AUTHZ_CHECK,
            sid_core::models::AUTHZ_ADMINISTER,
        ],
        "authorization_api_resource.created",
    )
    .await
}

/// The enrollment API of the issuer at `issuer_url`: the resource indicator
/// an invite-issuing service's own token targets, and a user's sign-in to an
/// application that reads which invite was accepted in it.
pub fn enrollment_api_endpoint(issuer_url: &str) -> String {
    format!("{issuer_url}/enrollment")
}

/// The registered enrollment API resource of `issuer`, created on first use
/// in the system project. A service issuing invites authenticates with a
/// token for it and holds the invite actions on it; its existence grants
/// nobody anything.
pub async fn ensure_enrollment_api_resource(
    storage: &dyn StorageBackend,
    issuer: &OidcIssuer,
) -> SidResult<sid_core::models::ProtectedResource> {
    ensure_issuer_resource(
        storage,
        issuer,
        "Enrollment API",
        &enrollment_api_endpoint(&issuer.canonical_url),
        &sid_core::models::ENROLLMENT_API_SCOPES,
        "enrollment_api_resource.created",
    )
    .await
}

/// The signing-key API of the issuer at `issuer_url`: the resource indicator
/// a managing service's own token targets to administer that issuer's
/// token-signing keys.
pub fn signing_key_api_endpoint(issuer_url: &str) -> String {
    format!("{issuer_url}/signing-keys")
}

/// The registered signing-key API resource of `issuer`, created on first use
/// in the system project. A managing service authenticates with a token for
/// it and holds the signing-key actions on it; it reaches only this issuer's
/// keys, and its existence grants nobody anything.
pub async fn ensure_signing_key_api_resource(
    storage: &dyn StorageBackend,
    issuer: &OidcIssuer,
) -> SidResult<sid_core::models::ProtectedResource> {
    ensure_issuer_resource(
        storage,
        issuer,
        "Signing key API",
        &signing_key_api_endpoint(&issuer.canonical_url),
        &sid_core::models::SIGNING_KEY_ACTIONS,
        "signing_key_api_resource.created",
    )
    .await
}

/// The resource of `issuer` at `endpoint`, registered with `scopes` under a
/// system application named `name` when it does not exist yet, the
/// registration audited as `audit_action`; the stored one otherwise,
/// including when another replica registered it first, holding every one of
/// `scopes`. Its existence grants nobody anything.
pub async fn ensure_issuer_resource(
    storage: &dyn StorageBackend,
    issuer: &OidcIssuer,
    name: &str,
    endpoint: &str,
    scopes: &[&str],
    audit_action: &str,
) -> SidResult<sid_core::models::ProtectedResource> {
    use sid_core::models::{
        Application, ApplicationId, ProjectId, ProtectedResource, ResourceId, ResourceIndicator,
        ResourceState,
    };
    let indicator = ResourceIndicator::parse(endpoint).map_err(|e| {
        SidError::Internal(format!("{name} endpoint is no resource indicator: {e}"))
    })?;
    let now = jiff::Timestamp::now();
    let app = Application {
        id: ApplicationId::generate(),
        project_id: ProjectId::SYSTEM,
        name: name.to_owned(),
        system: None,
        // The installation serves it itself.
        operated_by_organization: true,
        pages: None,
        revision: 0,
        created_at: now,
        updated_at: now,
    };
    let resource = ProtectedResource {
        id: ResourceId::generate(),
        application_id: Some(app.id),
        issuer_id: issuer.id,
        indicator: indicator.clone(),
        scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
        state: ResourceState::Active,
        revision: 0,
        created_at: now,
        updated_at: now,
    };
    ensure_resource(storage, issuer, &indicator, scopes, name, || async {
        storage
            .ensure_system_project(AuditEntry::system("project.ensure", "system").into())
            .await?;
        storage
            .create_application(
                &app,
                None,
                Some(&resource),
                AuditEntry::system(audit_action, issuer.id.to_string()).into(),
            )
            .await
    })
    .await
}

/// The issuer API resource `indicator` names under `issuer`, holding every
/// one of `scopes`: the stored one, or the one `create` records when none
/// is stored. Replicas racing to create it keep the first (`create` may
/// answer `Conflict`), and every one reads that back. Whatever is read, up
/// front or back, is reconciled with these scopes ([`with_actions`]); a
/// retired one is left as it is. Only the record and its transaction are
/// the host's.
pub async fn ensure_resource<F, Fut>(
    registry: &dyn ClientResourceRegistry,
    issuer: &OidcIssuer,
    indicator: &sid_core::models::ResourceIndicator,
    scopes: &[&str],
    name: &str,
    create: F,
) -> SidResult<sid_core::models::ProtectedResource>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = SidResult<()>>,
{
    let stored = match registry
        .protected_resource_by_indicator(issuer.id, indicator)
        .await?
    {
        Some(stored) => stored,
        None => {
            match create().await {
                Ok(()) | Err(SidError::Conflict(_)) => {}
                Err(e) => return Err(e),
            }
            registry
                .protected_resource_by_indicator(issuer.id, indicator)
                .await?
                .ok_or_else(|| {
                    SidError::Storage(format!("{name} resource missing right after it was stored"))
                })?
        }
    };
    with_actions(registry, issuer, indicator, stored, scopes, name).await
}

/// `stored`, the registered resource of an issuer API, holding every action
/// of this release (`scopes`): a token for it carries only the scopes the
/// resource grants, so an action a release adds must reach the resource an
/// earlier release registered. Actions it holds already are kept: a replica
/// of an older release in a rolling update or a rollback must not strip an
/// action newer replicas serve, and one no handler checks is inert. The
/// update applies only at the stored revision, so replicas starting together
/// agree; a retired resource is left as it is. Only the resource's own
/// capability changes: no client's access or holder's consent widens.
pub async fn with_actions(
    storage: &dyn ClientResourceRegistry,
    issuer: &OidcIssuer,
    indicator: &sid_core::models::ResourceIndicator,
    mut stored: sid_core::models::ProtectedResource,
    scopes: &[&str],
    name: &str,
) -> SidResult<sid_core::models::ProtectedResource> {
    use sid_core::models::ResourceState;
    // Each failed attempt means another replica moved the revision on; the
    // re-read then holds its update, which contains these actions too.
    for _ in 0..4 {
        let missing: Vec<String> = scopes
            .iter()
            .filter(|s| !stored.scopes.iter().any(|held| held == *s))
            .map(|s| (*s).to_owned())
            .collect();
        if missing.is_empty() || stored.state == ResourceState::Retired {
            return Ok(stored);
        }
        let mut updated = stored.clone();
        updated.scopes.extend(missing);
        updated.updated_at = jiff::Timestamp::now();
        let audit = AuditEntry::system("issuer_resource.actions_added", issuer.id.to_string());
        storage
            .update_protected_resource(&updated, audit.into())
            .await?;
        stored = storage
            .protected_resource_by_indicator(issuer.id, indicator)
            .await?
            .ok_or_else(|| SidError::Storage(format!("{name} resource missing while updated")))?;
    }
    Err(SidError::Conflict(format!(
        "{name} resource kept changing while its actions were added"
    )))
}

/// How long a client may keep an issuer's JWKS: one policy for the header
/// the JWKS endpoint sends and for the publication interval a Standby key
/// waits before it may sign, so no client holding a served copy meets an
/// unknown `kid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JwksCachePolicy {
    /// RFC 9111 §5.2.2.1 `max-age`.
    pub max_age: std::time::Duration,
    /// RFC 5861 §3 `stale-while-revalidate`: a cache may still serve the old
    /// copy this much longer while it fetches a new one.
    pub stale_while_revalidate: std::time::Duration,
}

impl JwksCachePolicy {
    /// The policy of this release's JWKS endpoints.
    pub const DEFAULT: Self = Self {
        max_age: std::time::Duration::from_secs(3600),
        stale_while_revalidate: std::time::Duration::from_secs(600),
    };

    /// The `Cache-Control` value of a JWKS response.
    pub fn header(&self) -> String {
        format!(
            "public, max-age={}, stale-while-revalidate={}",
            self.max_age.as_secs(),
            self.stale_while_revalidate.as_secs()
        )
    }

    /// How long a key must have been published before it may sign: the
    /// longest a copy served before it was published can still be used.
    pub fn publication_window(&self) -> jiff::SignedDuration {
        jiff::SignedDuration::try_from(self.max_age + self.stale_while_revalidate)
            .expect("the JWKS cache lifetime fits a signed duration")
    }
}

/// A fresh Ed25519 key for `issuer`, generation `generation`, its private
/// half sealed under `keys`; it signs from creation when `active`, else it
/// waits as Standby.
/// `at` as the stores keep it, to the microsecond: a key's times answered
/// before its commit then equal the ones read back after it, on a clock of
/// any resolution.
fn stored_instant(at: jiff::Timestamp) -> jiff::Timestamp {
    at.round(
        jiff::TimestampRound::new()
            .smallest(jiff::Unit::Microsecond)
            .mode(jiff::RoundMode::Trunc),
    )
    .expect("truncating an instant stays representable")
}

async fn new_signing_key(
    keys: &dyn KeyManager,
    issuer: &OidcIssuer,
    generation: u32,
    algorithm: SigningAlgorithm,
    active: bool,
) -> SidResult<IssuerSigningKey> {
    // The private half as sealed: an Ed25519 seed, or an RSA key as PKCS#8.
    let (public_key, private_key): (IssuerPublicKey, Zeroizing<Vec<u8>>) = match algorithm {
        SigningAlgorithm::EdDSA => {
            let mut seed = Zeroizing::new([0u8; 32]);
            rand::rngs::SysRng
                .try_fill_bytes(seed.as_mut())
                .map_err(|e| SidError::Internal(format!("operating system random source: {e}")))?;
            let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
            (
                IssuerPublicKey::Ed25519(public),
                Zeroizing::new(seed.to_vec()),
            )
        }
        SigningAlgorithm::Rs256 => {
            // The host's selected operations generate it; without them this
            // installation makes no RSA key, which only this request needs.
            let generation = keys.rsa_key_generation().ok_or_else(|| {
                SidError::Validation(
                    "the host's cryptographic provider generates no RSA signing key".into(),
                )
            })?;
            let generated = generation
                .generate_rsa_2048()
                .map_err(|e| SidError::Internal(format!("generating issuer RSA key: {e}")))?;
            (
                IssuerPublicKey::Rsa {
                    modulus: generated.modulus,
                    exponent: generated.exponent,
                },
                generated.pkcs8_der,
            )
        }
    };
    let sealed_private_key = sealed_secret::seal(
        keys,
        &IssuerSigningKey::sealing_context(issuer.id, generation),
        &private_key,
    )
    .await
    .map_err(|e| SidError::Internal(format!("sealing issuer signing key: {e}")))?;
    let created_at = stored_instant(jiff::Timestamp::now());
    Ok(IssuerSigningKey {
        issuer_id: issuer.id,
        generation,
        key_id: key_id(&public_key),
        public_key,
        sealed_private_key,
        created_at,
        // A first key signs from its issuer's creation, so no window applies
        // to it; a Standby key's publication is recorded once it is stored.
        published_at: active.then_some(created_at),
        activated_at: active.then_some(created_at),
    })
}

/// The JWS `kid` of a public key: the SHA-256 of the Ed25519 key, or of the
/// RSA modulus followed by its exponent, base64url. The key kinds have
/// different lengths, so the two never name each other's keys.
fn key_id(public_key: &IssuerPublicKey) -> String {
    let mut digest = Sha256::new();
    match public_key {
        IssuerPublicKey::Ed25519(key) => digest.update(key),
        IssuerPublicKey::Rsa { modulus, exponent } => {
            digest.update(modulus);
            digest.update(exponent);
        }
    }
    URL_SAFE_NO_PAD.encode(digest.finalize())
}

/// The JWK publishing `key` under its `kid` for its algorithm.
fn public_jwk(key: &IssuerSigningKey) -> Jwk {
    match &key.public_key {
        IssuerPublicKey::Ed25519(x) => Jwk::Okp {
            use_field: "sig".into(),
            alg: SigningAlgorithm::EdDSA.as_str().into(),
            kid: key.key_id.clone(),
            crv: "Ed25519".into(),
            x: URL_SAFE_NO_PAD.encode(x),
        },
        IssuerPublicKey::Rsa { modulus, exponent } => Jwk::Rsa {
            use_field: "sig".into(),
            alg: SigningAlgorithm::Rs256.as_str().into(),
            kid: key.key_id.clone(),
            n: URL_SAFE_NO_PAD.encode(modulus),
            e: URL_SAFE_NO_PAD.encode(exponent),
        },
    }
}

/// One algorithm's Active key, opened for signing.
struct ActiveKey {
    algorithm: SigningAlgorithm,
    generation: u32,
    key_id: String,
    encoding_key: EncodingKey,
}

/// Signs tokens as one issuer, with the Active key of the algorithm each
/// token needs, and publishes the issuer's public keys.
pub struct IssuerSigner {
    issuer: OidcIssuer,
    /// The Active key of each algorithm the issuer has one for and the host's
    /// provider signs with.
    active: Vec<ActiveKey>,
    /// The Active generation of each algorithm it was opened from, signing
    /// or not, to tell whether it still matches the store.
    opened_from: Vec<(SigningAlgorithm, u32)>,
    jwks: JwkSet,
}

impl std::fmt::Debug for IssuerSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuerSigner")
            .field("issuer", &self.issuer.canonical_url)
            .field(
                "active",
                &self
                    .active
                    .iter()
                    .map(|key| (key.algorithm.as_str(), key.key_id.as_str()))
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// Open the Active `key` of `issuer` under `keys` for signing, checking the
/// private key against its stored public key; `None` for an RSA key the
/// host's JWT provider signs nothing with.
async fn open_active(
    keys: &dyn KeyManager,
    issuer: &OidcIssuer,
    key: &IssuerSigningKey,
) -> SidResult<Option<ActiveKey>> {
    let opened = sealed_secret::open(
        keys,
        &IssuerSigningKey::sealing_context(issuer.id, key.generation),
        &key.sealed_private_key,
    )
    .await
    .map_err(|e| {
        SidError::Internal(format!(
            "cannot open signing key {} of issuer {}: {e}",
            key.generation, issuer.id
        ))
    })?;
    let mismatch = || {
        SidError::Internal(format!(
            "issuer {} signing key {} does not match its stored public key",
            issuer.id, key.generation
        ))
    };
    let encoding_key = match &key.public_key {
        IssuerPublicKey::Ed25519(public) => {
            let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
                opened
                    .secret
                    .as_slice()
                    .try_into()
                    .map_err(|_| mismatch())?,
            );
            let signing_key = SigningKey::from_bytes(&seed);
            if signing_key.verifying_key().to_bytes() != *public {
                return Err(mismatch());
            }
            let der = signing_key
                .to_pkcs8_der()
                .map_err(|e| SidError::Internal(format!("encoding issuer signing key: {e}")))?;
            EncodingKey::from_ed_der(der.as_bytes())
        }
        IssuerPublicKey::Rsa { modulus, exponent } => {
            let (n, e) = sid_crypto::rsa_key::rsa_public_components(&opened.secret)
                .map_err(|_| mismatch())?;
            if (&n, &e) != (modulus, exponent) {
                return Err(mismatch());
            }
            // The signer takes the PKCS#1 key inside the stored PKCS#8.
            let pkcs1 =
                sid_crypto::rsa_key::rsa_pkcs1_der(&opened.secret).map_err(|_| mismatch())?;
            let encoding_key = EncodingKey::from_rsa_der(&pkcs1);
            // The host's JWT provider reads the whole private key as it builds
            // a signer: a key it refuses is no key of this issuer, and a
            // provider that signs no RS256 leaves the key unused for signing.
            let provider = jsonwebtoken::crypto::CryptoProvider::try_get_default()
                .ok_or_else(|| SidError::Internal("no JWT provider is selected".into()))?;
            let signer = match (provider.signer_factory)(&Algorithm::RS256, &encoding_key) {
                Ok(signer) => signer,
                Err(e) if *e.kind() == jsonwebtoken::errors::ErrorKind::InvalidAlgorithm => {
                    return Ok(None);
                }
                Err(_) => return Err(mismatch()),
            };
            // A key can parse and still not sign: a signature it makes must
            // verify under the stored public key, both by the same provider.
            const PROBE: &[u8] = b"sid issuer RS256 key check";
            let signature = jsonwebtoken::signature::Signer::try_sign(signer.as_ref(), PROBE)
                .map_err(|_| mismatch())?;
            let public = DecodingKey::from_rsa_raw_components(modulus, exponent);
            let verifier =
                (provider.verifier_factory)(&Algorithm::RS256, &public).map_err(|_| mismatch())?;
            jsonwebtoken::signature::Verifier::verify(verifier.as_ref(), PROBE, &signature)
                .map_err(|_| mismatch())?;
            encoding_key
        }
    };
    Ok(Some(ActiveKey {
        algorithm: key.algorithm(),
        generation: key.generation,
        key_id: key.key_id.clone(),
        encoding_key,
    }))
}

impl IssuerSigner {
    /// The signer of `issuer`, opening its Active key: the highest activated
    /// generation, never a Standby key above it.
    ///
    /// Fails when the issuer has no active key or it cannot be opened (a
    /// restore without the master key): no replacement key is created, so
    /// no token is ever signed by a key the issuer's published set lacks.
    pub async fn load(
        storage: &dyn IssuerStore,
        keys: &dyn KeyManager,
        issuer: OidcIssuer,
    ) -> SidResult<Self> {
        let stored = storage.oidc_issuer_signing_keys(issuer.id).await?;
        Self::open(keys, issuer, &stored).await
    }

    /// The signer of `issuer` over its `stored` keys, oldest generation first:
    /// it signs with each algorithm's Active key and publishes every stored
    /// one. An issuer must have an Active EdDSA key, its tokens' default.
    async fn open(
        keys: &dyn KeyManager,
        issuer: OidcIssuer,
        stored: &[IssuerSigningKey],
    ) -> SidResult<Self> {
        if IssuerSigningKey::active(stored, SigningAlgorithm::EdDSA).is_none() {
            return Err(SidError::Internal(format!(
                "issuer {} has no active signing key",
                issuer.id
            )));
        }
        let mut active = Vec::new();
        let mut opened_from = Vec::new();
        for algorithm in [SigningAlgorithm::EdDSA, SigningAlgorithm::Rs256] {
            if let Some(key) = IssuerSigningKey::active(stored, algorithm) {
                opened_from.push((algorithm, key.generation));
                if let Some(opened) = open_active(keys, &issuer, key).await? {
                    active.push(opened);
                }
            }
        }
        Ok(Self {
            active,
            opened_from,
            jwks: JwkSet {
                keys: stored.iter().map(public_jwk).collect(),
            },
            issuer,
        })
    }

    /// The Active generation of each algorithm, to tell whether a cached
    /// signer still matches the store.
    fn active_generations(&self) -> Vec<(SigningAlgorithm, u32)> {
        self.opened_from.clone()
    }

    pub fn issuer(&self) -> &OidcIssuer {
        &self.issuer
    }

    /// Whether this issuer signs ID tokens with `algorithm`: it holds an
    /// Active key of it that the host's provider signs with.
    pub fn signs(&self, algorithm: SigningAlgorithm) -> bool {
        self.active.iter().any(|key| key.algorithm == algorithm)
    }

    /// The issuer's public keys, every generation, for its JWKS endpoint.
    pub fn jwks(&self) -> &JwkSet {
        &self.jwks
    }

    /// Sign `claims` with the Active EdDSA key, naming it in `kid`; `typ` sets
    /// the JWS type (`logout+jwt` for a logout token). Access, logout and
    /// other issuer tokens keep this algorithm.
    pub fn sign<T: Serialize>(&self, typ: Option<&str>, claims: &T) -> SidResult<String> {
        self.sign_as(SigningAlgorithm::EdDSA, typ, claims)
    }

    /// Sign `claims` with the Active key of `algorithm`, as an ID token is
    /// signed with the algorithm agreed for its client. Without an Active key
    /// of that algorithm nothing is signed: no other algorithm stands in.
    pub fn sign_as<T: Serialize>(
        &self,
        algorithm: SigningAlgorithm,
        typ: Option<&str>,
        claims: &T,
    ) -> SidResult<String> {
        let key = self
            .active
            .iter()
            .find(|key| key.algorithm == algorithm)
            .ok_or_else(|| {
                SidError::Internal(format!(
                    "issuer {} has no active {} signing key",
                    self.issuer.id,
                    algorithm.as_str()
                ))
            })?;
        let mut header = Header::new(match algorithm {
            SigningAlgorithm::EdDSA => Algorithm::EdDSA,
            SigningAlgorithm::Rs256 => Algorithm::RS256,
        });
        header.kid = Some(key.key_id.clone());
        if let Some(typ) = typ {
            header.typ = Some(typ.to_owned());
        }
        encode(&header, claims, &key.encoding_key)
            .map_err(|e| SidError::Internal(format!("signing token as issuer: {e}")))
    }
}

impl crate::jwt::TokenSigner for IssuerSigner {
    fn iss(&self) -> &str {
        &self.issuer.canonical_url
    }

    fn sign_claims<T: Serialize>(&self, typ: Option<&str>, claims: &T) -> SidResult<String> {
        self.sign(typ, claims)
    }

    fn sign_claims_as<T: Serialize>(
        &self,
        algorithm: SigningAlgorithm,
        typ: Option<&str>,
        claims: &T,
    ) -> SidResult<String> {
        self.sign_as(algorithm, typ, claims)
    }
}

/// Verifies tokens of one issuer: its exact `iss` and only its own keys,
/// chosen by `kid`. A key of any other issuer is unknown here.
pub struct IssuerVerifier {
    issuer: String,
    keys: Vec<(String, SigningAlgorithm, DecodingKey)>,
}

/// The JWS algorithm `algorithm` names.
const fn jws(algorithm: SigningAlgorithm) -> Algorithm {
    match algorithm {
        SigningAlgorithm::EdDSA => Algorithm::EdDSA,
        SigningAlgorithm::Rs256 => Algorithm::RS256,
    }
}

/// The issuer's own tokens other than ID tokens are signed with EdDSA.
const ISSUER_TOKEN: &[SigningAlgorithm] = &[SigningAlgorithm::EdDSA];

impl std::fmt::Debug for IssuerVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuerVerifier")
            .field("issuer", &self.issuer)
            .field("keys", &self.keys.len())
            .finish()
    }
}

impl IssuerVerifier {
    /// A verifier for `issuer` (its exact identifier) holding `keys` as
    /// (`kid`, public key) pairs.
    pub fn new(issuer: String, keys: impl IntoIterator<Item = (String, IssuerPublicKey)>) -> Self {
        let keys = keys
            .into_iter()
            .map(|(kid, public_key)| {
                let decoding = match &public_key {
                    IssuerPublicKey::Ed25519(key) => DecodingKey::from_ed_der(key),
                    IssuerPublicKey::Rsa { modulus, exponent } => {
                        DecodingKey::from_rsa_raw_components(modulus, exponent)
                    }
                };
                (kid, public_key.algorithm(), decoding)
            })
            .collect();
        Self { issuer, keys }
    }

    /// The issuer identifier this verifier accepts.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Whether this verifier holds the key named `kid`.
    pub fn knows(&self, kid: &str) -> bool {
        self.keys.iter().any(|(known, _, _)| known == kid)
    }

    /// Validate an access token this issuer gave an application and return
    /// its claims: typed `at+jwt`, naming its client, whose `aud` includes
    /// that client (RFC 9068 §2.1, §2.2, §4). Another token of this issuer
    /// (an ID or logout token) is refused. Whether the token was issued to a
    /// particular receiver is the receiver's check against `aud`.
    pub fn validate_access_token(&self, token: &str) -> SidResult<AccessTokenClaims> {
        let refused = |why: &str| SidError::AuthenticationFailed(format!("Invalid token: {why}"));
        // RFC 9068 §4: `at+jwt` or `application/at+jwt`; media types compare
        // case-insensitively (RFC 2045 §5.1).
        let typ = decode_header(token)
            .map_err(|e| refused(&e.to_string()))?
            .typ
            .unwrap_or_default();
        let typ = typ.strip_prefix("application/").unwrap_or(&typ);
        if !typ.eq_ignore_ascii_case(ACCESS_TOKEN_TYP) {
            return Err(refused("not an access token"));
        }
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_issuer(&[&self.issuer]);
        validation.validate_aud = false;
        validation.set_required_spec_claims(&["sub", "iss", "exp", "iat", "aud"]);
        let claims: AccessTokenClaims = self.decode(token, ISSUER_TOKEN, &validation)?;
        // RFC 9068 §2.2: an audience and the requesting client, which is no
        // audience of the token by requesting it.
        if claims.aud.is_empty() {
            return Err(refused("names no audience"));
        }
        if claims.client_id.is_none() {
            return Err(refused("names no client"));
        }
        Ok(claims)
    }

    /// A token of this issuer as the resource `audience` accepts it: an
    /// access token (see [`Self::validate_access_token`]) whose `aud` names
    /// that resource (RFC 9068 §4). A token for another resource is refused.
    pub fn validate_access_token_for(
        &self,
        token: &str,
        audience: &str,
    ) -> SidResult<AccessTokenClaims> {
        let claims = self.validate_access_token(token)?;
        if !claims.aud.iter().any(|aud| aud == audience) {
            return Err(SidError::AuthenticationFailed(
                "Invalid token: issued for another resource".into(),
            ));
        }
        Ok(claims)
    }

    /// Verify a token of this issuer into `T`: signature by one of its keys,
    /// exact `iss`, expiry, `sub`. The audience is the caller's to check,
    /// since it depends on who receives the token.
    pub fn verify_claims<T: DeserializeOwned>(&self, token: &str) -> SidResult<T> {
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_issuer(&[&self.issuer]);
        validation.validate_aud = false;
        validation.set_required_spec_claims(&["exp", "iss", "sub"]);
        self.decode(token, ISSUER_TOKEN, &validation)
    }

    /// An ID token of this issuer given back as `id_token_hint` (OIDC
    /// RP-Initiated Logout 1.0 §2): its signature, exact `iss`, audience and
    /// session, and a JWT of the ID token's type rather than an access or
    /// logout token. An expired one is accepted, as §2 asks: it names a
    /// session and a client, and authenticates nobody.
    pub fn validate_id_token_hint(&self, token: &str) -> SidResult<crate::jwt::IdTokenClaims> {
        let refused = |why: &str| SidError::AuthenticationFailed(format!("Invalid token: {why}"));
        let typ = decode_header(token)
            .map_err(|e| refused(&e.to_string()))?
            .typ
            .unwrap_or_default();
        if !typ.is_empty() && !typ.eq_ignore_ascii_case("JWT") {
            return Err(refused("not an ID token"));
        }
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_issuer(&[&self.issuer]);
        validation.validate_aud = false;
        validation.validate_exp = false;
        validation.set_required_spec_claims(&["iss", "sub", "aud"]);
        // A hint names a session; it is accepted in whichever algorithm the
        // issuer signed it for its client.
        let claims: crate::jwt::IdTokenClaims = self.decode(
            token,
            &[SigningAlgorithm::EdDSA, SigningAlgorithm::Rs256],
            &validation,
        )?;
        if claims.sid.is_none() {
            return Err(refused("names no session"));
        }
        Ok(claims)
    }

    /// The ID token of `client_id`'s own code redemption, as that client
    /// validates it (OIDC Core 1.0 §3.1.3.7): signed by this issuer with its
    /// exact `iss` in the `algorithm` agreed at the client's registration
    /// (item 7), live, of the ID token's type, for exactly this client, and
    /// carrying the `nonce` the client sent, which binds it to that sign-in
    /// (§3.1.2.1).
    pub fn validate_id_token(
        &self,
        token: &str,
        client_id: &str,
        nonce: &str,
        algorithm: SigningAlgorithm,
    ) -> SidResult<crate::jwt::IdTokenClaims> {
        let refused = |why: &str| SidError::AuthenticationFailed(format!("Invalid token: {why}"));
        let typ = decode_header(token)
            .map_err(|e| refused(&e.to_string()))?
            .typ
            .unwrap_or_default();
        if !typ.is_empty() && !typ.eq_ignore_ascii_case("JWT") {
            return Err(refused("not an ID token"));
        }
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[client_id]);
        validation.set_required_spec_claims(&["iss", "sub", "aud", "exp", "iat"]);
        let claims: crate::jwt::IdTokenClaims = self.decode(token, &[algorithm], &validation)?;
        if claims.nonce.as_deref() != Some(nonce) {
            return Err(refused("nonce of another sign-in"));
        }
        Ok(claims)
    }

    /// Whether this verifier holds the key named `kid`.
    pub fn knows_key(&self, kid: &str) -> bool {
        self.keys.iter().any(|(id, _, _)| id == kid)
    }

    /// Validate a back-channel logout token of this issuer as the relying
    /// party `client_id` receives it (Back-Channel Logout 1.0 §2.6): typed
    /// `logout+jwt` (§2.4, RFC 8725 §3.11), signed by this issuer with its
    /// exact `iss` in the `algorithm` the client agreed for its ID tokens
    /// (§2.6 step 3: validated as an ID token is), live, for exactly this
    /// client, carrying the logout event and no `nonce`, so neither an ID
    /// token nor an access token of the same key passes as one.
    pub fn validate_logout_token(
        &self,
        token: &str,
        client_id: &str,
        algorithm: SigningAlgorithm,
    ) -> SidResult<LogoutTokenClaims> {
        /// The claims as received, with the `nonce` a logout token must lack.
        #[derive(serde::Deserialize)]
        struct Received {
            #[serde(flatten)]
            claims: LogoutTokenClaims,
            #[serde(default)]
            nonce: Option<serde_json::Value>,
        }
        let refused = |why: &str| SidError::AuthenticationFailed(format!("Invalid token: {why}"));
        let typ = decode_header(token)
            .map_err(|e| refused(&e.to_string()))?
            .typ
            .unwrap_or_default();
        let typ = typ.strip_prefix("application/").unwrap_or(&typ);
        if !typ.eq_ignore_ascii_case("logout+jwt") {
            return Err(refused("not a logout token"));
        }
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[client_id]);
        validation.set_required_spec_claims(&["sub", "iss", "aud", "iat", "exp", "jti"]);
        let received: Received = self.decode(token, &[algorithm], &validation)?;
        if received.nonce.is_some() {
            return Err(refused("a logout token carries no nonce"));
        }
        if received
            .claims
            .events
            .get(BACKCHANNEL_LOGOUT_EVENT)
            .is_none()
        {
            return Err(refused("no back-channel logout event"));
        }
        Ok(received.claims)
    }

    /// Decode `token` with the key its `kid` names; a token naming no key, or
    /// a key this issuer does not hold, is refused.
    /// Decode `token` with the key its `kid` names, which must be of one of
    /// `allowed` algorithms; the header's `alg` must be that key's algorithm
    /// (RFC 8725 §3.1).
    fn decode<T: DeserializeOwned>(
        &self,
        token: &str,
        allowed: &[SigningAlgorithm],
        validation: &Validation,
    ) -> SidResult<T> {
        let refused = |e: String| SidError::AuthenticationFailed(format!("Invalid token: {e}"));
        let header = decode_header(token).map_err(|e| refused(e.to_string()))?;
        let kid = header.kid.ok_or_else(|| refused("no key id".into()))?;
        let (_, algorithm, key) = self
            .keys
            .iter()
            .find(|(id, _, _)| *id == kid)
            .ok_or_else(|| refused("unknown key".into()))?;
        if !allowed.contains(algorithm) {
            return Err(refused(format!(
                "signed with {} where {} is expected",
                algorithm.as_str(),
                allowed
                    .iter()
                    .map(|a| a.as_str())
                    .collect::<Vec<_>>()
                    .join(" or ")
            )));
        }
        let mut validation = validation.clone();
        validation.algorithms = vec![jws(*algorithm)];
        decode::<T>(token, key, &validation)
            .map(|data| data.claims)
            .map_err(|e| refused(e.to_string()))
    }
}

/// The issuer a browser call addressed by its path (`/i/{handle}/api/...`),
/// resolved from the registry before the call reached its service. Only the
/// server's issuer route puts it in a call's extensions; a client cannot
/// send it.
#[derive(Debug, Clone)]
pub struct AddressedIssuer(pub OidcIssuer);

/// The installation's issuers, looked up by handle, with their signers
/// opened once per key generation.
///
/// Holds only values derived from stored, never-changing rows (an issuer and
/// one generation of its key), so every replica computes the same ones.
pub struct IssuerRegistry {
    storage: Arc<dyn IssuerStore>,
    keys: Arc<dyn KeyManager>,
    signers: DashMap<IssuerId, Arc<IssuerSigner>>,
    /// The installation's base issuer when it is root-addressed: what an
    /// empty handle names.
    root: Option<OidcIssuer>,
}

impl std::fmt::Debug for IssuerRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuerRegistry")
            .field("signers", &self.signers.len())
            .finish_non_exhaustive()
    }
}

impl IssuerRegistry {
    pub fn new(storage: Arc<dyn IssuerStore>, keys: Arc<dyn KeyManager>) -> Self {
        Self {
            storage,
            keys,
            signers: DashMap::new(),
            root: None,
        }
    }

    /// The registry of an installation whose base issuer is `base`, as the
    /// composition that provisioned it knows it: when `base` is root-addressed
    /// an empty handle names it (the root routes and the lookups of the
    /// installation's own services); a scoped base issuer leaves the empty
    /// handle naming nothing.
    pub fn with_base_issuer(mut self, base: &OidcIssuer) -> Self {
        self.root = (!is_scoped(base)).then(|| base.clone());
        self
    }

    /// The issuer named by `handle` as it appears in a request path, or for
    /// an empty handle the root-addressed base issuer; text that is not a
    /// stored handle names no issuer.
    pub async fn by_handle(&self, handle: &str) -> SidResult<Option<OidcIssuer>> {
        if handle.is_empty() {
            return Ok(self.root.clone());
        }
        let Ok(handle) = IssuerHandle::parse(handle) else {
            return Ok(None);
        };
        self.storage.oidc_issuer_by_handle(&handle).await
    }

    /// The issuer whose HTTP routes a request reached by the route's
    /// `handle`: `/i/<handle>` names only an issuer whose canonical URL is
    /// that path, the root routes (no handle) only the root-addressed base
    /// issuer. So every document names exactly the issuer it was fetched for
    /// (OIDC Discovery 1.0 §4.3, RFC 8414 §3.3), an unknown handle names no
    /// issuer, and nothing falls back to another one or is read from the
    /// request's host (auth/oidc-issuer-model.md, stable issuer identity).
    pub async fn routed(&self, handle: &str) -> SidResult<Option<OidcIssuer>> {
        let root = handle.is_empty();
        Ok(self
            .by_handle(handle)
            .await?
            .filter(|issuer| is_scoped(issuer) != root))
    }

    /// The base issuer of `org`, if it has one.
    pub async fn of_org(&self, org: OrgId) -> SidResult<Option<OidcIssuer>> {
        self.storage
            .oidc_issuer_for(IssuerAuthority::Local, org)
            .await
    }

    /// The signer of `issuer` with its Active key, read from the store on
    /// every call: once an activation commits, every replica signs with the
    /// new key, and none before.
    pub async fn signer(&self, issuer: &OidcIssuer) -> SidResult<Arc<IssuerSigner>> {
        let stored = self.storage.oidc_issuer_signing_keys(issuer.id).await?;
        let current: Vec<(SigningAlgorithm, u32)> =
            [SigningAlgorithm::EdDSA, SigningAlgorithm::Rs256]
                .into_iter()
                .filter_map(|algorithm| {
                    IssuerSigningKey::active(&stored, algorithm)
                        .map(|key| (algorithm, key.generation))
                })
                .collect();
        // The cached signer holds the key set it was opened with: reused only
        // while every algorithm's Active generation and the published set are
        // as then.
        if let Some(signer) = self.signers.get(&issuer.id)
            && signer.active_generations() == current
            && signer.jwks.keys.len() == stored.len()
        {
            return Ok(signer.clone());
        }
        let signer =
            Arc::new(IssuerSigner::open(self.keys.as_ref(), issuer.clone(), &stored).await?);
        self.signers.insert(issuer.id, signer.clone());
        Ok(signer)
    }

    /// Every stored key of `issuer`, oldest generation first.
    pub async fn keys(&self, issuer: &OidcIssuer) -> SidResult<Vec<IssuerSigningKey>> {
        self.storage.oidc_issuer_signing_keys(issuer.id).await
    }

    /// Create a Standby key of `algorithm` for `issuer` as its next
    /// generation, committing with it the context `ctx_for` builds from that
    /// key, then record its publication: it signs nothing until activated,
    /// and then replaces only the Active key of its own algorithm. `Conflict`
    /// when a concurrent creation took the generation.
    pub async fn create_key_with(
        &self,
        issuer: &OidcIssuer,
        algorithm: SigningAlgorithm,
        ctx_for: impl FnOnce(&IssuerSigningKey) -> sid_core::models::MutationContext,
    ) -> SidResult<IssuerSigningKey> {
        let stored = self.keys(issuer).await?;
        let next = stored
            .last()
            .and_then(|key| key.generation.checked_add(1))
            .ok_or_else(|| SidError::Internal(format!("issuer {} has no key", issuer.id)))?;
        let key = new_signing_key(self.keys.as_ref(), issuer, next, algorithm, false).await?;
        self.storage
            .add_oidc_issuer_signing_key(&key, ctx_for(&key))
            .await?;
        // Read after the commit: any JWKS served from now on holds the key.
        // When this record is lost, activation records it instead.
        if let Err(e) = self
            .record_published(issuer, &key.key_id, stored_instant(jiff::Timestamp::now()))
            .await
        {
            tracing::warn!(issuer = %issuer.id, error = %e, "recording a key's publication failed");
        }
        Ok(key)
    }

    /// Record that `issuer`'s key `key_id` is in its JWKS at `at`, keeping an
    /// earlier record: the publication time in force.
    async fn record_published(
        &self,
        issuer: &OidcIssuer,
        key_id: &str,
        at: jiff::Timestamp,
    ) -> SidResult<Option<jiff::Timestamp>> {
        self.storage
            .record_oidc_issuer_signing_key_published(
                issuer.id,
                key_id,
                at,
                AuditEntry::system(
                    "oidc_issuer.key_published",
                    format!("{}:{key_id}", issuer.id),
                )
                .into(),
            )
            .await
    }

    /// Activate `issuer`'s Standby key `key_id` at `now`, committing `ctx`
    /// with it, once it has been published for `policy`'s publication
    /// window; otherwise the refusal, and the Active key keeps signing. A key
    /// whose publication is not recorded yet (its creator's record was lost)
    /// is recorded as published now, once, and refused as too early.
    pub async fn activate_key(
        &self,
        issuer: &OidcIssuer,
        key_id: &str,
        now: jiff::Timestamp,
        policy: JwksCachePolicy,
        ctx: sid_core::models::MutationContext,
    ) -> SidResult<Result<IssuerSigningKey, sid_core::models::KeyActivationRefusal>> {
        use sid_core::models::KeyActivationRefusal;
        let now = stored_instant(now);
        let published_by = now
            .checked_sub(policy.publication_window())
            .map_err(|e| SidError::Internal(format!("publication window: {e}")))?;
        match self
            .storage
            .activate_oidc_issuer_signing_key(issuer.id, key_id, published_by, now, ctx)
            .await?
        {
            Err(KeyActivationRefusal::Unpublished) => {
                // The key is stored, so it is in the JWKS by now; a record
                // made meanwhile by another call stays as it is.
                Ok(Err(
                    match self.record_published(issuer, key_id, now).await? {
                        Some(published_at) => KeyActivationRefusal::TooEarly { published_at },
                        None => KeyActivationRefusal::Unknown,
                    },
                ))
            }
            outcome => Ok(outcome),
        }
    }

    /// Every stored public key of `issuer` as (`kid`, key), oldest generation
    /// first.
    pub async fn public_keys(
        &self,
        issuer: &OidcIssuer,
    ) -> SidResult<Vec<(String, IssuerPublicKey)>> {
        let stored = self.storage.oidc_issuer_signing_keys(issuer.id).await?;
        Ok(stored
            .into_iter()
            .map(|key| (key.key_id, key.public_key))
            .collect())
    }

    /// A verifier holding every stored key of `issuer`.
    pub async fn verifier(&self, issuer: &OidcIssuer) -> SidResult<IssuerVerifier> {
        Ok(IssuerVerifier::new(
            issuer.canonical_url.clone(),
            self.public_keys(issuer).await?,
        ))
    }
}

#[cfg(test)]
mod tests;
