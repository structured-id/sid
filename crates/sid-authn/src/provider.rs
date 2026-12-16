// SPDX-License-Identifier: AGPL-3.0-only
//! An issuer's public provider documents, as every composition serving
//! issuers publishes them: OIDC Discovery 1.0 / RFC 8414 metadata and the
//! JWK Set (RFC 7517) of its keys. The rules and the common fields live
//! here; the serving composition declares which endpoints and capabilities
//! it actually serves, and its own issuers, routes and policy stay with it.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sid_core::Result as SidResult;
use sid_core::models::{
    ClaimGrant, ClaimType, IssuerPublicKey, IssuerSigningKey, OidcIssuer, Session, SessionId,
    SigningAlgorithm,
};
use sid_proto::sid::v1::{JsonWebKey, JsonWebKeySet, ProviderMetadata, UserInfo};

use crate::dpop::{DPopError, DPopValidator};
use crate::issuer::{IssuerRegistry, IssuerSigner, IssuerVerifier};
use crate::jwt::AccessTokenClaims;
use crate::resource::{self, Scheme, SenderError};

/// The asymmetric algorithms a registered client key verifies, wherever a
/// client authenticates with `private_key_jwt` (RFC 7523 §3).
pub const CLIENT_ASSERTION_ALGORITHMS: &[&str] = &[
    "EdDSA", "ES256", "ES384", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
];

/// The issuer signs no RS256 ID token, which OIDC Discovery 1.0 §3 requires
/// among `id_token_signing_alg_values_supported`: it publishes no Discovery
/// rather than promise signing it cannot do (auth/oidc-issuer-model.md, ID
/// token signing).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the issuer signs no RS256 ID token, which OIDC discovery requires")]
pub struct NoRs256;

/// An endpoint the composition serves, with the client authentication it
/// accepts there.
#[derive(Debug, Clone, Copy)]
pub struct AuthenticatedEndpoint<'a> {
    pub auth_methods: &'a [&'a str],
}

/// What the composition serving an issuer actually serves: Discovery names
/// these and nothing else (OIDC Discovery 1.0 §3, RFC 8414 §2).
#[derive(Debug, Clone, Copy)]
pub struct Served<'a> {
    pub grant_types: &'a [&'a str],
    pub scopes: &'a [&'a str],
    /// Client authentication at the token endpoint.
    pub token_auth_methods: &'a [&'a str],
    pub userinfo: bool,
    /// RP-Initiated Logout 1.0.
    pub end_session: bool,
    /// RFC 7662.
    pub introspection: Option<AuthenticatedEndpoint<'a>>,
    /// RFC 7009.
    pub revocation: Option<AuthenticatedEndpoint<'a>>,
    /// RFC 8628.
    pub device_authorization: bool,
    /// RFC 7591 dynamic registration.
    pub registration: bool,
    /// RFC 9449 sender-constrained tokens.
    pub dpop: bool,
    /// Back-Channel Logout 1.0, with the session in the logout token.
    pub backchannel_logout: bool,
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| (*v).to_owned()).collect()
}

/// The ID token algorithms `signer` signs, as Discovery lists them: RS256
/// first, then EdDSA. A client's ID tokens use the algorithm agreed at its
/// registration among these (OIDC Registration §2).
pub fn id_token_algorithms(signer: &IssuerSigner) -> Result<Vec<String>, NoRs256> {
    if !signer.signs(SigningAlgorithm::Rs256) {
        return Err(NoRs256);
    }
    Ok([SigningAlgorithm::Rs256, SigningAlgorithm::EdDSA]
        .into_iter()
        .filter(|algorithm| signer.signs(*algorithm))
        .map(|algorithm| algorithm.as_str().to_owned())
        .collect())
}

/// The Discovery metadata of the issuer `signer` signs as, with `served`'s
/// endpoints under its URL.
pub fn metadata(signer: &IssuerSigner, served: &Served<'_>) -> Result<ProviderMetadata, NoRs256> {
    let id_token_algorithms = id_token_algorithms(signer)?;
    let issuer = signer.issuer().canonical_url.as_str();
    let endpoint = |served: bool, path: &str| served.then(|| format!("{issuer}{path}"));
    let assertion_algorithms = |methods: &[&str]| {
        if methods.contains(&"private_key_jwt") {
            strings(CLIENT_ASSERTION_ALGORITHMS)
        } else {
            Vec::new()
        }
    };
    let introspection = served.introspection.map_or(&[][..], |e| e.auth_methods);
    let revocation = served.revocation.map_or(&[][..], |e| e.auth_methods);
    Ok(ProviderMetadata {
        issuer: issuer.to_owned(),
        authorization_endpoint: format!("{issuer}/oauth2/authorize"),
        token_endpoint: crate::issuer::token_endpoint(issuer),
        userinfo_endpoint: served
            .userinfo
            .then(|| crate::issuer::userinfo_endpoint(issuer)),
        jwks_uri: format!("{issuer}/jwks"),
        end_session_endpoint: endpoint(served.end_session, "/oauth2/end-session"),
        introspection_endpoint: endpoint(served.introspection.is_some(), "/oauth2/introspect"),
        revocation_endpoint: endpoint(served.revocation.is_some(), "/oauth2/revoke"),
        device_authorization_endpoint: endpoint(served.device_authorization, "/oauth2/device"),
        registration_endpoint: endpoint(served.registration, "/oauth2/register"),
        response_types_supported: strings(&["code"]),
        grant_types_supported: strings(served.grant_types),
        // OIDC Core §8: `public` is issuer-relative. Within one issuer every
        // client of its recipient gets the same permitted subject for a user;
        // other recipients and contours are other issuers.
        subject_types_supported: strings(&["public"]),
        id_token_signing_alg_values_supported: id_token_algorithms,
        scopes_supported: strings(served.scopes),
        token_endpoint_auth_methods_supported: strings(served.token_auth_methods),
        token_endpoint_auth_signing_alg_values_supported: assertion_algorithms(
            served.token_auth_methods,
        ),
        revocation_endpoint_auth_methods_supported: strings(revocation),
        revocation_endpoint_auth_signing_alg_values_supported: assertion_algorithms(revocation),
        introspection_endpoint_auth_methods_supported: strings(introspection),
        introspection_endpoint_auth_signing_alg_values_supported: assertion_algorithms(
            introspection,
        ),
        code_challenge_methods_supported: strings(&["S256"]),
        dpop_signing_alg_values_supported: if served.dpop {
            strings(sid_core::models::dpop::DPopProof::SIGNING_ALGORITHMS)
        } else {
            Vec::new()
        },
        backchannel_logout_supported: served.backchannel_logout,
        backchannel_logout_session_supported: served.backchannel_logout,
        // RFC 9207 §3: every authorization response names its issuer.
        authorization_response_iss_parameter_supported: true,
    })
}

/// The JWK of a stored public key under its `kid`: OKP (RFC 8037 §2) or
/// RSA (RFC 7518 §6.3.1).
fn json_web_key(kid: String, public_key: IssuerPublicKey) -> JsonWebKey {
    let alg = public_key.algorithm().as_str().into();
    match public_key {
        IssuerPublicKey::Ed25519(x) => JsonWebKey {
            kty: "OKP".into(),
            r#use: "sig".into(),
            alg,
            kid,
            crv: Some("Ed25519".into()),
            x: Some(URL_SAFE_NO_PAD.encode(x)),
            ..JsonWebKey::default()
        },
        IssuerPublicKey::Rsa { modulus, exponent } => JsonWebKey {
            kty: "RSA".into(),
            r#use: "sig".into(),
            alg,
            kid,
            n: Some(URL_SAFE_NO_PAD.encode(modulus)),
            e: Some(URL_SAFE_NO_PAD.encode(exponent)),
            ..JsonWebKey::default()
        },
    }
}

/// The JWK Set publishing `stored`, an issuer's keys oldest generation first,
/// newest first as the contract lists them. Only public halves are read: a
/// signing key that cannot be opened is still published.
pub fn key_set(stored: Vec<IssuerSigningKey>) -> JsonWebKeySet {
    JsonWebKeySet {
        keys: stored
            .into_iter()
            .rev()
            .map(|key| json_web_key(key.key_id, key.public_key))
            .collect(),
    }
}

/// The JWK Set of `issuer` from `registry`'s store: every generation, none
/// opened.
pub async fn published_key_set(
    registry: &IssuerRegistry,
    issuer: &OidcIssuer,
) -> SidResult<JsonWebKeySet> {
    Ok(key_set(registry.keys(issuer).await?))
}

/// What a UserInfo request presented: the token under its scheme, its
/// sender proofs, and the request they must name as it was received.
pub struct Presented<'a> {
    pub scheme: Scheme,
    pub token: &'a str,
    pub proofs: &'a [&'a str],
    pub method: &'a str,
    pub uri: &'a str,
}

/// Why UserInfo is refused or failed (RFC 6750 §3.1, RFC 9449 §7.1).
#[derive(Debug, thiserror::Error)]
pub enum UserInfoRefusal {
    /// No access token was presented.
    #[error("an access token is required")]
    NoToken,
    /// The token presented under the scheme is not valid here: another
    /// issuer's or resource's, revoked, of an ended session, or of a subject
    /// that no longer stands for this grant.
    #[error("the access token is not valid")]
    InvalidToken(Scheme),
    /// The proof of possession does not hold; `challenge` says what the
    /// client must send.
    #[error("the proof of possession is not valid")]
    Proof { challenge: String },
    /// A valid token not issued for UserInfo: it lacks `openid`
    /// (`insufficient_scope`).
    #[error("the access token lacks the openid scope")]
    InsufficientScope(Scheme),
    /// A dependency the decision needs cannot answer now; the client retries.
    #[error("{what} unavailable: {cause}")]
    Unavailable { what: &'static str, cause: String },
    #[error("store: {0}")]
    Store(#[from] sid_core::Error),
}

/// The issuing authority's side of UserInfo: its sessions, its revocation of
/// access tokens where it has one, and the subject and effective disclosure
/// of a grant (auth/consent-flow.md, UserInfo for the identity already
/// selected). How it represents the subject stays private to it.
#[async_trait::async_trait]
pub trait UserInfoSource: Send + Sync {
    /// The authenticated account a session belongs to.
    type Owner: Send + Sync;

    /// The session `id`, if it is stored.
    async fn session(&self, id: SessionId) -> SidResult<Option<Session<Self::Owner>>>;

    /// Whether the token was revoked by its `jti` or its session, where the
    /// issuer revokes access tokens; the cause when that cannot be told now.
    async fn revoked(&self, claims: &AccessTokenClaims) -> Result<bool, String>;

    /// The effective disclosure of the subject `owner` was issued as
    /// `claims.sub` for `claims`' client: `None` when that subject no longer
    /// stands for this grant, empty when it stands and shares nothing. It is
    /// the subject already issued: nothing is selected or allocated here.
    async fn disclosure(
        &self,
        owner: &Self::Owner,
        claims: &AccessTokenClaims,
    ) -> SidResult<Option<Vec<ClaimGrant>>>;
}

/// UserInfo at the issuer `verifier` verifies for (OIDC Core 1.0 §5.3): the
/// token must be one it signed for its UserInfo resource, unrevoked, sent
/// under its key binding when it has one (with `dpop` the issuer's proof
/// validator; without one only unbound Bearer tokens are served), for the
/// `openid` scope, of a session that still exists, whose subject still
/// stands. The answer carries the token's `sub` and the disclosed values the
/// token's scopes ask for.
pub async fn user_info<S: UserInfoSource + ?Sized>(
    source: &S,
    verifier: &IssuerVerifier,
    dpop: Option<&DPopValidator>,
    presented: Option<Presented<'_>>,
) -> Result<UserInfo, UserInfoRefusal> {
    let presented = presented.ok_or(UserInfoRefusal::NoToken)?;
    let scheme = presented.scheme;
    let invalid = || UserInfoRefusal::InvalidToken(scheme);
    // Only this issuer's tokens for its UserInfo resource: a sibling issuer's
    // or a sign-in token names another `iss` or key, and a token for another
    // resource another `aud` (RFC 9068 §4).
    let endpoint = crate::issuer::userinfo_endpoint(verifier.issuer());
    let claims = verifier
        .validate_access_token_for(presented.token, &endpoint)
        .map_err(|_| invalid())?;
    match source.revoked(&claims).await {
        Ok(false) => {}
        Ok(true) => return Err(invalid()),
        Err(cause) => {
            return Err(UserInfoRefusal::Unavailable {
                what: "token revocation state",
                cause,
            });
        }
    }
    let bound = claims.cnf.as_ref().map(|cnf| cnf.jkt.as_str());
    match dpop {
        // A key-bound token needs its proof for this request (RFC 9449 §7.1),
        // naming it as it was received.
        Some(dpop) => resource::check_sender(
            dpop,
            scheme,
            presented.token,
            bound,
            presented.proofs,
            presented.method,
            Some(presented.uri),
        )
        .await
        .map_err(|e| match e {
            // An unreachable replay record cannot rule out a replay; the
            // client retries the same request with a new proof.
            SenderError::Proof(DPopError::ReplayStoreUnavailable) => UserInfoRefusal::Unavailable {
                what: "DPoP replay record",
                cause: "replay store unreachable".to_owned(),
            },
            other => {
                tracing::debug!(error = %other, "UserInfo: sender constraint not met");
                UserInfoRefusal::Proof {
                    challenge: other.challenge().to_string(),
                }
            }
        })?,
        // An issuer without proofs serves only unbound Bearer tokens.
        None if scheme != Scheme::Bearer || bound.is_some() => return Err(invalid()),
        None => {}
    }
    // RFC 6750 §3.1: a token without `openid` was not issued for UserInfo.
    if !claims.scope.split_whitespace().any(|s| s == "openid") {
        return Err(UserInfoRefusal::InsufficientScope(scheme));
    }
    let session_id = SessionId::parse(&claims.sid).map_err(|_| invalid())?;
    let session = source
        .session(session_id)
        .await?
        .filter(|session| !session.is_expired())
        .ok_or_else(invalid)?;
    let disclosed = source
        .disclosure(&session.profile_id, &claims)
        .await?
        .ok_or_else(invalid)?;
    // `sub` as the token carries it: the ID token of this client under the
    // same hop carried the same value (OIDC Core 1.0 §5.3.2).
    Ok(released(claims.sub, &claims.scope, &disclosed))
}

/// The UserInfo of `sub`: the active `disclosed` grants the token's `scopes`
/// ask for (OIDC Core 1.0 §5.4), each as approved, with its verification
/// where the approval recorded one. A claim not shared, or not asked for by
/// these scopes, is left out: a registered SID requirement affects review
/// and the SID result, not this endpoint (auth/consent-flow.md, OIDC scope
/// requests). An attestation releases only its verification.
pub fn released(sub: String, scopes: &str, disclosed: &[ClaimGrant]) -> UserInfo {
    let scopes: Vec<String> = scopes.split_whitespace().map(str::to_owned).collect();
    let asked = sid_core::models::consent::scope_claims(&scopes);
    let mut info = UserInfo {
        sub,
        ..UserInfo::default()
    };
    for grant in disclosed.iter().filter(|g| g.is_active()) {
        let Some(approved) = grant
            .disclosed
            .as_ref()
            .filter(|_| asked.contains(&grant.claim_name.as_str()))
        else {
            continue;
        };
        let value = (grant.claim_type == ClaimType::Data).then(|| approved.value.clone());
        match grant.claim_name.as_str() {
            "name" => info.name = value,
            "given_name" => info.given_name = value,
            "family_name" => info.family_name = value,
            "middle_name" => info.middle_name = value,
            "preferred_username" => info.preferred_username = value,
            "email" => {
                info.email = value;
                info.email_verified = approved.verified;
            }
            "phone_number" => {
                info.phone_number = value;
                info.phone_number_verified = approved.verified;
            }
            _ => {}
        }
    }
    info
}

#[cfg(test)]
mod tests;
