// SPDX-License-Identifier: AGPL-3.0-only
//! An issuer's public provider documents, as every composition serving
//! issuers publishes them: OIDC Discovery 1.0 / RFC 8414 metadata and the
//! JWK Set (RFC 7517) of its keys. The rules and the common fields live
//! here; the serving composition declares which endpoints and capabilities
//! it actually serves, and its own issuers, routes and policy stay with it.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sid_core::Result as SidResult;
use sid_core::models::{IssuerPublicKey, IssuerSigningKey, OidcIssuer, SigningAlgorithm};
use sid_proto::sid::v1::{JsonWebKey, JsonWebKeySet, ProviderMetadata};

use crate::issuer::{IssuerRegistry, IssuerSigner};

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

#[cfg(test)]
mod tests;
