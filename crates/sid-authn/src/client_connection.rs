// SPDX-License-Identifier: AGPL-3.0-only
//! What a BFF needs to sign users in as a registered confidential web client
//! (auth/session-management.md, deployment-provisioned BFF connection): one
//! representation, read from the committed registration. The account API
//! answers with it; installation tooling delivers it as a deployment's
//! connection bundle. It holds no secret: the client's private key travels
//! apart from it.

use serde::{Deserialize, Serialize};
use sid_core::models::{
    ApplicationType, OAuth2Client, OidcIssuer, ProtectedResource, ResourceAccess, SigningAlgorithm,
    TokenEndpointAuthMethod, scope_list,
};
use sid_core::{Error as SidError, Result as SidResult};

/// Connection details of one registered web client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConnection {
    /// Exact issuer identifier the client is registered under.
    pub issuer: String,
    /// The client's `client_id`, never changed after registration.
    pub client_id: String,
    /// Resource indicator of the API the client obtains tokens for
    /// (RFC 8707 §2).
    pub resource: String,
    /// Scopes the client requests.
    pub scopes: Vec<String>,
    /// The client's registered callback.
    pub redirect_uri: String,
    /// How the client authenticates at the token endpoint (RFC 7591 §2).
    pub token_endpoint_auth_method: String,
    /// `kid`s of the client's registered keys (RFC 7517 §4.5): the issuer
    /// finds the key that verifies a client assertion by its `kid`, so a
    /// BFF whose key is not among them cannot authenticate as this client.
    pub key_ids: Vec<String>,
}

impl ClientConnection {
    /// The algorithm a BFF's ID tokens are signed with: the one an ordinary
    /// registration agrees when it names none (OIDC Registration 1.0 §2). A
    /// connection exists only for a client registered with it, and the BFF
    /// refuses an ID token in any other algorithm at code redemption.
    pub const ID_TOKEN_ALGORITHM: SigningAlgorithm = SigningAlgorithm::Rs256;

    /// The connection of `client` under `issuer` for `resource`, which it
    /// reaches through `access`, as stored. It asks for `sign_in`, the
    /// scopes the client signs users in with (`openid` among them), and the
    /// scopes of its access; what else the registration allows is not
    /// requested. A registration that cannot serve
    /// this BFF's sign-ins is never a connection: a disabled client, one the
    /// issuer does not serve, one that does not authenticate with registered
    /// keys (`private_key_jwt`), is not a web client, may not request
    /// `openid` or another scope asked for, or holds a malformed scope, one
    /// without the code or refresh grant, a
    /// resource that is not a target or is another issuer's, access that is
    /// not this client's to this resource, or a client without exactly one
    /// callback.
    pub fn of(
        issuer: &OidcIssuer,
        client: &OAuth2Client,
        resource: &ProtectedResource,
        access: &ResourceAccess,
        sign_in: &[&str],
    ) -> SidResult<Self> {
        let unusable = |why: &str| Err(SidError::InvalidState(why.into()));
        // The issuer refuses a disabled client and issues no token for a
        // resource that is not a target.
        if !client.active {
            return unusable("the client is disabled");
        }
        // The BFF authenticates with its private key only, against the keys
        // registered for it.
        if client.token_endpoint_auth_method != TokenEndpointAuthMethod::PrivateKeyJwt
            || client.credential_problem().is_some()
        {
            return unusable("the client does not authenticate with registered keys");
        }
        // A BFF is a web client: another kind's callback does not come back
        // to it.
        if client.application_type != ApplicationType::Web {
            return unusable("the client is not a web client");
        }
        // The BFF verifies only the ID tokens it expects.
        if client.id_token_signed_response_alg != Self::ID_TOKEN_ALGORITHM {
            return unusable("the client's ID tokens are not signed with RS256");
        }
        // The BFF's callback needs an ID token, issued only for `openid`
        // (OIDC Core 1.0 §3.1.2.1).
        if !sign_in.contains(&"openid") || !client.allowed_scopes.iter().any(|s| s == "openid") {
            return unusable("the client may not request openid");
        }
        // An entry that is not one scope token would reach the issuer as
        // several, none of them a registered scope (RFC 6749 §3.3).
        if scope_list(&client.allowed_scopes).is_err() {
            return unusable("a scope of the client is not a scope token");
        }
        // What the client uses, each once: the issuer refuses a request
        // naming a scope outside the registration.
        let mut scopes: Vec<String> = Vec::with_capacity(sign_in.len() + access.scopes.len());
        for scope in sign_in
            .iter()
            .copied()
            .chain(access.scopes.iter().map(String::as_str))
        {
            if !client.allowed_scopes.iter().any(|s| s == scope) {
                return unusable("the client may not request a scope it asks for");
            }
            if !scopes.iter().any(|s| s == scope) {
                scopes.push(scope.to_owned());
            }
        }
        if !resource.is_target() {
            return unusable("the resource is not a token target");
        }
        // An issuer serves the clients of its recipient organization only.
        if client.org_id != Some(issuer.recipient_org) {
            return unusable("the client is not of the issuer's organization");
        }
        // The BFF signs in with the code flow and keeps sessions by refresh.
        if !client.is_grant_type_allowed("authorization_code")
            || !client.is_grant_type_allowed("refresh_token")
        {
            return unusable("the client lacks the code or refresh grant");
        }
        if resource.issuer_id != issuer.id {
            return unusable("the resource is not under the client's issuer");
        }
        // Without its access the issuer refuses every request for the target.
        if access.client_id != client.client_id || access.resource_id != resource.id {
            return unusable("the access is not the client's to the resource");
        }
        // With several callbacks nothing says which is this BFF's, and the
        // authorization response must come back to the instance holding the
        // sign-in's state and PKCE verifier.
        let [redirect_uri] = client.redirect_uris.as_slice() else {
            return unusable("the client does not have exactly one callback");
        };
        // A stored callback was not necessarily registered through dynamic
        // registration: it must still be one a web client may have
        // (RFC 6749 §3.1.2), or the browser never returns to the BFF.
        if crate::dcr::validate_redirect_uri(redirect_uri, ApplicationType::Web).is_err() {
            return unusable("the callback is not a web redirect URI");
        }
        let redirect_uri = redirect_uri.clone();
        // Present: `credential_problem` refused a private_key_jwt client
        // without keys above, and every registered key has a kid.
        let key_ids = client
            .jwks
            .iter()
            .flat_map(|set| set.keys())
            .filter_map(|key| key.get("kid").and_then(|kid| kid.as_str()))
            .map(str::to_owned)
            .collect();
        Ok(Self {
            issuer: issuer.canonical_url.clone(),
            client_id: client.client_id.clone(),
            resource: resource.indicator.to_string(),
            scopes,
            redirect_uri,
            token_endpoint_auth_method: client.token_endpoint_auth_method.to_string(),
            key_ids,
        })
    }
}

#[cfg(test)]
mod tests;
