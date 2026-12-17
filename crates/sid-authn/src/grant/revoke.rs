// SPDX-License-Identifier: AGPL-3.0-only
//! What a revocation request ends (RFC 7009 §2.1), as every issuer decides
//! it, in one order: an access token this issuer signed, then a refresh
//! token found by its value. Only the client a token was issued to may
//! revoke it. Ending what it names (an access token's identifier until it
//! expires, or a grant's session, refresh family, issued access and owed
//! logout in the owner's transaction) stays with the owning composition,
//! which offers what it can.

use sid_core::Result as SidResult;
use sid_core::models::SessionId;
use sid_plugin::GrantStore;

use crate::issuer::IssuerVerifier;
use crate::oauth2::OAuth2Server;

/// What a revoked token is to the client that presented it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Revocation {
    /// An access token this issuer gave the client: its identifier and the
    /// time it expires, for an issuer that revokes access tokens.
    AccessToken { jti: String, expires_at: i64 },
    /// The grant to end: the application session a refresh token of the
    /// client belongs to. The issuer's other grants and the parent sign-in
    /// stay.
    Grant(SessionId),
    /// The token was issued to another client: refused
    /// (`unauthorized_client`), nothing ends.
    AnotherClients,
    /// No token of this issuer has this value: not an error, the request
    /// succeeds and ends nothing (RFC 7009 §2.2). A repeat of a revocation
    /// finds its grant gone and lands here.
    Nothing,
}

/// What `token`, presented by the authenticated client `client_id` at the
/// issuer `verifier` checks, asks to end in `store`.
pub async fn revocation<O: Send + Sync>(
    store: &(dyn GrantStore<Owner = O> + '_),
    verifier: &IssuerVerifier,
    client_id: &str,
    token: &str,
) -> SidResult<Revocation> {
    if let Ok(claims) = verifier.validate_access_token(token) {
        if claims.client_id.as_deref() != Some(client_id) {
            return Ok(Revocation::AnotherClients);
        }
        return Ok(Revocation::AccessToken {
            jti: claims.jti,
            expires_at: claims.exp,
        });
    }
    let Some(refresh) = store
        .get_refresh_token_by_hash(&OAuth2Server::hash_token(token))
        .await?
    else {
        return Ok(Revocation::Nothing);
    };
    if refresh.client_id != client_id {
        return Ok(Revocation::AnotherClients);
    }
    Ok(Revocation::Grant(refresh.session_id))
}

#[cfg(test)]
mod tests;
