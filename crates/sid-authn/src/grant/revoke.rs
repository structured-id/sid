// SPDX-License-Identifier: AGPL-3.0-only
//! Which application grant a revocation request ends (RFC 7009 §2.1), as
//! every issuer decides it: a refresh token found by its value names its
//! grant, which only the client it was issued to may end. Ending the grant
//! (its session, refresh family, issued access and owed logout, in the
//! owner's transaction) stays with the owning composition.

use sid_core::Result as SidResult;
use sid_core::models::SessionId;
use sid_plugin::GrantStore;

use crate::oauth2::OAuth2Server;

/// What a revoked token is to the client that presented it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshRevocation {
    /// No refresh token of this issuer has this value: not an error, the
    /// request succeeds and ends nothing (RFC 7009 §2.2). A repeat of a
    /// revocation finds its grant gone and lands here.
    NotARefreshToken,
    /// The refresh token was issued to another client: refused
    /// (`unauthorized_client`), nothing ends.
    AnotherClients,
    /// The grant to end: the application session the refresh token
    /// belongs to. The issuer's other grants and the parent sign-in stay.
    Grant(SessionId),
}

/// The grant `token`, presented by the authenticated client `client_id`,
/// asks to end in `store`.
pub async fn refresh_grant<O: Send + Sync>(
    store: &(dyn GrantStore<Owner = O> + '_),
    client_id: &str,
    token: &str,
) -> SidResult<RefreshRevocation> {
    let Some(refresh) = store
        .get_refresh_token_by_hash(&OAuth2Server::hash_token(token))
        .await?
    else {
        return Ok(RefreshRevocation::NotARefreshToken);
    };
    if refresh.client_id != client_id {
        return Ok(RefreshRevocation::AnotherClients);
    }
    Ok(RefreshRevocation::Grant(refresh.session_id))
}

#[cfg(test)]
mod tests;
