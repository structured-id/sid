// SPDX-License-Identifier: AGPL-3.0-only
//! An application reading, at one of its issuer's own APIs, what one user's
//! sign-in to it brought: the access token that sign-in gave it for exactly
//! that API. It stands for this one grant, never for the user's installation
//! session, and every request checks again that the grant still stands.
//!
//! Every refusal is the same `unauthenticated`, so a caller learns nothing
//! about which check failed.

use sid_core::models::{ProfileId, SessionId};
use sid_plugin::StorageBackend;

use crate::machine_auth::revoked;
use crate::resource_token::{OwnTokenError, ResourceTokenVerifier};
use crate::revocation_cache::RevocationCache;
use crate::token_state::{TokenActor, TokenState, current_state};

/// A user's grant to an application, as its verified token carries it.
#[derive(Debug, Clone)]
pub struct DelegatedGrant {
    /// The user's Profile, from the grant's stored session.
    pub profile: ProfileId,
    /// The application's own session of that sign-in.
    pub session: SessionId,
    /// The user as the application knows them: the token's `sub`.
    pub subject: String,
    scopes: Vec<String>,
}

impl DelegatedGrant {
    /// Whether the token was issued for `scope` (RFC 6749 §3.3).
    pub fn may(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }

    /// The scopes the token was issued for.
    pub fn scopes(&self) -> &[String] {
        &self.scopes
    }
}

/// The grant the `presented` token stands for at the API `tokens` verifies.
pub async fn authenticate_delegated(
    presented: &str,
    storage: &dyn StorageBackend,
    tokens: &ResourceTokenVerifier,
    revocation: &RevocationCache,
) -> Result<DelegatedGrant, OwnTokenError> {
    let claims = tokens.verify_delegated(presented).await?;
    let TokenState::Active(TokenActor::Profile { profile, session }) =
        current_state(storage, &claims)
            .await
            .map_err(OwnTokenError::Storage)?
    else {
        return Err(OwnTokenError::Unauthenticated);
    };
    if revoked(revocation, &claims).await? {
        return Err(OwnTokenError::Unauthenticated);
    }
    Ok(DelegatedGrant {
        profile,
        session,
        scopes: claims.scope.split_whitespace().map(String::from).collect(),
        subject: claims.sub,
    })
}
