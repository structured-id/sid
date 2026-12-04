// SPDX-License-Identifier: AGPL-3.0-only
//! The account API's side of the account integration
//! (auth/session-management.md, API authority and identity boundary): the
//! access tokens it accepts besides the installation's own session tokens,
//! and whom they stand for.
//!
//! A token is accepted only when the installation's local issuer signed it
//! (`at+jwt`, RFC 9068 §4) for the account API resource, naming the client
//! it was issued to, stating the account API credential kind and carrying no
//! source `pid`. Such a token was issued to a client
//! of the installation organization under its local issuer, so its `sub` is
//! the subject that issuer issues for the account at its own applications: a
//! local Profile's id, or the received subject a federated record owns. The
//! typed caller is the owner the issued-subject index names for that exact
//! `sub`, never what the shape of `sub` suggests.

use std::sync::Arc;

use sid_core::models::{OidcIssuer, ProfileId, ResourceIndicator};
use sid_core::{Error as SidError, Result as SidResult};
use sid_plugin::storage::StorageBackend;

use crate::issuer::IssuerRegistry;
use crate::jwt::{AccessTokenClaims, IssuedCredential};
use crate::resource_token::ResourceTokenVerifier;

/// Verifies access tokens for the account API.
pub struct AccountApiVerifier {
    tokens: ResourceTokenVerifier,
    storage: Arc<dyn StorageBackend>,
}

impl std::fmt::Debug for AccountApiVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountApiVerifier")
            .field("tokens", &self.tokens)
            .finish_non_exhaustive()
    }
}

/// A verified account API token and the Profile it acts for.
#[derive(Debug)]
pub struct AccountApiToken {
    pub claims: AccessTokenClaims,
    pub profile_id: ProfileId,
}

impl AccountApiVerifier {
    /// A verifier of `issuer`'s tokens for the account API `indicator`, with
    /// its current keys, resolving their subjects in `storage`.
    pub async fn new(
        issuers: Arc<IssuerRegistry>,
        issuer: OidcIssuer,
        indicator: ResourceIndicator,
        storage: Arc<dyn StorageBackend>,
    ) -> SidResult<Self> {
        Ok(Self {
            tokens: ResourceTokenVerifier::new(issuers, issuer, indicator).await?,
            storage,
        })
    }

    /// The exact issuer identifier whose tokens this verifier accepts.
    pub fn issuer(&self) -> &str {
        self.tokens.issuer()
    }

    /// Verify `token` as an account API token: see the module documentation.
    pub async fn verify(&self, token: &str) -> SidResult<AccountApiToken> {
        let refused = |why: &str| SidError::AuthenticationFailed(format!("Invalid token: {why}"));
        let claims = self.tokens.verify(token).await?;
        // A source ProfileId never travels in an application token; one that
        // carries it was not issued by this issuer's application path.
        if claims.pid.is_some() {
            return Err(refused("carries a source profile id"));
        }
        // Only what the issuer stated to be account API access is the user's
        // own account here: another issuance path's token for this resource,
        // or one stating no kind, is no such credential.
        if claims.credential_kind != Some(IssuedCredential::AccountApi) {
            return Err(refused("not an account API credential"));
        }
        // The account the issuer issued this exact subject for; a subject it
        // issues for nobody (released, or never issued) acts for no one.
        let subject = uuid::Uuid::parse_str(&claims.sub).map_err(|_| refused("subject"))?;
        let profile_id = self
            .storage
            .issued_subject_owner(subject)
            .await?
            .ok_or_else(|| refused("subject issued for no account"))?;
        // The token belongs to the session it was issued in: a subject that
        // has since moved to another account takes none of its tokens along.
        let session = claims
            .sid
            .parse::<sid_core::models::SessionId>()
            .map_err(|_| refused("session"))?;
        let issued_to = self
            .storage
            .get_session(session)
            .await?
            .map(|s| s.profile_id);
        if issued_to != Some(profile_id) {
            return Err(refused("session of another account"));
        }
        Ok(AccountApiToken { claims, profile_id })
    }
}

#[cfg(test)]
mod tests;
