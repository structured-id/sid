// SPDX-License-Identifier: AGPL-3.0-only
//! Upstream Identity domain model.
//!
//! Tracks which profiles have linked accounts with upstream IdPs.
//! Each profile can have multiple upstream identities (e.g., Google + GitHub).
//! Each upstream provider can have at most one identity per profile.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{ProfileId, UpstreamProviderId};

/// Unique identifier for an upstream identity link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UpstreamIdentityId(pub Uuid);

impl UpstreamIdentityId {
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }
}

impl Default for UpstreamIdentityId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for UpstreamIdentityId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Linked upstream identity.
///
/// Each profile can have multiple upstream identities (e.g., Google + GitHub).
/// Each upstream provider can have at most one identity per profile.
/// Each `(provider_id, upstream_subject)` pair is globally unique — prevents
/// two profiles from claiming the same upstream account.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpstreamIdentity {
    pub id: UpstreamIdentityId,

    /// The profile this upstream identity is linked to.
    pub profile_id: ProfileId,

    /// The upstream provider.
    pub provider_id: UpstreamProviderId,

    /// Upstream subject identifier (`sub` claim from provider).
    pub upstream_subject: String,

    /// Upstream issuer (`iss` claim, if OIDC).
    pub upstream_issuer: Option<String>,

    /// Cached email from upstream provider (denormalized for fast lookup).
    pub upstream_email: Option<String>,

    /// Cached display name from upstream provider.
    pub upstream_name: Option<String>,

    /// Cached profile picture URL from upstream provider.
    pub upstream_picture: Option<String>,

    /// When this identity was first linked.
    pub linked_at: Timestamp,

    /// When the user last authenticated via this upstream identity.
    pub last_login_at: Option<Timestamp>,

    /// Number of times this identity was used for login.
    pub login_count: u64,
}

/// A login through a linked upstream identity: the claims the provider just
/// returned replace the cached ones, and the login is counted.
#[derive(Debug, Clone)]
pub struct UpstreamLogin {
    pub email: Option<String>,
    pub name: Option<String>,
    pub picture: Option<String>,
    pub at: Timestamp,
}

impl UpstreamIdentity {
    /// Create a new upstream identity link.
    pub fn new(
        profile_id: ProfileId,
        provider_id: UpstreamProviderId,
        upstream_subject: impl Into<String>,
    ) -> Self {
        Self {
            id: UpstreamIdentityId::new(),
            profile_id,
            provider_id,
            upstream_subject: upstream_subject.into(),
            upstream_issuer: None,
            upstream_email: None,
            upstream_name: None,
            upstream_picture: None,
            linked_at: Timestamp::now(),
            last_login_at: None,
            login_count: 0,
        }
    }

    /// Set upstream issuer.
    pub fn with_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.upstream_issuer = Some(issuer.into());
        self
    }

    /// Update cached upstream claims after token exchange.
    pub fn update_claims(
        &mut self,
        email: Option<String>,
        name: Option<String>,
        picture: Option<String>,
    ) {
        self.upstream_email = email;
        self.upstream_name = name;
        self.upstream_picture = picture;
    }

    /// Record a login event.
    pub fn record_login(&mut self) {
        self.last_login_at = Some(Timestamp::now());
        self.login_count += 1;
    }
}

#[cfg(test)]
mod tests;
