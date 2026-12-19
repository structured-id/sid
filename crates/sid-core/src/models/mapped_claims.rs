// SPDX-License-Identifier: AGPL-3.0-only
//! Mapped Claims domain model.
//!
//! Normalized representation of upstream IdP claims (OIDC, OAuth2, SAML).
//! Protocol-agnostic: regardless of upstream format, claims are mapped
//! to a standard structure for account resolution and JIT provisioning.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Normalized claims from upstream provider.
///
/// Extracted from OIDC id_token/UserInfo, OAuth2 userinfo endpoint, or SAML assertion.
/// Used for:
/// - Account resolution (find existing profile by upstream_subject or verified email)
/// - JIT provisioning (create new profile with imported claims)
/// - Upstream identity caching (store denormalized email/name/picture)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MappedClaims {
    /// Upstream subject identifier (`sub` in OIDC, NameID in SAML).
    pub upstream_subject: String,

    /// Upstream issuer (`iss` in OIDC, entity ID in SAML).
    pub upstream_issuer: Option<String>,

    /// Email address (verified or unverified, depending on provider).
    pub email: Option<String>,

    /// Whether the email is verified at the upstream provider.
    pub email_verified: Option<bool>,

    /// Display name (`name` in OIDC).
    pub name: Option<String>,

    /// Given name (`given_name` in OIDC).
    pub given_name: Option<String>,

    /// Family name (`family_name` in OIDC).
    pub family_name: Option<String>,

    /// Profile picture URL (`picture` in OIDC).
    pub picture: Option<String>,

    /// Locale (`locale` in OIDC).
    pub locale: Option<String>,

    /// Raw claims (protocol-specific, stored as opaque JSON).
    pub raw_claims: HashMap<String, serde_json::Value>,
}

impl MappedClaims {
    /// Create minimal mapped claims with just subject.
    pub fn new(upstream_subject: impl Into<String>) -> Self {
        Self {
            upstream_subject: upstream_subject.into(),
            upstream_issuer: None,
            email: None,
            email_verified: None,
            name: None,
            given_name: None,
            family_name: None,
            picture: None,
            locale: None,
            raw_claims: HashMap::new(),
        }
    }

    /// Build from OIDC UserInfo/id_token claims.
    pub fn from_oidc_userinfo(claims: &HashMap<String, serde_json::Value>) -> Self {
        let str_claim = |key: &str| -> Option<String> {
            claims.get(key).and_then(|v| v.as_str()).map(String::from)
        };
        let bool_claim = |key: &str| -> Option<bool> { claims.get(key).and_then(|v| v.as_bool()) };

        Self {
            upstream_subject: str_claim("sub").unwrap_or_default(),
            upstream_issuer: str_claim("iss"),
            email: str_claim("email"),
            email_verified: bool_claim("email_verified"),
            name: str_claim("name"),
            given_name: str_claim("given_name"),
            family_name: str_claim("family_name"),
            picture: str_claim("picture"),
            locale: str_claim("locale"),
            raw_claims: claims.clone(),
        }
    }

    /// Whether this has a verified email (both present and verified=true).
    pub fn has_verified_email(&self) -> bool {
        self.email.is_some() && self.email_verified.unwrap_or(false)
    }

    /// Set issuer.
    pub fn with_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.upstream_issuer = Some(issuer.into());
        self
    }
}

#[cfg(test)]
mod tests;
