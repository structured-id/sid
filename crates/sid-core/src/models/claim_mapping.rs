// SPDX-License-Identifier: AGPL-3.0-only
//! Claim mapping model for static token claim configuration, and the field
//! ownership every mapping is held to.
//!
//! Per-client mapping rules: a source value → a claim name, with optional
//! built-in transforms and scope-based conditions. Enrichment is additive:
//! a mapping adds an attribute nobody else produces and never writes a field
//! the issuer owns or one the holder's disclosure owns.

use serde::{Deserialize, Serialize};

/// A single claim mapping rule: a source → a token claim.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ClaimMapping {
    /// Source path: "profile.email", "profile.metadata.department", "literal(acme-corp)".
    pub source: String,
    /// Target claim name: "department", "emp_id", "org_name".
    pub target: String,
    /// Optional built-in transform.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transform: Option<ClaimTransform>,
    /// Optional condition: "scope:hr" — only include when scope present.
    #[serde(rename = "when", skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
}

/// Built-in transforms for claim values (CE: hardcoded, not pluggable).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ClaimTransform {
    /// Convert string to UPPERCASE.
    Uppercase,
    /// Convert string to lowercase.
    Lowercase,
    /// Prepend a prefix string (e.g., "ROLE_" + "admin" → "ROLE_admin").
    Prefix(String),
    /// Join array elements with separator (e.g., ["a","b"] + "," → "a,b").
    Join(String),
    /// Extract "name" field from array of objects: [{id,name},...] → [name,...].
    NamesOnly,
    /// Extract "id" field from array of objects: [{id,name},...] → [id,...].
    IdsOnly,
    /// Flatten nested arrays into a single flat list.
    Flatten,
}

/// The ID Token claim that carries the proof a holder's executor made for a
/// federated entry. The issuer places it, in the ID Token alone.
pub const PRESENTATION_CLAIM: &str = "https://structured.id/claims/binding-presentation";

/// The ID Token claim beside [`PRESENTATION_CLAIM`] that carries the
/// participant certificate of the installation that issued the presented
/// passport, as an `x5c` array (RFC 7517 §4.7: standard base64 DER, the
/// participant certificate first, then its issuers). It only says where that
/// organization's publication is read; the recipient verifies it as any
/// participant certificate and it grants nothing.
pub const ISSUER_SITE_CLAIM: &str = "https://structured.id/claims/binding-issuer-site";

/// The ID Token claim beside [`PRESENTATION_CLAIM`] that confirms the
/// recipient's invitation was delivered to the holder signed in, for this
/// entry alone ([`InvitationConfirmation`](super::InvitationConfirmation)).
pub const INVITATION_CONFIRMATION_CLAIM: &str =
    "https://structured.id/claims/invitation-confirmation";

/// The token fields the issuer owns: identity and routing, validity, session
/// and token identity, authentication evidence, key and delegation binding,
/// effective authorization, the protocol's own fields (RFC 7519 §4.1,
/// OpenID Connect Core §2 and §3.1.3.6, RFC 8693 §4, RFC 9449 §6, RFC 9068
/// §2.2) and the issuer's own named claims. Enrichment never writes one,
/// whether or not a given token carries it.
pub const SYSTEM_TOKEN_FIELDS: &[&str] = &[
    PRESENTATION_CLAIM,
    ISSUER_SITE_CLAIM,
    INVITATION_CONFIRMATION_CLAIM,
    "iss",
    "sub",
    "aud",
    "exp",
    "nbf",
    "iat",
    "jti",
    "auth_time",
    "acr",
    "amr",
    "scope",
    "roles",
    "sid",
    "pid",
    "cnf",
    "act",
    "azp",
    "client_id",
    "credential_kind",
    "nonce",
    "at_hash",
    "c_hash",
    "s_hash",
];

/// The standard claims about the holder (OpenID Connect Core §5.1). Each is
/// owned by the holder's disclosure of it: nothing else fills it, so a value
/// the holder did not share, or a verification nobody made, cannot appear
/// under its name.
pub const DISCLOSED_CLAIMS: &[&str] = &[
    "name",
    "given_name",
    "family_name",
    "middle_name",
    "nickname",
    "preferred_username",
    "profile",
    "picture",
    "website",
    "email",
    "email_verified",
    "gender",
    "birthdate",
    "zoneinfo",
    "locale",
    "phone_number",
    "phone_number_verified",
    "address",
    "updated_at",
];

/// Where a mapping takes its value from. The set is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimSource<'a> {
    /// `literal(VALUE)`: the configured text.
    Literal(&'a str),
    /// `profile.metadata.KEY`: an attribute the organization keeps for the
    /// account.
    Metadata(&'a str),
    /// A field of the holder, taken only from the holder's approved
    /// disclosure of `claim` to the client: its value, or whether it was
    /// verified.
    Disclosed {
        claim: &'static str,
        verification: bool,
    },
}

impl<'a> ClaimSource<'a> {
    /// The source `path` names; `None` for a path outside the set.
    pub fn parse(path: &'a str) -> Option<Self> {
        if let Some(value) = path
            .strip_prefix("literal(")
            .and_then(|rest| rest.strip_suffix(')'))
        {
            return Some(Self::Literal(value));
        }
        if let Some(key) = path.strip_prefix("profile.metadata.") {
            return (!key.is_empty()).then_some(Self::Metadata(key));
        }
        let value = |claim| Self::Disclosed {
            claim,
            verification: false,
        };
        let verification = |claim| Self::Disclosed {
            claim,
            verification: true,
        };
        Some(match path.strip_prefix("profile.")? {
            "email" => value("email"),
            "email_verified" => verification("email"),
            "phone" | "phone_number" => value("phone_number"),
            "phone_verified" | "phone_number_verified" => verification("phone_number"),
            "username" => value("preferred_username"),
            "display_name" | "name" => value("name"),
            "given_name" => value("given_name"),
            "family_name" => value("family_name"),
            "middle_name" => value("middle_name"),
            _ => return None,
        })
    }

    /// The standard claim this source is the authorized producer of, when it
    /// is a holder's disclosure.
    fn owned_claim(self) -> Option<&'static str> {
        match self {
            Self::Disclosed {
                claim,
                verification: false,
            } => Some(claim),
            Self::Disclosed {
                claim: "email",
                verification: true,
            } => Some("email_verified"),
            Self::Disclosed {
                claim: "phone_number",
                verification: true,
            } => Some("phone_number_verified"),
            _ => None,
        }
    }
}

/// The scope a mapping's condition requires: `scope:NAME`. `None` for any
/// other form.
pub fn condition_scope(condition: &str) -> Option<&str> {
    condition
        .strip_prefix("scope:")
        .filter(|scope| !scope.is_empty())
}

/// How a claim mapping, or an attribute added to a token, breaks field
/// ownership. It names the destination and the configured rule, never a
/// value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClaimContractError {
    #[error("a claim mapping names no destination")]
    NoDestination,
    #[error("claim `{target}` is a field the issuer owns")]
    SystemField { target: String },
    #[error("claim `{target}` is produced only by the holder's disclosure of it")]
    DisclosedField { target: String },
    #[error("claim `{target}` carries the holder's approved value as approved: no transform")]
    TransformedDisclosure { target: String },
    #[error("claim `{target}` has more than one producer")]
    Duplicate { target: String },
    #[error("the mapping to claim `{target}` reads an unknown source `{path}`")]
    UnknownSource { target: String, path: String },
    #[error("the mapping to claim `{target}` has an unknown condition `{condition}`")]
    UnknownCondition { target: String, condition: String },
}

/// Whether `target` may be an attribute enrichment adds: not a field the
/// issuer owns.
pub fn additional_attribute(target: &str) -> Result<(), ClaimContractError> {
    if target.is_empty() {
        return Err(ClaimContractError::NoDestination);
    }
    if SYSTEM_TOKEN_FIELDS.contains(&target) {
        return Err(ClaimContractError::SystemField {
            target: target.to_owned(),
        });
    }
    Ok(())
}

/// Whether `target` may be added by a producer that is not the holder's
/// disclosure (a hook, a computed attribute): neither a field the issuer owns
/// nor a holder's standard claim, whose value and verification only the
/// holder's disclosure establishes.
pub fn enrichment_attribute(target: &str) -> Result<(), ClaimContractError> {
    additional_attribute(target)?;
    if DISCLOSED_CLAIMS.contains(&target) {
        return Err(ClaimContractError::DisclosedField {
            target: target.to_owned(),
        });
    }
    Ok(())
}

/// Hold `mappings` to field ownership: every destination is an additional
/// attribute with one producer, a holder's standard claim comes only from
/// the holder's disclosure of that claim, and sources and conditions are of
/// the known forms. A configuration is checked with this where it is
/// written, and again whenever it is used to issue.
pub fn validate(mappings: &[ClaimMapping]) -> Result<(), ClaimContractError> {
    let mut destinations = std::collections::HashSet::new();
    for mapping in mappings {
        let target = mapping.target.as_str();
        additional_attribute(target)?;
        let source = ClaimSource::parse(&mapping.source).ok_or_else(|| {
            ClaimContractError::UnknownSource {
                target: target.to_owned(),
                path: mapping.source.clone(),
            }
        })?;
        if DISCLOSED_CLAIMS.contains(&target) {
            if source.owned_claim() != Some(target) {
                return Err(ClaimContractError::DisclosedField {
                    target: target.to_owned(),
                });
            }
            // Under its standard name the claim is exactly what the holder
            // approved. A changed form of it is another attribute, under a
            // name of its own.
            if mapping.transform.is_some() {
                return Err(ClaimContractError::TransformedDisclosure {
                    target: target.to_owned(),
                });
            }
        }
        if let Some(condition) = &mapping.condition
            && condition_scope(condition).is_none()
        {
            return Err(ClaimContractError::UnknownCondition {
                target: target.to_owned(),
                condition: condition.clone(),
            });
        }
        // One producer for a destination, whatever the conditions: a second
        // one is a conflict even when it would add an equal value.
        if !destinations.insert(target) {
            return Err(ClaimContractError::Duplicate {
                target: target.to_owned(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
