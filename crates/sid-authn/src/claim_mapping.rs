// SPDX-License-Identifier: AGPL-3.0-only
//! Claim mapping resolution engine.
//!
//! Resolves an application's static claim mappings into the attributes its
//! tokens are enriched with, applying built-in transforms and scope-based
//! conditions, under the field ownership
//! [`sid_core::models::claim_mapping`] defines.

use sid_core::models::claim_mapping::{
    ClaimContractError, ClaimMapping, ClaimSource, ClaimTransform, DISCLOSED_CLAIMS,
    additional_attribute, condition_scope, validate,
};
use sid_core::models::consent::{ClaimGrant, ClaimType};
use sid_core::models::profile_metadata::ProfileMetadata;
use std::collections::HashMap;

/// The attributes a token is enriched with, each with its origin
/// established: only values of this type reach token assembly. They come
/// from a resolved configuration ([`resolve_claims`]), where a holder's
/// standard claim is the holder's approved value, or are plain additional
/// attributes ([`Self::additional`]), which name neither an issuer field nor
/// a holder's standard claim. A bare map of names and values cannot be
/// signed.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AddedClaims(HashMap<String, serde_json::Value>);

impl AddedClaims {
    /// `attributes` as additional attributes of no particular origin: none
    /// may name a field the issuer owns or a holder's standard claim, whose
    /// value and verification only the holder's disclosure establishes.
    pub fn additional(
        attributes: HashMap<String, serde_json::Value>,
    ) -> Result<Self, ClaimContractError> {
        for name in attributes.keys() {
            additional_attribute(name)?;
            if DISCLOSED_CLAIMS.contains(&name.as_str()) {
                return Err(ClaimContractError::DisclosedField {
                    target: name.clone(),
                });
            }
        }
        Ok(Self(attributes))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// The attribute `name`, when it is added.
    pub fn get(&self, name: &str) -> Option<&serde_json::Value> {
        self.0.get(name)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &serde_json::Value)> {
        self.0.iter()
    }
}

/// Resolve `mappings` into the attributes they add.
///
/// The mappings are held to field ownership first: a configuration that
/// breaks it resolves to nothing and fails with the contract error, so the
/// issuance that asked fails too and no partly enriched token is signed.
///
/// A holder's field (names, username, email, phone) comes only from
/// `disclosed`, the active grants of the holder's consent to this client
/// with their approved values: a mapping, whatever its target name or
/// transform, cannot take it from the current Profile after a refusal or an
/// edit, and under its standard name it is that value unchanged.
/// Organization attributes and literals map as configured. A source
/// that holds no value for this account (an attribute not set, a field not
/// shared) and a condition that does not apply add nothing: an absent
/// optional attribute is no violation.
pub fn resolve_claims(
    mappings: &[ClaimMapping],
    metadata: &[ProfileMetadata],
    scopes: &[String],
    disclosed: &[ClaimGrant],
) -> Result<AddedClaims, ClaimContractError> {
    validate(mappings)?;
    let mut claims = HashMap::with_capacity(mappings.len());
    for mapping in mappings {
        if let Some(scope) = mapping.condition.as_deref().and_then(condition_scope)
            && !scopes.iter().any(|granted| granted == scope)
        {
            continue;
        }
        // Validated above: the source is one of the known forms.
        let Some(source) = ClaimSource::parse(&mapping.source) else {
            continue;
        };
        let Some(value) = resolve_source(source, metadata, disclosed) else {
            continue;
        };
        let value = match &mapping.transform {
            Some(transform) => apply_transform(transform, value),
            None => value,
        };
        // One producer per destination, checked by `validate`.
        claims.insert(mapping.target.clone(), value);
    }
    Ok(AddedClaims(claims))
}

/// Whether any of `mappings` reads a holder's field, so resolving them needs
/// the holder's disclosure; literals and organization attributes do not.
pub fn reads_holder_fields(mappings: &[ClaimMapping]) -> bool {
    mappings.iter().any(|mapping| {
        matches!(
            ClaimSource::parse(&mapping.source),
            Some(ClaimSource::Disclosed { .. })
        )
    })
}

/// The value `source` holds for the account, if any.
fn resolve_source(
    source: ClaimSource<'_>,
    metadata: &[ProfileMetadata],
    disclosed: &[ClaimGrant],
) -> Option<serde_json::Value> {
    match source {
        ClaimSource::Literal(value) => Some(serde_json::Value::String(value.to_owned())),
        ClaimSource::Metadata(key) => metadata
            .iter()
            .find(|attribute| attribute.key == key)
            .map(|attribute| attribute.value.clone()),
        ClaimSource::Disclosed {
            claim,
            verification,
        } => {
            // The approved disclosure of the claim: its value only for a
            // data grant, its verification for any.
            let (kind, approved) = disclosed
                .iter()
                .find(|grant| grant.is_active() && grant.claim_name == claim)
                .and_then(|grant| grant.disclosed.as_ref().map(|d| (grant.claim_type, d)))?;
            if verification {
                approved
                    .verified
                    .map(|verified| serde_json::json!(verified))
            } else {
                (kind == ClaimType::Data).then(|| serde_json::json!(&approved.value))
            }
        }
    }
}

/// Apply a built-in transform to a JSON value.
fn apply_transform(transform: &ClaimTransform, value: serde_json::Value) -> serde_json::Value {
    match transform {
        ClaimTransform::Uppercase => match value {
            serde_json::Value::String(s) => serde_json::Value::String(s.to_uppercase()),
            other => other,
        },
        ClaimTransform::Lowercase => match value {
            serde_json::Value::String(s) => serde_json::Value::String(s.to_lowercase()),
            other => other,
        },
        ClaimTransform::Prefix(prefix) => match value {
            serde_json::Value::String(s) => serde_json::Value::String(format!("{}{}", prefix, s)),
            other => other,
        },
        ClaimTransform::Join(separator) => match value {
            serde_json::Value::Array(arr) => {
                let parts: Vec<String> = arr
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect();
                serde_json::Value::String(parts.join(separator))
            }
            other => other,
        },
        ClaimTransform::NamesOnly => match value {
            serde_json::Value::Array(arr) => {
                let names: Vec<serde_json::Value> =
                    arr.iter().filter_map(|v| v.get("name").cloned()).collect();
                serde_json::Value::Array(names)
            }
            other => other,
        },
        ClaimTransform::IdsOnly => match value {
            serde_json::Value::Array(arr) => {
                let ids: Vec<serde_json::Value> =
                    arr.iter().filter_map(|v| v.get("id").cloned()).collect();
                serde_json::Value::Array(ids)
            }
            other => other,
        },
        ClaimTransform::Flatten => match value {
            serde_json::Value::Array(arr) => {
                let mut flat = Vec::new();
                for item in arr {
                    if let serde_json::Value::Array(inner) = item {
                        flat.extend(inner);
                    } else {
                        flat.push(item);
                    }
                }
                serde_json::Value::Array(flat)
            }
            other => other,
        },
    }
}

#[cfg(test)]
mod tests;
