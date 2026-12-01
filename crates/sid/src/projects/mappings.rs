// SPDX-License-Identifier: AGPL-3.0-only
//! A client's static claim mappings between their wire form and the model:
//! the one conversion every management call that carries them uses.

use sid_core::models::claim_mapping::{ClaimContractError, ClaimMapping, ClaimTransform, validate};
use sid_proto::sid::v1::common;

/// The mappings `wire` names, held to field ownership as a whole. The
/// refusal tells the destination and the rule: a source or a condition is
/// text its author entered and is never repeated back.
pub(super) fn claim_mappings_from_wire(
    wire: Vec<common::ClaimMapping>,
) -> Result<Vec<ClaimMapping>, String> {
    let mut mappings = Vec::with_capacity(wire.len());
    for mapping in wire {
        let transform = match mapping.transform {
            None => None,
            Some(transform) => Some(transform_from_wire(transform).ok_or_else(|| {
                format!(
                    "the mapping to claim `{}` names a transform of no known kind",
                    mapping.target
                )
            })?),
        };
        mappings.push(ClaimMapping {
            source: mapping.source,
            target: mapping.target,
            transform,
            condition: mapping.when,
        });
    }
    validate(&mappings).map_err(|e| match e {
        ClaimContractError::UnknownSource { target, .. } => {
            format!("the mapping to claim `{target}` reads a source of no known form")
        }
        ClaimContractError::UnknownCondition { target, .. } => {
            format!("the mapping to claim `{target}` has a condition of no known form")
        }
        named => named.to_string(),
    })?;
    Ok(mappings)
}

/// The transform `wire` names; `None` when it sets no kind this issuer
/// knows, which is not the same as no transform.
fn transform_from_wire(wire: common::ClaimTransform) -> Option<ClaimTransform> {
    use common::claim_transform::Kind;
    Some(match wire.kind? {
        Kind::Uppercase(()) => ClaimTransform::Uppercase,
        Kind::Lowercase(()) => ClaimTransform::Lowercase,
        Kind::NamesOnly(()) => ClaimTransform::NamesOnly,
        Kind::IdsOnly(()) => ClaimTransform::IdsOnly,
        Kind::Flatten(()) => ClaimTransform::Flatten,
        Kind::Prefix(prefix) => ClaimTransform::Prefix(prefix),
        Kind::Join(separator) => ClaimTransform::Join(separator),
    })
}

/// The wire form of a stored mapping.
pub(super) fn claim_mapping_to_wire(mapping: &ClaimMapping) -> common::ClaimMapping {
    use common::claim_transform::Kind;
    common::ClaimMapping {
        source: mapping.source.clone(),
        target: mapping.target.clone(),
        transform: mapping
            .transform
            .as_ref()
            .map(|transform| common::ClaimTransform {
                kind: Some(match transform {
                    ClaimTransform::Uppercase => Kind::Uppercase(()),
                    ClaimTransform::Lowercase => Kind::Lowercase(()),
                    ClaimTransform::NamesOnly => Kind::NamesOnly(()),
                    ClaimTransform::IdsOnly => Kind::IdsOnly(()),
                    ClaimTransform::Flatten => Kind::Flatten(()),
                    ClaimTransform::Prefix(prefix) => Kind::Prefix(prefix.clone()),
                    ClaimTransform::Join(separator) => Kind::Join(separator.clone()),
                }),
            }),
        when: mapping.condition.clone(),
    }
}
