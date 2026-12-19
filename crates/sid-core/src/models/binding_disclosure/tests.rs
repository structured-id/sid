// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use crate::models::consent::{ClaimLevel, ClaimSubscription, ClaimType};

/// A recorded absence answers only the same claim under the same type, level
/// and subscription: another claim, a verification instead of the value, a
/// stricter level or a subscription asked for since is a changed request.
/// Bug prevented: an absence recorded for one request silently answering a
/// later request with other conditions, which then owes no review.
#[test]
fn an_absence_holds_only_for_the_same_conditions() {
    let family = ClaimRequest::optional("family_name", ClaimType::Data);
    let absent = [family.clone()];
    assert!(holds_absent(&absent, &family));
    assert!(!holds_absent(
        &absent,
        &ClaimRequest::optional("given_name", ClaimType::Data)
    ));
    assert!(!holds_absent(
        &absent,
        &ClaimRequest::optional("family_name", ClaimType::Attestation)
    ));
    assert!(!holds_absent(
        &absent,
        &ClaimRequest {
            level: ClaimLevel::Required,
            ..family.clone()
        }
    ));
    assert!(!holds_absent(
        &absent,
        &ClaimRequest {
            subscription: ClaimSubscription::Required,
            ..family.clone()
        }
    ));
    // The value now required with its verification is a changed request.
    assert!(!holds_absent(&absent, &family.clone().verified()));
    assert!(!holds_absent(&[], &family));
}

/// A replacement keeps at most [`MAX_ABSENT`] absent claims.
#[test]
fn a_replacement_bounds_its_absent_claims() {
    let replacement = |absent: usize| BindingDisclosureReplacement {
        recipient: BindingScope::try_from("org-a".to_owned()).unwrap(),
        reviewed_revision: 0,
        source: vec![1],
        sealed: vec![2],
        absent: vec![ClaimRequest::optional("email", ClaimType::Data); absent],
    };
    assert!(replacement(MAX_ABSENT).check().is_ok());
    assert!(replacement(MAX_ABSENT + 1).check().is_err());
}
