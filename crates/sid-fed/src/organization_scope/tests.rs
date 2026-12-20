// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::test_support::{ORGANIZATIONS, fixture};

/// The fixed authority certificate `name`, for organization
/// [`ORGANIZATIONS`]`[0]` unless its name says otherwise.
fn scoped(name: &str) -> Certificate {
    use der::Decode;
    Certificate::from_der(&fixture(&format!("organization_scope/{name}"))).unwrap()
}

// An organization's authority is one whose subject is the organization and
// whose critical name constraint permits exactly the organization's subtree.
// Bug prevented: passports of organization A accepted under an authority
// named for B, or under one whose constraint was left out, made advisory,
// broadened to a second subtree or paired with an exclusion.
#[test]
fn only_an_exactly_scoped_authority_is_the_organizations() {
    let (organization, other) = (ORGANIZATIONS[0], ORGANIZATIONS[2]);
    let exact = scoped("exact");
    assert_eq!(check_organization_scope(&exact, organization), Ok(()));
    // The same certificate is not another organization's.
    assert_eq!(
        check_organization_scope(&exact, other),
        Err(ScopeError::Subject)
    );

    assert_eq!(
        check_organization_scope(&scoped("named-otherwise"), organization),
        Err(ScopeError::Subject)
    );

    for (fixture, why) in [
        ("no-constraint", "no constraint"),
        ("not-critical", "not critical"),
        ("other-subtree", "another organization's subtree"),
        ("second-subtree", "a second subtree"),
        (
            "narrower-subtree",
            "a narrower subtree is not the organization's",
        ),
        ("exclusion", "an exclusion"),
    ] {
        assert_eq!(
            check_organization_scope(&scoped(fixture), organization),
            Err(ScopeError::Constraints),
            "{why}"
        );
    }
}
