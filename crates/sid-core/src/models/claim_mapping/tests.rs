// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

fn mapping(source: &str, target: &str) -> ClaimMapping {
    ClaimMapping {
        source: source.to_string(),
        target: target.to_string(),
        transform: None,
        condition: None,
    }
}

#[test]
fn test_claim_mapping_serde_roundtrip() {
    let mapping = mapping("profile.email", "email");
    let json = serde_json::to_string(&mapping).unwrap();
    let parsed: ClaimMapping = serde_json::from_str(&json).unwrap();
    assert_eq!(mapping, parsed);
}

#[test]
fn test_claim_mapping_with_transform() {
    let mapping = ClaimMapping {
        source: "profile.metadata.department".to_string(),
        target: "department".to_string(),
        transform: Some(ClaimTransform::Uppercase),
        condition: Some("scope:hr".to_string()),
    };
    let json = serde_json::to_string(&mapping).unwrap();
    assert!(json.contains("\"when\":\"scope:hr\""));
    let parsed: ClaimMapping = serde_json::from_str(&json).unwrap();
    assert_eq!(mapping, parsed);
}

#[test]
fn test_claim_transform_prefix_serde() {
    let t = ClaimTransform::Prefix("ROLE_".to_string());
    let json = serde_json::to_string(&t).unwrap();
    let parsed: ClaimTransform = serde_json::from_str(&json).unwrap();
    assert_eq!(t, parsed);
}

#[test]
fn test_claim_transform_join_serde() {
    let t = ClaimTransform::Join(",".to_string());
    let json = serde_json::to_string(&t).unwrap();
    let parsed: ClaimTransform = serde_json::from_str(&json).unwrap();
    assert_eq!(t, parsed);
}

#[test]
fn test_skip_none_fields() {
    let json = serde_json::to_string(&mapping("profile.email", "email")).unwrap();
    assert!(!json.contains("transform"));
    assert!(!json.contains("when"));
}

#[test]
fn test_vec_claim_mappings_serde() {
    let mappings = vec![
        mapping("profile.email", "email"),
        ClaimMapping {
            source: "profile.metadata.department".to_string(),
            target: "dept".to_string(),
            transform: Some(ClaimTransform::Uppercase),
            condition: Some("scope:hr".to_string()),
        },
        mapping("literal(acme-corp)", "org_name"),
    ];
    let json = serde_json::to_string(&mappings).unwrap();
    let parsed: Vec<ClaimMapping> = serde_json::from_str(&json).unwrap();
    assert_eq!(mappings, parsed);
}

/// Additional attributes from the known sources, each with one producer,
/// satisfy the contract; so does a holder's standard claim taken from the
/// holder's disclosure of that very claim.
#[test]
fn valid_mappings_satisfy_field_ownership() {
    let mut conditional = mapping("profile.metadata.cost_center", "cost_center");
    conditional.condition = Some("scope:hr".to_string());
    validate(&[
        mapping("literal(acme-corp)", "org_name"),
        mapping("profile.metadata.department", "department"),
        conditional,
        mapping("profile.email", "email"),
        mapping("profile.email_verified", "email_verified"),
        mapping("profile.username", "preferred_username"),
        mapping("profile.display_name", "name"),
        mapping("profile.phone", "phone_number"),
        mapping("profile.phone_verified", "phone_number_verified"),
        // A disclosed value under a name of the organization's own.
        mapping("profile.email", "mail"),
    ])
    .unwrap();
    validate(&[]).unwrap();
}

/// A field the issuer owns is never a destination, including one a given
/// token does not carry. Bug prevented: a mapping to `sub`, `aud`, `exp` or
/// `cnf` was dropped with a log line instead of refusing the configuration.
#[test]
fn a_system_field_is_never_a_destination() {
    for target in SYSTEM_TOKEN_FIELDS {
        assert_eq!(
            validate(&[mapping("literal(x)", target)]),
            Err(ClaimContractError::SystemField {
                target: (*target).to_string()
            }),
        );
    }
    assert_eq!(
        validate(&[mapping("literal(x)", "")]),
        Err(ClaimContractError::NoDestination)
    );
}

/// A holder's standard claim is produced only by the holder's disclosure of
/// it: a literal, an organization attribute, another disclosed field or a
/// bare verification flag cannot fill it. Bug prevented: `email` or
/// `email_verified` fabricated from a literal for a holder who shared
/// neither.
#[test]
fn a_disclosed_claim_has_only_its_own_producer() {
    for (source, target) in [
        ("literal(alice@sid.example.com)", "email"),
        ("literal(true)", "email_verified"),
        ("profile.metadata.mail", "email"),
        ("profile.given_name", "name"),
        ("profile.email_verified", "phone_number_verified"),
        ("profile.email", "preferred_username"),
        ("literal(1970-01-01)", "birthdate"),
    ] {
        assert_eq!(
            validate(&[mapping(source, target)]),
            Err(ClaimContractError::DisclosedField {
                target: target.to_string()
            }),
            "{source} -> {target}"
        );
    }
}

/// Under its standard name a holder's claim is the approved value as
/// approved: every transform is refused there and allowed under a name of
/// the organization's own.
#[test]
fn a_standard_claim_takes_no_transform() {
    for transform in [
        ClaimTransform::Uppercase,
        ClaimTransform::Lowercase,
        ClaimTransform::Prefix("x".to_string()),
    ] {
        let standard = ClaimMapping {
            transform: Some(transform.clone()),
            ..mapping("profile.email", "email")
        };
        assert_eq!(
            validate(&[standard]),
            Err(ClaimContractError::TransformedDisclosure {
                target: "email".to_string()
            }),
        );
        validate(&[ClaimMapping {
            transform: Some(transform),
            ..mapping("profile.email", "mail")
        }])
        .unwrap();
    }
}

/// The issuer's own named claim is one of its fields, although only the ID
/// Token carries it.
#[test]
fn the_federated_entry_claims_are_issuer_fields() {
    for claim in [
        PRESENTATION_CLAIM,
        ISSUER_SITE_CLAIM,
        INVITATION_CONFIRMATION_CLAIM,
    ] {
        assert_eq!(
            validate(&[mapping("literal(forged)", claim)]),
            Err(ClaimContractError::SystemField {
                target: claim.to_string()
            }),
        );
    }
}

/// A destination has one producer: a second mapping to it is a conflict,
/// with another condition and with an equal value too. Bug prevented: the
/// later mapping silently replaced the earlier one.
// A producer other than the holder's disclosure adds only plain
// attributes; the disclosure's own mapping of a standard claim stays
// permitted, since `validate` takes it from its authorized source.
#[test]
fn enrichment_adds_neither_issuer_fields_nor_standard_claims() {
    assert_eq!(enrichment_attribute("crm_id"), Ok(()));
    assert_eq!(
        enrichment_attribute("sub"),
        Err(ClaimContractError::SystemField {
            target: "sub".into()
        })
    );
    assert_eq!(
        enrichment_attribute("email"),
        Err(ClaimContractError::DisclosedField {
            target: "email".into()
        })
    );
    assert_eq!(validate(&[mapping("profile.email", "email")]), Ok(()));
}

#[test]
fn a_destination_has_one_producer() {
    let mut when_hr = mapping("literal(acme)", "org");
    when_hr.condition = Some("scope:hr".to_string());
    for second in [
        mapping("literal(other)", "org"),
        mapping("literal(acme)", "org"),
        when_hr,
    ] {
        assert_eq!(
            validate(&[mapping("literal(acme)", "org"), second]),
            Err(ClaimContractError::Duplicate {
                target: "org".to_string()
            }),
        );
    }
}

/// Sources and conditions are closed sets. The issuer's own fields (roles,
/// status) are not sources, and a live Profile field outside the disclosure
/// is not one either. Bug prevented: an unknown source or condition made the
/// mapping vanish without a word.
#[test]
fn unknown_sources_and_conditions_are_refused() {
    for source in [
        "profile.roles",
        "profile.status",
        "profile.updated_at",
        "profile.nonexistent",
        "profile.metadata.",
        "session.ip",
        "literal(unclosed",
    ] {
        assert_eq!(
            validate(&[mapping(source, "x")]),
            Err(ClaimContractError::UnknownSource {
                target: "x".to_string(),
                path: source.to_string(),
            }),
        );
    }
    for condition in ["scope:", "role:admin", "hr"] {
        let mut conditional = mapping("literal(x)", "x");
        conditional.condition = Some(condition.to_string());
        assert_eq!(
            validate(&[conditional]),
            Err(ClaimContractError::UnknownCondition {
                target: "x".to_string(),
                condition: condition.to_string(),
            }),
        );
    }
}
