// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use sid_core::models::ProfileId;
use sid_core::models::claim_mapping::DISCLOSED_CLAIMS;

fn mapping(source: &str, target: &str) -> ClaimMapping {
    ClaimMapping {
        source: source.to_string(),
        target: target.to_string(),
        transform: None,
        condition: None,
    }
}

fn transformed(source: &str, target: &str, transform: ClaimTransform) -> ClaimMapping {
    ClaimMapping {
        transform: Some(transform),
        ..mapping(source, target)
    }
}

/// A grant of `name` with its approved `value`.
fn grant(name: &str, value: &str, verified: Option<bool>) -> ClaimGrant {
    let mut grant = ClaimGrant::new(
        sid_core::models::ConsentId::new(),
        name,
        ClaimType::Data,
        sid_core::models::ConsentMode::Static,
    );
    grant.disclosed = Some(sid_core::models::DisclosedValue {
        value: value.into(),
        verified,
    });
    grant
}

/// The holder shared these values with the client: a verified email, the
/// username and the names.
fn approved() -> Vec<ClaimGrant> {
    vec![
        grant("email", "alice@sid.example.com", Some(true)),
        grant("preferred_username", "alice@sid.example.com", None),
        grant("name", "Alice Smith", None),
        grant("given_name", "Alice", None),
        grant("family_name", "Smith", None),
    ]
}

fn metadata() -> Vec<ProfileMetadata> {
    vec![
        ProfileMetadata::new(
            ProfileId::generate(),
            "department",
            serde_json::json!("engineering"),
        ),
        ProfileMetadata::new(
            ProfileId::generate(),
            "groups",
            serde_json::json!([
                {"id": "g1", "name": "engineering"},
                {"id": "g2", "name": "devops"}
            ]),
        ),
        ProfileMetadata::new(
            ProfileId::generate(),
            "teams",
            serde_json::json!(["platform", "identity"]),
        ),
        ProfileMetadata::new(
            ProfileId::generate(),
            "nested",
            serde_json::json!([["a", "b"], ["c"]]),
        ),
    ]
}

/// The mappings resolved for the holder of [`approved`] and [`metadata`].
fn resolved(mappings: &[ClaimMapping], scopes: &[&str]) -> HashMap<String, serde_json::Value> {
    let scopes: Vec<String> = scopes.iter().map(|s| (*s).to_string()).collect();
    resolve_claims(mappings, &metadata(), &scopes, &approved())
        .expect("the mappings satisfy field ownership")
        .0
}

/// Only a mapping of a holder's field needs the holder's disclosure.
#[test]
fn only_holder_fields_need_the_disclosure() {
    assert!(!reads_holder_fields(&[
        mapping("literal(acme)", "x"),
        mapping("profile.metadata.department", "y"),
    ]));
    assert!(reads_holder_fields(&[
        mapping("literal(acme)", "x"),
        mapping("profile.email", "y"),
    ]));
    assert!(reads_holder_fields(&[mapping("profile.display_name", "x")]));
}

/// A holder's field mapped under any name or transform comes only from the
/// approved disclosure: not shared, the mapping adds nothing; shared, it is
/// the approved value, never the live Profile's.
#[test]
fn a_holder_field_comes_only_from_the_disclosure() {
    let mappings = [
        transformed("profile.email", "mail", ClaimTransform::Uppercase),
        transformed("profile.given_name", "first", ClaimTransform::Uppercase),
        mapping("profile.email_verified", "email_verified"),
        mapping("profile.middle_name", "middle_name"),
    ];
    let refused = resolve_claims(&mappings, &[], &[], &[]).unwrap();
    assert!(refused.is_empty(), "{refused:?}");

    let shared = resolved(&mappings, &[]);
    assert_eq!(shared["mail"], "ALICE@SID.EXAMPLE.COM");
    assert_eq!(shared["first"], "ALICE");
    assert_eq!(shared["email_verified"], true);
    assert!(!shared.contains_key("middle_name"), "not shared");
}

/// Under its standard name a holder's claim is the approved value as
/// approved: a transform there is refused, while the same transform under a
/// name of the organization's own is an additional attribute.
/// Bug prevented: `name` or `email` signed in a form the holder never
/// approved, under the name that says it is the approved one.
#[test]
fn a_standard_claim_is_the_approved_value_unchanged() {
    for (source, target) in [
        ("profile.display_name", "name"),
        ("profile.email", "email"),
        ("profile.username", "preferred_username"),
    ] {
        assert_eq!(
            resolve_claims(
                &[transformed(source, target, ClaimTransform::Uppercase)],
                &[],
                &[],
                &approved()
            ),
            Err(ClaimContractError::TransformedDisclosure {
                target: target.to_string()
            }),
        );
    }
    let claims = resolved(
        &[
            mapping("profile.display_name", "name"),
            transformed("profile.display_name", "shout", ClaimTransform::Uppercase),
        ],
        &[],
    );
    assert_eq!(claims["name"], "Alice Smith");
    assert_eq!(claims["shout"], "ALICE SMITH");
}

/// Attributes given without an origin are additional attributes only: a
/// field the issuer owns (also one a token would not carry, and the
/// issuer's own named claim) and a holder's standard claim are refused, so
/// no bare map of names and values reaches token assembly.
/// Bug prevented: `email_verified` or `cnf` handed straight to assembly and
/// signed with nothing saying where it came from.
#[test]
fn attributes_without_an_origin_are_additional_only() {
    let one = |name: &str| {
        AddedClaims::additional(HashMap::from([
            ("department".to_string(), serde_json::json!("finance")),
            (name.to_string(), serde_json::json!(true)),
        ]))
    };
    for field in sid_core::models::claim_mapping::SYSTEM_TOKEN_FIELDS {
        assert_eq!(
            one(field),
            Err(ClaimContractError::SystemField {
                target: (*field).to_string()
            })
        );
    }
    assert!(
        sid_core::models::claim_mapping::SYSTEM_TOKEN_FIELDS
            .contains(&crate::federated_entry::PRESENTATION_CLAIM)
    );
    for claim in DISCLOSED_CLAIMS {
        assert_eq!(
            one(claim),
            Err(ClaimContractError::DisclosedField {
                target: (*claim).to_string()
            })
        );
    }
    let added = one("org_unit").expect("additional attributes");
    assert_eq!(added.len(), 2);
    assert_eq!(added.get("department"), Some(&serde_json::json!("finance")));
}

#[test]
fn the_phone_and_its_verification_come_from_their_disclosure() {
    let mappings = [
        mapping("profile.phone_number", "phone_number"),
        mapping("profile.phone_verified", "phone_number_verified"),
    ];
    assert!(resolve_claims(&mappings, &[], &[], &[]).unwrap().is_empty());
    let claims = resolve_claims(
        &mappings,
        &[],
        &[],
        &[grant("phone_number", "+380501234567", Some(true))],
    )
    .unwrap()
    .0;
    assert_eq!(claims["phone_number"], "+380501234567");
    assert_eq!(claims["phone_number_verified"], true);
}

#[test]
fn literals_and_organization_attributes_map_as_configured() {
    let claims = resolved(
        &[
            mapping("literal(acme-corp)", "org_name"),
            mapping("profile.metadata.department", "dept"),
            mapping("profile.metadata.absent", "nothing"),
            mapping("profile.display_name", "name"),
            mapping("profile.username", "preferred_username"),
        ],
        &[],
    );
    assert_eq!(claims["org_name"], "acme-corp");
    assert_eq!(claims["dept"], "engineering");
    assert_eq!(claims["name"], "Alice Smith");
    assert_eq!(claims["preferred_username"], "alice@sid.example.com");
    assert!(
        !claims.contains_key("nothing"),
        "an attribute not set adds nothing"
    );
    assert!(resolved(&[], &[]).is_empty());
}

#[test]
fn transforms_apply_before_the_attribute_is_added() {
    let claims = resolved(
        &[
            transformed(
                "profile.metadata.department",
                "upper",
                ClaimTransform::Uppercase,
            ),
            transformed("literal(ENGINEERING)", "lower", ClaimTransform::Lowercase),
            transformed(
                "literal(admin)",
                "prefixed",
                ClaimTransform::Prefix("ROLE_".to_string()),
            ),
            transformed(
                "profile.metadata.teams",
                "joined",
                ClaimTransform::Join(",".to_string()),
            ),
            transformed(
                "profile.metadata.groups",
                "group_names",
                ClaimTransform::NamesOnly,
            ),
            transformed(
                "profile.metadata.groups",
                "group_ids",
                ClaimTransform::IdsOnly,
            ),
            transformed("profile.metadata.nested", "flat", ClaimTransform::Flatten),
        ],
        &[],
    );
    assert_eq!(claims["upper"], "ENGINEERING");
    assert_eq!(claims["lower"], "engineering");
    assert_eq!(claims["prefixed"], "ROLE_admin");
    assert_eq!(claims["joined"], "platform,identity");
    assert_eq!(
        claims["group_names"],
        serde_json::json!(["engineering", "devops"])
    );
    assert_eq!(claims["group_ids"], serde_json::json!(["g1", "g2"]));
    assert_eq!(claims["flat"], serde_json::json!(["a", "b", "c"]));
}

#[test]
fn a_condition_adds_the_attribute_only_with_its_scope() {
    let mut conditional = mapping("profile.metadata.department", "dept");
    conditional.condition = Some("scope:hr".to_string());
    let mappings = [conditional];
    assert_eq!(
        resolved(&mappings, &["hr", "openid"])["dept"],
        "engineering"
    );
    assert!(resolved(&mappings, &["openid"]).is_empty());
}

/// A configuration that breaks field ownership resolves to nothing and
/// reports the violation: no valid part of it is applied. Bug prevented: a
/// mapping to an issuer-owned field, a second producer for a destination, an
/// unknown source or a fabricated standard claim was skipped or silently
/// replaced another, and the rest still enriched the token.
#[test]
fn a_violation_fails_the_whole_resolution() {
    let valid = mapping("literal(acme)", "org");
    for (broken, violation) in [
        (
            mapping("literal(attacker)", "sub"),
            ClaimContractError::SystemField {
                target: "sub".to_string(),
            },
        ),
        (
            mapping("literal(other)", "org"),
            ClaimContractError::Duplicate {
                target: "org".to_string(),
            },
        ),
        (
            mapping("profile.roles", "roles_str"),
            ClaimContractError::UnknownSource {
                target: "roles_str".to_string(),
                path: "profile.roles".to_string(),
            },
        ),
        (
            mapping("literal(true)", "email_verified"),
            ClaimContractError::DisclosedField {
                target: "email_verified".to_string(),
            },
        ),
    ] {
        assert_eq!(
            resolve_claims(&[valid.clone(), broken], &metadata(), &[], &approved()),
            Err(violation),
        );
    }
}
