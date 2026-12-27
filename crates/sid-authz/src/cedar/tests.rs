use super::*;

fn service() -> CedarService {
    CedarService::new()
}

#[test]
fn test_validate_valid_policy() {
    let svc = service();
    let result = svc.validate_policy(r#"permit(principal, action, resource);"#);
    assert!(result.valid);
    assert!(result.errors.is_empty());
}

#[test]
fn test_validate_invalid_policy() {
    let svc = service();
    let result = svc.validate_policy("not a valid cedar policy!!!");
    assert!(!result.valid);
    assert!(!result.errors.is_empty());
}

#[test]
fn test_validate_permit_with_condition() {
    let svc = service();
    let result = svc.validate_policy(
        r#"permit(
                principal == User::"alice",
                action == Action::"read",
                resource
            );"#,
    );
    assert!(result.valid);
}

#[test]
fn test_validate_forbid_policy() {
    let svc = service();
    let result = svc.validate_policy(r#"forbid(principal, action == Action::"delete", resource);"#);
    assert!(result.valid);
}

/// The effect is the text's own; one stated beside it is only checked. A
/// condition naming the other word does not turn it over.
#[test]
fn test_policy_effect_is_the_texts_own() {
    let svc = service();
    let permit = r#"permit(principal, action, resource) when { context.why == "forbid" };"#;
    let forbid = "forbid(principal, action, resource);";
    for (text, own, other) in [
        (permit, PolicyEffect::Permit, PolicyEffect::Forbid),
        (forbid, PolicyEffect::Forbid, PolicyEffect::Permit),
    ] {
        assert_eq!(svc.policy_effect(text, None), Ok(own));
        assert_eq!(svc.policy_effect(text, Some(own)), Ok(own));
        assert_eq!(
            svc.policy_effect(text, Some(other)),
            Err(PolicyEffectError::Contradicts(own))
        );
    }
    assert!(matches!(
        svc.policy_effect("not a policy", None),
        Err(PolicyEffectError::InvalidPolicy(_))
    ));
}

#[test]
fn test_evaluate_permit_all() {
    let svc = service();
    let policies = vec![(
        "allow_all".to_string(),
        r#"permit(principal, action, resource);"#.to_string(),
    )];

    let result = svc
        .evaluate(
            &policies,
            r#"User::"alice""#,
            r#"Action::"read""#,
            r#"Resource::"doc_1""#,
            &BTreeMap::new(),
        )
        .unwrap();

    assert!(result.allowed);
    assert!(!result.matches.is_empty());
}

#[test]
fn test_evaluate_deny_by_default() {
    let svc = service();
    // No policies = default deny.
    let result = svc
        .evaluate(
            &[],
            r#"User::"alice""#,
            r#"Action::"read""#,
            r#"Resource::"doc_1""#,
            &BTreeMap::new(),
        )
        .unwrap();

    assert!(!result.allowed);
}

#[test]
fn test_evaluate_specific_principal() {
    let svc = service();
    let policies = vec![(
        "alice_only".to_string(),
        r#"permit(
                principal == User::"alice",
                action == Action::"read",
                resource
            );"#
        .to_string(),
    )];

    // Alice → allowed.
    let result = svc
        .evaluate(
            &policies,
            r#"User::"alice""#,
            r#"Action::"read""#,
            r#"Resource::"doc_1""#,
            &BTreeMap::new(),
        )
        .unwrap();
    assert!(result.allowed);

    // Bob → denied.
    let result = svc
        .evaluate(
            &policies,
            r#"User::"bob""#,
            r#"Action::"read""#,
            r#"Resource::"doc_1""#,
            &BTreeMap::new(),
        )
        .unwrap();
    assert!(!result.allowed);
}

#[test]
fn test_evaluate_forbid_overrides_permit() {
    let svc = service();
    let policies = vec![
        (
            "allow_all".to_string(),
            r#"permit(principal, action, resource);"#.to_string(),
        ),
        (
            "deny_delete".to_string(),
            r#"forbid(principal, action == Action::"delete", resource);"#.to_string(),
        ),
    ];

    // Read → allowed (permit matches, forbid doesn't).
    let result = svc
        .evaluate(
            &policies,
            r#"User::"alice""#,
            r#"Action::"read""#,
            r#"Resource::"doc_1""#,
            &BTreeMap::new(),
        )
        .unwrap();
    assert!(result.allowed);

    // Delete → denied (forbid overrides permit).
    let result = svc
        .evaluate(
            &policies,
            r#"User::"alice""#,
            r#"Action::"delete""#,
            r#"Resource::"doc_1""#,
            &BTreeMap::new(),
        )
        .unwrap();
    assert!(!result.allowed);
}

#[test]
fn test_evaluate_with_context() {
    let svc = service();
    let policies = vec![(
        "dept_check".to_string(),
        r#"permit(
                principal,
                action == Action::"read",
                resource
            ) when {
                context.department == "engineering"
            };"#
        .to_string(),
    )];

    // With matching department → allowed.
    let mut ctx = BTreeMap::new();
    ctx.insert("department".to_string(), "engineering".to_string());
    let result = svc
        .evaluate(
            &policies,
            r#"User::"alice""#,
            r#"Action::"read""#,
            r#"Resource::"doc_1""#,
            &ctx,
        )
        .unwrap();
    assert!(result.allowed);

    // With non-matching department → denied.
    ctx.insert("department".to_string(), "marketing".to_string());
    let result = svc
        .evaluate(
            &policies,
            r#"User::"alice""#,
            r#"Action::"read""#,
            r#"Resource::"doc_1""#,
            &ctx,
        )
        .unwrap();
    assert!(!result.allowed);
}

#[test]
fn test_evaluate_invalid_entity() {
    let svc = service();
    let result = svc.evaluate(
        &[],
        "not_a_valid_entity",
        r#"Action::"read""#,
        r#"Resource::"doc""#,
        &BTreeMap::new(),
    );
    assert!(result.is_err());
}

#[test]
fn test_evaluate_invalid_policy_text() {
    let svc = service();
    let policies = vec![("bad".to_string(), "not valid cedar!!!".to_string())];
    let result = svc.evaluate(
        &policies,
        r#"User::"alice""#,
        r#"Action::"read""#,
        r#"Resource::"doc""#,
        &BTreeMap::new(),
    );
    assert!(result.is_err());
}
