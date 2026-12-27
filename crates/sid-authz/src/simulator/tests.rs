use super::*;
use crate::test_mock::MockStorage;
use sid_core::models::AuditEntry;

async fn setup() -> (PolicySimulator<MockStorage>, Arc<MockStorage>, ProjectId) {
    let storage = Arc::new(MockStorage::new());
    let simulator = PolicySimulator::new(storage.clone());
    let project_id = ProjectId::generate();
    (simulator, storage, project_id)
}

/// Distinct subjects. The UUID is a valid v7: `ProfileId` refuses anything else.
fn subject(n: u8) -> String {
    format!("user:0192b1e0-7c3a-7f4e-8a5d-3c2b1a0f000{n}")
}

fn resource(project_id: ProjectId) -> String {
    format!("project:{project_id}")
}

// ── No changes ──

#[tokio::test]
async fn test_no_changes_no_impacts() {
    let (sim, _, pid) = setup().await;
    let result = sim
        .simulate(pid, &[], &[subject(1)], &["read".into()], &resource(pid))
        .await
        .unwrap();

    assert_eq!(result.total_gained, 0);
    assert_eq!(result.total_lost, 0);
    assert_eq!(result.total_checked, 1);
    assert!(result.impacts.is_empty());
}

// ── Add permit policy → access gained ──

#[tokio::test]
async fn test_add_permit_gains_access() {
    let (sim, _, pid) = setup().await;
    let changes = vec![ProposedChange::CreatePolicy {
        name: "allow_read".into(),
        policy_text: r#"permit(principal, action == Action::"read", resource);"#.into(),
        effect: Some(PolicyEffect::Permit),
    }];

    let result = sim
        .simulate(
            pid,
            &changes,
            &[subject(1)],
            &["read".into()],
            &resource(pid),
        )
        .await
        .unwrap();

    assert_eq!(result.total_gained, 1);
    assert_eq!(result.total_lost, 0);
    assert_eq!(result.impacts.len(), 1);
    assert_eq!(result.impacts[0].impact_type, ImpactType::Gained);
}

// ── Delete existing policy → access lost ──

#[tokio::test]
async fn test_delete_policy_loses_access() {
    let (sim, storage, pid) = setup().await;
    let policy = CedarPolicy::new(
        PolicyScope::Project(pid),
        "allow_read",
        r#"permit(principal, action == Action::"read", resource);"#,
        PolicyEffect::Permit,
    );
    let policy_id = policy.id;
    storage
        .create_cedar_policy(&policy, AuditEntry::system("test", "test").into())
        .await
        .unwrap();

    let changes = vec![ProposedChange::DeletePolicy { id: policy_id }];
    let result = sim
        .simulate(
            pid,
            &changes,
            &[subject(1)],
            &["read".into()],
            &resource(pid),
        )
        .await
        .unwrap();

    assert_eq!(result.total_lost, 1);
    assert_eq!(result.impacts[0].impact_type, ImpactType::Lost);
}

// ── A resource target keeps its own policies in the proposed set ──

/// Regression: simulating a protected resource dropped that resource's
/// own policies from the proposed set, so a resource forbid that denies
/// a role grant vanished and an unrelated project permit was reported as
/// gained access enforcement would still deny.
#[tokio::test]
async fn a_resource_target_keeps_its_own_policies_when_simulated() {
    let (sim, storage, pid) = setup().await;
    let target = storage.register_resource(Some(pid));
    let mut role = sid_core::models::Role::new(pid, "reader", "reader");
    role.permissions = vec!["read".into()];
    storage
        .create_role(&role, AuditEntry::system("test", "test").into())
        .await
        .unwrap();
    let user = sid_core::models::ProfileId::generate();
    storage
        .create_role_assignment(
            &sid_core::models::RoleAssignment::new(
                sid_core::models::RoleAssignmentPrincipal::Profile(user),
                role.id,
            )
            .on_resource(target),
            AuditEntry::system("test", "test").into(),
        )
        .await
        .unwrap();
    storage
        .create_cedar_policy(
            &CedarPolicy::new(
                PolicyScope::Resource(target),
                "deny_all",
                "forbid(principal, action, resource);",
                PolicyEffect::Forbid,
            ),
            AuditEntry::system("test", "test").into(),
        )
        .await
        .unwrap();
    let changes = vec![ProposedChange::CreatePolicy {
        name: "allow_read".into(),
        policy_text: r#"permit(principal, action == Action::"read", resource);"#.into(),
        effect: Some(PolicyEffect::Permit),
    }];

    let result = sim
        .simulate(
            pid,
            &changes,
            &[format!("user:{user}")],
            &["read".into()],
            &format!("oauth_resource:{target}"),
        )
        .await
        .unwrap();

    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert_eq!(result.total_gained, 0, "{:?}", result.impacts);
    assert_eq!(result.total_unchanged, 1);
}

/// Regression: a proposed policy is the named project's, yet it was
/// evaluated on a resource of another project, or of none, where storing
/// it would not change enforcement, and reported as gained access.
#[tokio::test]
async fn a_proposed_policy_of_an_unrelated_project_is_refused() {
    let (sim, storage, pid) = setup().await;
    let changes = vec![ProposedChange::CreatePolicy {
        name: "allow_read".into(),
        policy_text: r#"permit(principal, action == Action::"read", resource);"#.into(),
        effect: Some(PolicyEffect::Permit),
    }];
    for parent in [Some(ProjectId::generate()), None] {
        let target = storage.register_resource(parent);
        let result = sim
            .simulate(
                pid,
                &changes,
                &[subject(1)],
                &["read".into()],
                &format!("oauth_resource:{target}"),
            )
            .await
            .unwrap();

        assert_eq!(result.total_gained, 0, "{parent:?}: {:?}", result.impacts);
        assert!(
            result.errors.iter().any(|e| e.contains("does not apply")),
            "{parent:?}: {:?}",
            result.errors
        );
    }
}

// ── Invalid Cedar syntax → error reported ──

#[tokio::test]
async fn test_invalid_cedar_reports_error() {
    let (sim, _, pid) = setup().await;
    let changes = vec![ProposedChange::CreatePolicy {
        name: "bad".into(),
        policy_text: "not cedar!!!".into(),
        effect: Some(PolicyEffect::Permit),
    }];

    let result = sim
        .simulate(
            pid,
            &changes,
            &[subject(1)],
            &["read".into()],
            &resource(pid),
        )
        .await
        .unwrap();

    assert!(!result.errors.is_empty());
    assert!(result.errors[0].contains("bad"));
}

/// Bug prevented: a dry-run accepting a proposal whose stated effect its text
/// does not have, which storing it refuses.
#[tokio::test]
async fn test_a_contradicting_effect_is_an_error_of_the_proposal() {
    let (sim, storage, pid) = setup().await;
    let stored = CedarPolicy::new(
        PolicyScope::Project(pid),
        "allow_read",
        r#"permit(principal, action == Action::"read", resource);"#,
        PolicyEffect::Permit,
    );
    storage
        .create_cedar_policy(&stored, AuditEntry::system("test", "test").into())
        .await
        .unwrap();
    for change in [
        ProposedChange::CreatePolicy {
            name: "shown_as_permit".into(),
            policy_text: "forbid(principal, action, resource);".into(),
            effect: Some(PolicyEffect::Permit),
        },
        ProposedChange::UpdatePolicy {
            id: stored.id,
            policy_text: None,
            effect: Some(PolicyEffect::Forbid),
            enabled: Some(false),
        },
    ] {
        let result = sim
            .simulate(
                pid,
                &[change],
                &[subject(1)],
                &["read".into()],
                &resource(pid),
            )
            .await
            .unwrap();
        assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
        assert_eq!(result.total_unchanged, 1, "the proposal is not applied");
    }
}

// ── Update policy text ──

#[tokio::test]
async fn test_update_policy_changes_access() {
    let (sim, storage, pid) = setup().await;
    let policy = CedarPolicy::new(
        PolicyScope::Project(pid),
        "allow_read",
        r#"permit(principal, action == Action::"read", resource);"#,
        PolicyEffect::Permit,
    );
    let policy_id = policy.id;
    storage
        .create_cedar_policy(&policy, AuditEntry::system("test", "test").into())
        .await
        .unwrap();

    // Widen to all actions.
    let changes = vec![ProposedChange::UpdatePolicy {
        id: policy_id,
        policy_text: Some(r#"permit(principal, action, resource);"#.into()),
        effect: None,
        enabled: None,
    }];

    // "delete" was denied, now should be allowed.
    let result = sim
        .simulate(
            pid,
            &changes,
            &[subject(1)],
            &["delete".into()],
            &resource(pid),
        )
        .await
        .unwrap();

    assert_eq!(result.total_gained, 1);
}

// ── Disable policy → access lost ──

#[tokio::test]
async fn test_disable_policy_loses_access() {
    let (sim, storage, pid) = setup().await;
    let policy = CedarPolicy::new(
        PolicyScope::Project(pid),
        "allow_read",
        r#"permit(principal, action == Action::"read", resource);"#,
        PolicyEffect::Permit,
    );
    let policy_id = policy.id;
    storage
        .create_cedar_policy(&policy, AuditEntry::system("test", "test").into())
        .await
        .unwrap();

    let changes = vec![ProposedChange::UpdatePolicy {
        id: policy_id,
        policy_text: None,
        effect: None,
        enabled: Some(false),
    }];

    let result = sim
        .simulate(
            pid,
            &changes,
            &[subject(1)],
            &["read".into()],
            &resource(pid),
        )
        .await
        .unwrap();

    assert_eq!(result.total_lost, 1);
}

// ── Delete nonexistent policy → error ──

#[tokio::test]
async fn test_delete_nonexistent_reports_error() {
    let (sim, _, pid) = setup().await;
    let changes = vec![ProposedChange::DeletePolicy {
        id: CedarPolicyId::generate(),
    }];

    let result = sim
        .simulate(
            pid,
            &changes,
            &[subject(1)],
            &["read".into()],
            &resource(pid),
        )
        .await
        .unwrap();

    assert!(result.errors.iter().any(|e| e.contains("not found")));
}

// ── Forbid overrides permit ──

#[tokio::test]
async fn test_forbid_overrides_permit() {
    let (sim, _, pid) = setup().await;
    let changes = vec![
        ProposedChange::CreatePolicy {
            name: "allow_all".into(),
            policy_text: r#"permit(principal, action, resource);"#.into(),
            effect: Some(PolicyEffect::Permit),
        },
        ProposedChange::CreatePolicy {
            name: "deny_delete".into(),
            policy_text: r#"forbid(principal, action == Action::"delete", resource);"#.into(),
            effect: Some(PolicyEffect::Forbid),
        },
    ];

    // read → gained.
    let result = sim
        .simulate(
            pid,
            &changes,
            &[subject(1)],
            &["read".into()],
            &resource(pid),
        )
        .await
        .unwrap();
    assert_eq!(result.total_gained, 1);

    // delete → unchanged (both deny).
    let result = sim
        .simulate(
            pid,
            &changes,
            &[subject(1)],
            &["delete".into()],
            &resource(pid),
        )
        .await
        .unwrap();
    assert_eq!(result.total_unchanged, 1);
    assert!(result.impacts.is_empty());
}

/// A Profile holding a role in `pid` that grants `action`.
async fn role_holder(storage: &MockStorage, pid: ProjectId, action: &str) -> String {
    use sid_core::models::{ProfileId, Role, RoleAssignment, RoleAssignmentPrincipal};
    let profile = ProfileId::generate();
    let mut role = Role::new(pid, "editor", "editor");
    role.permissions = vec![action.to_string()];
    storage
        .create_role(&role, AuditEntry::system("test", "test").into())
        .await
        .unwrap();
    storage
        .create_role_assignment(
            &RoleAssignment::new(RoleAssignmentPrincipal::Profile(profile), role.id),
            AuditEntry::system("test", "test").into(),
        )
        .await
        .unwrap();
    format!("user:{profile}")
}

// Regression: the simulator took a role grant as immutable, so a
// proposed forbid over a role holder was reported unchanged although the
// engine would deny. The proposed decision follows the engine's
// precedence.
#[tokio::test]
async fn test_a_proposed_forbid_takes_a_role_grant() {
    let (sim, storage, pid) = setup().await;
    let holder = role_holder(&storage, pid, "write").await;
    let changes = vec![ProposedChange::CreatePolicy {
        name: "no_writes".into(),
        policy_text: r#"forbid(principal, action == Action::"write", resource);"#.into(),
        effect: Some(PolicyEffect::Forbid),
    }];
    let result = sim
        .simulate(pid, &changes, &[holder], &["write".into()], &resource(pid))
        .await
        .unwrap();
    assert_eq!(result.total_lost, 1, "{result:?}");
}

// Deleting the forbid that denies a role holder gives the grant back.
#[tokio::test]
async fn test_deleting_a_forbid_restores_a_role_grant() {
    let (sim, storage, pid) = setup().await;
    let holder = role_holder(&storage, pid, "write").await;
    let forbid = CedarPolicy::new(
        PolicyScope::Project(pid),
        "no_writes",
        r#"forbid(principal, action == Action::"write", resource);"#,
        PolicyEffect::Forbid,
    );
    let forbid_id = forbid.id;
    storage
        .create_cedar_policy(&forbid, AuditEntry::system("test", "test").into())
        .await
        .unwrap();
    let result = sim
        .simulate(
            pid,
            &[ProposedChange::DeletePolicy { id: forbid_id }],
            &[holder],
            &["write".into()],
            &resource(pid),
        )
        .await
        .unwrap();
    assert_eq!(result.total_gained, 1, "{result:?}");
}

// ── Multiple subjects × actions ──

#[tokio::test]
async fn test_multiple_subjects_and_actions() {
    let (sim, _, pid) = setup().await;
    let changes = vec![ProposedChange::CreatePolicy {
        name: "allow_read".into(),
        policy_text: r#"permit(principal, action == Action::"read", resource);"#.into(),
        effect: Some(PolicyEffect::Permit),
    }];

    let subjects = vec![subject(1), subject(2)];
    let actions = vec!["read".to_string(), "write".to_string()];

    let result = sim
        .simulate(pid, &changes, &subjects, &actions, &resource(pid))
        .await
        .unwrap();

    // 4 total checks (2 subjects × 2 actions).
    assert_eq!(result.total_checked, 4);
    // 2 gained (both subjects get "read" access).
    assert_eq!(result.total_gained, 2);
    // 2 unchanged (both subjects denied "write" before and after).
    assert_eq!(result.total_unchanged, 2);
}

// ── Multiple changes combined ──

#[tokio::test]
async fn test_combined_add_and_delete() {
    let (sim, storage, pid) = setup().await;
    let read_policy = CedarPolicy::new(
        PolicyScope::Project(pid),
        "allow_read",
        r#"permit(principal, action == Action::"read", resource);"#,
        PolicyEffect::Permit,
    );
    let read_id = read_policy.id;
    storage
        .create_cedar_policy(&read_policy, AuditEntry::system("test", "test").into())
        .await
        .unwrap();

    let changes = vec![
        ProposedChange::DeletePolicy { id: read_id },
        ProposedChange::CreatePolicy {
            name: "allow_write".into(),
            policy_text: r#"permit(principal, action == Action::"write", resource);"#.into(),
            effect: Some(PolicyEffect::Permit),
        },
    ];

    // "read" → lost.
    let result = sim
        .simulate(
            pid,
            &changes,
            &[subject(1)],
            &["read".into()],
            &resource(pid),
        )
        .await
        .unwrap();
    assert_eq!(result.total_lost, 1);

    // "write" → gained.
    let result = sim
        .simulate(
            pid,
            &changes,
            &[subject(1)],
            &["write".into()],
            &resource(pid),
        )
        .await
        .unwrap();
    assert_eq!(result.total_gained, 1);
}
