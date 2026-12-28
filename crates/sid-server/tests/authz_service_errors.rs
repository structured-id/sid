// SPDX-License-Identifier: AGPL-3.0-only
//! AuthzService refusals: each carries the reason a client switches on, a
//! policy is stored only when Cedar can parse it, and role assignments are
//! listed by role.
//!
//! Requires sid-test-postgres on port 54399.

use crate::common;

use common::{error_reason, test_jwt};
use sid_authn::revocation_cache::RevocationCache;
use sid_authz::cedar::CedarService;
use sid_core::models::{AuditEntry, Profile, ProfileId, Project, ProjectId};
use sid_plugin::StorageBackend;
use sid_proto::sid::v1::authz_service_server::AuthzService;
use sid_proto::sid::v1::*;
use sid_server::grpc::authz_service::AuthzServiceImpl;
use std::sync::Arc;
use tonic::{Code, Request, Status};

/// The service, and a project of its own so one test's policies never reach
/// another's evaluation.
struct Harness {
    svc: AuthzServiceImpl,
    storage: Arc<dyn StorageBackend>,
    token: String,
    project: ProjectId,
}

async fn harness() -> Harness {
    let storage: Arc<dyn StorageBackend> =
        Arc::new(sid_storage::testing::prepared_postgres().await);
    common::adopt_operation_period(storage.as_ref()).await;
    let jwt = test_jwt();
    let token = common::administrator_token(&jwt, storage.as_ref()).await;
    let svc = AuthzServiceImpl::new(
        Arc::new(sid_authz::CeAuthzEngine::new(storage.clone())),
        storage.clone(),
        CedarService::new(),
        jwt.shared_verifier(),
        Arc::new(RevocationCache::new(
            std::time::Duration::from_secs(900),
            Arc::new(sid_plugin::cache::InMemoryCacheBackend::new()),
        )),
        common::RecordingAuditLog::shared(),
    );
    let project = Project::new(unique("authz-errors"), None);
    storage
        .create_project(&project, AuditEntry::system("test", "setup").into())
        .await
        .expect("project");
    Harness {
        svc,
        storage,
        token,
        project: project.id,
    }
}

impl Harness {
    /// A stored profile, so an assignment to it satisfies the profile reference.
    async fn profile(&self) -> ProfileId {
        let profile = Profile::new(None::<String>);
        self.storage
            .create_profile(&profile, AuditEntry::system("test", "setup").into())
            .await
            .expect("profile");
        profile.id
    }

    /// The wire scope of the harness project's policies.
    fn scope(&self) -> sid_proto::sid::v1::PolicyScope {
        sid_proto::sid::v1::PolicyScope {
            scope: Some(sid_proto::sid::v1::policy_scope::Scope::ProjectId(
                self.project.into(),
            )),
        }
    }

    fn policy(&self, name: &str, text: &str) -> CreatePolicyRequest {
        CreatePolicyRequest {
            scope: Some(self.scope()),
            name: name.to_string(),
            policy_text: text.to_string(),
            effect: PolicyEffect::Permit as i32,
            enabled: true,
            ..Default::default()
        }
    }

    /// `msg` as one new command of the administrator's (a method that
    /// promises a safe retry takes an operation key).
    fn authed<T>(&self, msg: T) -> Request<T> {
        let mut req = Request::new(msg);
        req.metadata_mut().insert(
            "authorization",
            format!("Bearer {}", self.token).parse().unwrap(),
        );
        common::name_new_command(req.metadata_mut());
        req
    }
}

fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", uuid::Uuid::now_v7().simple())
}

/// The first violation a BadRequest refusal carries.
fn violation(status: &Status) -> Option<tonic_types::FieldViolation> {
    tonic_types::StatusExt::get_details_bad_request(status)
        .and_then(|b| b.field_violations.into_iter().next())
}

/// The field a BadRequest refusal names.
fn violated_field(status: &Status) -> Option<String> {
    violation(status).map(|v| v.field)
}

const VALID: &str = "permit(principal, action, resource);";
const UNPARSEABLE: &str = "permit(principal, action";

/// Regression: a policy Cedar cannot parse was stored, and the engine then
/// refused every Cedar permit of the project without saying why. It is
/// refused when it is created and nothing is stored.
#[tokio::test]
async fn test_create_policy_refuses_text_cedar_cannot_parse() {
    let h = harness().await;
    let name = unique("broken");
    let err = h
        .svc
        .create_policy(h.authed(h.policy(&name, UNPARSEABLE)))
        .await
        .expect_err("unparseable policy");
    assert_eq!(err.code(), Code::InvalidArgument);
    assert_eq!(error_reason(&err).as_deref(), Some("INVALID_FIELD_VALUE"));
    assert_eq!(violated_field(&err).as_deref(), Some("policy_text"));
    let stored = h
        .storage
        .list_cedar_policies(sid_core::models::PolicyScope::Project(h.project))
        .await
        .unwrap();
    assert!(stored.is_empty(), "nothing stored");
}

/// Regression: a refused text was answered as "not a valid Cedar policy"
/// alone. The administrator is told what the parser stopped at, on create
/// and on update.
#[tokio::test]
async fn test_refused_policy_text_says_what_is_wrong_with_it() {
    let h = harness().await;
    let stray = "permit(principal, action, resource));";
    let created = h
        .svc
        .create_policy(h.authed(h.policy(&unique("valid"), VALID)))
        .await
        .expect("valid policy")
        .into_inner()
        .policy
        .expect("policy");
    let on_create = h
        .svc
        .create_policy(h.authed(h.policy(&unique("stray"), stray)))
        .await
        .expect_err("unparseable policy");
    let on_update = h
        .svc
        .update_policy(h.authed(UpdatePolicyRequest {
            id: created.id,
            policy_text: Some(stray.to_string()),
            ..Default::default()
        }))
        .await
        .expect_err("unparseable policy");
    for err in [on_create, on_update] {
        let violation = violation(&err).expect("a violated field");
        assert_eq!(violation.field, "policy_text");
        assert!(
            violation.description.contains("unexpected token `)`"),
            "{}",
            violation.description
        );
    }
}

/// Regression: an update could replace a working policy with text Cedar
/// cannot parse. It is refused and the stored text stays.
#[tokio::test]
async fn test_update_policy_refuses_text_cedar_cannot_parse() {
    let h = harness().await;
    let created = h
        .svc
        .create_policy(h.authed(h.policy(&unique("working"), VALID)))
        .await
        .expect("valid policy")
        .into_inner()
        .policy
        .expect("policy");
    let err = h
        .svc
        .update_policy(h.authed(UpdatePolicyRequest {
            id: created.id.clone(),
            policy_text: Some(UNPARSEABLE.to_string()),
            ..Default::default()
        }))
        .await
        .expect_err("unparseable policy");
    assert_eq!(err.code(), Code::InvalidArgument);
    assert_eq!(violated_field(&err).as_deref(), Some("policy_text"));
    let stored = h
        .svc
        .get_policy(h.authed(GetPolicyRequest { id: created.id }))
        .await
        .expect("stored")
        .into_inner()
        .policy
        .expect("policy");
    assert_eq!(stored.policy_text, VALID);
}

const FORBIDDING: &str = "forbid(principal, action, resource);";

/// Regression: a forbid stated as a permit, or with an effect this API does
/// not name, was stored and shown as a permit while it denied. It is refused
/// and nothing is stored.
#[tokio::test]
async fn test_create_policy_refuses_an_effect_its_text_does_not_have() {
    let h = harness().await;
    for (text, effect) in [
        (FORBIDDING, PolicyEffect::Permit as i32),
        (VALID, PolicyEffect::Forbid as i32),
        (VALID, 99),
    ] {
        let err = h
            .svc
            .create_policy(h.authed(CreatePolicyRequest {
                effect,
                ..h.policy(&unique("contradiction"), text)
            }))
            .await
            .expect_err("a contradicting effect");
        assert_eq!(err.code(), Code::InvalidArgument, "{text} as {effect}");
        assert_eq!(violated_field(&err).as_deref(), Some("effect"));
    }
    let stored = h
        .storage
        .list_cedar_policies(sid_core::models::PolicyScope::Project(h.project))
        .await
        .unwrap();
    assert!(stored.is_empty(), "nothing stored");
}

/// Regression: a policy created without an effect was shown as a permit, and
/// one whose text was replaced kept showing its old effect. What is answered
/// and read back is what the decision applies.
#[tokio::test]
async fn test_a_policy_shows_the_effect_its_decision_applies() {
    let h = harness().await;
    let engine = sid_authz::CeAuthzEngine::new(h.storage.clone());
    let user = h.profile().await;
    let allowed = || async {
        engine
            .check(&sid_authz::decision::AuthzCheckRequest {
                subject: format!("user:{user}"),
                action: "documents:read".into(),
                resource: format!("project:{}", h.project),
                context: Default::default(),
            })
            .await
            .expect("decision")
            .is_allowed()
    };
    let shown = |id| async {
        let request = h.authed(GetPolicyRequest { id });
        let policy = h.svc.get_policy(request).await.expect("stored");
        policy.into_inner().policy.expect("policy").effect
    };

    let created = h
        .svc
        .create_policy(h.authed(CreatePolicyRequest {
            effect: PolicyEffect::Unspecified as i32,
            ..h.policy(&unique("derived"), VALID)
        }))
        .await
        .expect("created")
        .into_inner()
        .policy
        .expect("policy");
    assert_eq!(created.effect, PolicyEffect::Permit as i32);
    assert!(allowed().await);

    let edited = h
        .svc
        .update_policy(h.authed(UpdatePolicyRequest {
            id: created.id.clone(),
            policy_text: Some(FORBIDDING.into()),
            ..Default::default()
        }))
        .await
        .expect("edited")
        .into_inner()
        .policy
        .expect("policy");
    assert_eq!(edited.effect, PolicyEffect::Forbid as i32);
    assert_eq!(shown(created.id).await, PolicyEffect::Forbid as i32);
    assert!(!allowed().await);

    let forbid = h
        .svc
        .create_policy(h.authed(CreatePolicyRequest {
            effect: PolicyEffect::Unspecified as i32,
            ..h.policy(&unique("derived-forbid"), FORBIDDING)
        }))
        .await
        .expect("created")
        .into_inner()
        .policy
        .expect("policy");
    assert_eq!(forbid.effect, PolicyEffect::Forbid as i32);
}

/// Regression: an edit naming only the effect turned the shown effect over
/// and left the text deciding the opposite. It is checked against the stored
/// text, and a refused edit changes nothing.
#[tokio::test]
async fn test_update_policy_checks_a_lone_effect_against_the_stored_text() {
    let h = harness().await;
    let created = h
        .svc
        .create_policy(h.authed(h.policy(&unique("lone-effect"), VALID)))
        .await
        .expect("created")
        .into_inner()
        .policy
        .expect("policy");
    let edit = |effect: i32| {
        h.authed(UpdatePolicyRequest {
            id: created.id.clone(),
            effect: Some(effect),
            ..Default::default()
        })
    };
    for effect in [PolicyEffect::Forbid as i32, 99] {
        let err = h
            .svc
            .update_policy(edit(effect))
            .await
            .expect_err("a contradicting effect");
        assert_eq!(err.code(), Code::InvalidArgument, "{effect}");
        assert_eq!(violated_field(&err).as_deref(), Some("effect"));
    }
    let kept = h
        .svc
        .update_policy(edit(PolicyEffect::Permit as i32))
        .await
        .expect("the effect it has")
        .into_inner()
        .policy
        .expect("policy");
    assert_eq!(kept.effect, PolicyEffect::Permit as i32);
    assert_eq!(
        kept.revision,
        created.revision + 1,
        "refused edits changed nothing"
    );
}

/// A second policy of the same name in a project is POLICY_ALREADY_EXISTS.
#[tokio::test]
async fn test_duplicate_policy_name_is_policy_already_exists() {
    let h = harness().await;
    let name = unique("dup");
    h.svc
        .create_policy(h.authed(h.policy(&name, VALID)))
        .await
        .expect("first");
    let err = h
        .svc
        .create_policy(h.authed(h.policy(&name, VALID)))
        .await
        .expect_err("second");
    assert_eq!(err.code(), Code::AlreadyExists);
    assert_eq!(error_reason(&err).as_deref(), Some("POLICY_ALREADY_EXISTS"));
}

/// A second group of the same name in a project is GROUP_ALREADY_EXISTS.
#[tokio::test]
async fn test_duplicate_group_name_is_group_already_exists() {
    let h = harness().await;
    let name = unique("dup-group");
    let group = || authz::CreateGroupRequest {
        project_id: Some(h.project.into()),
        name: name.clone(),
        ..Default::default()
    };
    h.svc.create_group(h.authed(group())).await.expect("first");
    let err = h
        .svc
        .create_group(h.authed(group()))
        .await
        .expect_err("second");
    assert_eq!(err.code(), Code::AlreadyExists);
    assert_eq!(error_reason(&err).as_deref(), Some("GROUP_ALREADY_EXISTS"));
}

/// Unknown role, group and policy identifiers each name their resource type.
#[tokio::test]
async fn test_unknown_identifiers_are_typed_not_found() {
    let h = harness().await;
    let err = h
        .svc
        .get_role(h.authed(authz::GetRoleRequest {
            identifier: Some(authz::get_role_request::Identifier::Id(
                sid_core::models::RoleId::generate().into(),
            )),
            ..Default::default()
        }))
        .await
        .expect_err("no role");
    assert_eq!(err.code(), Code::NotFound);
    assert_eq!(error_reason(&err).as_deref(), Some("ROLE_NOT_FOUND"));

    let err = h
        .svc
        .get_group(h.authed(authz::GetGroupRequest {
            identifier: Some(authz::get_group_request::Identifier::Id(
                sid_core::models::GroupId::generate().into(),
            )),
            ..Default::default()
        }))
        .await
        .expect_err("no group");
    assert_eq!(err.code(), Code::NotFound);
    assert_eq!(error_reason(&err).as_deref(), Some("GROUP_NOT_FOUND"));

    let err = h
        .svc
        .get_policy(h.authed(GetPolicyRequest {
            id: Some(sid_core::models::CedarPolicyId::generate().into()),
        }))
        .await
        .expect_err("no policy");
    assert_eq!(err.code(), Code::NotFound);
    assert_eq!(error_reason(&err).as_deref(), Some("POLICY_NOT_FOUND"));
}

/// Regression: listing assignments by role was refused as unimplemented. It
/// returns every assignment of that role and no other.
#[tokio::test]
async fn test_list_role_assignments_by_role() {
    let h = harness().await;
    let create_role = |name: String| authz::CreateRoleRequest {
        project_id: Some(h.project.into()),
        name,
        ..Default::default()
    };
    let role = h
        .svc
        .create_role(h.authed(create_role(unique("listed"))))
        .await
        .expect("role")
        .into_inner()
        .role
        .expect("role");
    let other = h
        .svc
        .create_role(h.authed(create_role(unique("other"))))
        .await
        .expect("role")
        .into_inner()
        .role
        .expect("role");
    let assign =
        |role_id: &Option<sid_ids_proto::RoleId>, profile: ProfileId| authz::AssignRoleRequest {
            role_id: role_id.clone(),
            principal: Some(authz::assign_role_request::Principal::ProfileId(
                profile.into(),
            )),
            ..Default::default()
        };
    let mut expected = Vec::new();
    for _ in 0..2 {
        let a = h
            .svc
            .assign_role(h.authed(assign(&role.id, h.profile().await)))
            .await
            .expect("assign")
            .into_inner()
            .assignment
            .expect("assignment");
        expected.push(a.id);
    }
    h.svc
        .assign_role(h.authed(assign(&other.id, h.profile().await)))
        .await
        .expect("assign other");

    let listed = h
        .svc
        .list_role_assignments(h.authed(authz::ListRoleAssignmentsRequest {
            filter: Some(authz::list_role_assignments_request::Filter::RoleId(
                role.id.clone().expect("role id"),
            )),
        }))
        .await
        .expect("listed by role")
        .into_inner()
        .assignments;
    let typed = |id: Option<sid_ids_proto::RoleAssignmentId>| {
        sid_ids_proto::required(id.as_ref()).expect("assignment id")
    };
    let mut ids: Vec<sid_core::models::RoleAssignmentId> =
        listed.into_iter().map(|a| typed(a.id)).collect();
    let mut expected: Vec<sid_core::models::RoleAssignmentId> =
        expected.into_iter().map(typed).collect();
    ids.sort();
    expected.sort();
    assert_eq!(ids, expected);
}

/// Regression: a subject Cedar cannot read as an entity was answered as an
/// internal error. It is INVALID_ARGUMENT naming the subject field.
#[tokio::test]
async fn test_evaluate_policy_names_an_unreadable_subject() {
    let h = harness().await;
    h.svc
        .create_policy(h.authed(h.policy(&unique("eval"), VALID)))
        .await
        .expect("policy");
    let err = h
        .svc
        .evaluate_policy(h.authed(EvaluatePolicyRequest {
            scope: Some(h.scope()),
            subject: "alice\"".to_string(),
            action: "read".to_string(),
            resource: "doc".to_string(),
            ..Default::default()
        }))
        .await
        .expect_err("unreadable subject");
    assert_eq!(err.code(), Code::InvalidArgument);
    assert_eq!(violated_field(&err).as_deref(), Some("subject"));
}
