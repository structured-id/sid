// SPDX-License-Identifier: AGPL-3.0-only
//! ListPolicies shows which policies of wider scopes a decision on the
//! listed scope applies too, without widening the reader's authority to
//! them. Each test has an installation of its own: an installation's
//! policies apply to everything in it.
//!
//! Requires sid-test-postgres on port 54399.

use crate::common;

use common::{error_reason, issue_token, test_jwt};
use sid_authn::revocation_cache::RevocationCache;
use sid_authz::cedar::CedarService;
use sid_core::models::{
    Application, ApplicationId, AuditEntry, IssuerId, Profile, Project, ProjectId,
    ProtectedResource, ResourceId, ResourceIndicator, ResourceState, Role,
};
use sid_plugin::StorageBackend;
use sid_proto::sid::v1::authz::assign_role_request::Principal;
use sid_proto::sid::v1::authz::*;
use sid_proto::sid::v1::authz_service_server::AuthzService;
use sid_server::grpc::authz_service::AuthzServiceImpl;
use std::sync::Arc;
use tonic::{Code, Request};

const FORBID: &str = "forbid(principal, action, resource);";
const PERMIT: &str = "permit(principal, action, resource);";

struct Installation {
    svc: AuthzServiceImpl,
    storage: Arc<dyn StorageBackend>,
    issuer: IssuerId,
    admin: String,
    _database: sid_storage::testing::IsolatedPostgres,
}

async fn installation() -> Installation {
    let (storage, database) = common::own_pg_installation().await;
    common::adopt_operation_period(storage.as_ref()).await;
    let jwt = test_jwt();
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
    Installation {
        issuer: common::installation_issuer(storage.as_ref()).await.id,
        admin: common::administrator_token(&jwt, storage.as_ref()).await,
        svc,
        storage,
        _database: database,
    }
}

/// `msg` as one new command of `token`'s.
fn authed<T>(msg: T, token: &str) -> Request<T> {
    let mut req = Request::new(msg);
    req.metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    common::name_new_command(req.metadata_mut());
    req
}

fn scope(scope: policy_scope::Scope) -> PolicyScope {
    PolicyScope { scope: Some(scope) }
}

fn of_installation() -> PolicyScope {
    scope(policy_scope::Scope::Installation(()))
}

fn of_project(id: ProjectId) -> PolicyScope {
    scope(policy_scope::Scope::ProjectId(id.into()))
}

fn of_resource(id: ResourceId) -> PolicyScope {
    scope(policy_scope::Scope::Resource(id.into()))
}

impl Installation {
    async fn project(&self, name: &str) -> ProjectId {
        let project = Project::new(name, None);
        self.storage
            .create_project(&project, AuditEntry::system("test", "project").into())
            .await
            .unwrap();
        project.id
    }

    /// A protected resource of a new application of `project`.
    async fn resource(&self, project: ProjectId, name: &str) -> ResourceId {
        let now = jiff::Timestamp::now();
        let app = Application {
            id: ApplicationId::generate(),
            project_id: project,
            name: name.into(),
            system: None,
            operated_by_organization: false,
            pages: None,
            revision: 0,
            created_at: now,
            updated_at: now,
        };
        let resource = ProtectedResource {
            id: ResourceId::generate(),
            application_id: Some(app.id),
            issuer_id: self.issuer,
            indicator: ResourceIndicator::parse(&format!("https://resources.example/{name}"))
                .unwrap(),
            scopes: vec![],
            state: ResourceState::Active,
            revision: 0,
            created_at: now,
            updated_at: now,
        };
        self.storage
            .create_application(
                &app,
                None,
                Some(&resource),
                AuditEntry::system("test", "resource").into(),
            )
            .await
            .unwrap();
        resource.id
    }

    /// A new policy, as its administrator reads it back: the store keeps its
    /// times to the microsecond, the creation answers them finer.
    async fn policy(&self, scope: PolicyScope, text: &str, enabled: bool) -> Policy {
        let created = self
            .svc
            .create_policy(authed(
                CreatePolicyRequest {
                    scope: Some(scope),
                    name: format!("p-{}", uuid::Uuid::now_v7().simple()),
                    policy_text: text.into(),
                    enabled,
                    ..Default::default()
                },
                &self.admin,
            ))
            .await
            .expect("created")
            .into_inner()
            .policy
            .expect("policy");
        self.svc
            .get_policy(authed(GetPolicyRequest { id: created.id }, &self.admin))
            .await
            .expect("read back")
            .into_inner()
            .policy
            .expect("policy")
    }

    /// The token of a user who may only read the policies of `resource`.
    async fn policy_reader(&self, resource: ResourceId) -> String {
        let audit = || AuditEntry::system("test", "reader").into();
        let reader = Profile::new(Some("policy-reader"));
        self.storage.create_profile(&reader, audit()).await.unwrap();
        let role = Role::new(ProjectId::SYSTEM, "policy-reader", "Policy reader");
        self.storage.create_role(&role, audit()).await.unwrap();
        self.svc
            .assign_role(authed(
                AssignRoleRequest {
                    principal: Some(Principal::ProfileId(reader.id.into())),
                    role_id: Some(role.id.into()),
                    scope: Some(format!("oauth_resource:{resource}")),
                    expires_at: None,
                    admin: None,
                    policy_admin: Some(PolicyAuthority {
                        operations: vec![PolicyOperation::Read as i32],
                    }),
                },
                &self.admin,
            ))
            .await
            .expect("assigned");
        issue_token(&test_jwt(), &reader, &["openid".to_string()])
    }

    async fn list(
        &self,
        scope: PolicyScope,
        include_inherited: bool,
        token: &str,
    ) -> Result<ListPoliciesResponse, tonic::Status> {
        self.svc
            .list_policies(authed(
                ListPoliciesRequest {
                    scope: Some(scope),
                    include_inherited,
                    ..Default::default()
                },
                token,
            ))
            .await
            .map(tonic::Response::into_inner)
    }
}

fn summary(policy: &Policy) -> InheritedPolicy {
    InheritedPolicy {
        scope: policy.scope.clone(),
        effect: policy.effect,
        enabled: policy.enabled,
        revision: policy.revision,
    }
}

/// Bug prevented: an administrator of one resource saw "no policies" while a
/// wider prohibition denied its actions. The reader of a resource's policies
/// learns which wider ones apply, disabled ones included, and nothing about
/// unrelated scopes; the wider policies themselves stay refused to it.
#[tokio::test]
async fn a_resource_policy_reader_sees_that_wider_policies_apply_but_not_the_policies() {
    let i = installation().await;
    let project = i.project("orders").await;
    let resource = i.resource(project, "orders").await;
    let sibling = i.resource(project, "invoices").await;
    let unrelated = i.project("wiki").await;

    let own = i.policy(of_resource(resource), PERMIT, true).await;
    let installation_wide = i.policy(of_installation(), PERMIT, true).await;
    let of_parent = i.policy(of_project(project), FORBID, false).await;
    i.policy(of_resource(sibling), FORBID, true).await;
    i.policy(of_project(unrelated), FORBID, true).await;
    let reader = i.policy_reader(resource).await;

    let listed = i.list(of_resource(resource), true, &reader).await.unwrap();
    assert_eq!(listed.policies, std::slice::from_ref(&own));
    assert_eq!(
        listed.inherited,
        [summary(&installation_wide), summary(&of_parent)]
    );

    let unasked = i.list(of_resource(resource), false, &reader).await.unwrap();
    assert_eq!(unasked.policies, [own]);
    assert_eq!(unasked.inherited, []);

    for wider in [of_installation(), of_project(project)] {
        let refused = i.list(wider, true, &reader).await.expect_err("wider scope");
        assert_eq!(refused.code(), Code::PermissionDenied, "{refused:?}");
    }
    for policy in [&installation_wide, &of_parent] {
        let read = i
            .svc
            .get_policy(authed(
                GetPolicyRequest {
                    id: policy.id.clone(),
                },
                &reader,
            ))
            .await
            .expect_err("a wider policy's text");
        assert_eq!(read.code(), Code::PermissionDenied, "{read:?}");
        let change = i
            .svc
            .update_policy(authed(
                UpdatePolicyRequest {
                    id: policy.id.clone(),
                    enabled: Some(!policy.enabled),
                    ..Default::default()
                },
                &reader,
            ))
            .await
            .expect_err("a wider policy's change");
        assert_eq!(change.code(), Code::PermissionDenied, "{change:?}");
    }
}

/// A project inherits the installation's policies, the installation inherits
/// none, and an unknown resource is refused rather than shown as one that
/// only the installation's policies reach.
#[tokio::test]
async fn each_scope_inherits_only_from_wider_ones() {
    let i = installation().await;
    let project = i.project("orders").await;
    let resource = i.resource(project, "orders").await;
    let installation_wide = i.policy(of_installation(), PERMIT, true).await;
    let of_parent = i.policy(of_project(project), PERMIT, true).await;
    i.policy(of_resource(resource), PERMIT, true).await;

    let listed = i.list(of_project(project), true, &i.admin).await.unwrap();
    assert_eq!(listed.policies, [of_parent]);
    assert_eq!(listed.inherited, [summary(&installation_wide)]);

    let listed = i.list(of_installation(), true, &i.admin).await.unwrap();
    assert_eq!(listed.policies, [installation_wide]);
    assert_eq!(listed.inherited, []);

    let unknown = i
        .list(of_resource(ResourceId::generate()), true, &i.admin)
        .await
        .expect_err("not registered");
    assert_eq!(unknown.code(), Code::NotFound, "{unknown:?}");
    assert_eq!(
        error_reason(&unknown).as_deref(),
        Some("RESOURCE_NOT_FOUND")
    );
}
