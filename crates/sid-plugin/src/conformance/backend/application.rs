// SPDX-License-Identifier: AGPL-3.0-only
//! Applications and their roles: a client role, a protected-resource role or
//! both, stored together; resource indicators reserved for ever within their
//! issuer; explicit client-to-resource access.

use super::{create_test_oauth2_client, instance_org, test_audit};
use crate::conformance::trunc;
use jiff::{SignedDuration, Timestamp, Unit};
use sid_core::Error as SidError;
use sid_core::models::{
    Application, ApplicationId, IssuerAuthority, IssuerHandle, IssuerId, IssuerSigningKey,
    OAuth2Client, OidcIssuer, OperationCompletion, OperationKey, Project, ProjectId,
    ProtectedResource, ResourceAccess, ResourceId, ResourceIndicator, ResourceState,
};
use sid_plugin::storage::StorageBackend;
use uuid::Uuid;

/// The installation organization's local issuer, provisioned on first use.
pub async fn instance_issuer(backend: &dyn StorageBackend) -> IssuerId {
    let org = instance_org(backend).await;
    let now = trunc(Timestamp::now(), Unit::Millisecond);
    let id = IssuerId::generate();
    let handle = IssuerHandle::generate();
    let issuer = OidcIssuer {
        id,
        canonical_url: format!("https://sid.example.com/i/{handle}"),
        handle,
        authority: IssuerAuthority::Local,
        recipient_org: org,
        created_at: now,
    };
    let key = IssuerSigningKey {
        issuer_id: id,
        generation: 1,
        key_id: format!("kid-{id}"),
        public_key: sid_core::models::IssuerPublicKey::Ed25519([7; 32]),
        sealed_private_key: vec![1, 2, 3],
        created_at: now,
        published_at: Some(now),
        activated_at: Some(now),
    };
    backend
        .insert_oidc_issuer(&issuer, &[key], test_audit())
        .await
        .unwrap();
    backend
        .oidc_issuer_for(IssuerAuthority::Local, org)
        .await
        .unwrap()
        .unwrap()
        .id
}

/// A new application in `project`, stored at millisecond precision so what is
/// read back equals it exactly.
pub fn application(project_id: ProjectId, name: &str) -> Application {
    let now = trunc(Timestamp::now(), Unit::Millisecond);
    Application {
        id: ApplicationId::generate(),
        project_id,
        name: name.to_owned(),
        system: None,
        operated_by_organization: false,
        pages: None,
        revision: 0,
        created_at: now,
        updated_at: now,
    }
}

/// The application a test client names, in its project.
pub fn application_of(client: &OAuth2Client) -> Application {
    let now = trunc(Timestamp::now(), Unit::Millisecond);
    Application {
        id: client.application_id,
        project_id: client.project_id,
        name: client.client_name.clone(),
        system: None,
        operated_by_organization: false,
        pages: None,
        revision: 0,
        created_at: now,
        updated_at: now,
    }
}

/// Store `client` with an application of its own.
pub async fn store_client(
    backend: &dyn StorageBackend,
    client: &OAuth2Client,
    ctx: sid_core::models::MutationContext,
) -> sid_core::Result<()> {
    backend
        .create_application(&application_of(client), Some(client), None, ctx)
        .await
}

fn unique_indicator() -> ResourceIndicator {
    ResourceIndicator::parse(&format!(
        "https://resources.example/{}",
        Uuid::now_v7().simple()
    ))
    .unwrap()
}

pub fn resource(app: &Application, issuer: IssuerId) -> ProtectedResource {
    let now = trunc(Timestamp::now(), Unit::Millisecond);
    ProtectedResource {
        id: ResourceId::generate(),
        application_id: Some(app.id),
        issuer_id: issuer,
        indicator: unique_indicator(),
        scopes: vec!["orders.read".into(), "orders.write".into()],
        state: ResourceState::Active,
        revision: 0,
        created_at: now,
        updated_at: now,
    }
}

/// A registered resource of the installation's issuer, the target a test
/// grant (code, refresh token, device code) is issued for.
pub async fn grant_resource(backend: &dyn StorageBackend) -> ResourceId {
    let issuer = instance_issuer(backend).await;
    let project = system_project(backend).await;
    let app = application(project, "Grant target");
    let target = resource(&app, issuer);
    backend
        .create_application(&app, None, Some(&target), test_audit())
        .await
        .unwrap();
    target.id
}

fn client_of(app: &Application) -> OAuth2Client {
    let mut client = create_test_oauth2_client(&format!("app-{}", Uuid::now_v7().simple()));
    client.application_id = app.id;
    client.project_id = app.project_id;
    client
}

fn access(client: &OAuth2Client, resource: &ProtectedResource, scopes: &[&str]) -> ResourceAccess {
    ResourceAccess {
        client_id: client.client_id.clone(),
        resource_id: resource.id,
        scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
        created_at: trunc(Timestamp::now(), Unit::Millisecond),
    }
}

async fn system_project(backend: &dyn StorageBackend) -> ProjectId {
    backend.ensure_system_project(test_audit()).await.unwrap();
    ProjectId::SYSTEM
}

fn is_conflict<T: std::fmt::Debug>(result: sid_core::Result<T>) -> bool {
    matches!(result, Err(SidError::Conflict(_)))
}

/// An application is stored with the roles it starts with, all or nothing.
pub async fn test_application_roles_are_stored_together(backend: &dyn StorageBackend) {
    let issuer = instance_issuer(backend).await;
    let project = system_project(backend).await;

    // Both roles.
    let app = application(project, "Orders");
    let client = client_of(&app);
    let api = resource(&app, issuer);
    backend
        .create_application(&app, Some(&client), Some(&api), test_audit())
        .await
        .unwrap();
    assert_eq!(
        backend.get_application(app.id).await.unwrap(),
        Some(app.clone())
    );
    let stored_client = backend
        .oauth2_client_of_application(app.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_client.client_id, client.client_id);
    assert_eq!(stored_client.application_id, app.id);
    assert_eq!(
        backend
            .protected_resource_of_application(app.id)
            .await
            .unwrap(),
        Some(api.clone())
    );
    assert_eq!(
        backend.get_protected_resource(api.id).await.unwrap(),
        Some(api.clone())
    );
    assert_eq!(
        backend
            .protected_resource_by_indicator(issuer, &api.indicator)
            .await
            .unwrap(),
        Some(api.clone())
    );

    // Resource only: no client, no secret, no callback.
    let resource_only = application(project, "Wiki API");
    let wiki = resource(&resource_only, issuer);
    backend
        .create_application(&resource_only, None, Some(&wiki), test_audit())
        .await
        .unwrap();
    assert!(
        backend
            .oauth2_client_of_application(resource_only.id)
            .await
            .unwrap()
            .is_none()
    );

    // An indicator already registered under the issuer refuses the whole
    // application: neither it nor its client is stored.
    let clash = application(project, "Clash");
    let clash_client = client_of(&clash);
    let mut clash_resource = resource(&clash, issuer);
    clash_resource.indicator = api.indicator.clone();
    assert!(is_conflict(
        backend
            .create_application(
                &clash,
                Some(&clash_client),
                Some(&clash_resource),
                test_audit()
            )
            .await
    ));
    assert!(backend.get_application(clash.id).await.unwrap().is_none());
    assert!(
        backend
            .get_oauth2_client(&clash_client.client_id)
            .await
            .unwrap()
            .is_none()
    );

    // A role naming another application is refused and stores nothing.
    let stray = application(project, "Stray");
    let foreign_role = resource(&app, issuer);
    assert!(
        backend
            .create_application(&stray, None, Some(&foreign_role), test_audit())
            .await
            .is_err()
    );
    assert!(backend.get_application(stray.id).await.unwrap().is_none());

    // One role of each kind per application.
    assert!(is_conflict(
        backend
            .create_protected_resource(&resource(&app, issuer), test_audit())
            .await
    ));
    assert!(is_conflict(
        backend
            .create_oauth2_client(&client_of(&app), test_audit())
            .await
    ));

    // A client role added later to a resource-only application.
    let wiki_client = client_of(&resource_only);
    backend
        .create_oauth2_client(&wiki_client, test_audit())
        .await
        .unwrap();
    assert_eq!(
        backend
            .oauth2_client_of_application(resource_only.id)
            .await
            .unwrap()
            .unwrap()
            .client_id,
        wiki_client.client_id
    );

    // A role of an application that does not exist, or in another project
    // than its application, is refused.
    let orphan = client_of(&application(project, "Ghost"));
    assert!(
        backend
            .create_oauth2_client(&orphan, test_audit())
            .await
            .is_err()
    );
    let other = Project::new("Other", None);
    backend.create_project(&other, test_audit()).await.unwrap();
    let elsewhere = application(other.id, "Elsewhere");
    backend
        .create_application(&elsewhere, None, None, test_audit())
        .await
        .unwrap();
    let mut misplaced = client_of(&elsewhere);
    misplaced.project_id = project;
    assert!(
        backend
            .create_oauth2_client(&misplaced, test_audit())
            .await
            .is_err()
    );
    assert!(
        backend
            .get_oauth2_client(&misplaced.client_id)
            .await
            .unwrap()
            .is_none()
    );
}

/// A project is not deleted while an application or a SCIM target belongs to
/// it: the refusal is `InvalidState` and leaves the project and what it holds
/// in place, so no live client outlives its project. Once they are removed,
/// the project is deleted.
pub async fn test_project_in_use_is_not_deleted(backend: &dyn StorageBackend) {
    use sid_core::models::{
        AttributeMapping, GroupPushConfig, OutboundAuthConfig, OutboundSyncConfig,
        ScimOutboundTarget, ScimOutboundTargetId,
    };

    let project = Project::new("In use", None);
    backend
        .create_project(&project, test_audit())
        .await
        .unwrap();
    let app = application(project.id, "Held");
    backend
        .create_application(&app, None, None, test_audit())
        .await
        .unwrap();
    let refused = |e: Result<(), SidError>| {
        assert!(matches!(e, Err(SidError::InvalidState(_))), "{e:?}");
    };
    refused(backend.delete_project(project.id, test_audit()).await);
    assert!(backend.get_project(project.id).await.unwrap().is_some());
    assert!(backend.get_application(app.id).await.unwrap().is_some());

    assert!(
        backend
            .delete_application(app.id, &super::test_session_end(), test_audit())
            .await
            .unwrap()
            .is_some()
    );
    let now = Timestamp::now();
    let id = ScimOutboundTargetId::new();
    let target = ScimOutboundTarget {
        id,
        client_id: format!("held-{}", Uuid::now_v7().simple()),
        project_id: project.id,
        display_name: "Downstream".into(),
        endpoint_url: "https://scim.sid.example.com/v2".into(),
        auth: OutboundAuthConfig::Bearer {
            token: sid_keys::EncryptedField {
                ciphertext: vec![9; 40],
                nonce: [5; 12],
                key_version: 1,
                context: sid_core::models::outbound_credential_context(id),
            },
        },
        attribute_mapping: AttributeMapping::default(),
        group_push: GroupPushConfig::default(),
        sync_config: OutboundSyncConfig::default(),
        enabled: true,
        created_at: now,
        updated_at: now,
    };
    backend
        .create_scim_outbound_target(&target, test_audit())
        .await
        .unwrap();
    refused(backend.delete_project(project.id, test_audit()).await);
    assert!(
        backend
            .get_scim_outbound_target(target.id)
            .await
            .unwrap()
            .is_some()
    );

    backend
        .delete_scim_outbound_target(target.id, test_audit())
        .await
        .unwrap();
    backend
        .delete_project(project.id, test_audit())
        .await
        .unwrap();
    assert!(backend.get_project(project.id).await.unwrap().is_none());
}

/// Concurrent registrations of one indicator: exactly one resource is stored.
pub async fn test_concurrent_indicator_registration(backend: &dyn StorageBackend) {
    let issuer = instance_issuer(backend).await;
    let project = system_project(backend).await;
    let (a, b) = (application(project, "A"), application(project, "B"));
    let ra = resource(&a, issuer);
    let mut rb = resource(&b, issuer);
    rb.indicator = ra.indicator.clone();
    let (first, second) = tokio::join!(
        backend.create_application(&a, None, Some(&ra), test_audit()),
        backend.create_application(&b, None, Some(&rb), test_audit()),
    );
    assert!(first.is_ok() ^ second.is_ok(), "{first:?} {second:?}");
    let loser = if first.is_ok() { &b } else { &a };
    assert!(backend.get_application(loser.id).await.unwrap().is_none());
}

/// A system integration exists once: of replicas provisioning it together at
/// most one succeeds, every other gets `Conflict`, and all of them then read
/// the one that was stored. The database may already hold it from an earlier
/// provisioning, in which case both attempts conflict.
pub async fn test_system_integration_exists_once(backend: &dyn StorageBackend) {
    use sid_core::models::SystemIntegration;
    let project = system_project(backend).await;
    let mut a = application(project, "Account A");
    a.system = Some(SystemIntegration::Account);
    let mut b = application(project, "Account B");
    b.system = Some(SystemIntegration::Account);
    let (first, second) = tokio::join!(
        backend.create_application(&a, None, None, test_audit()),
        backend.create_application(&b, None, None, test_audit()),
    );
    for result in [&first, &second] {
        assert!(
            matches!(result, Ok(()) | Err(SidError::Conflict(_))),
            "{result:?}"
        );
    }
    assert!(
        !(first.is_ok() && second.is_ok()),
        "two system integrations"
    );
    let stored = backend
        .system_application(SystemIntegration::Account)
        .await
        .unwrap()
        .expect("the integration is stored");
    assert_eq!(stored.system, Some(SystemIntegration::Account));
    if first.is_ok() {
        assert_eq!(stored, a);
    }
    if second.is_ok() {
        assert_eq!(stored, b);
    }
    // An administrator's application is no integration.
    let plain = application(project, "Plain");
    backend
        .create_application(&plain, None, None, test_audit())
        .await
        .unwrap();
    let read = backend.get_application(plain.id).await.unwrap().unwrap();
    assert_eq!(read.system, None);
}

/// An application's name is updated over the revision it was read at.
pub async fn test_application_update_and_list(backend: &dyn StorageBackend) {
    let project = Project::new(format!("apps-{}", Uuid::now_v7().simple()), None);
    backend
        .create_project(&project, test_audit())
        .await
        .unwrap();
    let first = application(project.id, "First");
    let second = application(project.id, "Second");
    for app in [&first, &second] {
        backend
            .create_application(app, None, None, test_audit())
            .await
            .unwrap();
    }
    let listed = backend
        .list_applications_by_project(project.id, 0, 10)
        .await
        .unwrap();
    assert_eq!(
        listed.iter().map(|a| a.id).collect::<Vec<_>>(),
        vec![first.id, second.id]
    );
    assert_eq!(
        backend
            .list_applications_by_project(project.id, 1, 10)
            .await
            .unwrap()
            .len(),
        1
    );

    let mut renamed = first.clone();
    renamed.name = "Renamed".into();
    renamed.updated_at = trunc(Timestamp::now(), Unit::Millisecond);
    assert!(
        backend
            .update_application(&renamed, test_audit())
            .await
            .unwrap()
    );
    let stored = backend.get_application(first.id).await.unwrap().unwrap();
    assert_eq!(stored.name, "Renamed");
    assert_eq!(stored.revision, 1);
    assert_eq!(stored.created_at, first.created_at);
    // A write over a stale revision applies nothing.
    renamed.name = "Stale".into();
    assert!(
        !backend
            .update_application(&renamed, test_audit())
            .await
            .unwrap()
    );
    assert_eq!(
        backend
            .get_application(first.id)
            .await
            .unwrap()
            .unwrap()
            .name,
        "Renamed"
    );
    // The project never changes through an update.
    let mut moved = stored.clone();
    moved.project_id = ProjectId::SYSTEM;
    assert!(
        !backend
            .update_application(&moved, test_audit())
            .await
            .unwrap()
    );
    assert!(
        !backend
            .update_application(&application(project.id, "Ghost"), test_audit())
            .await
            .unwrap()
    );
}

/// Whether the organization operates an application is kept as declared,
/// changed by an edit of the application, and withdrawn in the same write as
/// a client's change that hands its delivery elsewhere. That write over a
/// stale client applies nothing, and an application nobody operated here
/// keeps its revision, so an administrator's edit is not lost to it.
pub async fn test_own_operation_is_kept_until_withdrawn(backend: &dyn StorageBackend) {
    let project = system_project(backend).await;
    let mut app = application(project, "Own");
    app.operated_by_organization = true;
    let client = client_of(&app);
    backend
        .create_application(&app, Some(&client), None, test_audit())
        .await
        .unwrap();
    let read = |id| async move { backend.get_application(id).await.unwrap().unwrap() };
    assert!(read(app.id).await.operated_by_organization);

    // An ordinary client edit leaves the declaration.
    let mut edited = client.clone();
    edited.client_name = "Renamed client".into();
    assert!(
        backend
            .update_oauth2_client(&edited, test_audit())
            .await
            .unwrap()
    );
    let kept = read(app.id).await;
    assert!(kept.operated_by_organization);
    assert_eq!(kept.revision, 0);

    // The client as it was before that edit applies to neither record.
    let mut moved = client.clone();
    moved.redirect_uris = vec!["https://elsewhere.example/callback".into()];
    assert!(
        !backend
            .update_client_ending_own_operation(&moved, test_audit())
            .await
            .unwrap()
    );
    assert!(read(app.id).await.operated_by_organization);

    moved.revision = 1;
    assert!(
        backend
            .update_client_ending_own_operation(&moved, test_audit())
            .await
            .unwrap()
    );
    let withdrawn = read(app.id).await;
    assert!(!withdrawn.operated_by_organization);
    assert_eq!(withdrawn.revision, 1);
    let stored = backend
        .get_oauth2_client(&client.client_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.redirect_uris, moved.redirect_uris);
    assert_eq!(stored.revision, 2);

    // An edit read before the withdrawal does not bring the declaration back.
    let mut late = kept;
    late.name = "Late edit".into();
    assert!(
        !backend
            .update_application(&late, test_audit())
            .await
            .unwrap()
    );
    assert!(!read(app.id).await.operated_by_organization);

    // Nothing to withdraw: the application's record is not written.
    moved.revision = 2;
    moved.redirect_uris = vec!["https://another.example/callback".into()];
    assert!(
        backend
            .update_client_ending_own_operation(&moved, test_audit())
            .await
            .unwrap()
    );
    assert_eq!(read(app.id).await, withdrawn);

    // An administrator declares it again.
    let mut declared = withdrawn;
    declared.operated_by_organization = true;
    assert!(
        backend
            .update_application(&declared, test_audit())
            .await
            .unwrap()
    );
    assert!(read(app.id).await.operated_by_organization);
}

/// A record created with a caller's full-resolution clock is updated from
/// the same object it was created with: the store compares its immutable
/// times at the precision it keeps them, not at the caller's.
pub async fn test_records_update_from_the_object_they_were_created_with(
    backend: &dyn StorageBackend,
) {
    let issuer = instance_issuer(backend).await;
    let project = system_project(backend).await;
    // A sub-microsecond part no store keeps.
    let created =
        trunc(Timestamp::now(), Unit::Millisecond) + SignedDuration::from_nanos(1_234_567);
    let mut app = application(project, "Fine clock");
    app.created_at = created;
    let mut client = client_of(&app);
    client.created_at = created;
    client.client_id_issued_at = created;
    let mut api = resource(&app, issuer);
    api.created_at = created;
    backend
        .create_application(&app, Some(&client), Some(&api), test_audit())
        .await
        .unwrap();

    let mut renamed = app.clone();
    renamed.name = "Renamed".into();
    assert!(
        backend
            .update_application(&renamed, test_audit())
            .await
            .unwrap(),
        "the application's update was refused"
    );
    let mut edited = client.clone();
    edited.client_name = "Edited".into();
    assert!(
        backend
            .update_oauth2_client(&edited, test_audit())
            .await
            .unwrap(),
        "the client's update was refused"
    );
    let mut narrowed = api.clone();
    narrowed.scopes = vec!["orders.read".into()];
    assert!(
        backend
            .update_protected_resource(&narrowed, test_audit())
            .await
            .unwrap(),
        "the resource's update was refused"
    );
}

/// A resource's scopes and state change over its revision; it is retired
/// only with its application and its indicator is never registered again.
pub async fn test_resource_update_and_retirement(backend: &dyn StorageBackend) {
    let issuer = instance_issuer(backend).await;
    let project = system_project(backend).await;
    let app = application(project, "Orders");
    let client = client_of(&app);
    let api = resource(&app, issuer);
    backend
        .create_application(&app, Some(&client), Some(&api), test_audit())
        .await
        .unwrap();
    let caller = client_of(&application(project, "Caller"));
    store_client(backend, &caller, test_audit()).await.unwrap();
    backend
        .set_resource_access(&access(&caller, &api, &["orders.read"]), test_audit())
        .await
        .unwrap();

    let mut changed = api.clone();
    changed.scopes = vec!["orders.read".into()];
    changed.state = ResourceState::Inactive;
    assert!(
        backend
            .update_protected_resource(&changed, test_audit())
            .await
            .unwrap()
    );
    let stored = backend
        .get_protected_resource(api.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.scopes, changed.scopes);
    assert_eq!(stored.state, ResourceState::Inactive);
    assert_eq!(stored.revision, 1);
    // Stale revision.
    assert!(
        !backend
            .update_protected_resource(&changed, test_audit())
            .await
            .unwrap()
    );
    // Identity fields never change and retiring is not an update.
    let identity_changes: [fn(&mut ProtectedResource); 3] = [
        |r| r.indicator = unique_indicator(),
        |r| r.application_id = Some(ApplicationId::generate()),
        |r| r.state = ResourceState::Retired,
    ];
    for mutate in identity_changes {
        let mut attempt = stored.clone();
        mutate(&mut attempt);
        assert!(
            !backend
                .update_protected_resource(&attempt, test_audit())
                .await
                .unwrap()
        );
    }
    let mut reactivated = stored.clone();
    reactivated.state = ResourceState::Active;
    assert!(
        backend
            .update_protected_resource(&reactivated, test_audit())
            .await
            .unwrap()
    );

    // Removing the application retires the resource, ends every access and
    // ends the sessions issued to its client, each owing its work.
    let holder = super::create_test_profile("app_session");
    backend.create_profile(&holder, test_audit()).await.unwrap();
    let mut issued = super::create_test_session(holder.id);
    issued.client_id = Some(client.client_id.clone());
    backend.create_session(&issued, test_audit()).await.unwrap();
    let end = super::test_session_end();
    let ended = backend
        .delete_application(app.id, &end, test_audit())
        .await
        .unwrap()
        .expect("the application existed");
    assert_eq!(
        ended.iter().map(|s| s.id).collect::<Vec<_>>(),
        vec![issued.id]
    );
    assert!(backend.get_session(issued.id).await.unwrap().is_none());
    for owed in end.owed_by(&ended[0], &Default::default()) {
        assert!(backend.get_work(owed.id).await.unwrap().is_some());
    }
    assert!(
        backend
            .delete_application(app.id, &end, test_audit())
            .await
            .unwrap()
            .is_none()
    );
    assert!(backend.get_application(app.id).await.unwrap().is_none());
    assert!(
        backend
            .get_oauth2_client(&client.client_id)
            .await
            .unwrap()
            .is_none()
    );
    let retired = backend
        .get_protected_resource(api.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retired.state, ResourceState::Retired);
    assert_eq!(retired.application_id, None);
    assert_eq!(retired.indicator, api.indicator);
    assert!(
        backend
            .list_resource_access_by_resource(api.id)
            .await
            .unwrap()
            .is_empty()
    );
    // A retired resource is never updated again.
    let mut revive = retired.clone();
    revive.state = ResourceState::Active;
    revive.application_id = None;
    assert!(
        !backend
            .update_protected_resource(&revive, test_audit())
            .await
            .unwrap()
    );
    // Its indicator is not given to another resource of the issuer.
    let successor = application(project, "Successor");
    let mut reuse = resource(&successor, issuer);
    reuse.indicator = api.indicator.clone();
    assert!(is_conflict(
        backend
            .create_application(&successor, None, Some(&reuse), test_audit())
            .await
    ));
}

/// Access is explicit, replaced as a whole and removed with its client.
pub async fn test_resource_access(backend: &dyn StorageBackend) {
    let issuer = instance_issuer(backend).await;
    let project = system_project(backend).await;
    let api_app = application(project, "API");
    let api = resource(&api_app, issuer);
    backend
        .create_application(&api_app, None, Some(&api), test_audit())
        .await
        .unwrap();
    let web = client_of(&application(project, "Web"));
    store_client(backend, &web, test_audit()).await.unwrap();

    assert!(
        backend
            .resource_access(&web.client_id, api.id)
            .await
            .unwrap()
            .is_none()
    );
    let granted = access(&web, &api, &["orders.read"]);
    backend
        .set_resource_access(&granted, test_audit())
        .await
        .unwrap();
    assert_eq!(
        backend
            .resource_access(&web.client_id, api.id)
            .await
            .unwrap(),
        Some(granted.clone())
    );

    // Setting again replaces the scopes and keeps the creation time; two
    // writers of one pair leave one access.
    let mut wider = access(&web, &api, &["orders.read", "orders.write"]);
    wider.created_at = granted.created_at + SignedDuration::from_secs(5);
    let (a, b) = tokio::join!(
        backend.set_resource_access(&wider, test_audit()),
        backend.set_resource_access(&wider, test_audit()),
    );
    a.unwrap();
    b.unwrap();
    let stored = backend
        .resource_access(&web.client_id, api.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.scopes, wider.scopes);
    assert_eq!(stored.created_at, granted.created_at);
    assert_eq!(
        backend
            .list_resource_access_by_client(&web.client_id)
            .await
            .unwrap(),
        vec![stored.clone()]
    );
    assert_eq!(
        backend
            .list_resource_access_by_resource(api.id)
            .await
            .unwrap(),
        vec![stored]
    );

    // Access for a client or resource that does not exist is refused.
    let ghost = client_of(&application(project, "Ghost"));
    assert!(
        backend
            .set_resource_access(&access(&ghost, &api, &["orders.read"]), test_audit())
            .await
            .is_err()
    );
    let mut unknown = api.clone();
    unknown.id = ResourceId::generate();
    assert!(
        backend
            .set_resource_access(&access(&web, &unknown, &["orders.read"]), test_audit())
            .await
            .is_err()
    );

    assert!(
        backend
            .remove_resource_access(&web.client_id, api.id, test_audit())
            .await
            .unwrap()
    );
    assert!(
        !backend
            .remove_resource_access(&web.client_id, api.id, test_audit())
            .await
            .unwrap()
    );

    // Deleting a client ends its access; its role-less application goes with
    // it, an application still holding a resource stays.
    backend
        .set_resource_access(&granted, test_audit())
        .await
        .unwrap();
    backend
        .delete_oauth2_client(&web.client_id, test_audit())
        .await
        .unwrap();
    assert!(
        backend
            .list_resource_access_by_resource(api.id)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        backend
            .get_application(web.application_id)
            .await
            .unwrap()
            .is_none()
    );
    let both = application(project, "Both");
    let both_client = client_of(&both);
    backend
        .create_application(
            &both,
            Some(&both_client),
            Some(&resource(&both, issuer)),
            test_audit(),
        )
        .await
        .unwrap();
    backend
        .delete_oauth2_client(&both_client.client_id, test_audit())
        .await
        .unwrap();
    assert!(backend.get_application(both.id).await.unwrap().is_some());
    assert!(
        backend
            .protected_resource_of_application(both.id)
            .await
            .unwrap()
            .is_some()
    );

    // A retired resource accepts no new access.
    let retiring = application(project, "Retiring");
    let retiring_api = resource(&retiring, issuer);
    backend
        .create_application(&retiring, None, Some(&retiring_api), test_audit())
        .await
        .unwrap();
    backend
        .delete_application(retiring.id, &super::test_session_end(), test_audit())
        .await
        .unwrap();
    let late = client_of(&application(project, "Late"));
    store_client(backend, &late, test_audit()).await.unwrap();
    assert!(
        backend
            .set_resource_access(
                &access(&late, &retiring_api, &["orders.read"]),
                test_audit()
            )
            .await
            .is_err()
    );
}

/// A client holding `scopes` at a new API resource.
async fn granted_access(backend: &dyn StorageBackend, scopes: &[&str]) -> ResourceAccess {
    let issuer = instance_issuer(backend).await;
    let project = system_project(backend).await;
    let app = application(project, "API");
    let api = resource(&app, issuer);
    backend
        .create_application(&app, None, Some(&api), test_audit())
        .await
        .unwrap();
    let client = client_of(&application(project, "Caller"));
    store_client(backend, &client, test_audit()).await.unwrap();
    let granted = access(&client, &api, scopes);
    backend
        .set_resource_access(&granted, test_audit())
        .await
        .unwrap();
    granted
}

async fn stored_access(
    backend: &dyn StorageBackend,
    of: &ResourceAccess,
) -> Option<ResourceAccess> {
    backend
        .resource_access(&of.client_id, of.resource_id)
        .await
        .unwrap()
}

fn scopes(names: &[&str]) -> Vec<String> {
    names.iter().map(|s| (*s).to_owned()).collect()
}

/// The scopes of an access are replaced only while it allows the expected
/// ones: a changed or removed access stands, and a completed replacement is
/// not made again once the earlier scopes were put back.
pub async fn test_resource_access_scopes_replaced_while_expected(backend: &dyn StorageBackend) {
    let namespace = format!("installation:{}", Uuid::now_v7());
    let keyed = |key: &OperationKey| {
        test_audit().with_operation(OperationCompletion::new(
            &namespace,
            key.clone(),
            "conformance/replace_access",
            b"inputs",
            Vec::new(),
        ))
    };
    let operation = || OperationKey::parse(&Uuid::new_v4().to_string()).unwrap();
    let before = scopes(&["orders.write", "orders.read"]);
    let after = scopes(&["orders.read"]);
    let granted = granted_access(backend, &["orders.read", "orders.write"]).await;
    let replace = |expected: Vec<String>, to: Vec<String>, key: OperationKey| {
        let (client, resource, ctx) = (granted.client_id.clone(), granted.resource_id, keyed(&key));
        async move {
            backend
                .replace_resource_access_scopes(&client, resource, &expected, &to, ctx)
                .await
        }
    };

    // Other scopes than the expected ones, fewer or more, stand and leave no
    // completion.
    let refused = operation();
    for expected in [
        scopes(&["orders.read"]),
        scopes(&["orders.read", "orders.write", "orders.delete"]),
    ] {
        assert!(
            !replace(expected, after.clone(), refused.clone())
                .await
                .unwrap()
        );
    }
    assert_eq!(
        stored_access(backend, &granted).await,
        Some(granted.clone())
    );
    assert!(
        backend
            .get_operation_result(&namespace, &refused)
            .await
            .unwrap()
            .is_none()
    );

    // The expected scopes are a set: their order does not matter. The
    // creation time is kept and the completion commits with the change.
    let applied = operation();
    assert!(
        replace(before.clone(), after.clone(), applied.clone())
            .await
            .unwrap()
    );
    let changed = ResourceAccess {
        scopes: after.clone(),
        ..granted.clone()
    };
    assert_eq!(stored_access(backend, &granted).await, Some(changed));
    assert!(
        backend
            .get_operation_result(&namespace, &applied)
            .await
            .unwrap()
            .is_some()
    );

    // The earlier scopes put back stand: the completed replacement answers
    // as completed and changes nothing.
    backend
        .set_resource_access(&granted, test_audit())
        .await
        .unwrap();
    let repeated = replace(before.clone(), after.clone(), applied).await;
    assert!(
        matches!(repeated, Err(SidError::OperationCompleted(_))),
        "{repeated:?}"
    );
    assert_eq!(
        stored_access(backend, &granted).await,
        Some(granted.clone())
    );

    // A removed access is not created again.
    backend
        .remove_resource_access(&granted.client_id, granted.resource_id, test_audit())
        .await
        .unwrap();
    let removed = operation();
    assert!(!replace(before, after, removed.clone()).await.unwrap());
    assert_eq!(stored_access(backend, &granted).await, None);
    assert!(
        backend
            .get_operation_result(&namespace, &removed)
            .await
            .unwrap()
            .is_none()
    );
}

/// Two replacements from one expected set: one applies, the other finds it
/// changed.
pub async fn test_concurrent_scope_replacements_apply_once(backend: &dyn StorageBackend) {
    let granted = granted_access(backend, &["orders.read"]).await;
    let expected = scopes(&["orders.read"]);
    let (first, second) = (
        scopes(&["orders.read", "orders.write"]),
        scopes(&["orders.write"]),
    );
    let (a, b) = tokio::join!(
        backend.replace_resource_access_scopes(
            &granted.client_id,
            granted.resource_id,
            &expected,
            &first,
            test_audit(),
        ),
        backend.replace_resource_access_scopes(
            &granted.client_id,
            granted.resource_id,
            &expected,
            &second,
            test_audit(),
        ),
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    assert!(a != b, "both or neither applied: {a} {b}");
    let stored = stored_access(backend, &granted).await.unwrap();
    assert_eq!(stored.scopes, if a { first } else { second });
}

/// A removal racing a replacement always ends with no access, and the
/// replacement reports, and records, only a change it made.
pub async fn test_scope_replacement_races_removal(backend: &dyn StorageBackend) {
    let granted = granted_access(backend, &["orders.read"]).await;
    let namespace = format!("installation:{}", Uuid::now_v7());
    let key = OperationKey::parse(&Uuid::new_v4().to_string()).unwrap();
    let (expected, wider) = (
        scopes(&["orders.read"]),
        scopes(&["orders.read", "orders.write"]),
    );
    let (replaced, removed) = tokio::join!(
        backend.replace_resource_access_scopes(
            &granted.client_id,
            granted.resource_id,
            &expected,
            &wider,
            test_audit().with_operation(OperationCompletion::new(
                &namespace,
                key.clone(),
                "conformance/replace_access",
                b"inputs",
                Vec::new(),
            )),
        ),
        backend.remove_resource_access(&granted.client_id, granted.resource_id, test_audit()),
    );
    let replaced = replaced.unwrap();
    assert!(removed.unwrap());
    assert_eq!(stored_access(backend, &granted).await, None);
    let recorded = backend
        .get_operation_result(&namespace, &key)
        .await
        .unwrap()
        .is_some();
    assert_eq!(recorded, replaced);
}

/// A machine user is a client too: it is given access by its client id,
/// listed with the resource's other clients, and loses the access with its
/// own deletion.
pub async fn test_machine_user_resource_access(backend: &dyn StorageBackend) {
    use sid_core::models::{MachineOwner, MachineUser};

    let issuer = instance_issuer(backend).await;
    let project = system_project(backend).await;
    let api_app = application(project, "API");
    let api = resource(&api_app, issuer);
    backend
        .create_application(&api_app, None, Some(&api), test_audit())
        .await
        .unwrap();
    let web = client_of(&application(project, "Web"));
    store_client(backend, &web, test_audit()).await.unwrap();
    let ci = MachineUser::new(
        project,
        format!("ci-{}", Uuid::now_v7().simple()),
        "ci",
        MachineOwner::System,
    );
    backend
        .create_machine_user(&ci, test_audit())
        .await
        .unwrap();

    let granted = ResourceAccess {
        client_id: ci.client_id.clone(),
        resource_id: api.id,
        scopes: vec!["orders.read".into()],
        created_at: trunc(Timestamp::now(), Unit::Millisecond),
    };
    backend
        .set_resource_access(&granted, test_audit())
        .await
        .unwrap();
    backend
        .set_resource_access(&access(&web, &api, &["orders.write"]), test_audit())
        .await
        .unwrap();
    assert_eq!(
        backend
            .resource_access(&ci.client_id, api.id)
            .await
            .unwrap(),
        Some(granted.clone())
    );
    assert_eq!(
        backend
            .list_resource_access_by_client(&ci.client_id)
            .await
            .unwrap(),
        vec![granted.clone()]
    );
    assert_eq!(
        backend
            .list_resource_access_by_resource(api.id)
            .await
            .unwrap()
            .len(),
        2
    );

    // Setting again replaces the scopes, as for any client.
    let mut wider = granted.clone();
    wider.scopes = vec!["orders.read".into(), "orders.write".into()];
    backend
        .set_resource_access(&wider, test_audit())
        .await
        .unwrap();
    assert_eq!(
        backend
            .resource_access(&ci.client_id, api.id)
            .await
            .unwrap()
            .unwrap()
            .scopes,
        wider.scopes
    );

    // Replacing them while they are as expected works for a machine user
    // too, and leaves the other client's access to the resource alone.
    assert!(
        backend
            .replace_resource_access_scopes(
                &ci.client_id,
                api.id,
                &wider.scopes,
                &granted.scopes,
                test_audit(),
            )
            .await
            .unwrap()
    );
    assert_eq!(stored_access(backend, &granted).await, Some(granted));
    assert_eq!(
        backend
            .resource_access(&web.client_id, api.id)
            .await
            .unwrap()
            .unwrap()
            .scopes,
        scopes(&["orders.write"])
    );

    // Deleting the machine user ends its access and only its access.
    backend
        .delete_machine_user(ci.id, test_audit())
        .await
        .unwrap();
    assert!(
        backend
            .resource_access(&ci.client_id, api.id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        backend
            .list_resource_access_by_resource(api.id)
            .await
            .unwrap()
            .iter()
            .map(|a| a.client_id.as_str())
            .collect::<Vec<_>>(),
        vec![web.client_id.as_str()]
    );
}

/// Every resource is listed, retired ones included, and a resource moves to
/// another store as it is: its id, state and revision are kept, a repeated
/// import writes nothing, and a different resource under the same indicator
/// is refused.
pub async fn test_resource_listing_and_import(backend: &dyn StorageBackend) {
    let issuer = instance_issuer(backend).await;
    let project = system_project(backend).await;
    let live_app = application(project, "Live");
    let live = resource(&live_app, issuer);
    backend
        .create_application(&live_app, None, Some(&live), test_audit())
        .await
        .unwrap();
    let gone_app = application(project, "Gone");
    let gone = resource(&gone_app, issuer);
    backend
        .create_application(&gone_app, None, Some(&gone), test_audit())
        .await
        .unwrap();
    backend
        .delete_application(gone_app.id, &super::test_session_end(), test_audit())
        .await
        .unwrap();

    let mut listed = Vec::new();
    let mut offset = 0;
    loop {
        let page = backend.list_protected_resources(offset, 50).await.unwrap();
        if page.is_empty() {
            break;
        }
        offset += page.len() as u64;
        listed.extend(page);
    }
    let live_listed = listed
        .iter()
        .find(|r| r.id == live.id)
        .expect("live listed");
    assert_eq!(live_listed, &live);
    let retired = listed
        .iter()
        .find(|r| r.id == gone.id)
        .expect("retired listed");
    assert_eq!(retired.state, ResourceState::Retired);

    // Importing what is already stored writes nothing.
    assert!(
        !backend
            .import_protected_resource(retired, test_audit())
            .await
            .unwrap()
    );
    // A different resource under a taken indicator is a conflict.
    let mut impostor = retired.clone();
    impostor.id = ResourceId::generate();
    assert!(is_conflict(
        backend
            .import_protected_resource(&impostor, test_audit())
            .await
    ));
    // A retired resource imported into a fresh indicator keeps its state.
    let mut moved = retired.clone();
    moved.id = ResourceId::generate();
    moved.indicator = unique_indicator();
    moved.revision = 4;
    assert!(
        backend
            .import_protected_resource(&moved, test_audit())
            .await
            .unwrap()
    );
    assert_eq!(
        backend.get_protected_resource(moved.id).await.unwrap(),
        Some(moved.clone())
    );
}

/// A client's default resource is stored and read back.
pub async fn test_client_default_resource(backend: &dyn StorageBackend) {
    let issuer = instance_issuer(backend).await;
    let project = system_project(backend).await;
    let api_app = application(project, "API");
    let api = resource(&api_app, issuer);
    backend
        .create_application(&api_app, None, Some(&api), test_audit())
        .await
        .unwrap();
    let mut web = client_of(&application(project, "Web"));
    web.default_resource = Some(api.id);
    store_client(backend, &web, test_audit()).await.unwrap();
    assert_eq!(
        backend
            .get_oauth2_client(&web.client_id)
            .await
            .unwrap()
            .unwrap()
            .default_resource,
        Some(api.id)
    );
    // A default naming no resource is refused.
    let mut dangling = client_of(&application(project, "Dangling"));
    dangling.default_resource = Some(ResourceId::generate());
    assert!(
        store_client(backend, &dangling, test_audit())
            .await
            .is_err()
    );
}

/// The installation's counts for its site summary, read at one moment: every
/// profile, the admitted external identities among them, the sessions not
/// expired and the applications, each application once whichever roles it
/// has. Bug prevented: an application with only a resource missed because
/// clients were counted, an expired session counted as in force, an external
/// identity counted per sign-in.
pub async fn test_site_counts(backend: &dyn StorageBackend) {
    use super::{create_test_profile, create_test_session};
    use sid_core::models::{ProfileType, Session, SiteCounts};
    let now = Timestamp::now();
    let before = backend.site_counts(now).await.unwrap();

    let local = create_test_profile("counted_local");
    let mut external = create_test_profile("counted_external");
    external.profile_type = ProfileType::Federated;
    external.username = None;
    for profile in [&local, &external] {
        backend.create_profile(profile, test_audit()).await.unwrap();
    }
    // Two sessions of the external identity in force, one of the local
    // profile expired.
    for owner in [external.id, external.id] {
        backend
            .create_session(&create_test_session(owner), test_audit())
            .await
            .unwrap();
    }
    backend
        .create_session(
            &Session::new(local.id, None, now - SignedDuration::from_hours(1)),
            test_audit(),
        )
        .await
        .unwrap();
    // A resource-only application, one with both roles and one with a
    // client only.
    let issuer = instance_issuer(backend).await;
    let project = system_project(backend).await;
    let api_app = application(project, "Counted API");
    backend
        .create_application(
            &api_app,
            None,
            Some(&resource(&api_app, issuer)),
            test_audit(),
        )
        .await
        .unwrap();
    let both = application(project, "Counted both");
    backend
        .create_application(
            &both,
            Some(&client_of(&both)),
            Some(&resource(&both, issuer)),
            test_audit(),
        )
        .await
        .unwrap();
    store_client(
        backend,
        &client_of(&application(project, "Counted web")),
        test_audit(),
    )
    .await
    .unwrap();

    assert_eq!(
        backend.site_counts(Timestamp::now()).await.unwrap(),
        SiteCounts {
            profiles: before.profiles + 2,
            external_profiles: before.external_profiles + 1,
            sessions: before.sessions + 2,
            applications: before.applications + 3,
        }
    );
    // Read an hour later, the sessions in force now have expired too.
    let later = backend
        .site_counts(Timestamp::now() + SignedDuration::from_hours(2))
        .await
        .unwrap();
    assert_eq!(later.sessions, 0);
    assert_eq!(later.profiles, before.profiles + 2);
}
