// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;

use sid_core::models::{ApplicationId, AuditEntry, SystemIntegration};
use sid_plugin::storage::StorageBackend;
use sid_proto::sid::v1::{self as proto, CreateApplicationRequest, UpdateApplicationRequest};

use super::*;
use crate::projects::tests::{installation_over, web_client};
use crate::projects::wire_id;
use crate::test_support::{action_pages, keys, operation};
use sid_authn::caller::Caller;

/// A management of applications with one project, whose installation is at
/// `https://id.sid.example.com`.
struct Managed {
    projects: Projects,
    admin: Caller,
    project: Option<sid_ids_proto::ProjectId>,
    storage: Arc<dyn StorageBackend>,
}

async fn managed() -> Managed {
    let (projects, admin, project, storage) = installation_over(keys()).await;
    Managed {
        projects: projects.with_action_pages(action_pages(storage.clone())),
        admin,
        project,
        storage,
    }
}

impl Managed {
    async fn create(
        &self,
        key: &str,
        pages: Option<proto::ApplicationPages>,
    ) -> Result<proto::Application, ProjectError> {
        let request = CreateApplicationRequest {
            project_id: self.project.clone(),
            name: "Shop".into(),
            client: Some(web_client(proto::IdTokenSigningAlgorithm::Unspecified)),
            resource: None,
            org_id: None,
            operated_by_organization: false,
            pages,
        };
        let operation = operation(self.storage.as_ref(), key).await;
        let issued = self
            .projects
            .create_application(&self.admin, operation, request)
            .await?;
        Ok(issued.response.application.unwrap())
    }

    async fn update(
        &self,
        key: &str,
        request: UpdateApplicationRequest,
    ) -> Result<proto::Application, ProjectError> {
        let operation = operation(self.storage.as_ref(), key).await;
        self.projects
            .update_application(&self.admin, operation, request)
            .await
    }

    async fn stored(&self, app: &proto::Application) -> Option<ApplicationPages> {
        let id: ApplicationId = wire_id(app.id.as_ref(), "id").unwrap();
        let stored = self.storage.get_application(id).await.unwrap().unwrap();
        stored.pages
    }
}

fn pages(frontend: &str, reset: &str) -> proto::ApplicationPages {
    proto::ApplicationPages {
        frontend_url: frontend.into(),
        password_reset_path: reset.into(),
        return_path: "/welcome".into(),
        ..Default::default()
    }
}

/// The field a refused registration names.
fn refused_field(refused: Result<proto::Application, ProjectError>) -> String {
    match refused {
        Err(ProjectError::InvalidField { field, .. }) => field.to_string(),
        other => panic!("expected a refused field, got {other:?}"),
    }
}

/// Pages are registered with the application, shown as registered, kept by
/// an edit that does not mention them, replaced whole, and removed by an
/// empty message; repeating an older edit answers its result and restores
/// nothing. Bug prevented: a retried request reopening a withdrawn page.
#[tokio::test]
async fn an_administrator_registers_replaces_and_removes_pages() {
    let m = managed().await;
    let first = pages("https://shop.example.com/auth/", "/reset/new");
    let app = m.create("create", Some(first.clone())).await.unwrap();
    assert_eq!(app.pages, Some(first.clone()));

    let edit = UpdateApplicationRequest {
        id: app.id.clone(),
        ..Default::default()
    };
    let renamed = UpdateApplicationRequest {
        name: Some("Store".into()),
        ..edit.clone()
    };
    let renamed = m.update("rename", renamed).await.unwrap();
    assert_eq!(renamed.pages, Some(first));

    let second = pages("https://store.example.org/", "/new-password");
    let replace = UpdateApplicationRequest {
        pages: Some(second.clone()),
        ..edit.clone()
    };
    let replaced = m.update("replace", replace.clone()).await.unwrap();
    assert_eq!(replaced.pages, Some(second.clone()));

    let remove = UpdateApplicationRequest {
        pages: Some(proto::ApplicationPages::default()),
        ..edit
    };
    assert_eq!(m.update("remove", remove).await.unwrap().pages, None);
    let retried = m.update("replace", replace).await.unwrap();
    assert_eq!(retried.pages, Some(second), "the answer of that edit");
    assert_eq!(m.stored(&app).await, None, "and nothing restored");
}

/// A replaced address stays open to what was requested for it until the
/// administrator ends it; ending it leaves the address in force. Bug
/// prevented: a compromised frontend that could not be cut off.
#[tokio::test]
async fn an_administrator_ends_the_previous_addresses() {
    let m = managed().await;
    let app = m
        .create("create", Some(pages("https://old.example.com/", "/reset")))
        .await
        .unwrap();
    let purpose = PagePurpose::PasswordReset;
    let id: ApplicationId = wire_id(app.id.as_ref(), "id").unwrap();
    let registration = |pages: &ApplicationPages| {
        let page = pages.bind(purpose, id).unwrap();
        sid_core::models::PageRegistrationId(page.registration().unwrap())
    };
    let old = registration(&m.stored(&app).await.unwrap());

    let edit = UpdateApplicationRequest {
        id: app.id.clone(),
        ..Default::default()
    };
    let moved = UpdateApplicationRequest {
        pages: Some(pages("https://new.example.com/", "/reset")),
        ..edit.clone()
    };
    m.update("move", moved).await.unwrap();
    let after = m.stored(&app).await.unwrap();
    assert!(after.admits(purpose, old));

    let end = UpdateApplicationRequest {
        end_previous_pages: true,
        ..edit
    };
    m.update("end", end).await.unwrap();
    let ended = m.stored(&app).await.unwrap();
    assert!(!ended.admits(purpose, old));
    assert!(ended.admits(purpose, registration(&after)));
    assert_eq!(ended.url(purpose), after.url(purpose));
}

/// A registration that would send a proof outside the frontend, or sign in
/// where no session cookie can be set, is refused on its field and stores
/// nothing.
#[tokio::test]
async fn an_unusable_page_is_refused_on_its_field() {
    let m = managed().await;
    let sign_in = |frontend: &str| proto::ApplicationPages {
        frontend_url: frontend.into(),
        sign_in_path: "/login".into(),
        ..Default::default()
    };
    for (key, requested, field) in [
        (
            "escape",
            pages("https://shop.example.com/auth/", "/../steal"),
            "pages.password_reset_path",
        ),
        (
            "plain-http",
            pages("http://shop.example.com/", "/reset"),
            "pages.frontend_url",
        ),
        (
            "no-page",
            proto::ApplicationPages {
                frontend_url: "https://shop.example.com/".into(),
                ..Default::default()
            },
            "pages",
        ),
        (
            "other-site",
            sign_in("https://shop.example.net/"),
            "pages.sign_in_path",
        ),
    ] {
        let refused = m.create(key, Some(requested)).await;
        assert_eq!(refused_field(refused), field, "{key}");
    }
    let same_site = sign_in("https://shop.sid.example.com/");
    let app = m.create("same-site", Some(same_site)).await.unwrap();
    let edit = UpdateApplicationRequest {
        id: app.id.clone(),
        pages: Some(pages("https://shop.example.com/", "//evil.example.net")),
        ..Default::default()
    };
    let before = m.stored(&app).await;
    let refused = m.update("edit", edit).await;
    assert_eq!(refused_field(refused), "pages.password_reset_path");
    assert_eq!(m.stored(&app).await, before);
}

/// The installation's own integration follows its deployment: an
/// administrator registers no page for it.
#[tokio::test]
async fn a_system_integration_registers_no_pages() {
    let m = managed().await;
    let app = m.create("create", None).await.unwrap();
    let id: ApplicationId = wire_id(app.id.as_ref(), "id").unwrap();
    let system = Application {
        id: ApplicationId::generate(),
        system: Some(SystemIntegration::Account),
        ..m.storage.get_application(id).await.unwrap().unwrap()
    };
    m.storage
        .create_application(
            &system,
            None,
            None,
            AuditEntry::system("test", "integration").into(),
        )
        .await
        .unwrap();
    let edit = UpdateApplicationRequest {
        id: Some(system.id.into()),
        pages: Some(pages("https://shop.example.com/", "/reset")),
        ..Default::default()
    };
    assert!(matches!(
        m.update("edit", edit).await,
        Err(ProjectError::SystemManaged { application, .. }) if application == system.id
    ));
}

/// The audit record of a registration names each page's address, so a
/// reader sees where the application's links went.
#[test]
fn the_audit_names_the_registered_pages() {
    let now = jiff::Timestamp::now();
    let paths = [(PagePurpose::PasswordReset, "/reset".to_owned())];
    let app = Application {
        id: ApplicationId::generate(),
        project_id: sid_core::models::ProjectId::SYSTEM,
        name: "Shop".into(),
        system: None,
        operated_by_organization: false,
        pages: Some(
            ApplicationPages::register("https://shop.example.com/auth", paths, None).unwrap(),
        ),
        revision: 0,
        created_at: now,
        updated_at: now,
    };
    assert_eq!(
        audited(&app)["pages"],
        serde_json::json!({ "password reset": "https://shop.example.com/auth/reset" })
    );
}
