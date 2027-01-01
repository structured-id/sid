// SPDX-License-Identifier: AGPL-3.0-only
//! The pages an application registers, and the page a link or an invite was
//! bound to when it was requested.

use super::application::application;
use super::{create_test_profile, test_audit, test_invite};
use sid_core::models::{
    ApplicationId, ApplicationPages, BoundPage, MagicLinkSession, PagePurpose,
    PasswordResetSession, ProjectId,
};
use sid_plugin::storage::StorageBackend;
use uuid::Uuid;

/// A frontend no other run registered: the store is shared across them.
fn own_frontend() -> String {
    format!("https://{}.example.com", Uuid::now_v7().simple())
}

fn pages_at(frontend: &str, current: Option<&ApplicationPages>) -> ApplicationPages {
    let paths = [
        (PagePurpose::PasswordReset, "/reset/new".to_owned()),
        (PagePurpose::Invitation, "/join".to_owned()),
    ];
    ApplicationPages::register(&format!("{frontend}/auth/"), paths, current).unwrap()
}

/// An application's pages are stored whole, with the earlier addresses still
/// open, and found by their frontend's exact origin; a change moves it to
/// the new origin and a removal leaves it at none. Bug prevented: a frontend
/// admitted by the origin it no longer has.
pub async fn test_application_pages_follow_the_application(backend: &dyn StorageBackend) {
    backend.ensure_system_project(test_audit()).await.unwrap();
    let (first, second) = (own_frontend(), own_frontend());
    let mut app = application(ProjectId::SYSTEM, "Shop");
    app.pages = Some(pages_at(&first, None));
    backend
        .create_application(&app, None, None, test_audit())
        .await
        .unwrap();
    let at = async |origin: &str| {
        backend
            .applications_of_frontend(origin)
            .await
            .unwrap()
            .into_iter()
            .map(|app| app.id)
            .collect::<Vec<ApplicationId>>()
    };
    let stored = backend.get_application(app.id).await.unwrap().unwrap();
    assert_eq!(stored.pages, app.pages);
    assert_eq!(at(&first).await, [app.id]);
    assert!(at(&format!("{first}:8443")).await.is_empty());
    assert!(at(&second).await.is_empty());

    // Two applications may share one frontend.
    let mut beside = application(ProjectId::SYSTEM, "Shop support");
    beside.pages = Some(pages_at(&first, None));
    backend
        .create_application(&beside, None, None, test_audit())
        .await
        .unwrap();
    assert_eq!(at(&first).await.len(), 2);

    let mut moved = stored;
    moved.pages = Some(pages_at(&second, app.pages.as_ref()));
    assert!(
        backend
            .update_application(&moved, test_audit())
            .await
            .unwrap()
    );
    let stored = backend.get_application(app.id).await.unwrap().unwrap();
    assert_eq!(stored.pages, moved.pages);
    assert_eq!(at(&first).await, [beside.id]);
    assert_eq!(at(&second).await, [app.id]);

    let mut without = stored;
    without.pages = None;
    assert!(
        backend
            .update_application(&without, test_audit())
            .await
            .unwrap()
    );
    let stored = backend.get_application(app.id).await.unwrap().unwrap();
    assert_eq!(stored.pages, None);
    assert!(at(&second).await.is_empty());
}

/// What a link or an invite was bound to is read back as it was: the
/// application's own page with its registration, the installation's page
/// opened for an application, or the installation's alone; an invite may
/// have none. Bug prevented: a proof read back as another owner's page.
pub async fn test_a_requested_page_is_kept_as_bound(backend: &dyn StorageBackend) {
    let profile = create_test_profile("bound_page");
    backend
        .create_profile(&profile, test_audit())
        .await
        .unwrap();
    backend.ensure_system_project(test_audit()).await.unwrap();
    let mut app = application(ProjectId::SYSTEM, "Bound");
    let pages = pages_at(&own_frontend(), None);
    app.pages = Some(pages.clone());
    backend
        .create_application(&app, None, None, test_audit())
        .await
        .unwrap();

    let own: url::Url = "https://sid.example.com/account/reset/new".parse().unwrap();
    let bound = [
        pages.bind(PagePurpose::PasswordReset, app.id).unwrap(),
        BoundPage::own_for(own.clone(), app.id),
        BoundPage::own(own),
    ];
    for page in bound {
        let address = format!("bound-{}@sid.example.com", Uuid::now_v7().simple());
        let mut token_hash = [0; 32];
        token_hash[..16].copy_from_slice(Uuid::now_v7().as_bytes());
        let reset = PasswordResetSession::new(
            profile.id,
            address.clone(),
            address.clone(),
            page.clone(),
            token_hash,
        );
        backend
            .create_reset_session(&reset, test_audit())
            .await
            .unwrap();
        let stored = backend.get_reset_session(reset.id).await.unwrap().unwrap();
        assert_eq!(stored.page, page);

        let hash = Uuid::now_v7().simple().to_string();
        let link = MagicLinkSession::new(&address, &address, page.clone(), hash);
        backend
            .create_magic_link_session(&link, test_audit())
            .await
            .unwrap();
        let stored = backend
            .get_magic_link_session(link.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.page, page);

        let mut invite = test_invite(profile.id, 1);
        invite.page = Some(page.clone());
        backend
            .create_invites(std::slice::from_ref(&invite), test_audit())
            .await
            .unwrap();
        let stored = backend.get_invite(invite.id).await.unwrap().unwrap();
        assert_eq!(stored.page, Some(page));
    }

    let code_only = test_invite(profile.id, 1);
    backend
        .create_invites(std::slice::from_ref(&code_only), test_audit())
        .await
        .unwrap();
    let stored = backend.get_invite(code_only.id).await.unwrap().unwrap();
    assert_eq!(stored.page, None);
}
