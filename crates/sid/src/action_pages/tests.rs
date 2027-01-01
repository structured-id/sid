// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use crate::test_support::{action_pages, base_issuer, storage, web_client};
use sid_core::models::{AuditEntry, Invite, InviteCreator, InviteId, OAuth2Client, WebSettings};

/// An installation with its base issuer and its action pages.
struct Installation {
    storage: Arc<dyn StorageBackend>,
    issuer: OidcIssuer,
    pages: Arc<ActionPages>,
}

fn audit() -> sid_core::models::MutationContext {
    AuditEntry::system("test", "action_pages").into()
}

async fn installation() -> Installation {
    let storage: Arc<dyn StorageBackend> = storage().await;
    let issuer = base_issuer(storage.as_ref()).await;
    storage.ensure_system_project(audit()).await.unwrap();
    Installation {
        pages: action_pages(storage.clone()),
        storage,
        issuer,
    }
}

fn registered(frontend: &str, paths: &[(PagePurpose, &str)]) -> ApplicationPages {
    let paths = paths.iter().map(|(p, path)| (*p, (*path).to_owned()));
    ApplicationPages::register(frontend, paths, None).unwrap()
}

impl Installation {
    /// An application with the client `client_id` of this installation and
    /// `pages` registered.
    async fn application(
        &self,
        client_id: &str,
        pages: Option<ApplicationPages>,
    ) -> (Application, OAuth2Client) {
        let client = OAuth2Client {
            client_id: client_id.to_owned(),
            org_id: Some(self.issuer.recipient_org),
            ..web_client()
        };
        let now = jiff::Timestamp::now();
        let app = Application {
            id: client.application_id,
            project_id: client.project_id,
            name: client_id.to_owned(),
            system: None,
            operated_by_organization: false,
            pages,
            revision: 0,
            created_at: now,
            updated_at: now,
        };
        self.storage
            .create_application(&app, Some(&client), None, audit())
            .await
            .unwrap();
        (app, client)
    }

    /// Replace the pages of the stored application `id`.
    async fn set_pages(&self, id: ApplicationId, pages: Option<ApplicationPages>) {
        let mut app = self.storage.get_application(id).await.unwrap().unwrap();
        app.pages = pages;
        assert!(
            self.storage
                .update_application(&app, audit())
                .await
                .unwrap()
        );
    }

    async fn disable(&self, client_id: &str) {
        let mut client = self
            .storage
            .get_oauth2_client(client_id)
            .await
            .unwrap()
            .unwrap();
        client.active = false;
        assert!(
            self.storage
                .update_oauth2_client(&client, audit())
                .await
                .unwrap()
        );
    }

    async fn set_public_url(&self, url: &str) {
        let stored = self.storage.web_settings().await.unwrap();
        let settings = WebSettings {
            public_url: Some(url.to_owned()),
            ..stored.clone().unwrap_or_default()
        };
        self.storage
            .set_web_settings(&settings, stored.as_ref(), None, audit())
            .await
            .unwrap();
    }

    async fn reset_page(&self, selection: Option<Selection<'_>>) -> Result<BoundPage, PageError> {
        self.pages
            .select(PagePurpose::PasswordReset, selection)
            .await
    }

    /// `client_id` named outright.
    fn named<'a>(&'a self, client_id: &'a str) -> Option<Selection<'a>> {
        Some(Selection {
            issuer: &self.issuer,
            client_id,
            continued: None,
        })
    }

    /// An authorization request of `client_id` continued.
    fn continued<'a>(&'a self, client_id: &'a str) -> Option<Selection<'a>> {
        Some(Selection {
            issuer: &self.issuer,
            client_id: "",
            continued: Some(client_id),
        })
    }
}

/// Two applications of one issuer each open their own page, by the public
/// client alone or by the authorization request the user came with, and the
/// issuer's own recovery opens the installation's. Bug prevented: a reset
/// asked for in one application arriving at another's frontend.
#[tokio::test]
async fn each_application_opens_its_own_page() {
    let i = installation().await;
    let reset = |frontend, path| registered(frontend, &[(PagePurpose::PasswordReset, path)]);
    let (shop, _) = i
        .application(
            "shop",
            Some(reset("https://shop.example.com/", "/reset/new")),
        )
        .await;
    let (desk, _) = i
        .application(
            "desk",
            Some(reset("https://desk.example.org/auth/", "/new-password")),
        )
        .await;

    for (client_id, app, url) in [
        ("shop", &shop, "https://shop.example.com/reset/new"),
        ("desk", &desk, "https://desk.example.org/auth/new-password"),
    ] {
        for selection in [i.named(client_id), i.continued(client_id)] {
            let page = i.reset_page(selection).await.unwrap();
            assert_eq!(page.url.as_str(), url);
            assert_eq!(page.application(), Some(app.id));
            assert!(page.registration().is_some());
        }
    }
    let own = i.reset_page(None).await.unwrap();
    assert_eq!(
        own.url.as_str(),
        "https://id.sid.example.com/account/reset/new"
    );
    assert_eq!(own.requested_for, None);
}

/// An application named outright without the page is refused and never
/// answered by the installation's cabinet; one the user only came from gets
/// the installation's page, remembered as its own user's.
#[tokio::test]
async fn a_named_application_without_the_page_is_refused() {
    let i = installation().await;
    let invitation = registered(
        "https://shop.example.com",
        &[(PagePurpose::Invitation, "/join")],
    );
    let (shop, _) = i.application("shop", Some(invitation)).await;
    i.application("bare", None).await;

    for client_id in ["shop", "bare"] {
        assert!(matches!(
            i.reset_page(i.named(client_id)).await,
            Err(PageError::NotRegistered(PagePurpose::PasswordReset))
        ));
    }
    let page = i.reset_page(i.continued("shop")).await.unwrap();
    assert_eq!(
        page.url.as_str(),
        "https://id.sid.example.com/account/reset/new"
    );
    assert_eq!(page.application(), Some(shop.id));
    assert_eq!(page.registration(), None);
}

/// A client that is unknown, disabled or another organization's answers as
/// one; a client named beside another's authorization request is refused,
/// and so is a request whose own client stopped being usable since it was
/// read. Bug prevented: a user of a disabled application sent to the
/// installation's pages as if they had come from nowhere.
#[tokio::test]
async fn an_unusable_client_selects_no_page() {
    let i = installation().await;
    let pages = registered(
        "https://shop.example.com",
        &[(PagePurpose::PasswordReset, "/reset")],
    );
    i.application("shop", Some(pages.clone())).await;
    i.application("gone", Some(pages.clone())).await;
    i.disable("gone").await;
    let (mut foreign, client) = (i.issuer.clone(), "shop");
    foreign.recipient_org = sid_core::models::OrgId::generate();

    let refused = |outcome: Result<BoundPage, PageError>| match outcome {
        Err(PageError::InvalidSelection { field, .. }) => field,
        other => panic!("not refused: {other:?}"),
    };
    assert_eq!(refused(i.reset_page(i.named("unknown")).await), "client_id");
    assert_eq!(refused(i.reset_page(i.named("gone")).await), "client_id");
    for client_id in ["gone", "unknown"] {
        assert_eq!(
            refused(i.reset_page(i.continued(client_id)).await),
            "continuation",
            "{client_id}"
        );
    }
    assert_eq!(
        refused(
            i.pages
                .select(
                    PagePurpose::PasswordReset,
                    Some(Selection {
                        issuer: &foreign,
                        client_id: client,
                        continued: None,
                    })
                )
                .await
        ),
        "client_id"
    );
    assert_eq!(
        refused(
            i.reset_page(Some(Selection {
                issuer: &i.issuer,
                client_id: "shop",
                continued: Some("gone"),
            }))
            .await
        ),
        "continuation"
    );
}

/// What was requested for a page goes there after the address changed, and
/// nowhere once the address was ended, removed, or its application disabled,
/// even when the same address is registered again. Bug prevented: a link
/// revived at, or redirected to, a page its request never named.
#[tokio::test]
async fn a_bound_page_stays_open_until_it_is_ended() {
    let i = installation().await;
    let at = |frontend: &str, current: Option<&ApplicationPages>| {
        let paths = [(PagePurpose::PasswordReset, "/reset".to_owned())];
        ApplicationPages::register(frontend, paths, current).unwrap()
    };
    let first = at("https://old.example.com", None);
    let (app, _) = i.application("shop", Some(first.clone())).await;
    let asked = i.reset_page(i.named("shop")).await.unwrap();
    let admitted = async |page: &BoundPage| {
        i.pages
            .admits(PagePurpose::PasswordReset, page)
            .await
            .unwrap()
    };
    assert!(admitted(&asked).await);

    let moved = at("https://new.example.com", Some(&first));
    i.set_pages(app.id, Some(moved.clone())).await;
    assert!(admitted(&asked).await, "an accepted request lost its page");
    let now = i.reset_page(i.named("shop")).await.unwrap();
    assert_eq!(now.url.as_str(), "https://new.example.com/reset");

    i.set_pages(app.id, Some(moved.end_previous())).await;
    assert!(!admitted(&asked).await, "an ended address is still open");
    assert!(admitted(&now).await);

    i.set_pages(app.id, None).await;
    assert!(!admitted(&now).await, "a removed page is still open");
    i.set_pages(app.id, Some(at("https://new.example.com", None)))
        .await;
    assert!(!admitted(&now).await, "a removed page was revived");

    let again = i.reset_page(i.named("shop")).await.unwrap();
    assert!(admitted(&again).await);
    i.disable("shop").await;
    assert!(
        !admitted(&again).await,
        "a disabled application's page is open"
    );
}

/// The installation's own pages follow its public URL for new requests; a
/// link already asked for at its issuer's address still goes there, and one
/// for an address it was moved away from goes nowhere.
#[tokio::test]
async fn own_pages_follow_the_public_url() {
    let i = installation().await;
    let first = i.reset_page(None).await.unwrap();
    i.set_public_url("https://login.example.org").await;
    let placed = i.reset_page(None).await.unwrap();
    assert_eq!(
        placed.url.as_str(),
        "https://login.example.org/account/reset/new"
    );
    i.set_public_url("https://accounts.example.org").await;
    let admits = async |page| {
        i.pages
            .admits(PagePurpose::PasswordReset, page)
            .await
            .unwrap()
    };
    assert!(admits(&first).await, "the issuer's own address is served");
    assert!(!admits(&placed).await);
}

/// An application's sign-in page is used only on the site of the public URL,
/// whose host sets the session cookie, whatever the issuer's own host is:
/// registration says so, and a public URL that moves away leaves the
/// installation's own page.
#[tokio::test]
async fn a_sign_in_page_is_on_the_public_urls_site() {
    let i = installation().await;
    i.set_public_url("https://login.example.org").await;
    let beside_issuer = registered(
        "https://app.sid.example.com",
        &[(PagePurpose::SignIn, "/login")],
    );
    assert!(matches!(
        i.pages.check(&beside_issuer).await,
        Err(PageError::InvalidSelection {
            field: "pages.sign_in_path",
            ..
        })
    ));
    let beside_public = registered(
        "https://shop.example.org",
        &[(PagePurpose::SignIn, "/login")],
    );
    i.pages.check(&beside_public).await.unwrap();
    i.application("shop", Some(beside_public)).await;
    let page = i.pages.sign_in_page(&i.issuer, "shop").await.unwrap();
    assert_eq!(page.unwrap().as_str(), "https://shop.example.org/login");

    i.set_public_url("https://login.example.net").await;
    // Another replica reads the change, with nothing held from before.
    let replica = action_pages(i.storage.clone());
    assert_eq!(replica.sign_in_page(&i.issuer, "shop").await.unwrap(), None);
}

/// An application's sign-in link ends with a session cookie, so its page is
/// held to the public URL's site at registration, when a link is asked for
/// and when it is mailed, while the same frontend's reset page, which ends
/// with none, stays open. Bug prevented: a mailed link spent at a page whose
/// browser drops the session.
#[tokio::test]
async fn a_sign_in_link_opens_only_where_its_session_is_kept() {
    let i = installation().await;
    let paths = [
        (PagePurpose::MagicLink, "/link"),
        (PagePurpose::PasswordReset, "/reset"),
    ];
    let elsewhere = registered("https://shop.example.net", &paths[..1]);
    assert!(matches!(
        i.pages.check(&elsewhere).await,
        Err(PageError::InvalidSelection {
            field: "pages.magic_link_path",
            ..
        })
    ));
    let reset_elsewhere = registered("https://shop.example.net", &paths[1..]);
    i.pages.check(&reset_elsewhere).await.unwrap();

    i.set_public_url("https://login.example.org").await;
    let pages = registered("https://shop.example.org", &paths);
    i.pages.check(&pages).await.unwrap();
    i.application("shop", Some(pages)).await;
    let link = async |selection| i.pages.select(PagePurpose::MagicLink, selection).await;
    let asked = link(i.named("shop")).await.unwrap();
    let reset = i.reset_page(i.named("shop")).await.unwrap();
    let admits = async |purpose, page| i.pages.admits(purpose, page).await.unwrap();
    assert!(admits(PagePurpose::MagicLink, &asked).await);

    i.set_public_url("https://login.example.net").await;
    assert!(!admits(PagePurpose::MagicLink, &asked).await);
    assert!(admits(PagePurpose::PasswordReset, &reset).await);
    assert!(matches!(
        link(i.named("shop")).await,
        Err(PageError::NotRegistered(PagePurpose::MagicLink))
    ));
    let own = link(i.continued("shop")).await.unwrap();
    assert_eq!(own.url.host_str(), Some("login.example.net"));
    assert_eq!(own.registration(), None);
    i.reset_page(i.named("shop")).await.unwrap();
}

/// A browser page runs ceremonies here from the public URL or an active
/// application's registered frontend, by its exact origin.
#[tokio::test]
async fn ceremonies_are_served_to_registered_frontends() {
    let i = installation().await;
    let pages = registered(
        "https://shop.example.com:8443/auth",
        &[(PagePurpose::PasswordReset, "/reset")],
    );
    i.application("shop", Some(pages)).await;
    for (origin, served) in [
        ("https://id.sid.example.com", true),
        ("https://shop.example.com:8443", true),
        ("https://shop.example.com", false),
        ("http://shop.example.com:8443", false),
        ("https://evil.example.com", false),
        ("null", false),
    ] {
        assert_eq!(i.pages.serves(origin).await.unwrap(), served, "{origin}");
    }
    i.disable("shop").await;
    // Another replica reads the change, with nothing held from before.
    let replica = action_pages(i.storage.clone());
    assert!(
        !replica
            .serves("https://shop.example.com:8443")
            .await
            .unwrap()
    );
}

/// The page a link was sent to before the frontend moved still runs its
/// ceremony, until that address is ended. Bug prevented: a reset link that
/// opens its page at the former frontend, where the reset is then refused.
#[tokio::test]
async fn ceremonies_are_served_to_a_former_frontend_until_it_is_ended() {
    let i = installation().await;
    let at = |frontend: &str, current: Option<&ApplicationPages>| {
        let paths = [(PagePurpose::PasswordReset, "/reset".to_owned())];
        ApplicationPages::register(frontend, paths, current).unwrap()
    };
    let (old, new) = ("https://old.example.com", "https://new.example.com");
    let first = at(old, None);
    let (app, _) = i.application("shop", Some(first.clone())).await;
    let moved = at(new, Some(&first));
    i.set_pages(app.id, Some(moved.clone())).await;
    // Each time as another replica reads it, with nothing held from before.
    let serves = async |origin: &str| {
        let replica = action_pages(i.storage.clone());
        replica.serves(origin).await.unwrap()
    };
    assert!(serves(new).await);
    assert!(serves(old).await, "an open page's ceremony is refused");

    i.set_pages(app.id, Some(moved.end_previous())).await;
    assert!(serves(new).await);
    assert!(!serves(old).await, "an ended address still runs ceremonies");
}

/// An invite opens the page of the application it is for, or the
/// installation's registration; its link carries the code and is gone once
/// that page is.
#[tokio::test]
async fn an_invite_links_to_its_target() {
    let i = installation().await;
    let pages = registered(
        "https://shop.example.com",
        &[
            (PagePurpose::Invitation, "/join"),
            (PagePurpose::Registration, "/register"),
        ],
    );
    let (shop, _) = i.application("shop", Some(pages)).await;
    let (bare, _) = i.application("bare", None).await;
    let invite = |page| Invite {
        id: InviteId::generate(),
        code: "ABCD-2345".into(),
        created_by: InviteCreator::Profile(sid_core::models::ProfileId::generate()),
        created_by_name: "admin".into(),
        metadata: Default::default(),
        max_uses: 1,
        use_count: 0,
        expires_at: None,
        active: true,
        page,
        receiver: None,
        display: None,
        mailbox_confirmed_at: None,
        created_at: jiff::Timestamp::now(),
    };

    let own = invite(i.pages.for_invite(None).await.unwrap());
    let link = i.pages.invite_link(&own).await.unwrap().unwrap();
    assert_eq!(
        link.as_str(),
        "https://id.sid.example.com/account/register?invite=ABCD-2345"
    );
    let targeted = invite(i.pages.for_invite(Some(shop.id)).await.unwrap());
    let link = i.pages.invite_link(&targeted).await.unwrap().unwrap();
    assert_eq!(
        link.as_str(),
        "https://shop.example.com/join?invite=ABCD-2345"
    );
    assert!(matches!(
        i.pages.for_invite(Some(bare.id)).await,
        Err(PageError::NotRegistered(PagePurpose::Invitation))
    ));
    let unknown = ApplicationId::generate();
    assert!(matches!(
        i.pages.for_invite(Some(unknown)).await,
        Err(PageError::ApplicationNotFound(id)) if id == unknown
    ));

    i.set_pages(shop.id, None).await;
    assert_eq!(i.pages.invite_link(&targeted).await.unwrap(), None);
}

/// Invites created one by one or together for an application answer with its
/// links, the same when read again and when the creation is retried; once the
/// application's page is gone every answer leaves the link out, a retry's
/// included, and nothing falls back to the installation's page. Bug
/// prevented: a retried creation handing out the link of a withdrawn page.
#[tokio::test]
async fn invites_to_an_application_answer_its_links() {
    use crate::enrollment::{Enrollment, EnrollmentError, Inviter};
    use sid_proto::sid::v1::admin as v1;

    let i = installation().await;
    let join = [(PagePurpose::Invitation, "/join")];
    let pages = registered("https://shop.example.com", &join);
    let (shop, _) = i.application("shop", Some(pages)).await;
    let (bare, _) = i.application("bare", None).await;
    let admin = crate::test_support::stored_profile(i.storage.as_ref(), "admin").await;
    let inviter = Inviter::Administrator(admin);
    let enrollment = Enrollment::new(i.storage.clone()).with_pages(i.pages.clone());
    let to = |app: ApplicationId| Some(app.into());
    let operation = async |key| crate::test_support::operation(i.storage.as_ref(), key).await;
    let link = |invite: &v1::Invite| {
        Some(format!(
            "https://shop.example.com/join?invite={}",
            invite.code
        ))
    };
    let one = async |key| {
        let request = v1::CreateInviteRequest {
            application_id: to(shop.id),
            ..Default::default()
        };
        enrollment
            .create_invite(inviter, operation(key).await, request)
            .await
    };
    let several = async |key, app| {
        let request = v1::BulkCreateInvitesRequest {
            count: 2,
            application_id: to(app),
            ..Default::default()
        };
        enrollment
            .bulk_create_invites(inviter, operation(key).await, request)
            .await
    };
    let listed = async || {
        enrollment
            .list_invites(v1::ListInvitesRequest::default())
            .await
            .unwrap()
            .invites
    };
    const ONE: &str = "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d01";
    const SEVERAL: &str = "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d02";

    let single = one(ONE).await.unwrap();
    let bulk = several(SEVERAL, shop.id).await.unwrap().invites;
    assert_eq!(bulk.len(), 2);
    assert_ne!(bulk[0].link, bulk[1].link);
    for invite in bulk.iter().chain([&single]) {
        assert_eq!(invite.link, link(invite));
        assert_eq!(invite.application_id, to(shop.id));
    }
    assert_eq!(one(ONE).await.unwrap(), single);
    let all = listed().await;
    assert_eq!(all.len(), 3);
    assert!(all.iter().all(|invite| invite.link == link(invite)));

    i.set_pages(shop.id, None).await;
    assert_eq!(one(ONE).await.unwrap().link, None);
    let retried = several(SEVERAL, shop.id).await.unwrap().invites;
    assert!(retried.iter().all(|invite| invite.link.is_none()));
    assert!(listed().await.iter().all(|invite| invite.link.is_none()));

    // An application without the page gets no invite at all.
    let refused = several("0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d03", bare.id).await;
    assert!(matches!(
        refused,
        Err(EnrollmentError::Page(PageError::NotRegistered(
            PagePurpose::Invitation
        )))
    ));
    assert_eq!(listed().await.len(), 3);
}
