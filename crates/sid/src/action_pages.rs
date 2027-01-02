// SPDX-License-Identifier: AGPL-3.0-only
//! Which page a sign-in, an emailed link or an invite opens: the one the
//! application it is for registered, else the installation's own. The page
//! is bound when the operation is requested and only checked afterwards, so
//! a later change never moves a proof to another page. Nothing of a request
//! but the application it names selects one: no Host, no URL, no redirect
//! URI.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Instant;

use arc_swap::ArcSwapOption;
use sid_authn::browser_session::same_site;
use sid_authn::system_integration::AccountPages;
use sid_core::Error as SidError;
use sid_core::models::{
    Application, ApplicationId, ApplicationPages, BoundPage, Invite, OidcIssuer, PagePurpose,
};
use sid_plugin::storage::StorageBackend;
use url::Url;

use crate::web_settings::{RECENT_FOR, WebSettingsAdmin};

/// Why no page is chosen. Decided by the request and the registration alone,
/// before any account is looked up.
#[derive(Debug, thiserror::Error)]
pub enum PageError {
    /// The named application, or the installation when none is named, serves
    /// no page for this.
    #[error("no {} page is registered", .0.name())]
    NotRegistered(PagePurpose),
    /// The request's selection names nothing usable here.
    #[error("{field}: {reason}")]
    InvalidSelection {
        field: &'static str,
        reason: &'static str,
    },
    #[error("application {0} not found")]
    ApplicationNotFound(ApplicationId),
    #[error("store: {0}")]
    Store(#[from] SidError),
}

/// The installation's own account pages.
#[derive(Debug, Clone)]
pub enum OwnPages {
    /// At the path `mount` of the public URL in force: a changed public URL
    /// moves them.
    Installation { mount: String },
    /// Where the deployment's configuration places them.
    Placed(AccountPages),
}

/// The application a request selects, whose page it opens; a request that
/// names none opens the installation's own.
#[derive(Debug, Clone, Copy)]
pub struct Selection<'a> {
    /// The issuer the request was made to, which serves the client.
    pub issuer: &'a OidcIssuer,
    /// The client the request names as the one whose page it wants; empty
    /// for none.
    pub client_id: &'a str,
    /// The client of the authorization request the user is signing in for,
    /// verified at the issuer.
    pub continued: Option<&'a str>,
}

/// The action pages of one installation.
pub struct ActionPages {
    storage: Arc<dyn StorageBackend>,
    web: Arc<WebSettingsAdmin>,
    own: Option<OwnPages>,
    /// The applications' frontends read last in this process, a copy for the
    /// requests of the next [`RECENT_FOR`], never shared state.
    frontends: ArcSwapOption<Frontends>,
    /// Held by the one read in flight: requests that meet it share its answer.
    reading: tokio::sync::Mutex<()>,
}

/// The origins the active applications' pages are open at, read at a moment.
struct Frontends {
    read: Instant,
    origins: HashSet<String>,
}

impl ActionPages {
    /// `own` is `None` where the installation serves no account pages, or
    /// none that may open an emailed link.
    pub fn new(
        storage: Arc<dyn StorageBackend>,
        web: Arc<WebSettingsAdmin>,
        own: Option<OwnPages>,
    ) -> Self {
        Self {
            storage,
            web,
            own,
            frontends: ArcSwapOption::empty(),
            reading: tokio::sync::Mutex::new(()),
        }
    }

    /// The installation's own page for `purpose` now.
    async fn own_page(&self, purpose: PagePurpose) -> Result<Option<Url>, SidError> {
        Ok(match &self.own {
            None => None,
            Some(OwnPages::Placed(pages)) => own_page_of(pages, purpose),
            Some(OwnPages::Installation { mount }) => {
                let public = self.web.in_force().await?.public_url;
                own_page_of(&mounted(&public, mount)?, purpose)
            }
        })
    }

    /// The application of the active client `client_id` of `issuer`.
    async fn application_of_client(
        &self,
        issuer: &OidcIssuer,
        client_id: &str,
    ) -> Result<Option<Application>, SidError> {
        let Some(client) = self.storage.get_oauth2_client(client_id).await? else {
            return Ok(None);
        };
        if !client.active || !issuer.serves(client.org_id) {
            return Ok(None);
        }
        self.storage.get_application(client.application_id).await
    }

    /// The page a requested operation opens. A client named outright must
    /// serve the page itself; the application of a continued authorization
    /// request receives it when it registers one, and the installation's own
    /// page does otherwise.
    pub async fn select(
        &self,
        purpose: PagePurpose,
        selection: Option<Selection<'_>>,
    ) -> Result<BoundPage, PageError> {
        let Some(selection) = selection else {
            let own = self.own_page(purpose).await?;
            return own
                .map(BoundPage::own)
                .ok_or(PageError::NotRegistered(purpose));
        };
        let issuer = selection.issuer;
        if !selection.client_id.is_empty() {
            if selection
                .continued
                .is_some_and(|client_id| client_id != selection.client_id)
            {
                return Err(PageError::InvalidSelection {
                    field: "continuation",
                    reason: "of another client than client_id",
                });
            }
            let app = self
                .application_of_client(issuer, selection.client_id)
                .await?
                .ok_or(PageError::InvalidSelection {
                    field: "client_id",
                    reason: "no active client of this issuer",
                })?;
            let page = bound(&app, purpose).ok_or(PageError::NotRegistered(purpose))?;
            if !self.completes_at(purpose, &page.url).await? {
                return Err(PageError::NotRegistered(purpose));
            }
            return Ok(page);
        }
        let continued = match selection.continued {
            // Verified when the request was read; a client or application
            // gone since is a lost choice, not the absence of one.
            Some(client_id) => Some(self.application_of_client(issuer, client_id).await?.ok_or(
                PageError::InvalidSelection {
                    field: "continuation",
                    reason: "its client is no longer active at this issuer",
                },
            )?),
            None => None,
        };
        if let Some(page) = continued.as_ref().and_then(|app| bound(app, purpose))
            && self.completes_at(purpose, &page.url).await?
        {
            return Ok(page);
        }
        let own = self
            .own_page(purpose)
            .await?
            .ok_or(PageError::NotRegistered(purpose))?;
        Ok(match continued {
            Some(app) => BoundPage::own_for(own, app.id),
            None => BoundPage::own(own),
        })
    }

    /// The page an invite to `application` opens, or to the installation
    /// itself without one: `None` then where it serves no account pages and
    /// the invite is its code.
    pub async fn for_invite(
        &self,
        application: Option<ApplicationId>,
    ) -> Result<Option<BoundPage>, PageError> {
        let purpose = PagePurpose::Invitation;
        let Some(id) = application else {
            return Ok(self.own_page(purpose).await?.map(BoundPage::own));
        };
        let app = self
            .usable_application(id)
            .await?
            .ok_or(PageError::ApplicationNotFound(id))?;
        bound(&app, purpose)
            .map(Some)
            .ok_or(PageError::NotRegistered(purpose))
    }

    /// The application `id`, unless its client was disabled.
    async fn usable_application(&self, id: ApplicationId) -> Result<Option<Application>, SidError> {
        let Some(app) = self.storage.get_application(id).await? else {
            return Ok(None);
        };
        let client = self.storage.oauth2_client_of_application(id).await?;
        Ok(client.is_none_or(|c| c.active).then_some(app))
    }

    /// Whether a link bound to `page` when it was requested may still go
    /// there. An installation's own page is open while the installation is
    /// configured to be there or at its issuer's own address, which it
    /// always serves.
    pub async fn admits(&self, purpose: PagePurpose, page: &BoundPage) -> Result<bool, SidError> {
        let Some((application, registration)) = page
            .requested_for
            .and_then(|of| Some((of.application, of.registration?)))
        else {
            if self.own_page(purpose).await?.as_ref() == Some(&page.url) {
                return Ok(true);
            }
            let Some(OwnPages::Installation { mount }) = &self.own else {
                return Ok(false);
            };
            let at_issuer = own_page_of(&mounted(self.web.own_url(), mount)?, purpose);
            return Ok(at_issuer.as_ref() == Some(&page.url));
        };
        let registered = self
            .usable_application(application)
            .await?
            .and_then(|app| app.pages)
            .is_some_and(|pages| pages.admits(purpose, registration));
        Ok(registered && self.completes_at(purpose, &page.url).await?)
    }

    /// Whether `purpose` can be completed at an application's page at `page`
    /// now. One that ends with the session cookie is, only on the site of
    /// the public URL, whose host sets it: a browser keeps no cookie a
    /// cross-site response sets (RFC 6265bis §5.7).
    async fn completes_at(&self, purpose: PagePurpose, page: &Url) -> Result<bool, SidError> {
        Ok(!sets_session(purpose) || same_site(page, &self.web.in_force().await?.public_url))
    }

    /// Whether the page at `origin`, as a browser sends it, is an
    /// application's whose browser would drop the session an answer sets. A
    /// mailed sign-in link is then refused before it is spent (the public URL
    /// may have moved since it was mailed), and a completed password reset
    /// signs nobody in.
    pub async fn drops_session(&self, origin: &str) -> Result<bool, SidError> {
        let Ok(page) = Url::parse(origin) else {
            return Ok(false);
        };
        // The issuer's own address always serves the installation's pages,
        // beside the host that answers them.
        if page.origin() == self.web.own_url().origin()
            || same_site(&page, &self.web.recent().await?.public_url)
        {
            return Ok(false);
        }
        Ok(self.recent_frontends().await?.origins.contains(origin))
    }

    /// The link of `invite`, while the page it was created for may still
    /// receive it.
    pub async fn invite_link(&self, invite: &Invite) -> Result<Option<Url>, SidError> {
        let Some(page) = &invite.page else {
            return Ok(None);
        };
        let open = self.admits(PagePurpose::Invitation, page).await?;
        Ok(open.then(|| invite.link()).flatten())
    }

    /// Where a holder told of `invite` by another installation opens it: its
    /// page with the invite's reference in `invitation`, never its code,
    /// while the invite can be used and the page may still receive it. The
    /// reference is the identifier's bytes in base64url, as the start of a
    /// federated entry takes them.
    pub async fn notice_link(&self, invite: &Invite) -> Result<Option<Url>, SidError> {
        use base64::Engine as _;
        let Some(page) = &invite.page else {
            return Ok(None);
        };
        if !invite.is_usable() || !self.admits(PagePurpose::Invitation, page).await? {
            return Ok(None);
        }
        let reference =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(invite.id.as_uuid().as_bytes());
        let mut link = page.url.clone();
        link.query_pairs_mut().append_pair("invitation", &reference);
        Ok(Some(link))
    }

    /// The page of `application` for `purpose` it registers now: where a
    /// user returns after an issuer's own action, or registers.
    pub async fn registered(
        &self,
        purpose: PagePurpose,
        application: ApplicationId,
    ) -> Result<Option<Url>, SidError> {
        Ok(self
            .usable_application(application)
            .await?
            .and_then(|app| app.pages)
            .and_then(|pages| pages.url(purpose)))
    }

    /// The sign-in page the application of `issuer`'s client `client_id`
    /// serves itself: only on the site of the host whose ceremony endpoint
    /// sets the session cookie, as a browser keeps no cookie a cross-site
    /// response sets (RFC 6265bis §5.7). That host is the public one,
    /// whatever the issuer is named.
    pub async fn sign_in_page(
        &self,
        issuer: &OidcIssuer,
        client_id: &str,
    ) -> Result<Option<Url>, SidError> {
        let Some(app) = self.application_of_client(issuer, client_id).await? else {
            return Ok(None);
        };
        let Some(page) = app.pages.as_ref().and_then(|p| p.url(PagePurpose::SignIn)) else {
            return Ok(None);
        };
        if same_site(&page, &self.web.recent().await?.public_url) {
            return Ok(Some(page));
        }
        // Accepted when it was registered; the public URL moved since.
        tracing::warn!(
            application = %app.id,
            "the application's sign-in page is on another site than the public URL: the \
             installation's own is used"
        );
        Ok(None)
    }

    /// Refuse `pages` with one whose purpose could not be completed there
    /// (see [`Self::completes_at`]).
    pub async fn check(&self, pages: &ApplicationPages) -> Result<(), PageError> {
        for purpose in PagePurpose::ALL {
            let Some(page) = pages.url(purpose) else {
                continue;
            };
            if !self.completes_at(purpose, &page).await? {
                return Err(PageError::InvalidSelection {
                    field: purpose.field(),
                    reason: "on the site of the installation's public URL, which sets the session \
                             cookie",
                });
            }
        }
        Ok(())
    }

    /// Read the origins the active applications' pages are open at now, for
    /// the requests of the next [`RECENT_FOR`].
    pub async fn refresh_frontends(&self) -> Result<(), SidError> {
        let _reading = self.reading.lock().await;
        self.read_frontends().await.map(drop)
    }

    /// The frontends as read at most [`RECENT_FOR`] before this request came:
    /// judged from its arrival, so those a slow read made wait take its
    /// answer instead of reading one after another.
    async fn recent_frontends(&self) -> Result<Arc<Frontends>, SidError> {
        let came = Instant::now();
        let recent = || {
            let held = self.frontends.load_full();
            held.filter(|held| came.saturating_duration_since(held.read) < RECENT_FOR)
        };
        if let Some(held) = recent() {
            return Ok(held);
        }
        let _reading = self.reading.lock().await;
        match recent() {
            Some(held) => Ok(held),
            None => self.read_frontends().await,
        }
    }

    async fn read_frontends(&self) -> Result<Arc<Frontends>, SidError> {
        let read = Instant::now();
        let pages = self.storage.active_application_pages().await?;
        let frontends = Arc::new(Frontends {
            read,
            origins: pages
                .iter()
                .flat_map(ApplicationPages::open_origins)
                .collect(),
        });
        self.frontends.store(Some(frontends.clone()));
        Ok(frontends)
    }

    /// Whether `origin` was an application's frontend when they were read
    /// last, without reading: for a check that cannot wait on the store (a
    /// browser's CORS admission, which grants nothing by itself). Nothing is
    /// admitted before the first read.
    pub fn held_frontend(&self, origin: &str) -> bool {
        self.frontends
            .load()
            .as_ref()
            .is_some_and(|held| held.origins.contains(origin))
    }

    /// Whether `origin`, as a browser sends it, is one a page of this
    /// installation is served at: its public URL, or the frontend of an
    /// active application, a former one included until its addresses are
    /// ended. A change applies within [`RECENT_FOR`]; a failed read is
    /// returned, not answered from an older one.
    pub async fn serves(&self, origin: &str) -> Result<bool, SidError> {
        if matches!(self.own, Some(OwnPages::Installation { .. })) {
            let public = &self.web.recent().await?.public_url;
            if public.origin().ascii_serialization() == origin {
                return Ok(true);
            }
        }
        Ok(self.recent_frontends().await?.origins.contains(origin))
    }
}

/// The account pages at `mount` of `public`.
fn mounted(public: &Url, mount: &str) -> Result<AccountPages, SidError> {
    let mut url = public.clone();
    url.set_path(mount);
    AccountPages::new(url.as_str())
        .map_err(|e| SidError::InvalidState(format!("the account pages' address: {e}")))
}

/// The page of `pages` for `purpose`; an installation's own action returns
/// nowhere.
fn own_page_of(pages: &AccountPages, purpose: PagePurpose) -> Option<Url> {
    match purpose {
        PagePurpose::SignIn => Some(pages.sign_in_page()),
        PagePurpose::Registration | PagePurpose::Invitation => Some(pages.registration_page()),
        PagePurpose::PasswordReset => Some(pages.password_reset_page()),
        PagePurpose::MagicLink => Some(pages.magic_link_page()),
        PagePurpose::Return => None,
    }
}

/// Whether `purpose` is completed by a response that sets the session cookie.
/// A password reset is not: the sign-in after it is optional, and left out
/// where the cookie would be dropped ([`ActionPages::drops_session`]). Nor is
/// a registration, which may sign nobody in; the one confirming an address by
/// a mailed code holds its context in a cookie, so its start is refused at a
/// page that would drop that one.
fn sets_session(purpose: PagePurpose) -> bool {
    match purpose {
        PagePurpose::SignIn | PagePurpose::MagicLink => true,
        PagePurpose::Registration
        | PagePurpose::PasswordReset
        | PagePurpose::Invitation
        | PagePurpose::Return => false,
    }
}

/// `app`'s page for `purpose`, bound to it.
fn bound(app: &Application, purpose: PagePurpose) -> Option<BoundPage> {
    app.pages.as_ref()?.bind(purpose, app.id)
}

#[cfg(test)]
mod tests;
