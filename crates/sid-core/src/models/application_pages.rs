// SPDX-License-Identifier: AGPL-3.0-only
//! The sign-in and account pages an application's own frontend serves, as
//! registered on the application, and the page an emailed link or an invite
//! is bound to when it is requested.

use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use super::ApplicationId;

/// What a registered page is for. Each purpose is registered on its own: a
/// page registered for one never receives what belongs to another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PagePurpose {
    SignIn,
    Registration,
    PasswordReset,
    Invitation,
    MagicLink,
    /// Where a user returns after an action on the issuer's own page; it
    /// receives no proof.
    Return,
}

impl PagePurpose {
    /// Every purpose, in the order the management API lists them.
    pub const ALL: [Self; 6] = [
        Self::SignIn,
        Self::Registration,
        Self::PasswordReset,
        Self::Invitation,
        Self::MagicLink,
        Self::Return,
    ];

    /// The purpose in messages and logs.
    pub const fn name(self) -> &'static str {
        match self {
            Self::SignIn => "sign-in",
            Self::Registration => "registration",
            Self::PasswordReset => "password reset",
            Self::Invitation => "invitation",
            Self::MagicLink => "sign-in link",
            Self::Return => "return",
        }
    }

    /// The management API's field holding this purpose's path.
    pub const fn field(self) -> &'static str {
        match self {
            Self::SignIn => "pages.sign_in_path",
            Self::Registration => "pages.registration_path",
            Self::PasswordReset => "pages.password_reset_path",
            Self::Invitation => "pages.invitation_path",
            Self::MagicLink => "pages.magic_link_path",
            Self::Return => "pages.return_path",
        }
    }
}

/// One registered page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplicationPage {
    pub purpose: PagePurpose,
    /// Its path under the frontend, beginning with `/`.
    pub path: String,
    /// This address's registration: an address removed or ended and
    /// registered again is another one.
    pub registration: PageRegistrationId,
    /// The addresses it replaced that what was requested for them still goes
    /// to.
    pub earlier: Vec<EarlierPage>,
}

/// An address a page had before, still open to what was requested for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EarlierPage {
    pub registration: PageRegistrationId,
    pub url: Url,
}

/// One registration of a page's address, which a link is bound to. Drawn
/// anew each time, so what was requested for an ended registration never
/// matches a later one of the same address, whatever the clocks say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PageRegistrationId(pub Uuid);

/// An application's registered pages: its frontend and at least one page,
/// each purpose at most once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplicationPages {
    frontend: Url,
    pages: Vec<ApplicationPage>,
}

/// Why pages cannot be registered: the field and the reason.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{field}: {reason}")]
pub struct InvalidPages {
    pub field: &'static str,
    pub reason: String,
}

fn invalid(field: &'static str, reason: impl Into<String>) -> InvalidPages {
    InvalidPages {
        field,
        reason: reason.into(),
    }
}

/// The field of the frontend's URL.
const FRONTEND: &str = "pages.frontend_url";

/// Longest accepted frontend URL or path, in bytes.
const MAX_LEN: usize = 2048;

/// Whether `host` is this machine, where a development frontend may be
/// served over http.
fn is_loopback(host: &url::Host<&str>) -> bool {
    match host {
        url::Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => ip.is_loopback(),
    }
}

/// `value` as a frontend: https, or http on a loopback host, with no
/// credentials, query or fragment.
fn frontend(value: &str) -> Result<Url, InvalidPages> {
    if value.len() > MAX_LEN {
        return Err(invalid(FRONTEND, format!("longer than {MAX_LEN} bytes")));
    }
    let url =
        Url::parse(value).map_err(|e| invalid(FRONTEND, format!("not an absolute URL: {e}")))?;
    let host = url.host().ok_or_else(|| invalid(FRONTEND, "no host"))?;
    match url.scheme() {
        "https" => {}
        "http" if is_loopback(&host) => {}
        _ => {
            return Err(invalid(FRONTEND, "https, or http on a loopback host"));
        }
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid(FRONTEND, "carries credentials"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(invalid(FRONTEND, "carries a query or a fragment"));
    }
    Ok(url)
}

/// The page at `path` under `frontend`.
fn page_url(frontend: &Url, path: &str) -> Url {
    let mut page = frontend.clone();
    page.set_path(&format!("{}{path}", frontend.path().trim_end_matches('/')));
    page
}

/// Check `path` as `purpose`'s page under `frontend`: plain path characters
/// only, so what is registered is what a browser opens. A segment leading
/// out (`..`, also percent-encoded, WHATWG URL §4.1), a second authority
/// (`//`, `\`), a query, a fragment and a template all fall outside them.
fn check_path(purpose: PagePurpose, path: &str) -> Result<(), InvalidPages> {
    let refused = |reason: &str| Err(invalid(purpose.field(), reason));
    if path.len() > MAX_LEN {
        return refused("longer than 2048 bytes");
    }
    if !path.starts_with('/') {
        return refused("begins with `/`");
    }
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b))
    {
        return refused("a plain path of letters, digits, `-._~` and `/`");
    }
    let inner = path.strip_suffix('/').unwrap_or(path);
    if inner
        .split('/')
        .skip(1)
        .any(|segment| matches!(segment, "" | "." | ".."))
    {
        return refused("has an empty, `.` or `..` segment");
    }
    Ok(())
}

impl ApplicationPages {
    /// The pages of the frontend at `frontend_url`, each `(purpose, path)`
    /// of `paths`, registered in place of `current`. A purpose `current`
    /// registers already stays open to what was requested for its earlier
    /// addresses until they are ended ([`Self::end_previous`]).
    pub fn register(
        frontend_url: &str,
        paths: impl IntoIterator<Item = (PagePurpose, String)>,
        current: Option<&Self>,
    ) -> Result<Self, InvalidPages> {
        let frontend = frontend(frontend_url)?;
        let mut pages: Vec<ApplicationPage> = Vec::new();
        for (purpose, path) in paths {
            check_path(purpose, &path)?;
            if pages.iter().any(|p| p.purpose == purpose) {
                return Err(invalid(purpose.field(), "registered twice"));
            }
            let url = page_url(&frontend, &path);
            // Every address open until now, the one in force included.
            let mut earlier = current.map_or_else(Vec::new, |c| c.open(purpose));
            // An address still open and registered again goes on as it was.
            let registration = match earlier.iter().position(|open| open.url == url) {
                Some(at) => earlier.remove(at).registration,
                None => PageRegistrationId(Uuid::now_v7()),
            };
            pages.push(ApplicationPage {
                purpose,
                path,
                registration,
                earlier,
            });
        }
        if pages.is_empty() {
            return Err(invalid("pages", "a frontend registers at least one page"));
        }
        Ok(Self { frontend, pages })
    }

    /// Where the frontend is served.
    pub fn frontend(&self) -> &Url {
        &self.frontend
    }

    /// The origins these pages are open at, as a browser sends them (RFC 6454
    /// §6.2): the frontend's, and those of the earlier addresses what was
    /// requested for them still goes to. One may be named more than once.
    pub fn open_origins(&self) -> impl Iterator<Item = String> {
        let earlier = self.pages.iter().flat_map(|page| &page.earlier);
        std::iter::once(&self.frontend)
            .chain(earlier.map(|open| &open.url))
            .map(|url| url.origin().ascii_serialization())
    }

    fn page(&self, purpose: PagePurpose) -> Option<&ApplicationPage> {
        self.pages.iter().find(|p| p.purpose == purpose)
    }

    /// The registered path of `purpose`'s page.
    pub fn path(&self, purpose: PagePurpose) -> Option<&str> {
        self.page(purpose).map(|p| p.path.as_str())
    }

    /// The URL of `purpose`'s page.
    pub fn url(&self, purpose: PagePurpose) -> Option<Url> {
        self.page(purpose)
            .map(|p| page_url(&self.frontend, &p.path))
    }

    /// Every open address of `purpose`'s page: the earlier ones and the one
    /// in force.
    fn open(&self, purpose: PagePurpose) -> Vec<EarlierPage> {
        let Some(page) = self.page(purpose) else {
            return Vec::new();
        };
        let mut open = page.earlier.clone();
        open.push(EarlierPage {
            registration: page.registration,
            url: page_url(&self.frontend, &page.path),
        });
        open
    }

    /// The same pages with every earlier address ended: what was requested
    /// for one is sent neither there nor to the page replacing it.
    #[must_use]
    pub fn end_previous(mut self) -> Self {
        for page in &mut self.pages {
            page.earlier.clear();
        }
        self
    }

    /// `purpose`'s page of `application`, whose pages these are, for a new
    /// request to be bound to.
    pub fn bind(&self, purpose: PagePurpose, application: ApplicationId) -> Option<BoundPage> {
        let page = self.page(purpose)?;
        Some(BoundPage {
            url: page_url(&self.frontend, &page.path),
            requested_for: Some(RequestedFor {
                application,
                registration: Some(page.registration),
            }),
        })
    }

    /// Whether what was bound to `registration` of `purpose`'s page may still
    /// go there.
    pub fn admits(&self, purpose: PagePurpose, registration: PageRegistrationId) -> bool {
        self.page(purpose).is_some_and(|page| {
            page.registration == registration
                || page
                    .earlier
                    .iter()
                    .any(|open| open.registration == registration)
        })
    }
}

/// The page something requested opens, bound when it was requested: a later
/// change of the registration or of the installation's address never moves
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundPage {
    /// The page, before the operation's parameters.
    pub url: Url,
    /// The application the user came from; `None` when none is known, and the
    /// page is then the installation's own.
    pub requested_for: Option<RequestedFor>,
}

/// The application something was requested for, and whose page opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestedFor {
    pub application: ApplicationId,
    /// The registration of the application's own page; `None` when the
    /// installation's own page opens for it.
    pub registration: Option<PageRegistrationId>,
}

impl BoundPage {
    /// The installation's own page at `url`.
    pub fn own(url: Url) -> Self {
        Self {
            url,
            requested_for: None,
        }
    }

    /// The installation's own page at `url`, opened for `application`.
    pub fn own_for(url: Url, application: ApplicationId) -> Self {
        Self {
            url,
            requested_for: Some(RequestedFor {
                application,
                registration: None,
            }),
        }
    }

    /// The application it was requested for.
    pub fn application(&self) -> Option<ApplicationId> {
        self.requested_for.map(|of| of.application)
    }

    /// The application's registration it is bound to, as stores keep it.
    pub fn registration(&self) -> Option<Uuid> {
        Some(self.requested_for?.registration?.0)
    }
}

#[cfg(test)]
mod tests;
