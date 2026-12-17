// SPDX-License-Identifier: AGPL-3.0-only
//! The installation's browser-facing settings: its public URL override, where
//! the administration console is served and the domain scope of its browser
//! session cookie.

use serde::{Deserialize, Serialize};

/// Where the installation's browser session cookie is sent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "domain", rename_all = "snake_case")]
pub enum CookieScope {
    /// The exact public host only: a host-only cookie.
    #[default]
    ThisHost,
    /// The base domain and every subdomain, including future ones: the
    /// cookie carries `Domain` and reaches every server under it.
    AllSubdomains,
    /// The base domain and the subdomains named in `hosts` or matched by
    /// `pattern` (whole normalized host name); each establishes its own
    /// host-only cookie through the installation's session endpoint served
    /// there.
    SelectedSubdomains {
        /// Full lowercase host names, each a descendant of the base domain.
        hosts: Vec<String>,
        /// A regular expression matched against a descendant's whole name.
        pattern: Option<String>,
    },
}

impl CookieScope {
    /// Whether `self` admits strictly fewer hosts than `before`: the cookie
    /// and the secrets shared under `before` must not keep access.
    pub fn narrows(&self, before: &CookieScope) -> bool {
        match (before, self) {
            (Self::AllSubdomains, Self::AllSubdomains) => false,
            (Self::AllSubdomains, _) => true,
            (Self::SelectedSubdomains { .. }, Self::ThisHost) => true,
            // A host no longer listed is lost; a pattern changed or removed
            // may admit fewer names, so only an unchanged or newly added
            // pattern keeps the former hosts for certain.
            (
                Self::SelectedSubdomains {
                    hosts: old_hosts,
                    pattern: old_pattern,
                },
                Self::SelectedSubdomains { hosts, pattern },
            ) => {
                old_hosts.iter().any(|h| !hosts.contains(h))
                    || (old_pattern.is_some() && old_pattern != pattern)
            }
            _ => false,
        }
    }
}

/// The installation's stored browser-facing settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebSettings {
    /// The public URL an administrator set for a deployment behind a reverse
    /// proxy; `None` uses the installation's own URL.
    pub public_url: Option<String>,
    /// Where the administration console is served, ending with `/`; `None`
    /// is the default, `/admin/` on the public URL.
    pub console_url: Option<String>,
    /// The session cookie's domain scope.
    pub cookie_scope: CookieScope,
    /// The name an administrator gave the installation's site; `None` while
    /// none was given. It names the site, never its organization.
    pub site_name: Option<String>,
    /// The main passkey sign-in of an installation served on a shared host,
    /// fixed when the installation was prepared. A standalone or embedded
    /// installation takes its own from its settings and stores none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey_sign_in: Option<PasskeySignIn>,
    /// Changes of these settings so far: 0 while never changed.
    pub revision: u64,
}

/// The installation's main passkey sign-in: the WebAuthn RP ID its
/// credentials are scoped to and the exact origin of its main sign-in page.
/// Its source is the installation's settings when it is served alone and
/// its stored web settings when it shares a host; an issuer URL, cookie
/// scope, console address or request host never stands in for it. Every
/// value of this type passed the checks of [`PasskeySignIn::new`], a stored
/// one included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "StoredPasskeySignIn", into = "StoredPasskeySignIn")]
pub struct PasskeySignIn {
    rp_id: String,
    main_origin: url::Url,
}

/// Why a passkey sign-in pair is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PasskeySignInError {
    #[error("the RP ID {0:?} is not a lowercase domain name")]
    RpId(String),
    #[error("the origin is not a URL: {0}")]
    NotAUrl(String),
    #[error("the origin must be one origin: scheme, host and optional port")]
    NotAnOrigin,
    #[error("the origin must be https (http only at localhost)")]
    Insecure,
    #[error("the origin's host {host} is neither the RP ID {rp_id} nor one of its subdomains")]
    UnrelatedHost { host: String, rp_id: String },
}

impl PasskeySignIn {
    /// The pair `rp_id` and `main_origin`, checked: the origin is exactly
    /// one origin, in a secure context (WebAuthn Level 3 §5.1.4.1, with
    /// localhost potentially trustworthy under W3C Secure Contexts §3.1),
    /// and its host is the RP ID or a subdomain of it, so the main route
    /// works without Related Origins (WebAuthn Level 3 §5.1.4.1, RP ID
    /// suffix rule).
    pub fn new(rp_id: &str, main_origin: &str) -> Result<Self, PasskeySignInError> {
        let domain_label = |label: &str| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        if !rp_id.split('.').all(domain_label) {
            return Err(PasskeySignInError::RpId(rp_id.to_owned()));
        }
        // The RP ID is the origin's host or a registrable domain suffix of
        // it (WebAuthn Level 3 §5.1.4.1, HTML "is a registrable domain
        // suffix of or is equal to"): a public suffix such as `co.uk` is
        // neither. `localhost` stands for itself.
        let registrable = rp_id == "localhost" || psl::domain(rp_id.as_bytes()).is_some();
        if !registrable {
            return Err(PasskeySignInError::RpId(rp_id.to_owned()));
        }
        let url =
            url::Url::parse(main_origin).map_err(|e| PasskeySignInError::NotAUrl(e.to_string()))?;
        let exact = url.origin().is_tuple()
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none();
        if !exact {
            return Err(PasskeySignInError::NotAnOrigin);
        }
        let host = url.host_str().unwrap_or_default();
        let secure = url.scheme() == "https" || (url.scheme() == "http" && host == "localhost");
        if !secure {
            return Err(PasskeySignInError::Insecure);
        }
        let related = host == rp_id
            || host
                .strip_suffix(rp_id)
                .is_some_and(|label| label.ends_with('.'));
        if !related {
            return Err(PasskeySignInError::UnrelatedHost {
                host: host.to_owned(),
                rp_id: rp_id.to_owned(),
            });
        }
        Ok(Self {
            rp_id: rp_id.to_owned(),
            main_origin: url,
        })
    }

    /// The WebAuthn RP ID.
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// The exact origin of the main sign-in page.
    pub fn main_origin(&self) -> &url::Url {
        &self.main_origin
    }
}

/// The stored form of [`PasskeySignIn`], checked again when read.
#[derive(Serialize, Deserialize)]
struct StoredPasskeySignIn {
    rp_id: String,
    main_origin: String,
}

impl TryFrom<StoredPasskeySignIn> for PasskeySignIn {
    type Error = PasskeySignInError;

    fn try_from(stored: StoredPasskeySignIn) -> Result<Self, Self::Error> {
        Self::new(&stored.rp_id, &stored.main_origin)
    }
}

impl From<PasskeySignIn> for StoredPasskeySignIn {
    fn from(pair: PasskeySignIn) -> Self {
        Self {
            rp_id: pair.rp_id,
            main_origin: pair.main_origin.origin().ascii_serialization(),
        }
    }
}

/// What an installation holds now, counted when its site summary is read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SiteCounts {
    /// Every profile of the directory, the local records of admitted
    /// external identities included. Accounts, not distinct people.
    pub profiles: u64,
    /// The local records of admitted external identities among them, one
    /// per identity however often it signed in.
    pub external_profiles: u64,
    /// Sessions in force: stored and not expired.
    pub sessions: u64,
    /// Applications, each once whichever roles it has.
    pub applications: u64,
}

/// The console's default base path on the public URL.
pub const DEFAULT_CONSOLE_PATH: &str = "/admin/";

/// Whether `path` can mount a web UI: absolute, ending with `/`, literal
/// (unreserved characters and `/`, RFC 3986 §2.3) and free of empty, `.` or
/// `..` segments, which a browser would normalize away (WHATWG URL, path
/// state), leaving the UI unreachable.
pub fn is_ui_mount(path: &str) -> bool {
    path.starts_with('/')
        && path.ends_with('/')
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~/".contains(&b))
        && !path.contains("//")
        && !path.split('/').any(|s| s == "." || s == "..")
}

#[cfg(test)]
mod tests;
