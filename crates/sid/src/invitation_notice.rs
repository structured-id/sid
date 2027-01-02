// SPDX-License-Identifier: AGPL-3.0-only
//! Notices of this installation's invitations to the one authority that
//! reaches the invited user: the platform, for a username without a domain,
//! the installation serving the domain, for `alice#acme.example`, and for an
//! email address the installation its domain publishes, or the platform when
//! it publishes none.
//!
//! In plain words: this installation knows only the name or the address. It
//! signs, as a federation site, which invitation it is and for whom, and the
//! authority finds the user and tells them. Nothing comes back about them.

use std::sync::Arc;

use sid_core::models::{AuditEntry, Invite, InviteReceiver};
use sid_fed::invitation_notice::Invited;
use sid_fed::participant::Mount;
use sid_plugin::federated_sites::{DomainSite, FederatedSites, SiteLookupError, Unpublished};
use sid_plugin::invitation_notice::{NoticeError, NoticeTransport};
use sid_plugin::storage::StorageBackend;

use crate::federation_site::{FederationSite, FederationSiteError};

/// Why an invitation was not noticed.
#[derive(Debug, thiserror::Error)]
pub enum NotifyError {
    /// This installation could not sign the notice, or verify who it deals
    /// with.
    #[error(transparent)]
    Site(#[from] FederationSiteError),
    /// The authority did not take it.
    #[error(transparent)]
    Authority(#[from] NoticeError),
    /// The site serving the domain was not found.
    #[error(transparent)]
    Lookup(#[from] SiteLookupError),
    /// The store failed.
    #[error("store: {0}")]
    Store(#[from] sid_core::Error),
    /// The domain runs no site, or this installation reaches none.
    #[error("the domain is served by no site")]
    NoSite,
    /// The invitation was given to another authority before.
    #[error("the domain is served by another authority than the invitation was given to")]
    AnotherReceiver,
    /// The invitation is gone.
    #[error("the invitation no longer exists")]
    Gone,
}

impl NotifyError {
    /// Whether asking again cannot end otherwise. A certificate that lapsed
    /// is renewed and a host that is away returns; a decision stands.
    pub fn is_final(&self) -> bool {
        match self {
            Self::Authority(NoticeError::Refused(_))
            | Self::Lookup(SiteLookupError::Refused(_))
            | Self::NoSite
            | Self::AnotherReceiver
            | Self::Gone => true,
            Self::Authority(NoticeError::Unavailable(_))
            | Self::Lookup(SiteLookupError::Unavailable(_))
            | Self::Site(_)
            | Self::Store(_) => false,
        }
    }
}

/// Where a notice goes: its receiver and, for a site, its exact entry.
enum Route {
    Platform,
    Site(InviteReceiver, Mount),
}

impl Route {
    fn receiver(&self) -> InviteReceiver {
        match self {
            Self::Platform => InviteReceiver::Platform,
            Self::Site(receiver, _) => *receiver,
        }
    }

    /// The entry the notice is for; the platform is named by none.
    fn entry(&self) -> Option<&Mount> {
        match self {
            Self::Platform => None,
            Self::Site(_, mount) => Some(mount),
        }
    }
}

/// What notices invitations: the installation's federation site, the
/// platform its build names and, where it can look them up, the other sites.
pub struct InvitationNotices {
    site: Arc<FederationSite>,
    platform: Arc<dyn NoticeTransport>,
    sites: Option<Arc<dyn FederatedSites>>,
}

impl InvitationNotices {
    pub fn new(site: Arc<FederationSite>, platform: Arc<dyn NoticeTransport>) -> Self {
        Self {
            site,
            platform,
            sites: None,
        }
    }

    /// Look up the sites of other domains through `sites`.
    #[must_use]
    pub fn with_sites(mut self, sites: Arc<dyn FederatedSites>) -> Self {
        self.sites = Some(sites);
        self
    }

    /// Whether the sites of other domains are looked up from here.
    pub fn reaches_sites(&self) -> bool {
        self.sites.is_some()
    }

    /// Have the authority that reaches `to` tell them of `invite`, which
    /// leads to `application`. Signed anew each time; an authority takes a
    /// notice once by its site and invitation.
    ///
    /// The authority is kept with the invite in `storage` before it is told
    /// anything: an attempt whose outcome is unknown may have been taken, so
    /// no later one goes to another authority, whatever the domain publishes
    /// by then, and no other one's word of the holder counts.
    pub async fn notify(
        &self,
        storage: &dyn StorageBackend,
        invite: &Invite,
        to: Invited,
        application: Option<&str>,
    ) -> Result<(), NotifyError> {
        let looked_up = match &to {
            // A name without a domain is only the platform's: nothing to look
            // up.
            Invited::Username(name) => name
                .split_once('#')
                .map(|(_, domain)| (domain, Unpublished::AskDomain)),
            Invited::Email(address) => {
                let (_, domain) = address.rsplit_once('@').ok_or(NotifyError::NoSite)?;
                Some((domain, Unpublished::Report))
            }
        };
        let route = match looked_up {
            None => Route::Platform,
            Some(_) if invite.receiver == Some(InviteReceiver::Platform) => Route::Platform,
            Some((domain, unpublished)) => self.route(domain, unpublished).await?,
        };
        self.keep(storage, invite, route.receiver()).await?;
        let notice = self
            .site
            .invitation_notice(invite, route.entry(), to, application)
            .await?;
        match route {
            // The platform answers no receipt: it is known by its address,
            // so there is no site to tell apart.
            Route::Platform => {
                self.platform.notify(&notice).await?;
            }
            Route::Site(receiver, mount) => {
                let sites = self.sites.as_ref().ok_or(NotifyError::NoSite)?;
                let receipt = sites.notify(mount.as_str(), &notice).await?;
                let took = self.site.receipt_signer(&receipt, &notice, &mount).await?;
                if took != receiver {
                    return Err(NotifyError::AnotherReceiver);
                }
            }
        }
        Ok(())
    }

    /// The authority `domain` names now: the site it publishes, verified, or
    /// the platform when it conclusively publishes none and `unpublished`
    /// leaves that to the caller.
    async fn route(&self, domain: &str, unpublished: Unpublished) -> Result<Route, NotifyError> {
        let sites = self.sites.as_ref().ok_or(NotifyError::NoSite)?;
        match sites.find(domain, unpublished).await? {
            DomainSite::Answered(answered) => {
                let (receiver, mount) = self.site.verified_site(&answered).await?;
                Ok(Route::Site(receiver, mount))
            }
            DomainSite::Unpublished => Ok(Route::Platform),
            DomainSite::Disabled => Err(NotifyError::NoSite),
        }
    }

    /// Keep `receiver` as the only one told of `invite`, or refuse when
    /// another one is kept.
    async fn keep(
        &self,
        storage: &dyn StorageBackend,
        invite: &Invite,
        receiver: InviteReceiver,
    ) -> Result<(), NotifyError> {
        let kept = match invite.receiver {
            Some(kept) => kept,
            None => storage
                .keep_invite_receiver(
                    invite.id,
                    receiver,
                    AuditEntry::system("invite.receiver_kept", invite.id.to_string()).into(),
                )
                .await?
                .ok_or(NotifyError::Gone)?,
        };
        if kept == receiver {
            Ok(())
        } else {
            Err(NotifyError::AnotherReceiver)
        }
    }
}
