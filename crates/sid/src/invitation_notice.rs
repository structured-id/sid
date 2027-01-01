// SPDX-License-Identifier: AGPL-3.0-only
//! Notices of this installation's invitations to the authority that holds
//! the invited username: the platform, for a name without a domain, and the
//! installation serving the domain, for `alice#acme.example`.
//!
//! In plain words: this installation knows only the name. It signs, as a
//! federation site, which invitation it is and for whom, and the authority
//! finds the holder and tells them. Nothing comes back about the name.

use std::sync::Arc;

use sid_core::models::{AuditEntry, Invite};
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
    /// The site serving the name's domain was not found.
    #[error(transparent)]
    Lookup(#[from] SiteLookupError),
    /// The store failed.
    #[error("store: {0}")]
    Store(#[from] sid_core::Error),
    /// The name's domain runs no site, or this installation reaches none.
    #[error("the username's domain is served by no site")]
    NoSite,
    /// The invitation was given to another site before.
    #[error("the domain is served by another site than the invitation was given to")]
    AnotherSite,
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
            | Self::AnotherSite
            | Self::Gone => true,
            Self::Authority(NoticeError::Unavailable(_))
            | Self::Lookup(SiteLookupError::Unavailable(_))
            | Self::Site(_)
            | Self::Store(_) => false,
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

    /// Reach the usernames of other domains through `sites`.
    #[must_use]
    pub fn with_sites(mut self, sites: Arc<dyn FederatedSites>) -> Self {
        self.sites = Some(sites);
        self
    }

    /// Whether this installation is a member of the federation: nobody else
    /// may notice an invitation.
    pub async fn is_member(&self) -> Result<bool, FederationSiteError> {
        self.site.is_enrolled().await
    }

    /// Whether the usernames of other domains are reached from here.
    pub fn reaches_sites(&self) -> bool {
        self.sites.is_some()
    }

    /// Have the platform tell the holder of the global `username` of
    /// `invite`, which leads to `application`. Signed anew each time; the
    /// platform takes a notice once by its site and invitation.
    pub async fn notify_platform(
        &self,
        invite: &Invite,
        username: &str,
        application: Option<&str>,
    ) -> Result<(), NotifyError> {
        let notice = self
            .site
            .invitation_notice(invite, username, application)
            .await?;
        // The platform answers no receipt: it is the only authority of these
        // names, so there is no site to keep.
        self.platform.notify(&notice).await?;
        Ok(())
    }

    /// Have the site serving `domain` tell the holder of `username`, a name
    /// of that domain, of `invite`. The site is kept with the invite in
    /// `storage` before it is told anything: an attempt whose outcome is
    /// unknown may have been taken, so no later one goes to another site,
    /// whatever the domain names by then.
    pub async fn notify_site(
        &self,
        storage: &dyn StorageBackend,
        invite: &Invite,
        (username, domain): (&str, &str),
        application: Option<&str>,
    ) -> Result<(), NotifyError> {
        let sites = self.sites.as_ref().ok_or(NotifyError::NoSite)?;
        let DomainSite::Answered(answered) = sites.find(domain, Unpublished::AskDomain).await?
        else {
            return Err(NotifyError::NoSite);
        };
        let (receiver, mount) = self.site.verified_site(&answered).await?;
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
        if kept != receiver {
            return Err(NotifyError::AnotherSite);
        }
        let notice = self
            .site
            .invitation_notice(invite, username, application)
            .await?;
        let receipt = sites.notify(mount.as_str(), &notice).await?;
        let took = self.site.receipt_signer(&receipt, &notice, &mount).await?;
        if took != receiver {
            return Err(NotifyError::AnotherSite);
        }
        Ok(())
    }
}
