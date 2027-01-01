// SPDX-License-Identifier: AGPL-3.0-only
//! Notices of this installation's invitations to the authority that holds
//! the invited username: the platform, for a name without a domain.
//!
//! In plain words: this installation knows only the name. It signs, as a
//! federation site, which invitation it is and for whom, and the authority
//! finds the holder and tells them. Nothing comes back about the name.

use std::sync::Arc;

use sid_core::models::Invite;
use sid_plugin::invitation_notice::{NoticeError, NoticeTransport};

use crate::federation_site::{FederationSite, FederationSiteError};

/// Why an invitation was not noticed.
#[derive(Debug, thiserror::Error)]
pub enum NotifyError {
    /// This installation could not sign the notice.
    #[error(transparent)]
    Site(#[from] FederationSiteError),
    /// The authority did not take it.
    #[error(transparent)]
    Authority(#[from] NoticeError),
}

/// What notices invitations: the installation's federation site and the
/// platform its build names.
pub struct InvitationNotices {
    site: Arc<FederationSite>,
    platform: Arc<dyn NoticeTransport>,
}

impl InvitationNotices {
    pub fn new(site: Arc<FederationSite>, platform: Arc<dyn NoticeTransport>) -> Self {
        Self { site, platform }
    }

    /// Whether this installation is a member of the federation: nobody else
    /// may notice an invitation.
    pub async fn is_member(&self) -> Result<bool, FederationSiteError> {
        self.site.is_enrolled().await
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
}
