// SPDX-License-Identifier: AGPL-3.0-only
//! Handing a site's notice of an invitation to the installation that holds
//! the invited username
//! (`sid.v1.federation.InvitationNoticeService.NotifyInvitation`).
//!
//! The notice authenticates itself; the transport carries it and reports how
//! the installation answered, nothing else.

use async_trait::async_trait;

/// Why a notice was not taken.
#[derive(Debug, thiserror::Error)]
pub enum NoticeError {
    /// The installation did not answer or cannot decide now: the invitation
    /// may be noticed again, signed anew.
    #[error("the installation holding the username is unavailable: {0}")]
    Unavailable(String),
    /// The installation refused the notice: sending it again cannot succeed.
    #[error("the installation holding the username refused the notice: {0}")]
    Refused(String),
}

/// The transport of a site's notices to one installation.
#[async_trait]
pub trait NoticeTransport: Send + Sync {
    /// Hand over `notice` (a `sid-invitation-notice+jws`, as signed); the
    /// receipt the installation answered, empty from the platform. A notice
    /// of the same invitation handed over again is taken as the first.
    async fn notify(&self, notice: &[u8]) -> Result<Vec<u8>, NoticeError>;
}
