// SPDX-License-Identifier: AGPL-3.0-only
//! Asking the platform to issue a visitor's registration invitation
//! (`sid.v1.federation.RegistrationInvitationService.IssueRegistrationInvitation`):
//! the host's transport to the platform its build names.
//!
//! The site's request authenticates itself; the transport carries it and
//! reports how the platform answered, nothing else.

use async_trait::async_trait;

/// An invitation as the platform issued it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedInvitation {
    /// The platform's address to send the invited visitor to.
    pub link: url::Url,
    /// When the link ends, by the platform's clock.
    pub expires_at: jiff::Timestamp,
}

/// Why no invitation was answered.
#[derive(Debug, thiserror::Error)]
pub enum InvitationError {
    /// The platform did not answer or cannot decide now: the same request
    /// may be handed over again while it is in its time.
    #[error("the platform is unavailable: {0}")]
    Unavailable(String),
    /// The platform refused the request: handing it over again cannot
    /// succeed.
    #[error("the platform refused the invitation: {0}")]
    Refused(String),
    /// The organization may invite, and has no invitation left to issue.
    #[error("the organization has no invitation left")]
    Exhausted,
    /// The invitation of this request reference was issued earlier and can
    /// no longer be used; another visitor needs another request.
    #[error("the invitation can no longer be used")]
    Ended,
}

/// The transport of a site's requests to its build's platform.
#[async_trait]
pub trait InvitationTransport: Send + Sync {
    /// Hand over `request` (a `sid-registration-invitation+jws`, as signed);
    /// the invitation the platform issued for it. The same request reference
    /// is answered with the same invitation while it can be used.
    async fn issue(&self, request: &[u8]) -> Result<IssuedInvitation, InvitationError>;
}
