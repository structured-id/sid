// SPDX-License-Identifier: AGPL-3.0-only
//! Handing the platform a site's signed registration invitation
//! (`sid.v1.federation.RegistrationInvitationService.AdmitRegistrationInvitation`):
//! the host's transport to the platform its build names.
//!
//! The invitation authenticates itself; the transport carries it and reports
//! how the platform answered, nothing else.

use async_trait::async_trait;

/// Why an invitation was not admitted.
#[derive(Debug, thiserror::Error)]
pub enum InvitationError {
    /// The platform did not answer or cannot decide now: the same invitation
    /// may be handed over again while it is in its time.
    #[error("the platform is unavailable: {0}")]
    Unavailable(String),
    /// The platform refused the invitation: handing it over again cannot
    /// succeed.
    #[error("the platform refused the invitation: {0}")]
    Refused(String),
}

/// The transport of a site's invitations to its build's platform.
#[async_trait]
pub trait InvitationTransport: Send + Sync {
    /// Hand over `invitation` (a `sid-registration-invitation+jws`, as
    /// signed); the platform's address to send the invited visitor to.
    async fn admit(&self, invitation: &[u8]) -> Result<url::Url, InvitationError>;
}
