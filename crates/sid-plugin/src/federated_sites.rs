// SPDX-License-Identifier: AGPL-3.0-only
//! Reaching the federation site that serves a domain
//! (`sid.v1.federation.SiteLookupService`) and handing it a notice.
//!
//! The transport authenticates the host it asks for the domain, no more.
//! Which site answered is stated by the certificate in the answer, and the
//! caller verifies it before anything is sent there.

use async_trait::async_trait;

use crate::invitation_notice::NoticeError;

/// The site a domain's host answered with. Not verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnsweredSite {
    /// The exact address of the site's entry for the domain.
    pub mount: String,
    /// The site's participant certificate (DER).
    pub certificate: Vec<u8>,
    /// The certificates above it (DER), its issuer first.
    pub chain: Vec<Vec<u8>>,
}

/// What is known of a domain's site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainSite {
    Answered(AnsweredSite),
    /// The domain states that it runs no site: nothing else is tried.
    Disabled,
    /// The domain conclusively publishes nothing, and it was not asked
    /// itself ([`Unpublished::Report`]).
    Unpublished,
}

/// What a domain that publishes nothing means to the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unpublished {
    /// The domain's own host is asked: for a username of the domain.
    AskDomain,
    /// The caller has another way: for an email address at the domain.
    Report,
}

/// Why no answer was had. Neither says that the domain has no site.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SiteLookupError {
    /// The lookup, or every host it named, failed: it may be tried again.
    #[error("the domain's site is unavailable: {0}")]
    Unavailable(String),
    /// What the domain publishes or its host answers cannot be used until
    /// somebody changes it.
    #[error("the domain has no usable site: {0}")]
    Refused(String),
}

/// The other sites of the federation.
#[async_trait]
pub trait FederatedSites: Send + Sync {
    /// The site that serves `domain`. Nothing but the domain leaves here.
    async fn find(
        &self,
        domain: &str,
        unpublished: Unpublished,
    ) -> Result<DomainSite, SiteLookupError>;

    /// Hand `notice` (a `sid-invitation-notice+jws`, as signed) to the site
    /// entered at exactly `mount`; the receipt it answered. A notice of the
    /// same invitation handed over again is taken as the first.
    async fn notify(&self, mount: &str, notice: &[u8]) -> Result<Vec<u8>, NoticeError>;
}
