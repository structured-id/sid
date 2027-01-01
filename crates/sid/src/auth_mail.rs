// SPDX-License-Identifier: AGPL-3.0-only
//! Mail of the authentication messages an installation issues: sign-in
//! links, password reset links and codes ([`CodeMail`], the one handler
//! `sid-authn` keeps, named here for a host composing the engine). The
//! delivery work names only its session; the handler reads that session
//! when it runs, so the secret and the mail exist only in the attempt. A
//! link no longer usable (consumed, expired) sends nothing; every retry of
//! a usable one sends the same link to the address bound at the request.
//!
//! Rendering and sending are the host's ([`AuthMailDelivery`]): its
//! templates and its email provider. What is owed, to whom, until when, and
//! what a delivery's outcome means for the work are decided here.

use std::sync::Arc;

use async_trait::async_trait;
use jiff::{SignedDuration, Timestamp};
use secrecy::ExposeSecret;
pub use sid_authn::auth_mail::CodeMail;
use sid_authn::auth_mail::{AuthMailDelivery, AuthMessage, OwedMail, RETRIES, dispatch as send};
use sid_authn::magic_link::{MagicLinkError, MagicLinkService};
use sid_authn::otp::OTP_EMAIL_KIND;
use sid_authn::password_reset::{PasswordResetError, PasswordResetService};
use sid_authn::work_runner::{RetrySchedule, WorkHandler, WorkOutcome};
use sid_core::models::{
    BoundPage, ClaimedWork, EndedWork, MAGIC_LINK_EMAIL_KIND, NewWork, PASSWORD_RESET_EMAIL_KIND,
    PagePurpose, ResetSessionId, WorkKind,
};

use crate::action_pages::ActionPages;

/// How long an ended authentication mail keeps its record (its outcome, a
/// failure to review): the record holds only session and issue ids, and its
/// session is long gone by then; an invitation's also its sealed address.
pub const MAIL_RECORD_RETENTION: SignedDuration = SignedDuration::from_hours(7 * 24);

/// Drop the authentication mails that ended (sent, failed, expired) more than
/// [`MAIL_RECORD_RETENTION`] before `now`; open ones are untouched. Returns
/// how many records were dropped. Idempotent, so replicas may run it at once.
pub async fn purge_ended_mail(
    store: &dyn sid_plugin::WorkStore,
    now: Timestamp,
) -> sid_core::Result<u64> {
    let before = now - MAIL_RECORD_RETENTION;
    let mut dropped = 0;
    for kind in [
        MAGIC_LINK_EMAIL_KIND,
        OTP_EMAIL_KIND,
        PASSWORD_RESET_EMAIL_KIND,
        crate::invitation_delivery::INVITE_DELIVERY_KIND,
    ] {
        let kind = WorkKind::new(kind).expect("the mail kinds are valid");
        dropped += store
            .purge_ended_work(&kind, EndedWork::Any, before)
            .await?;
    }
    Ok(dropped)
}

/// How the mail of a link to `page` ends unsent: its page may no longer
/// receive it, and no other page stands in; or that cannot be read now.
/// `None`: it may be sent.
async fn ended_page(
    pages: &ActionPages,
    purpose: PagePurpose,
    page: &BoundPage,
) -> Option<WorkOutcome> {
    match pages.admits(purpose, page).await {
        Ok(true) => None,
        Ok(false) => Some(WorkOutcome::Done(Some(
            "the page the link opens is no longer registered".into(),
        ))),
        Err(e) => Some(WorkOutcome::Retry(format!("read the link's page: {e}"))),
    }
}

/// Emails requested sign-in links.
pub struct MagicLinkMail {
    kind: WorkKind,
    links: Arc<MagicLinkService>,
    /// Whether the page a link was bound to may still receive it.
    pages: Arc<ActionPages>,
    delivery: Arc<dyn AuthMailDelivery>,
}

impl MagicLinkMail {
    pub fn new(
        links: Arc<MagicLinkService>,
        pages: Arc<ActionPages>,
        delivery: Arc<dyn AuthMailDelivery>,
    ) -> Self {
        Self {
            kind: WorkKind::new(MAGIC_LINK_EMAIL_KIND).expect("a valid work kind"),
            links,
            pages,
            delivery,
        }
    }
}

#[async_trait]
impl WorkHandler for MagicLinkMail {
    fn kind(&self) -> &WorkKind {
        &self.kind
    }

    fn retry_schedule(&self) -> RetrySchedule {
        RETRIES
    }

    fn on_dead(&self, _work: &ClaimedWork, _error: &str) -> Option<NewWork> {
        None
    }

    async fn handle(&self, work: &ClaimedWork) -> WorkOutcome {
        let Ok(id) = uuid::Uuid::from_slice(&work.payload) else {
            return WorkOutcome::Permanent("the work does not name a link session".into());
        };
        let pending = match self.links.pending_delivery(id, Timestamp::now()).await {
            Ok(Some(pending)) => pending,
            Ok(None) => return WorkOutcome::Done(Some("the link is no longer usable".into())),
            Err(e @ MagicLinkError::Sealed(_)) => return WorkOutcome::Permanent(e.to_string()),
            Err(e) => return WorkOutcome::Retry(format!("read the link: {e}")),
        };
        if let Some(ended) = ended_page(&self.pages, PagePurpose::MagicLink, &pending.page).await {
            return ended;
        }
        send(
            self.delivery.as_ref(),
            OwedMail::link(
                AuthMessage::MagicLink,
                &pending.page.url,
                id,
                pending.token.expose_secret(),
                pending.destination,
                pending.expires_at,
            ),
        )
        .await
    }
}

/// Emails requested password reset links to the mailbox each was bound to.
pub struct ResetMail {
    kind: WorkKind,
    resets: Arc<PasswordResetService>,
    /// Whether the page a link was bound to may still receive it.
    pages: Arc<ActionPages>,
    delivery: Arc<dyn AuthMailDelivery>,
}

impl ResetMail {
    pub fn new(
        resets: Arc<PasswordResetService>,
        pages: Arc<ActionPages>,
        delivery: Arc<dyn AuthMailDelivery>,
    ) -> Self {
        Self {
            kind: WorkKind::new(PASSWORD_RESET_EMAIL_KIND).expect("a valid work kind"),
            resets,
            pages,
            delivery,
        }
    }
}

#[async_trait]
impl WorkHandler for ResetMail {
    fn kind(&self) -> &WorkKind {
        &self.kind
    }

    fn retry_schedule(&self) -> RetrySchedule {
        RETRIES
    }

    fn on_dead(&self, _work: &ClaimedWork, _error: &str) -> Option<NewWork> {
        None
    }

    async fn handle(&self, work: &ClaimedWork) -> WorkOutcome {
        let Ok(id) = uuid::Uuid::from_slice(&work.payload) else {
            return WorkOutcome::Permanent("the work does not name a reset session".into());
        };
        let pending = match self
            .resets
            .pending_delivery(ResetSessionId(id), Timestamp::now())
            .await
        {
            Ok(Some(pending)) => pending,
            Ok(None) => return WorkOutcome::Done(Some("the link is no longer usable".into())),
            Err(e @ PasswordResetError::Sealed(_)) => return WorkOutcome::Permanent(e.to_string()),
            Err(e) => return WorkOutcome::Retry(format!("read the reset: {e}")),
        };
        if let Some(ended) =
            ended_page(&self.pages, PagePurpose::PasswordReset, &pending.page).await
        {
            return ended;
        }
        send(
            self.delivery.as_ref(),
            OwedMail::link(
                AuthMessage::PasswordReset,
                &pending.page.url,
                id,
                pending.token.expose_secret(),
                pending.destination,
                pending.expires_at,
            ),
        )
        .await
    }
}

mod standard;
pub(crate) use standard::html;
pub use standard::{HostChannel, MailTransport, StandardMail};

#[cfg(test)]
mod tests;
