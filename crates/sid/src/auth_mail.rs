// SPDX-License-Identifier: AGPL-3.0-only
//! Mail of the authentication messages an installation issues: sign-in
//! links, codes and password reset links. The delivery work names only its
//! session (and a code's issue); the handler reads that session when it
//! runs, so the token or code and the mail exist only in the attempt. A link
//! or code no longer usable (consumed, expired, replaced) sends nothing;
//! every retry of a usable one sends the same secret to the address bound at
//! the request.
//!
//! Rendering and sending are the host's ([`AuthMailDelivery`]): its
//! templates and its email provider. What is owed, to whom, until when, and
//! what a delivery's outcome means for the work are decided here.

use std::sync::Arc;

use async_trait::async_trait;
use jiff::{SignedDuration, Timestamp};
use secrecy::{ExposeSecret, SecretString};
use sid_authn::auth_mail::{
    AuthMailDelivery, AuthMessage, OwedMail, dispatch as send, link, minutes_left,
};
use sid_authn::magic_link::{MagicLinkError, MagicLinkService};
use sid_authn::otp::{OTP_EMAIL_KIND, OtpError, OtpPurpose, OtpService};
use sid_authn::password_reset::{PasswordResetError, PasswordResetService};
use sid_authn::work_runner::{RetrySchedule, WorkHandler, WorkOutcome};
use sid_core::models::{
    ClaimedWork, MAGIC_LINK_EMAIL_KIND, NewWork, PASSWORD_RESET_EMAIL_KIND, ResetSessionId,
    WorkKind,
};
/// Delays between attempts of an authentication mail, inside its secret's
/// lifetime (the work expires with it).
const RETRIES: RetrySchedule = RetrySchedule::new(&[
    std::time::Duration::from_secs(1),
    std::time::Duration::from_secs(5),
    std::time::Duration::from_secs(30),
    std::time::Duration::from_secs(120),
    std::time::Duration::from_secs(300),
]);

/// How long an ended authentication mail keeps its record (its outcome, a
/// failure to review): the record holds only session and issue ids, and its
/// session is long gone by then.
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
    ] {
        let kind = WorkKind::new(kind).expect("the mail kinds are valid");
        dropped += store.purge_ended_work(&kind, before).await?;
    }
    Ok(dropped)
}

/// Emails requested sign-in links.
pub struct MagicLinkMail {
    kind: WorkKind,
    links: Arc<MagicLinkService>,
    /// The account UI page the link opens.
    page: url::Url,
    delivery: Arc<dyn AuthMailDelivery>,
}

impl MagicLinkMail {
    pub fn new(
        links: Arc<MagicLinkService>,
        page: url::Url,
        delivery: Arc<dyn AuthMailDelivery>,
    ) -> Self {
        Self {
            kind: WorkKind::new(MAGIC_LINK_EMAIL_KIND).expect("a valid work kind"),
            links,
            page,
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
        let link = link(&self.page, id, pending.token.expose_secret());
        send(
            self.delivery.as_ref(),
            OwedMail {
                message: AuthMessage::MagicLink,
                destination: pending.destination,
                secret: SecretString::from(link.to_string()),
                expires_minutes: minutes_left(pending.expires_at),
            },
        )
        .await
    }
}

/// Emails requested codes (sign-in or registration) to the mailbox each was
/// bound to.
pub struct CodeMail {
    kind: WorkKind,
    codes: Arc<OtpService>,
    delivery: Arc<dyn AuthMailDelivery>,
}

impl CodeMail {
    pub fn new(codes: Arc<OtpService>, delivery: Arc<dyn AuthMailDelivery>) -> Self {
        Self {
            kind: WorkKind::new(OTP_EMAIL_KIND).expect("a valid work kind"),
            codes,
            delivery,
        }
    }
}

#[async_trait]
impl WorkHandler for CodeMail {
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
        let (Some(session), Some(issue)) = (
            work.payload
                .get(..16)
                .and_then(|b| uuid::Uuid::from_slice(b).ok()),
            work.payload
                .get(16..)
                .and_then(|b| uuid::Uuid::from_slice(b).ok()),
        ) else {
            return WorkOutcome::Permanent("the work does not name a code".into());
        };
        let pending = match self
            .codes
            .pending_delivery(session, issue, Timestamp::now())
            .await
        {
            Ok(Some(pending)) => pending,
            Ok(None) => return WorkOutcome::Done(Some("the code is no longer current".into())),
            Err(e @ OtpError::Sealed(_)) => return WorkOutcome::Permanent(e.to_string()),
            Err(e) => return WorkOutcome::Retry(format!("read the code: {e}")),
        };
        send(
            self.delivery.as_ref(),
            OwedMail {
                message: match pending.purpose {
                    OtpPurpose::SignIn => AuthMessage::SignInCode,
                    OtpPurpose::Registration => AuthMessage::RegistrationCode,
                },
                destination: pending.destination,
                secret: pending.code,
                expires_minutes: minutes_left(pending.expires_at),
            },
        )
        .await
    }
}

/// Emails requested password reset links to the mailbox each was bound to.
pub struct ResetMail {
    kind: WorkKind,
    resets: Arc<PasswordResetService>,
    /// The account UI page the link opens.
    page: url::Url,
    delivery: Arc<dyn AuthMailDelivery>,
}

impl ResetMail {
    pub fn new(
        resets: Arc<PasswordResetService>,
        page: url::Url,
        delivery: Arc<dyn AuthMailDelivery>,
    ) -> Self {
        Self {
            kind: WorkKind::new(PASSWORD_RESET_EMAIL_KIND).expect("a valid work kind"),
            resets,
            page,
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
        let link = link(&self.page, id, pending.token.expose_secret());
        send(
            self.delivery.as_ref(),
            OwedMail {
                message: AuthMessage::PasswordReset,
                destination: pending.destination,
                secret: SecretString::from(link.to_string()),
                expires_minutes: minutes_left(pending.expires_at),
            },
        )
        .await
    }
}

mod standard;
pub use standard::{HostChannel, MailTransport, StandardMail};

#[cfg(test)]
mod tests;
