// SPDX-License-Identifier: AGPL-3.0-only
//! What every installation sending authentication mail (password reset and
//! sign-in links, codes) decides alike: the link a mail carries, the mail an
//! attempt owes, how its delivery settles the durable work, and the code
//! mail's work itself ([`CodeMail`]). Who the mail goes to, its templates
//! and its transport stay with the sending composition ([`AuthMailDelivery`]).

use std::sync::Arc;

use async_trait::async_trait;
use jiff::Timestamp;
use secrecy::SecretString;
use sid_core::models::{ClaimedWork, NewWork, WorkKind};
use sid_plugin::notification::DeliveryError;

use crate::otp::{OTP_EMAIL_KIND, OtpError, OtpPurpose, OtpService};
use crate::work_runner::{RetrySchedule, WorkHandler, WorkOutcome};

/// Which authentication message a mail carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMessage {
    /// A sign-in link; the secret is the link.
    MagicLink,
    /// A sign-in code; the secret is the code.
    SignInCode,
    /// A code confirming a new registration's address; the secret is the
    /// code.
    RegistrationCode,
    /// A code confirming that an existing contact's mailbox receives mail;
    /// the secret is the code.
    ContactConfirmationCode,
    /// A password reset link; the secret is the link.
    PasswordReset,
}

/// One owed authentication mail, as an attempt sends it.
pub struct OwedMail {
    pub message: AuthMessage,
    /// The mailbox bound at the request.
    pub destination: String,
    /// The link or code; it exists only for this attempt.
    pub secret: SecretString,
    /// Whole minutes the secret stays usable, at least one.
    pub expires_minutes: i64,
}

impl OwedMail {
    /// The mail carrying session `id`'s link with its `token` on `page`
    /// ([`link`]) to the mailbox `destination` bound at the request, telling
    /// the minutes left until `expires_at`: what the owner's stored session
    /// gives, assembled as every sender assembles it.
    pub fn link(
        message: AuthMessage,
        page: &url::Url,
        id: uuid::Uuid,
        token: &str,
        destination: String,
        expires_at: Timestamp,
    ) -> Self {
        Self {
            message,
            destination,
            secret: SecretString::from(link(page, id, token).to_string()),
            expires_minutes: minutes_left(expires_at),
        }
    }
}

/// Why a mail did not go out.
#[derive(Debug, thiserror::Error)]
pub enum MailError {
    /// No usable email provider now: the mail waits for one.
    #[error("{0}")]
    Unavailable(String),
    /// The message could not be rendered: no attempt can send it.
    #[error("render the mail: {0}")]
    Render(String),
    /// The provider's answer.
    #[error(transparent)]
    Delivery(#[from] DeliveryError),
}

/// The sending composition's rendering and sending of an authentication
/// mail, with its own templates and transport.
#[async_trait]
pub trait AuthMailDelivery: Send + Sync {
    /// Render `mail` and send it; the provider's message id, if it gave one.
    async fn deliver(&self, mail: &OwedMail) -> Result<Option<String>, MailError>;
}

/// Delays between attempts of an authentication mail, inside its secret's
/// lifetime (the work expires with it).
pub const RETRIES: RetrySchedule = RetrySchedule::new(&[
    std::time::Duration::from_secs(1),
    std::time::Duration::from_secs(5),
    std::time::Duration::from_secs(30),
    std::time::Duration::from_secs(120),
    std::time::Duration::from_secs(300),
]);

/// Emails requested codes (sign-in, registration, contact confirmation) to
/// the mailbox each was bound to, through the host's `delivery`. The work
/// names only the code's session and issue; the code and its mailbox are
/// read when the attempt runs, so a code no longer current sends nothing and
/// every retry of a current one sends the same code to the same mailbox.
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
        dispatch(
            self.delivery.as_ref(),
            OwedMail {
                message: match pending.purpose {
                    OtpPurpose::SignIn => AuthMessage::SignInCode,
                    OtpPurpose::Registration => AuthMessage::RegistrationCode,
                    OtpPurpose::ContactConfirmation => AuthMessage::ContactConfirmationCode,
                },
                destination: pending.destination,
                secret: pending.code,
                expires_minutes: minutes_left(pending.expires_at),
            },
        )
        .await
    }
}

/// Whole minutes until `expires_at`, at least one: what a mail tells about
/// the secret it carries.
pub fn minutes_left(expires_at: Timestamp) -> i64 {
    (expires_at.duration_since(Timestamp::now()).as_secs() / 60).max(1)
}

/// Hand `mail` to `delivery` and settle the work by its answer: sent is
/// done, no provider now waits, an unrenderable mail is final, and a
/// provider's answer is read by [`outcome_of`].
pub async fn dispatch(delivery: &dyn AuthMailDelivery, mail: OwedMail) -> WorkOutcome {
    match delivery.deliver(&mail).await {
        Ok(message_id) => WorkOutcome::Done(message_id),
        Err(MailError::Unavailable(e)) => WorkOutcome::Retry(e),
        Err(e @ MailError::Render(_)) => WorkOutcome::Permanent(e.to_string()),
        Err(MailError::Delivery(e)) => outcome_of(e),
    }
}

/// The link of session `id` with its `token`, on `page`: the page's own
/// path and its other query pairs kept in order, then exactly one `session`
/// and one `token`, encoded, as the reset and sign-in pages read them
/// (auth/key-recovery.md, phase 1); a `session` or `token` the page was
/// configured with is replaced, never left beside them.
pub fn link(page: &url::Url, id: uuid::Uuid, token: &str) -> url::Url {
    let kept: Vec<(String, String)> = page
        .query_pairs()
        .into_owned()
        .filter(|(name, _)| name != "session" && name != "token")
        .collect();
    let mut link = page.clone();
    link.query_pairs_mut()
        .clear()
        .extend_pairs(&kept)
        .append_pair("session", &id.to_string())
        .append_pair("token", token);
    link
}

/// What a failed delivery means for the work: a refusal by the server or
/// the mailbox is final, an attempt whose result is unknown is ambiguous and
/// never resent blindly, anything else (no provider configured now
/// included) is tried again while the mail's secret is usable.
pub fn outcome_of(error: DeliveryError) -> WorkOutcome {
    match error {
        DeliveryError::Ambiguous(e) => WorkOutcome::Ambiguous(e),
        e @ (DeliveryError::Rejected(_)
        | DeliveryError::InvalidRecipient(_)
        | DeliveryError::NotReachable) => WorkOutcome::Permanent(e.to_string()),
        e => WorkOutcome::Retry(e.to_string()),
    }
}

#[cfg(test)]
mod tests;
