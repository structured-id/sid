// SPDX-License-Identifier: AGPL-3.0-only
//! Delivery of an invitation to whom its inviter named. The work is owed in
//! the commit that stores the invitation and names it with its destination,
//! sealed: an address given only to reach someone is readable neither in the
//! store nor in any answer. The link is assembled when an attempt runs, so an
//! invitation revoked, used up or expired meanwhile, or one whose page is no
//! longer registered, is not delivered.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use jiff::Timestamp;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sid_authn::auth_mail::{MailError, outcome_of};
use sid_authn::sealed_secret::{self, SealedSecretError};
use sid_authn::work_runner::{RetrySchedule, WorkHandler, WorkOutcome};
use sid_core::models::{
    AuditEntry, ClaimedWork, Invite, InviteDisplay, InviteId, NewWork, PrincipalType, ProfileEmail,
    ProfileEmailId, ProfileId, ReceivedInvitation, WorkKind,
};
use sid_keys::KeyManager;
use sid_plugin::invitation_notice::NoticeError;
use sid_plugin::storage::StorageBackend;

use crate::action_pages::ActionPages;
use crate::invitation_notice::{InvitationNotices, NotifyError};

/// The work delivering one invitation.
pub const INVITE_DELIVERY_KIND: &str = "invite.delivery";

/// Attempts before a delivery fails: with [`RETRIES`] about a day, so a
/// provider down for some hours still delivers.
const ATTEMPTS: u32 = 10;

/// Delays between attempts. An invitation is good for days, unlike the mail
/// of a sign-in that is waited for.
const RETRIES: RetrySchedule = RetrySchedule::new(&[
    Duration::from_secs(5),
    Duration::from_secs(60),
    Duration::from_secs(10 * 60),
    Duration::from_secs(60 * 60),
    Duration::from_secs(4 * 60 * 60),
]);

/// Where one invitation is delivered.
#[derive(Serialize, Deserialize)]
enum Destination {
    /// The mailbox the inviter gave.
    Mailbox(String),
    /// The address `contact` of the Profile an invitation was listed to,
    /// mailed only while that Profile holds the username and the address is
    /// its confirmed primary one.
    HolderContact {
        profile: ProfileId,
        username: String,
        contact: ProfileEmailId,
    },
    /// The Profile that held the username when the invitation was created:
    /// it is listed to that Profile, never to a later holder of the name.
    Holder {
        profile: ProfileId,
        username: String,
        /// Also mail the holder's primary address, when it is confirmed.
        mail: bool,
    },
    /// The platform, for the holder of this global username: it finds the
    /// holder and tells them, and keeps to that holder on a repeat.
    Platform { username: String },
}

fn sealing_context(invite: InviteId) -> String {
    format!("{INVITE_DELIVERY_KIND}:{invite}")
}

/// The work mailing `invite` to `mailbox`, owed until the invite ends.
pub async fn to_mailbox(
    keys: &dyn KeyManager,
    invite: &Invite,
    mailbox: String,
) -> Result<NewWork, SealedSecretError> {
    owed(keys, invite, &Destination::Mailbox(mailbox)).await
}

/// The work delivering `invite` to `profile`, the holder of `username` now:
/// into the Profile's received invitations and, with `mail`, to its
/// confirmed primary address as well.
pub async fn to_holder(
    keys: &dyn KeyManager,
    invite: &Invite,
    profile: ProfileId,
    username: String,
    mail: bool,
) -> Result<NewWork, SealedSecretError> {
    let destination = Destination::Holder {
        profile,
        username,
        mail,
    };
    owed(keys, invite, &destination).await
}

/// The work having the platform tell the holder of the global `username` of
/// `invite`.
pub async fn to_platform(
    keys: &dyn KeyManager,
    invite: &Invite,
    username: String,
) -> Result<NewWork, SealedSecretError> {
    owed(keys, invite, &Destination::Platform { username }).await
}

async fn owed(
    keys: &dyn KeyManager,
    invite: &Invite,
    destination: &Destination,
) -> Result<NewWork, SealedSecretError> {
    let destination =
        serde_json::to_vec(destination).map_err(|e| SealedSecretError::Malformed(e.to_string()))?;
    let sealed = sealed_secret::seal(keys, &sealing_context(invite.id), &destination).await?;
    let mut payload = invite.id.as_uuid().as_bytes().to_vec();
    payload.extend_from_slice(&sealed);
    let kind = WorkKind::new(INVITE_DELIVERY_KIND).expect("a valid work kind");
    Ok(NewWork {
        expires_at: invite.expires_at,
        max_attempts: ATTEMPTS,
        ..NewWork::new(kind, payload)
    })
}

/// One invitation mail, as an attempt sends it.
pub struct InvitationMail {
    pub mailbox: String,
    /// The inviting installation, when it has a name.
    pub site: Option<String>,
    /// The application the user is invited to; `None` for the installation.
    pub application: Option<String>,
    /// Who invites and to what, in the application's own words.
    pub display: Option<InviteDisplay>,
    /// The link with the code; it exists only for this attempt.
    pub link: SecretString,
}

/// The sending composition's rendering and sending of an invitation.
#[async_trait]
pub trait InvitationMailer: Send + Sync {
    /// Render `mail` and send it; the provider's message id.
    async fn invite(&self, mail: &InvitationMail) -> Result<String, MailError>;
}

/// Performs [`INVITE_DELIVERY_KIND`].
pub struct InvitationDelivery {
    kind: WorkKind,
    storage: Arc<dyn StorageBackend>,
    keys: Arc<dyn KeyManager>,
    /// Whether the page an invitation was bound to may still receive it.
    pages: Arc<ActionPages>,
    mailer: Arc<dyn InvitationMailer>,
    /// What tells the authority of a username kept elsewhere, set once the
    /// host is assembled; unset where the build names no platform.
    notices: std::sync::OnceLock<Arc<InvitationNotices>>,
}

impl InvitationDelivery {
    pub fn new(
        storage: Arc<dyn StorageBackend>,
        keys: Arc<dyn KeyManager>,
        pages: Arc<ActionPages>,
        mailer: Arc<dyn InvitationMailer>,
    ) -> Self {
        Self {
            kind: WorkKind::new(INVITE_DELIVERY_KIND).expect("a valid work kind"),
            storage,
            keys,
            pages,
            mailer,
            notices: std::sync::OnceLock::new(),
        }
    }

    /// Tell holders of usernames kept elsewhere through `notices`; set once,
    /// a later call keeps the first.
    pub fn notice_through(&self, notices: Arc<InvitationNotices>) {
        if self.notices.set(notices).is_err() {
            tracing::debug!("the invitation notices were already set");
        }
    }

    /// Have the platform tell the holder of `username` of `invite`. Only its
    /// refusal is final: a site whose certificate lapsed is renewed, and a
    /// platform that is away answers later.
    async fn notice(&self, invite: &Invite, username: &str) -> Result<WorkOutcome, WorkOutcome> {
        let notices = self.notices.get().ok_or_else(|| {
            WorkOutcome::Retry("this installation notices no invitations now".into())
        })?;
        let application = self
            .application(invite)
            .await
            .map_err(|e| WorkOutcome::Retry(format!("read the application: {e}")))?;
        notices
            .notify_platform(invite, username, application.as_deref())
            .await
            .map(|()| WorkOutcome::Done(None))
            .map_err(|e| match e {
                NotifyError::Authority(NoticeError::Refused(why)) => {
                    WorkOutcome::Permanent(format!("the platform refused the notice: {why}"))
                }
                other => WorkOutcome::Retry(other.to_string()),
            })
    }

    /// The destination `sealed` holds for `invite`, or how the work ends
    /// without one.
    async fn destination(
        &self,
        invite: InviteId,
        sealed: &[u8],
    ) -> Result<Destination, WorkOutcome> {
        let opened = sealed_secret::open(self.keys.as_ref(), &sealing_context(invite), sealed)
            .await
            .map_err(|e| match e {
                SealedSecretError::NotSealed
                | SealedSecretError::Malformed(_)
                | SealedSecretError::ContextMismatch
                | SealedSecretError::KeyManager(sid_keys::KeyManagerError::ContextMismatch) => {
                    WorkOutcome::Permanent(format!("the destination: {e}"))
                }
                other => WorkOutcome::Retry(format!("open the destination: {other}")),
            })?;
        // The cause could quote the address, so it is not recorded.
        serde_json::from_slice(&opened.secret)
            .map_err(|_| WorkOutcome::Permanent("the destination is not readable".into()))
    }

    /// The name of the application `invite` leads to.
    async fn application(&self, invite: &Invite) -> sid_core::Result<Option<String>> {
        let Some(id) = invite.page.as_ref().and_then(|page| page.application()) else {
            return Ok(None);
        };
        Ok(self.storage.get_application(id).await?.map(|app| app.name))
    }

    /// End the work unless `username` still names `profile`: a delivery never
    /// moves to a later holder of the name.
    async fn require_holder(&self, profile: ProfileId, username: &str) -> Result<(), WorkOutcome> {
        let holder = self
            .storage
            .get_principal_by_value(PrincipalType::Username, username)
            .await
            .map_err(|e| WorkOutcome::Retry(format!("read the username: {e}")))?
            .and_then(|principal| principal.assigned_profile_id);
        if holder == Some(profile) {
            Ok(())
        } else {
            Err(WorkOutcome::Cancelled(
                "the username no longer names the profile it was resolved to".into(),
            ))
        }
    }

    /// The confirmed primary address of `profile`.
    async fn primary_address(
        &self,
        profile: ProfileId,
    ) -> Result<Option<ProfileEmail>, WorkOutcome> {
        let addresses = self
            .storage
            .list_profile_emails(profile)
            .await
            .map_err(|e| WorkOutcome::Retry(format!("read the holder's addresses: {e}")))?;
        Ok(addresses
            .into_iter()
            .find(|email| email.is_primary && email.verified))
    }

    /// List `invite` to `profile` while it still holds `username`, owing the
    /// mail to its own address when asked. The attempt that lists it and dies
    /// before its outcome is stored is repeated: the listing stays one.
    async fn list_to_holder(
        &self,
        invite: &Invite,
        profile: ProfileId,
        username: String,
        mail: bool,
    ) -> Result<WorkOutcome, WorkOutcome> {
        let retry = |what: &str, e: sid_core::Error| WorkOutcome::Retry(format!("{what}: {e}"));
        self.require_holder(profile, &username).await?;
        let received = ReceivedInvitation {
            invite_id: invite.id,
            profile_id: profile,
            received_at: Timestamp::now(),
            dismissed: false,
        };
        let ctx = AuditEntry::system("invite.received", invite.id.to_string());
        self.storage
            .receive_invitation(&received, ctx.into())
            .await
            .map_err(|e| retry("store the received invitation", e))?;
        let address = if mail {
            self.primary_address(profile).await?
        } else {
            None
        };
        let follow_up =
            match address {
                Some(address) => {
                    let destination = Destination::HolderContact {
                        profile,
                        username,
                        contact: address.id,
                    };
                    let mail = owed(self.keys.as_ref(), invite, &destination).await;
                    vec![mail.map_err(|e| {
                        WorkOutcome::Retry(format!("seal the holder's contact: {e}"))
                    })?]
                }
                None => Vec::new(),
            };
        Ok(WorkOutcome::DoneWith {
            result: None,
            follow_up,
        })
    }

    async fn attempt(&self, work: &ClaimedWork) -> Result<WorkOutcome, WorkOutcome> {
        let retry = |what: &str, e: sid_core::Error| WorkOutcome::Retry(format!("{what}: {e}"));
        let ended = |why: &str| WorkOutcome::Cancelled(why.into());
        let (id, sealed) = work
            .payload
            .split_at_checked(16)
            .and_then(|(id, sealed)| {
                let id = uuid::Uuid::from_slice(id).ok()?;
                Some((InviteId::from_uuid(id).ok()?, sealed))
            })
            .ok_or_else(|| WorkOutcome::Permanent("the work names no invitation".into()))?;
        let invite = self
            .storage
            .get_invite(id)
            .await
            .map_err(|e| retry("read the invitation", e))?
            .filter(Invite::is_usable)
            .ok_or_else(|| ended("the invitation is no longer usable"))?;
        let link = self
            .pages
            .invite_link(&invite)
            .await
            .map_err(|e| retry("read the invitation's page", e))?
            .ok_or_else(|| ended("the page the invitation opens is no longer registered"))?;
        let (mailbox, link) = match self.destination(id, sealed).await? {
            // The address is the inviter's word; this link alone shows that
            // whoever opens it reads that mailbox.
            Destination::Mailbox(mailbox) => {
                let link =
                    crate::mailbox_proof::mailed_link(self.keys.as_ref(), id, link, &mailbox)
                        .await
                        .map_err(|e| WorkOutcome::Retry(format!("seal the mailbox proof: {e}")))?;
                (mailbox, link)
            }
            Destination::Holder {
                profile,
                username,
                mail,
            } => return self.list_to_holder(&invite, profile, username, mail).await,
            Destination::Platform { username } => return self.notice(&invite, &username).await,
            Destination::HolderContact {
                profile,
                username,
                contact,
            } => {
                self.require_holder(profile, &username).await?;
                let address = self
                    .primary_address(profile)
                    .await?
                    .filter(|address| address.id == contact)
                    .ok_or_else(|| ended("the address is no longer the holder's primary one"))?;
                (address.email, link)
            }
        };
        let mail = InvitationMail {
            mailbox,
            site: self
                .storage
                .web_settings()
                .await
                .map_err(|e| retry("read the installation's name", e))?
                .and_then(|settings| settings.site_name),
            application: self
                .application(&invite)
                .await
                .map_err(|e| retry("read the application", e))?,
            display: invite.display,
            link: SecretString::from(link.to_string()),
        };
        Ok(match self.mailer.invite(&mail).await {
            Ok(message_id) => WorkOutcome::Done(Some(message_id)),
            Err(MailError::Unavailable(e)) => WorkOutcome::Retry(e),
            Err(e @ MailError::Render(_)) => WorkOutcome::Permanent(e.to_string()),
            Err(MailError::Delivery(e)) => outcome_of(e),
        })
    }
}

#[async_trait]
impl WorkHandler for InvitationDelivery {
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
        self.attempt(work).await.unwrap_or_else(|ended| ended)
    }
}

/// The subject, HTML and text of the standard invitation `mail`.
pub(crate) fn standard_text(mail: &InvitationMail) -> (String, String, String) {
    use sid_plugin::notification::html;
    let link = mail.link.expose_secret();
    let (subject, mut said) = match (&mail.display, &mail.application) {
        (Some(labels), application) => {
            let subject = format!(
                "{} invited you to {}",
                labels.inviter_name, labels.destination_name
            );
            let said = match application {
                Some(name) => format!("{subject} in {name}."),
                None => format!("{subject}."),
            };
            (subject, said)
        }
        (None, Some(name)) => (
            format!("You are invited to {name}"),
            format!("You are invited to create an account for {name}."),
        ),
        (None, None) => (
            "You are invited to create an account".to_owned(),
            "You are invited to create an account.".to_owned(),
        ),
    };
    // Apart from the application's own words: whose message this is.
    if let Some(site) = &mail.site {
        said.push_str(&format!(" This invitation was sent by {site}."));
    }
    let closing = "The link is for you alone. If you did not expect this invitation, \
                   ignore this message: nothing is created until you accept.";
    (
        subject,
        format!(
            "<h2>You are invited</h2>\
             <p>{said}</p>\
             <p><a href=\"{link}\">Accept the invitation</a></p>\
             <p>{closing}</p>",
            said = html(&said),
            link = html(link),
        ),
        format!(
            "You are invited\n\n\
             {said}\n\
             Accept the invitation: {link}\n\n\
             {closing}"
        ),
    )
}

#[cfg(test)]
mod tests;
