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
use sid_authn::normalize::normalize_principal;
use sid_authn::push::Pushed;
use sid_authn::sealed_secret::{self, SealedSecretError};
use sid_authn::work_runner::{RetrySchedule, WorkHandler, WorkOutcome};
use sid_core::models::event::event_types;
use sid_core::models::notification::{
    NotificationCategory, NotificationChannel, NotificationPreferences,
};
use sid_core::models::{
    AuditEntry, ClaimedWork, Invite, InviteAddressee, InviteDisplay, InviteId, NewWork,
    PrincipalType, ProfileEmail, ProfileEmailId, ProfileId, ReceivedInvitation, WorkKind,
};
use sid_fed::invitation_notice::Invited;
use sid_keys::KeyManager;
use sid_plugin::notification::{NotificationPriority, RenderedMessage};
use sid_plugin::storage::StorageBackend;

use crate::account_push::AccountPush;
use crate::action_pages::ActionPages;
use crate::invitation_notice::InvitationNotices;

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
    /// The mailbox the invite is addressed to, by mail from here or through
    /// the authority the invite leaves it to.
    Mailbox,
    /// The Profile that had confirmed the mailbox when the invitation was
    /// created: it is listed to that Profile while the mailbox is still its
    /// own, never to a later holder and never mailed past it.
    MailboxHolder { profile: ProfileId },
    /// The mail left to do once the invitation was listed to `profile` and
    /// no browser took it, under the same condition.
    MailboxHolderMail { profile: ProfileId },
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
    /// The authority keeping this username, global or `login#domain`: it
    /// finds the holder and tells them, and keeps to that holder on a repeat.
    Authority { username: String },
}

fn sealing_context(invite: InviteId) -> String {
    format!("{INVITE_DELIVERY_KIND}:{invite}")
}

/// The work delivering `invite` to the mailbox it is addressed to, owed until
/// the invite ends: through the account of `holder`, its [`mailbox_holder`]
/// now, or by mail alone when it has none. A repeat resolves nothing again.
pub async fn to_mailbox(
    keys: &dyn KeyManager,
    invite: &Invite,
    holder: Option<ProfileId>,
) -> Result<NewWork, SealedSecretError> {
    let destination = match holder {
        Some(profile) => Destination::MailboxHolder { profile },
        None => Destination::Mailbox,
    };
    owed(keys, invite, &destination).await
}

/// The Profile that signs in with exactly `mailbox`: an address it confirmed,
/// primary or not. One a sign-in merely equates with it (dots, `+tag`) may be
/// another mailbox and names nobody here.
pub async fn mailbox_holder(
    storage: &dyn StorageBackend,
    mailbox: &str,
) -> sid_core::Result<Option<ProfileId>> {
    let Some(handle) = normalize_principal(mailbox).ok().and_then(|h| h.email) else {
        return Ok(None);
    };
    let Some(holder) = storage
        .get_principal_by_value(PrincipalType::Email, &handle.key)
        .await?
        .filter(|principal| principal.verified)
        .and_then(|principal| principal.assigned_profile_id)
    else {
        return Ok(None);
    };
    let addresses = storage.list_profile_emails(holder).await?;
    Ok(addresses
        .iter()
        .any(|own| own.verified && own.email.eq_ignore_ascii_case(mailbox))
        .then_some(holder))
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

/// The work having the authority that keeps `username` tell its holder of
/// `invite`.
pub async fn to_authority(
    keys: &dyn KeyManager,
    invite: &Invite,
    username: String,
) -> Result<NewWork, SealedSecretError> {
    owed(keys, invite, &Destination::Authority { username }).await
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
    /// Render `mail` and send it; the provider's message id, if it gave one.
    async fn invite(&self, mail: &InvitationMail) -> Result<Option<String>, MailError>;

    /// Send `message`, already rendered, to `mailbox`; the provider's message
    /// id, if it gave one.
    async fn send(
        &self,
        mailbox: &str,
        message: &RenderedMessage,
    ) -> Result<Option<String>, MailError>;
}

/// How the work of a mail ends by what came of sending it.
fn mailed(sent: Result<Option<String>, MailError>) -> WorkOutcome {
    match sent {
        Ok(message_id) => WorkOutcome::Done(message_id),
        Err(MailError::Unavailable(e)) => WorkOutcome::Retry(e),
        Err(e @ MailError::Render(_)) => WorkOutcome::Permanent(e.to_string()),
        Err(MailError::Delivery(e)) => outcome_of(e),
    }
}

/// How the work ends when its destination cannot be opened: for good when it
/// is not one of this invite, later when its key could not be asked.
fn unopened(e: SealedSecretError) -> WorkOutcome {
    match e {
        SealedSecretError::NotSealed
        | SealedSecretError::Malformed(_)
        | SealedSecretError::ContextMismatch
        | SealedSecretError::KeyManager(sid_keys::KeyManagerError::ContextMismatch) => {
            WorkOutcome::Permanent(format!("the destination: {e}"))
        }
        other => WorkOutcome::Retry(format!("open the destination: {other}")),
    }
}

/// Performs [`INVITE_DELIVERY_KIND`].
pub struct InvitationDelivery {
    kind: WorkKind,
    storage: Arc<dyn StorageBackend>,
    keys: Arc<dyn KeyManager>,
    /// Whether the page an invitation was bound to may still receive it.
    pages: Arc<ActionPages>,
    mailer: Arc<dyn InvitationMailer>,
    /// What tells the authority of a user reached elsewhere, set once the
    /// host is assembled; unset where the build names no platform.
    notices: std::sync::OnceLock<Arc<InvitationNotices>>,
    /// What reaches the browsers of a holder; `None` where this installation
    /// sends no Web Push.
    push: Option<Arc<AccountPush>>,
}

/// What is left to do for a holder's invitation once it is listed and pushed.
#[derive(Debug, PartialEq, Eq)]
pub enum Told {
    /// A browser was told: the push service's message id, if it gave one.
    Pushed(Option<String>),
    /// None was, and the holder takes invitations by mail.
    ByMail,
    /// None was, and the holder takes none by mail: it waits in the list.
    Listed,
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
            push: None,
        }
    }

    /// The same delivery, telling a holder by `push` before it mails.
    #[must_use]
    pub fn with_push(mut self, push: Option<Arc<AccountPush>>) -> Self {
        self.push = push;
        self
    }

    /// Tell users reached elsewhere through `notices`; set once,
    /// a later call keeps the first.
    pub fn notice_through(&self, notices: Arc<InvitationNotices>) {
        if self.notices.set(notices).is_err() {
            tracing::debug!("the invitation notices were already set");
        }
    }

    /// Have the authority that reaches `to` tell them of `invite`. One that
    /// cannot be told now is never replaced by a mail from here.
    async fn notice(&self, invite: &Invite, to: Invited) -> Result<WorkOutcome, WorkOutcome> {
        let notices = self.notices.get().ok_or_else(|| {
            WorkOutcome::Retry("this installation notices no invitations now".into())
        })?;
        let application = self
            .application(invite)
            .await
            .map_err(|e| WorkOutcome::Retry(format!("read the application: {e}")))?;
        let noticed = notices
            .notify(self.storage.as_ref(), invite, to, application.as_deref())
            .await;
        noticed.map(|()| WorkOutcome::Done(None)).map_err(|e| {
            let why = format!("notice the invitation: {e}");
            if e.is_final() {
                WorkOutcome::Permanent(why)
            } else {
                WorkOutcome::Retry(why)
            }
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
            .map_err(unopened)?;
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

    /// The mailbox `invite` is addressed to.
    async fn mailbox(&self, invite: &Invite) -> Result<String, WorkOutcome> {
        crate::invited_mailbox::of(self.keys.as_ref(), invite)
            .await
            .map_err(unopened)?
            .ok_or_else(|| {
                WorkOutcome::Permanent("the invitation is addressed to no mailbox".into())
            })
    }

    /// The mailbox `invite` is addressed to while it is still `profile`'s
    /// own; the work ends otherwise, reaching nobody in its place.
    async fn held_mailbox(
        &self,
        invite: &Invite,
        profile: ProfileId,
    ) -> Result<String, WorkOutcome> {
        let mailbox = self.mailbox(invite).await?;
        let holder = mailbox_holder(self.storage.as_ref(), &mailbox)
            .await
            .map_err(|e| WorkOutcome::Retry(format!("read the address's holder: {e}")))?;
        if holder == Some(profile) {
            Ok(mailbox)
        } else {
            Err(WorkOutcome::Cancelled(
                "the address is no longer the profile's it was resolved to".into(),
            ))
        }
    }

    /// Tell the browsers of `holder` of an invitation already on its list,
    /// whichever installation it came from, as the holder's preferences
    /// allow; `message` is rendered only when it is pushed. A push whose
    /// outcome is unknown is tried again, not doubled by another channel.
    pub async fn tell(
        &self,
        holder: ProfileId,
        message: impl Future<Output = Result<RenderedMessage, WorkOutcome>> + Send,
    ) -> Result<Told, WorkOutcome> {
        let retry = |what: &str, e: sid_core::Error| WorkOutcome::Retry(format!("{what}: {e}"));
        let stored = self
            .storage
            .get_notification_preferences(holder)
            .await
            .map_err(|e| retry("read the holder's preferences", e))?;
        let preferences = NotificationPreferences::in_force(holder, stored);
        let allows =
            |channel| preferences.should_deliver(&NotificationCategory::Invitations, channel);
        if let Some(push) = &self.push
            && allows(NotificationChannel::WebPush)
        {
            match push
                .send(holder, &message.await?)
                .await
                .map_err(|e| retry("push the invitation", e))?
            {
                Pushed::Accepted(id) => return Ok(Told::Pushed(id)),
                Pushed::Unknown(e) => return Err(WorkOutcome::Ambiguous(e)),
                Pushed::NotAccepted => {}
            }
        }
        Ok(if allows(NotificationChannel::Email) {
            Told::ByMail
        } else {
            Told::Listed
        })
    }

    /// Mail `message` to `mailbox` on this installation's provider: how the
    /// work that owed it ends.
    pub async fn mail(&self, mailbox: &str, message: &RenderedMessage) -> WorkOutcome {
        mailed(self.mailer.send(mailbox, message).await)
    }

    /// List `invite` to `profile` and tell its browsers ([`Self::tell`]). The
    /// attempt that lists it and dies before its outcome is stored is
    /// repeated: the listing stays one.
    async fn tell_holder(
        &self,
        invite: &Invite,
        profile: ProfileId,
        link: &url::Url,
    ) -> Result<Told, WorkOutcome> {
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
            .map_err(|e| WorkOutcome::Retry(format!("store the received invitation: {e}")))?;
        self.tell(profile, self.pushed_message(invite, link)).await
    }

    /// The name this installation goes by.
    async fn site_name(&self) -> Result<Option<String>, WorkOutcome> {
        Ok(self
            .storage
            .web_settings()
            .await
            .map_err(|e| WorkOutcome::Retry(format!("read the installation's name: {e}")))?
            .and_then(|settings| settings.site_name))
    }

    /// `invite` as a browser shows it; choosing it opens `link`, which the
    /// shown text never holds.
    async fn pushed_message(
        &self,
        invite: &Invite,
        link: &url::Url,
    ) -> Result<RenderedMessage, WorkOutcome> {
        let application = self
            .application(invite)
            .await
            .map_err(|e| WorkOutcome::Retry(format!("read the application: {e}")))?;
        let (subject, said) = words(
            self.site_name().await?.as_deref(),
            application.as_deref(),
            invite.display.as_ref(),
        );
        Ok(RenderedMessage {
            subject: Some(subject),
            body: said,
            body_text: None,
            priority: NotificationPriority::Transactional,
            event_type: event_types::INVITATION_OWED.to_owned(),
            opens: Some(link.to_string()),
        })
    }

    /// Tell `profile` of `invite` while it still holds `username`, owing the
    /// mail to its own address when asked and no browser took it.
    async fn list_to_holder(
        &self,
        invite: &Invite,
        profile: ProfileId,
        username: String,
        mail: bool,
        link: &url::Url,
    ) -> Result<WorkOutcome, WorkOutcome> {
        self.require_holder(profile, &username).await?;
        let by_mail = match self.tell_holder(invite, profile, link).await? {
            Told::Pushed(id) => return Ok(WorkOutcome::Done(id)),
            Told::ByMail => mail,
            Told::Listed => false,
        };
        let address = if by_mail {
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
        let mailbox = match self.destination(id, sealed).await? {
            Destination::Mailbox => {
                let mailbox = self.mailbox(&invite).await?;
                if let Some(InviteAddressee::FederatedMailbox(_)) = invite.addressee {
                    return self.notice(&invite, Invited::Email(mailbox)).await;
                }
                mailbox
            }
            Destination::MailboxHolder { profile } => {
                self.held_mailbox(&invite, profile).await?;
                let follow_up = match self.tell_holder(&invite, profile, &link).await? {
                    Told::Pushed(id) => return Ok(WorkOutcome::Done(id)),
                    Told::Listed => Vec::new(),
                    Told::ByMail => {
                        let destination = Destination::MailboxHolderMail { profile };
                        let mail = owed(self.keys.as_ref(), &invite, &destination).await;
                        vec![mail.map_err(|e| {
                            WorkOutcome::Retry(format!("seal the holder's mail: {e}"))
                        })?]
                    }
                };
                return Ok(WorkOutcome::DoneWith {
                    result: None,
                    follow_up,
                });
            }
            Destination::MailboxHolderMail { profile } => {
                self.held_mailbox(&invite, profile).await?
            }
            Destination::Holder {
                profile,
                username,
                mail,
            } => {
                return self
                    .list_to_holder(&invite, profile, username, mail, &link)
                    .await;
            }
            Destination::Authority { username } => {
                return self.notice(&invite, Invited::Username(username)).await;
            }
            Destination::HolderContact {
                profile,
                username,
                contact,
            } => {
                self.require_holder(profile, &username).await?;
                self.primary_address(profile)
                    .await?
                    .filter(|address| address.id == contact)
                    .ok_or_else(|| ended("the address is no longer the holder's primary one"))?
                    .email
            }
        };
        let mail = InvitationMail {
            mailbox,
            site: self.site_name().await?,
            application: self
                .application(&invite)
                .await
                .map_err(|e| retry("read the application", e))?,
            display: invite.display,
            link: SecretString::from(link.to_string()),
        };
        Ok(mailed(self.mailer.invite(&mail).await))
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

/// What an invitation says on every channel: its subject, and who invites to
/// what.
fn words(
    site: Option<&str>,
    application: Option<&str>,
    display: Option<&InviteDisplay>,
) -> (String, String) {
    let (subject, mut said) = match (display, application) {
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
    if let Some(site) = site {
        said.push_str(&format!(" This invitation was sent by {site}."));
    }
    (subject, said)
}

/// The subject, HTML and text of the standard invitation `mail`.
pub(crate) fn standard_text(mail: &InvitationMail) -> (String, String, String) {
    use sid_plugin::notification::html;
    let link = mail.link.expose_secret();
    let (subject, said) = words(
        mail.site.as_deref(),
        mail.application.as_deref(),
        mail.display.as_ref(),
    );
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
