// SPDX-License-Identifier: AGPL-3.0-only
//! What a user is told of an invitation another installation sent here: the
//! same words in a browser and in a mail, whichever installation delivers
//! them. Every name in them is the inviting installation's or its
//! application's own word, so they always say which host they come from.

use sid_core::models::InviteDisplay;
use sid_plugin::notification::{NotificationPriority, RenderedMessage, html};

/// The fact these messages tell of; it is never published.
const RECEIVED: &str = "invitation.received";

/// An invitation as its notice described it.
#[derive(Debug, Clone, Copy)]
pub struct NoticedInvitation<'a> {
    /// The address at the inviting installation that opens it.
    pub open_url: &'a str,
    /// The application invited to; none for the installation itself.
    pub application: Option<&'a str>,
    /// Who invites and to what, in the application's own words.
    pub display: Option<&'a InviteDisplay>,
}

/// An invitation whose address names no host, so nobody can be told whom it
/// comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the invitation's link names no host")]
pub struct NoHost;

impl NoticedInvitation<'_> {
    /// The host the invitation comes from.
    pub fn host(&self) -> Result<String, NoHost> {
        url::Url::parse(self.open_url)
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .ok_or(NoHost)
    }

    /// What it is called, and what it says.
    fn words(&self) -> Result<(String, String), NoHost> {
        let host = self.host()?;
        let at = match self.application {
            Some(name) => format!("{name} at {host}"),
            None => host.clone(),
        };
        Ok(match self.display {
            Some(labels) => {
                let invited = format!(
                    "{} invited you to {}",
                    labels.inviter_name, labels.destination_name
                );
                let said = format!("{invited} in {at}.");
                (invited, said)
            }
            None => (
                format!("You have an invitation from {host}"),
                format!("You are invited to {at}."),
            ),
        })
    }

    /// It as a browser shows it; choosing it opens the invitation, whose
    /// address the shown text never holds.
    pub fn pushed(&self) -> Result<RenderedMessage, NoHost> {
        let (subject, said) = self.words()?;
        Ok(RenderedMessage {
            subject: Some(subject),
            body: said,
            body_text: None,
            priority: NotificationPriority::Transactional,
            event_type: RECEIVED.to_owned(),
            opens: Some(self.open_url.to_owned()),
        })
    }

    /// The mail opening it at `link`; `told` says which name it was sent to
    /// and what its sender learned.
    pub fn mailed(&self, link: &str, told: &str) -> Result<RenderedMessage, NoHost> {
        let (subject, said) = self.words()?;
        let closing = format!(
            "{told} If you did not expect it, ignore this message: nothing is created until \
             you accept."
        );
        Ok(RenderedMessage {
            subject: Some(subject),
            body: format!(
                "<h2>You have an invitation</h2>\
                 <p>{said}</p>\
                 <p><a href=\"{link}\">Open the invitation</a></p>\
                 <p>{closing}</p>",
                said = html(&said),
                link = html(link),
                closing = html(&closing),
            ),
            body_text: Some(format!(
                "You have an invitation\n\n\
                 {said}\n\
                 Open the invitation: {link}\n\n\
                 {closing}"
            )),
            priority: NotificationPriority::Transactional,
            event_type: RECEIVED.to_owned(),
            opens: None,
        })
    }
}

#[cfg(test)]
mod tests;
