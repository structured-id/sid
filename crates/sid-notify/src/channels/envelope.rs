// SPDX-License-Identifier: AGPL-3.0-only
//! Who an email is from, and the message built for one recipient: the same
//! for every way of signing in to the SMTP server.

use lettre::{
    Address, Message,
    message::{Mailbox, MultiPart, SinglePart, header::ContentType},
};
use sid_plugin::notification::RenderedMessage;

use super::SmtpBuildError;

/// The sender of every message of a channel, read once when the channel is
/// built: a wrong address is the configuration's fault, never a recipient's.
#[derive(Debug, Clone)]
pub(crate) struct Sender {
    from: Mailbox,
    reply_to: Option<Mailbox>,
}

impl Sender {
    /// An empty `name` leaves the address alone in the From header; an empty
    /// `reply_to` sets no Reply-To.
    pub(crate) fn new(address: &str, name: &str, reply_to: &str) -> Result<Self, SmtpBuildError> {
        Ok(Self {
            from: Mailbox::new(
                (!name.is_empty()).then(|| name.to_owned()),
                address
                    .parse::<Address>()
                    .map_err(|e| SmtpBuildError::InvalidAddress(format!("sender: {e}")))?,
            ),
            reply_to: if reply_to.is_empty() {
                None
            } else {
                Some(
                    reply_to
                        .parse()
                        .map_err(|e| SmtpBuildError::InvalidAddress(format!("reply-to: {e}")))?,
                )
            },
        })
    }

    /// `message` addressed to `to`.
    pub(crate) fn message(
        &self,
        to: &str,
        message: &RenderedMessage,
        message_id: &str,
    ) -> Result<Message, SmtpBuildError> {
        let to: Mailbox = to.parse().map_err(|e: lettre::address::AddressError| {
            SmtpBuildError::InvalidAddress(e.to_string())
        })?;
        let mut builder = Message::builder().from(self.from.clone()).to(to);
        if let Some(reply_to) = &self.reply_to {
            builder = builder.reply_to(reply_to.clone());
        }
        let builder = builder
            .subject(message.subject.as_deref().unwrap_or("Notification"))
            .message_id(Some(format!("<{message_id}@sid>")));
        match message.body_text.as_deref() {
            Some(plain) if !plain.is_empty() => builder.multipart(
                MultiPart::alternative()
                    .singlepart(
                        SinglePart::builder()
                            .header(ContentType::TEXT_PLAIN)
                            .body(plain.to_owned()),
                    )
                    .singlepart(
                        SinglePart::builder()
                            .header(ContentType::TEXT_HTML)
                            .body(message.body.clone()),
                    ),
            ),
            _ => builder
                .header(ContentType::TEXT_HTML)
                .body(message.body.clone()),
        }
        .map_err(|e| SmtpBuildError::InvalidMessage(e.to_string()))
    }
}

#[cfg(test)]
mod tests;
