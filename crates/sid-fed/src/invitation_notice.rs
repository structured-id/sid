// SPDX-License-Identifier: AGPL-3.0-only
//! Delivering an invitation to a user another installation reaches, and
//! proving at the sign-in that it was theirs.
//!
//! In plain words: installation B invites somebody it knows only by a
//! username installation A holds, or by an address at a domain A serves.
//! Three signed statements pass between them, each with the key the platform
//! enrolled its site with:
//!
//! 1. the [`Notice`]: B tells A which invitation it is, for whom, and what to
//!    show them;
//! 2. the [`Receipt`]: A says it took exactly that notice. From it B knows
//!    which site it dealt with, and nothing about the user: the receipt is
//!    the same when A knows nobody by that name;
//! 3. the [`Confirmation`]: when somebody comes to B with an identity of A
//!    and that invitation, A says that the Binding presented is the one the
//!    notice was delivered to, for exactly the request B signed.
//!
//! The notice names the invitation by its reference and never carries the
//! code, and names no address to open: that is [`Notice::opens_at`], below
//! the entry B's certificate lists, so a genuine site cannot make another
//! installation send its users a link of its choosing. The reference is no
//! secret. Without the confirmation of the very site that took the notice it
//! admits nobody, and another site of the same organization is another site.
//!
//! A certificate's path and status are checked by the verifier apart from
//! these statements. Whether the invitation still stands is B's to decide.

use std::time::SystemTime;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sid_core::models::InviteDisplay;
use uuid::Uuid;

use crate::participant::{Mount, Participant};
use crate::presentation::Envelope;
use crate::site_statement::{
    Kind, SiteStatementError, StatedBy, digest, identifier, payload, read, second, seconds,
};

/// B's notice to the installation that reaches the user.
pub const NOTICE: Kind = Kind {
    typ: "sid-invitation-notice+jws",
    statement: "SIDInvitationNotice",
    purpose: "invitation-delivery",
};

/// The receiving site's answer that it took a notice.
pub const RECEIPT: Kind = Kind {
    typ: "sid-invitation-receipt+jws",
    statement: "SIDInvitationReceipt",
    purpose: "invitation-delivery",
};

/// The receiving site's statement whom a notice was delivered to.
pub const CONFIRMATION: Kind = Kind {
    typ: "sid-invitation-confirmation+jws",
    statement: "SIDInvitationConfirmation",
    purpose: "invitation-acceptance",
};

/// Where the inviting site opens an invitation, below its entry; the
/// invitation's reference follows.
pub const OPEN_ROUTE: &str = "/auth/invitations/";

/// The longest username or address, in bytes: a login of 32 characters, `#`
/// and a DNS name of 253 (RFC 1035 §2.3.4), with room for a name in Cyrillic;
/// a mailbox of 64 and 255 around its `@` (RFC 5321 §4.5.3.1).
pub const MAX_INVITED: usize = 320;

/// The longest name shown to the holder, in bytes.
pub const MAX_SHOWN_NAME: usize = sid_core::models::MAX_INVITE_LABEL;

/// The digest of a signed statement, over the exact bytes received: what an
/// answer to it binds to.
pub fn statement_digest(jws: &[u8]) -> [u8; 32] {
    Sha256::digest(jws).into()
}

/// Whom a notice is for, as the inviter named them. Its form and scope are
/// the receiver's to check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invited {
    /// The holder of a username the receiver keeps.
    Username(String),
    /// The owner of a mailbox, whether or not the receiver knows it. Naming
    /// it confirms nothing: the receiver has the address confirmed by whom it
    /// registers.
    Email(String),
}

/// What a site states when it has an invitation delivered. Parsed is not
/// verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// The inviting site; its entry is where the invitation is opened.
    pub by: StatedBy,
    /// The invitation at that site: one invitation is one delivery, however
    /// often its notice is sent. No secret.
    pub invitation: Uuid,
    /// The entry of the site the inviter chose to deliver it; none for the
    /// platform. The platform and an installation entered at the root of its
    /// host are called at one address, and no other site may take it.
    pub receiver: Option<Mount>,
    pub to: Invited,
    /// The inviting site, as it names itself to the holder.
    pub inviter: String,
    /// The application the holder is invited to; none for the site itself.
    pub application: Option<String>,
    /// Who invites and to what, in the application's own words, which the
    /// site passes on and does not vouch for; none when it gave none.
    pub display: Option<InviteDisplay>,
    /// When the invitation ends, in Unix seconds; none for one without an
    /// end.
    pub ends_at: Option<i64>,
}

/// `value` as text a holder is shown: not empty, bounded, and without
/// control characters, which could rearrange the message around it.
fn shown(value: &Value, longest: usize) -> Result<String, SiteStatementError> {
    value
        .as_str()
        .filter(|text| {
            !text.trim().is_empty() && text.len() <= longest && !text.chars().any(char::is_control)
        })
        .map(str::to_owned)
        .ok_or(SiteStatementError::Statement(
            "without a name that can be shown",
        ))
}

/// The application's labels `value` holds. A member besides them is refused
/// by [`spelled`]: it is not written back.
fn display(value: &Value) -> Result<InviteDisplay, SiteStatementError> {
    let label = |name: &str| shown(&value[name], MAX_SHOWN_NAME);
    Ok(InviteDisplay {
        inviter_name: label("inviter_name")?,
        destination_name: label("destination_name")?,
    })
}

/// `read` is the statement only in the one spelling its `written` bytes are.
fn spelled<T>(read: T, written: &[u8], payload: &[u8]) -> Result<T, SiteStatementError> {
    if written != payload {
        return Err(SiteStatementError::Statement("not in its one spelling"));
    }
    Ok(read)
}

impl Notice {
    /// The statement's bytes, as they are signed.
    pub fn payload(&self) -> Vec<u8> {
        let mut own = vec![
            ("invitation", json!(self.invitation.to_string())),
            ("inviter", json!(self.inviter)),
            match &self.to {
                Invited::Username(name) => ("username", json!(name)),
                Invited::Email(address) => ("email", json!(address)),
            },
        ];
        // Written only when present: one statement has one encoding.
        if let Some(application) = &self.application {
            own.push(("application", json!(application)));
        }
        if let Some(display) = &self.display {
            own.push((
                "display",
                json!({
                    "destination_name": display.destination_name,
                    "inviter_name": display.inviter_name,
                }),
            ));
        }
        if let Some(ends_at) = self.ends_at {
            own.push(("ends_at", json!(ends_at)));
        }
        if let Some(receiver) = &self.receiver {
            own.push(("receiver", json!(receiver.as_str())));
        }
        payload(NOTICE, &self.by, own)
    }

    /// Parse the payload: exactly the members of a version 1 notice, in the
    /// one spelling [`Self::payload`] writes.
    pub fn read(bytes: &[u8]) -> Result<Self, SiteStatementError> {
        let (by, own) = read(
            NOTICE,
            bytes,
            &["invitation", "inviter"],
            &[
                "application",
                "display",
                "email",
                "ends_at",
                "receiver",
                "username",
            ],
        )?;
        let to = match (own.get("username"), own.get("email")) {
            (Some(name), None) => Invited::Username(shown(name, MAX_INVITED)?),
            (None, Some(address)) => Invited::Email(shown(address, MAX_INVITED)?),
            _ => {
                return Err(SiteStatementError::Statement(
                    "not for exactly one addressee",
                ));
            }
        };
        let notice = Self {
            by,
            invitation: identifier(&own["invitation"])?,
            receiver: own
                .get("receiver")
                .map(|entry| {
                    entry
                        .as_str()
                        .and_then(Mount::parse)
                        .ok_or(SiteStatementError::Statement("for no entry of a site"))
                })
                .transpose()?,
            to,
            inviter: shown(&own["inviter"], MAX_SHOWN_NAME)?,
            application: own
                .get("application")
                .map(|name| shown(name, MAX_SHOWN_NAME))
                .transpose()?,
            display: own.get("display").map(display).transpose()?,
            ends_at: own.get("ends_at").map(second).transpose()?,
        };
        let written = notice.payload();
        spelled(notice, &written, bytes)
    }

    /// The receiver the signed notice `jws` names, before anything of it is
    /// verified: where to hand it on, and nothing more.
    pub fn named_receiver(jws: &[u8]) -> Result<Option<Mount>, SiteStatementError> {
        let envelope = Envelope::parse_typed(jws, NOTICE.typ)?;
        Ok(Self::read(&envelope.payload)?.receiver)
    }

    /// The notice is its site's own in its time ([`StatedBy::within`]), and
    /// its invitation has not ended at `at`.
    pub fn within(
        &self,
        participant: &Participant,
        at: SystemTime,
    ) -> Result<(), SiteStatementError> {
        self.by.within(participant, at)?;
        let now = seconds(at)?;
        if self.ends_at.is_some_and(|end| now >= end) {
            return Err(SiteStatementError::Time);
        }
        Ok(())
    }

    /// The address at the inviting site that opens the invitation: its
    /// reference is the 16 bytes in base64url, the form the route binds an
    /// identifier's bytes from.
    pub fn opens_at(&self) -> String {
        self.by.mount.at(&format!(
            "{OPEN_ROUTE}{}",
            URL_SAFE_NO_PAD.encode(self.invitation.as_bytes())
        ))
    }
}

/// What the receiving site states when it took a notice. It says nothing of
/// whom it is for: neither that somebody is known by it nor that they were
/// told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    /// The receiving site; its entry is the one the notice was sent to.
    pub by: StatedBy,
    /// The [`statement_digest`] of the notice taken.
    pub notice: [u8; 32],
}

impl Receipt {
    /// The statement's bytes, as they are signed.
    pub fn payload(&self) -> Vec<u8> {
        payload(
            RECEIPT,
            &self.by,
            vec![("notice", json!(URL_SAFE_NO_PAD.encode(self.notice)))],
        )
    }

    /// Parse the payload in the one spelling [`Self::payload`] writes.
    pub fn read(bytes: &[u8]) -> Result<Self, SiteStatementError> {
        let (by, own) = read(RECEIPT, bytes, &["notice"], &[])?;
        let receipt = Self {
            by,
            notice: digest(&own["notice"])?,
        };
        let written = receipt.payload();
        spelled(receipt, &written, bytes)
    }

    /// The receipt is for exactly the signed notice `sent`.
    pub fn answers(&self, sent: &[u8]) -> Result<(), SiteStatementError> {
        if self.notice != statement_digest(sent) {
            return Err(SiteStatementError::About("notice"));
        }
        Ok(())
    }
}

/// The site an invitation's notice was taken by. It outlives the certificate
/// the site signed the receipt with: a renewed one names the same site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceivingSite {
    pub organization: Uuid,
    pub site: Uuid,
}

/// What the receiving site states at a sign-in: the Binding presented is the
/// one the invitation was delivered to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Confirmation {
    /// The site that took the notice.
    pub by: StatedBy,
    /// The invitation at the inviting site.
    pub invitation: Uuid,
    /// The Binding the holder presents to the inviting organization.
    pub binding: Uuid,
    /// The digest of the request the inviting site signed for this sign-in
    /// ([`DisclosureRequest::digest`](crate::disclosure_request::DisclosureRequest::digest)):
    /// confirmed for no other.
    pub request: [u8; 32],
}

/// The sign-in a confirmation must be about, as the inviting site knows it:
/// each part comes from its own records or from what it verified, none from
/// the confirmation.
#[derive(Debug, Clone, Copy)]
pub struct ExpectedConfirmation {
    /// Who took the invitation's notice.
    pub receiver: ReceivingSite,
    pub invitation: Uuid,
    /// The Binding of the verified presentation.
    pub binding: Uuid,
    /// The digest of the request signed for this sign-in.
    pub request: [u8; 32],
}

impl Confirmation {
    /// The statement's bytes, as they are signed.
    pub fn payload(&self) -> Vec<u8> {
        payload(
            CONFIRMATION,
            &self.by,
            vec![
                ("binding", json!(self.binding.to_string())),
                ("invitation", json!(self.invitation.to_string())),
                ("request", json!(URL_SAFE_NO_PAD.encode(self.request))),
            ],
        )
    }

    /// Parse the payload in the one spelling [`Self::payload`] writes.
    pub fn read(bytes: &[u8]) -> Result<Self, SiteStatementError> {
        let (by, own) = read(
            CONFIRMATION,
            bytes,
            &["binding", "invitation", "request"],
            &[],
        )?;
        let confirmation = Self {
            by,
            invitation: identifier(&own["invitation"])?,
            binding: identifier(&own["binding"])?,
            request: digest(&own["request"])?,
        };
        let written = confirmation.payload();
        spelled(confirmation, &written, bytes)
    }

    /// The confirmation is about exactly the sign-in `expected`: by the site
    /// that took the notice, for that invitation, Binding and request.
    pub fn about(&self, expected: &ExpectedConfirmation) -> Result<(), SiteStatementError> {
        let other = SiteStatementError::About;
        let receiver = ReceivingSite {
            organization: self.by.organization,
            site: self.by.site,
        };
        if receiver != expected.receiver {
            return Err(other("receiving site"));
        }
        if self.invitation != expected.invitation {
            return Err(other("invitation"));
        }
        if self.binding != expected.binding {
            return Err(other("Binding"));
        }
        if self.request != expected.request {
            return Err(other("request"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
