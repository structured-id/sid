// SPDX-License-Identifier: AGPL-3.0-only
//! Invite code entity for gated registration.
//!
//! Used when enrollment mode is `InviteOnly`. Each invite has a cryptographically
//! random code, configurable max uses, optional expiry, and metadata for
//! pre-filling profile fields on registration.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::MachineUserId;
use super::application_pages::BoundPage;
use super::credential::CredentialId;
use super::profile::ProfileId;

pub use sid_ids::InviteId;

// ── Status enum ─────────────────────────────────────────────────

/// Invite status — computed from active flag, use_count, and expiry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InviteStatus {
    /// Active and can be used.
    #[default]
    Active,
    /// All uses consumed (use_count >= max_uses).
    Consumed,
    /// Manually revoked by admin.
    Revoked,
    /// Past expiration date.
    Expired,
}

impl InviteStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Consumed => "consumed",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
        }
    }
}

impl std::fmt::Display for InviteStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

// ── Listing filter ──────────────────────────────────────────────

/// Which invites a listing returns; both conditions apply together.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InviteFilter {
    /// Only invites in this status.
    pub status: Option<InviteStatus>,
    /// Only invites whose code or creator's name contains this text,
    /// ignoring ASCII case.
    pub search: Option<String>,
}

impl InviteFilter {
    /// The SQL `LIKE` pattern of the search text: a substring match, with
    /// the text's own `%`, `_` and `\` escaped by `\` so they match
    /// themselves.
    pub fn search_pattern(&self) -> Option<String> {
        self.search.as_deref().map(|text| {
            let mut pattern = String::with_capacity(text.len() + 2);
            pattern.push('%');
            for c in text.chars() {
                if matches!(c, '%' | '_' | '\\') {
                    pattern.push('\\');
                }
                pattern.push(c);
            }
            pattern.push('%');
            pattern
        })
    }
}

// ── Creator and redemptions ─────────────────────────────────────

/// Who created an invite: an administrator Profile, or a machine user
/// holding the invite action on the enrollment API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum InviteCreator {
    Profile(ProfileId),
    MachineUser(MachineUserId),
}

impl InviteCreator {
    /// The creator's id, whatever its kind.
    pub fn id(&self) -> Uuid {
        match self {
            Self::Profile(id) => id.into_uuid(),
            Self::MachineUser(id) => id.into_uuid(),
        }
    }
}

/// One registration that used an invite: the Profile it created and the
/// credential it installed, by which the client that ran it recognizes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteRedemption {
    pub profile_id: ProfileId,
    /// `None` for a registration that installed no credential.
    pub credential_id: Option<CredentialId>,
    pub redeemed_at: Timestamp,
}

/// An invite delivered to the Profile whose username its inviter named. It
/// grants nothing: it only lists the invite to that Profile, and stays with
/// it whoever holds the name later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceivedInvitation {
    pub invite_id: InviteId,
    pub profile_id: ProfileId,
    pub received_at: Timestamp,
    /// Taken off the Profile's list. Kept until the invite ends, so a
    /// repeated delivery never lists it again.
    pub dismissed: bool,
}

/// The installation of another organization that took the notice of an
/// invite: the one whose confirmation of the holder is accepted for it,
/// whatever certificate that installation holds by then.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteReceiver {
    pub organization: Uuid,
    pub site: Uuid,
}

impl InviteReceiver {
    /// The receiver two stored columns name; half of one is no receiver.
    pub fn from_columns(
        organization: Option<Uuid>,
        site: Option<Uuid>,
    ) -> crate::Result<Option<Self>> {
        match (organization, site) {
            (Some(organization), Some(site)) => Ok(Some(Self { organization, site })),
            (None, None) => Ok(None),
            _ => Err(crate::Error::Storage(
                "an invite names half of its receiver".into(),
            )),
        }
    }
}

/// The longest label an invited user is shown, in bytes of UTF-8.
pub const MAX_INVITE_LABEL: usize = 256;

/// Whether `text` can be shown as a label of an invitation: not blank,
/// bounded, and without control characters, which could rearrange the message
/// around it.
pub fn is_invite_label(text: &str) -> bool {
    !text.trim().is_empty() && text.len() <= MAX_INVITE_LABEL && !text.chars().any(char::is_control)
}

/// What the invited user is shown, in the inviting application's own words.
/// It verifies nobody and grants nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteDisplay {
    /// Who invites.
    pub inviter_name: String,
    /// What the user is invited to.
    pub destination_name: String,
}

impl InviteDisplay {
    /// The labels, or the name of the first that cannot be shown.
    pub fn new(inviter_name: String, destination_name: String) -> Result<Self, &'static str> {
        if !is_invite_label(&inviter_name) {
            return Err("inviter_name");
        }
        if !is_invite_label(&destination_name) {
            return Err("destination_name");
        }
        Ok(Self {
            inviter_name,
            destination_name,
        })
    }

    /// The labels two stored columns hold; one alone is no display.
    pub fn from_columns(
        inviter_name: Option<String>,
        destination_name: Option<String>,
    ) -> crate::Result<Option<Self>> {
        match (inviter_name, destination_name) {
            (Some(inviter_name), Some(destination_name)) => Ok(Some(Self {
                inviter_name,
                destination_name,
            })),
            (None, None) => Ok(None),
            _ => Err(crate::Error::Storage(
                "an invite holds half of its display".into(),
            )),
        }
    }
}

// ── Invite entity ───────────────────────────────────────────────

/// Invite code for gated registration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Invite {
    /// Unique invite ID.
    pub id: InviteId,

    /// The code that the user enters during registration.
    /// Cryptographically random, URL-safe, 8-character alphanumeric (case-insensitive).
    pub code: String,

    /// Who created this invite.
    pub created_by: InviteCreator,

    /// Display name of the creator (for admin-ui).
    pub created_by_name: String,

    /// Optional metadata to pre-fill profile fields on registration.
    pub metadata: std::collections::HashMap<String, String>,

    /// Maximum number of times this code can be used. 1 = single-use, 0 = unlimited.
    pub max_uses: u32,

    /// How many times this code has been used.
    pub use_count: u32,

    /// Expiration timestamp. None = no expiry.
    pub expires_at: Option<Timestamp>,

    /// Whether this invite is active (not revoked).
    pub active: bool,

    /// The page the invite's link opens, bound at creation; `None` for a
    /// code without a link.
    #[serde(default)]
    pub page: Option<BoundPage>,

    /// What the invited user is shown, fixed at creation; `None` when the
    /// inviter gave no labels.
    #[serde(default)]
    pub display: Option<InviteDisplay>,

    /// The installation that took the invite's notice; `None` while none
    /// did, and for an invite delivered here or by hand.
    #[serde(default)]
    pub receiver: Option<InviteReceiver>,

    /// When an account was registered with the address this invite was mailed
    /// to, confirmed by the mailed link: that link confirms it once, also
    /// after the address is free again. Apart from `use_count`, which counts
    /// registrations the code admitted.
    #[serde(default)]
    pub mailbox_confirmed_at: Option<Timestamp>,

    pub created_at: Timestamp,
}

impl Invite {
    /// The link to send: the invite's page with its code in `invite`.
    pub fn link(&self) -> Option<url::Url> {
        self.page.as_ref().map(|page| {
            let mut link = page.url.clone();
            link.query_pairs_mut().append_pair("invite", &self.code);
            link
        })
    }

    /// Compute the current status based on active flag, usage, and expiry.
    pub fn status(&self) -> InviteStatus {
        if !self.active {
            return InviteStatus::Revoked;
        }
        if let Some(expires_at) = self.expires_at
            && Timestamp::now() > expires_at
        {
            return InviteStatus::Expired;
        }
        if self.max_uses > 0 && self.use_count >= self.max_uses {
            return InviteStatus::Consumed;
        }
        InviteStatus::Active
    }

    /// Check whether this invite can be used for registration right now.
    pub fn is_usable(&self) -> bool {
        self.status() == InviteStatus::Active
    }

    /// Revoke this invite (admin action).
    pub fn revoke(&mut self) {
        self.active = false;
    }
}

// ── Code generation ─────────────────────────────────────────────

/// Length of generated invite codes.
pub const INVITE_CODE_LENGTH: usize = 8;

/// Alphabet for invite codes: alphanumeric, case-insensitive (uppercase only).
/// Excludes ambiguous characters: 0/O, 1/I/L.
const INVITE_ALPHABET: &[u8] = b"23456789ABCDEFGHJKMNPQRSTUVWXYZ";

/// Generate a cryptographically random invite code.
pub fn generate_invite_code() -> String {
    use rand::RngExt;
    let mut rng = rand::rng();
    (0..INVITE_CODE_LENGTH)
        .map(|_| {
            let idx = rng.random_range(0..INVITE_ALPHABET.len());
            INVITE_ALPHABET[idx] as char
        })
        .collect()
}

/// Normalize an invite code for comparison (uppercase, trim whitespace).
pub fn normalize_invite_code(code: &str) -> String {
    code.trim().to_uppercase()
}

#[cfg(test)]
mod tests;
