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

/// The acceptance of an invite by a Profile in a completed sign-in to the
/// application it leads to: one record however often that sign-in is
/// repeated. It spends no use and counts nobody: a registration records its
/// own use as an [`InviteRedemption`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptedInvitation {
    pub invite_id: InviteId,
    pub profile_id: ProfileId,
    pub accepted_at: Timestamp,
}

/// What a store keeps to answer applications about their invites, as it is
/// carried to another store.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitationResults {
    pub accepted: Vec<AcceptedInvitation>,
    pub payloads: Vec<(InviteId, ApplicationPayload)>,
}

/// What is recorded of an invite for one Profile.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InvitationStanding {
    /// It was delivered to the Profile, whether or not taken off its list.
    pub received: bool,
    /// When the Profile registered by it.
    pub redeemed_at: Option<Timestamp>,
    /// When the Profile first accepted it.
    pub accepted_at: Option<Timestamp>,
}

/// The longest data an application attaches to an invite, in bytes.
pub const MAX_APPLICATION_PAYLOAD: usize = 4096;

/// Data an application attached to an invite for itself, returned to it
/// unchanged with the acceptance. It is stored beside the invite and is no
/// part of [`Invite`], so no reading or listing of invites carries it, and
/// `Debug` does not show it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ApplicationPayload(Vec<u8>);

impl ApplicationPayload {
    /// `bytes` as they are, or none when they are too long.
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        (bytes.len() <= MAX_APPLICATION_PAYLOAD).then_some(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl std::fmt::Debug for ApplicationPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ApplicationPayload({} bytes)", self.0.len())
    }
}

/// The authority the notice of an invite goes to, fixed before the first
/// attempt to hand it over: the only one that is told, and the one whose
/// confirmation of the holder is accepted for the invite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InviteReceiver {
    /// The federation's platform.
    Platform,
    /// The installation of another organization, whatever certificate it
    /// holds by then.
    Site { organization: Uuid, site: Uuid },
}

impl InviteReceiver {
    /// The organization and site as two columns store them. The platform is
    /// the nil pair, which no site has.
    pub fn columns(&self) -> (Uuid, Uuid) {
        match *self {
            Self::Platform => (Uuid::nil(), Uuid::nil()),
            Self::Site { organization, site } => (organization, site),
        }
    }

    /// The receiver two stored columns name; half of one is no receiver.
    pub fn from_columns(
        organization: Option<Uuid>,
        site: Option<Uuid>,
    ) -> crate::Result<Option<Self>> {
        match (organization, site) {
            (Some(organization), Some(site)) if organization.is_nil() && site.is_nil() => {
                Ok(Some(Self::Platform))
            }
            (Some(organization), Some(site)) if !organization.is_nil() && !site.is_nil() => {
                Ok(Some(Self::Site { organization, site }))
            }
            (None, None) => Ok(None),
            _ => Err(crate::Error::Storage(
                "an invite names half of its receiver".into(),
            )),
        }
    }
}

/// Whom an invite was addressed to, fixed at creation: the only one it is
/// for, also when its link is passed on and after its delivery ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InviteAddressee {
    /// The owner of a mailbox, whose address is sealed for the invite: used
    /// by registering with that address, confirmed for the registration.
    Mailbox(Vec<u8>),
    /// The user of this installation who held the username then.
    LocalHolder,
    /// The user whose username another authority keeps.
    FederatedHolder,
    /// The owner of a mailbox, sealed as [`Self::Mailbox`], whom another
    /// authority is told to reach: used, as [`Self::FederatedHolder`], by
    /// whom that authority confirms, which has the address confirmed itself.
    FederatedMailbox(Vec<u8>),
}

/// The stored name of an [`InviteAddressee::Mailbox`].
const MAILBOX: &str = "mailbox";
const LOCAL_HOLDER: &str = "local_holder";
const FEDERATED_HOLDER: &str = "federated_holder";

impl InviteAddressee {
    /// The addressee's kind, as it is stored: who proves to be the one.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Mailbox(_) => MAILBOX,
            Self::LocalHolder => LOCAL_HOLDER,
            Self::FederatedHolder | Self::FederatedMailbox(_) => FEDERATED_HOLDER,
        }
    }

    /// The sealed address of a mailbox.
    pub fn sealed_mailbox(&self) -> Option<&[u8]> {
        match self {
            Self::Mailbox(sealed) | Self::FederatedMailbox(sealed) => Some(sealed),
            Self::LocalHolder | Self::FederatedHolder => None,
        }
    }

    /// The addressee two stored columns name.
    pub fn from_columns(
        kind: Option<&str>,
        mailbox: Option<Vec<u8>>,
    ) -> crate::Result<Option<Self>> {
        match (kind, mailbox) {
            (None, None) => Ok(None),
            (Some(MAILBOX), Some(sealed)) => Ok(Some(Self::Mailbox(sealed))),
            (Some(LOCAL_HOLDER), None) => Ok(Some(Self::LocalHolder)),
            (Some(FEDERATED_HOLDER), None) => Ok(Some(Self::FederatedHolder)),
            (Some(FEDERATED_HOLDER), Some(sealed)) => Ok(Some(Self::FederatedMailbox(sealed))),
            (kind, _) => Err(crate::Error::Storage(format!(
                "an invite's addressee is not readable: {kind:?}"
            ))),
        }
    }
}

/// How a registrant showed the invite it registers by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PresentedInvite {
    /// By its bearer code, whoever holds it: only an invite addressed to
    /// nobody is used so.
    Code(String),
    /// By registering with the mailbox it was addressed to, which the
    /// registrant confirmed for this very registration.
    ConfirmedMailbox(InviteId),
    /// By being the holder it was delivered to, which the authority that
    /// received it confirmed for this very registration. Its identifier
    /// alone, which is no secret, never makes one of these.
    ConfirmedHolder(InviteId),
}

impl PresentedInvite {
    /// The stored kind of the addressee whose invite is used by showing it
    /// so; `None` is an invite addressed to nobody.
    pub fn addressee_kind(&self) -> Option<&'static str> {
        match self {
            Self::Code(_) => None,
            Self::ConfirmedMailbox(_) => Some(MAILBOX),
            Self::ConfirmedHolder(_) => Some(FEDERATED_HOLDER),
        }
    }
}

/// The word of the authority an invite's notice went to that the holder
/// signing in is the one it was delivered to. Received is not verified: the
/// inviting installation holds it to the authority it told
/// ([`Invite::receiver`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InvitationConfirmation {
    /// The issuer that signed the holder in confirms it itself, its token's
    /// signature and nonce binding it to this sign-in: the platform, for its
    /// own users.
    Issuer(InviteId),
    /// The installation that took the notice signed it, whoever carried it
    /// here: a JWS in General JSON Serialization.
    Site(Vec<u8>),
}

impl InvitationConfirmation {
    /// The confirmation as an ID Token carries it: an identifier or the
    /// signed object. `None` for a statement that is no JSON object.
    pub fn claim(&self) -> Option<serde_json::Value> {
        match self {
            Self::Issuer(invite) => Some(invite.to_string().into()),
            Self::Site(jws) => serde_json::from_slice(jws)
                .ok()
                .filter(serde_json::Value::is_object),
        }
    }

    /// The confirmation `claim` carries; `None` for a value of neither form.
    pub fn from_claim(claim: &serde_json::Value) -> Option<Self> {
        match claim {
            serde_json::Value::String(id) => id.parse().ok().map(Self::Issuer),
            serde_json::Value::Object(_) => serde_json::to_vec(claim).ok().map(Self::Site),
            _ => None,
        }
    }

    /// The confirmation as one stored column: the claim's JSON.
    pub fn stored(&self) -> crate::Result<Vec<u8>> {
        self.claim()
            .and_then(|claim| serde_json::to_vec(&claim).ok())
            .ok_or_else(|| crate::Error::Validation("an unreadable invitation confirmation".into()))
    }

    /// The confirmation a stored column holds.
    pub fn from_stored(stored: &[u8]) -> crate::Result<Self> {
        serde_json::from_slice(stored)
            .ok()
            .and_then(|claim| Self::from_claim(&claim))
            .ok_or_else(|| crate::Error::Storage("an unreadable invitation confirmation".into()))
    }
}

/// The invitation another installation's site named in the request it signed
/// for one sign-in here, with the digest of that request: what a confirmation
/// of it is made for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestedInvitation {
    /// The inviting installation's own reference.
    pub invitation: Uuid,
    pub request: [u8; 32],
}

impl RequestedInvitation {
    /// Both as one stored column.
    pub fn stored(&self) -> Vec<u8> {
        [self.invitation.as_bytes().as_slice(), &self.request].concat()
    }

    /// The pair a stored column holds.
    pub fn from_stored(stored: &[u8]) -> crate::Result<Self> {
        stored
            .split_first_chunk::<16>()
            .and_then(|(invitation, request)| {
                Some(Self {
                    invitation: Uuid::from_bytes(*invitation),
                    request: request.try_into().ok()?,
                })
            })
            .ok_or_else(|| crate::Error::Storage("an unreadable requested invitation".into()))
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

    /// Who is told of the invite in another installation's place; `None`
    /// before the first attempt and for an invite delivered here or by hand.
    #[serde(default)]
    pub receiver: Option<InviteReceiver>,

    /// Whom the invite was addressed to; `None` for one its inviter shares
    /// by hand.
    #[serde(default)]
    pub addressee: Option<InviteAddressee>,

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

    /// Whether showing it as `presented` uses this invite: one addressed to
    /// somebody is used by them alone.
    pub fn is_used_by(&self, presented: &PresentedInvite) -> bool {
        self.addressee.as_ref().map(InviteAddressee::kind) == presented.addressee_kind()
    }

    /// Whether a Profile with `standing` may accept this invite, or recover
    /// its acceptance, when what was committed after `recoverable_since` is
    /// still recovered. A usable invite is open to both. One that has ended
    /// gives back only a recent acceptance, and one used up also admits whom
    /// its use registered recently. Past that nothing recreates the result.
    /// Every store applies this one rule.
    pub fn admits_acceptance(
        &self,
        standing: InvitationStanding,
        recoverable_since: Timestamp,
    ) -> bool {
        let recent = |at: Option<Timestamp>| at.is_some_and(|at| at > recoverable_since);
        match self.status() {
            InviteStatus::Active => true,
            InviteStatus::Consumed => recent(standing.accepted_at) || recent(standing.redeemed_at),
            InviteStatus::Revoked | InviteStatus::Expired => recent(standing.accepted_at),
        }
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
