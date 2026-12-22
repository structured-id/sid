// SPDX-License-Identifier: AGPL-3.0-only
//! The login settings of the organization an installation serves.

use serde::{Deserialize, Serialize};

use super::OrgId;

/// How many source organizations the settings may admit: keeps the stored
/// record, and a signed copy of it, within one bounded message.
pub const MAX_ADMITTED_SOURCES: usize = 1024;

/// How many characters the local name of a source organization holds.
pub const MAX_SOURCE_NAME_CHARS: usize = 128;

/// The organizations whose Corporate Profiles the recipient admits: sorted
/// by id, each once, at most [`MAX_ADMITTED_SOURCES`]. Empty admits none.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<OrgId>", into = "Vec<OrgId>")]
pub struct AdmittedSources(Vec<OrgId>);

/// More source organizations than the settings may admit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("at most {MAX_ADMITTED_SOURCES} source organizations are admitted")]
pub struct TooManySources;

/// Stored bytes that are not a list of organization ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("stored admitted sources are not a list of organization ids")]
pub struct MalformedSources;

impl AdmittedSources {
    /// The admitted organizations, in id order.
    pub fn as_slice(&self) -> &[OrgId] {
        &self.0
    }

    /// Whether `source` is admitted.
    pub fn contains(&self, source: OrgId) -> bool {
        self.0.binary_search(&source).is_ok()
    }

    /// The ids one after another, 16 bytes each, in id order: the stored form
    /// of a backend without an array type.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.iter().flat_map(|id| *id.as_bytes()).collect()
    }

    /// The set stored as [`Self::to_bytes`] wrote it.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MalformedSources> {
        let (ids, rest) = bytes.as_chunks::<16>();
        if !rest.is_empty() {
            return Err(MalformedSources);
        }
        let ids = ids
            .iter()
            .map(|id| OrgId::from_bytes(*id).map_err(|_| MalformedSources))
            .collect::<Result<Vec<_>, _>>()?;
        Self::try_from(ids).map_err(|_| MalformedSources)
    }
}

impl TryFrom<Vec<OrgId>> for AdmittedSources {
    type Error = TooManySources;

    /// `sources` in id order with repeats counted once.
    fn try_from(mut sources: Vec<OrgId>) -> Result<Self, TooManySources> {
        sources.sort_unstable();
        sources.dedup();
        if sources.len() > MAX_ADMITTED_SOURCES {
            return Err(TooManySources);
        }
        Ok(Self(sources))
    }
}

impl From<AdmittedSources> for Vec<OrgId> {
    fn from(sources: AdmittedSources) -> Self {
        sources.0
    }
}

/// The names this installation's administrators show and search admitted
/// organizations by: local presentation, never part of admission, its
/// revision or its signed statement. Sorted by id, only admitted ids, only
/// non-empty names.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<(OrgId, String)>", into = "Vec<(OrgId, String)>")]
pub struct SourceNames(Vec<(OrgId, String)>);

/// A name that cannot be held, or stored bytes that are not names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InvalidSourceName {
    #[error(
        "a source organization's name is at most {MAX_SOURCE_NAME_CHARS} characters \
         without control characters"
    )]
    Name,
    #[error("stored source names are malformed")]
    Malformed,
}

impl SourceNames {
    /// Whether `name` can be held: within the character bound, without
    /// control characters that would break its display.
    pub fn valid(name: &str) -> bool {
        name.chars().count() <= MAX_SOURCE_NAME_CHARS && !name.chars().any(char::is_control)
    }

    /// The name held for `source`, if any.
    pub fn get(&self, source: OrgId) -> Option<&str> {
        self.0
            .binary_search_by_key(&source, |(id, _)| *id)
            .ok()
            .map(|i| self.0[i].1.as_str())
    }

    /// The names, in id order.
    pub fn entries(&self) -> impl Iterator<Item = (OrgId, &str)> {
        self.0.iter().map(|(id, name)| (*id, name.as_str()))
    }

    /// The names of `sources` after a change: a name given sets it (empty
    /// clears it), an admitted id given without a name or not given keeps
    /// its name from `self`, and an id no longer admitted loses it. `given`
    /// names each id at most once.
    pub fn after(
        &self,
        sources: &AdmittedSources,
        given: &[(OrgId, Option<String>)],
    ) -> Result<Self, InvalidSourceName> {
        let mut out = Vec::new();
        for &id in sources.as_slice() {
            let given = given
                .iter()
                .find_map(|(g, name)| (*g == id).then_some(name.as_deref()))
                .flatten();
            let name = match given {
                Some(name) => {
                    if !Self::valid(name) {
                        return Err(InvalidSourceName::Name);
                    }
                    name
                }
                None => self.get(id).unwrap_or(""),
            };
            if !name.is_empty() {
                out.push((id, name.to_owned()));
            }
        }
        Ok(Self(out))
    }

    /// The names as stored by a backend without an array type: each a
    /// 16-byte id, a big-endian `u16` byte length and its UTF-8, in id order.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (id, name) in &self.0 {
            out.extend_from_slice(id.as_bytes());
            // A held name is at most 128 characters, 512 bytes of UTF-8.
            let len = u16::try_from(name.len()).expect("a held name fits a u16 length");
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(name.as_bytes());
        }
        out
    }

    /// The names stored as [`Self::to_bytes`] wrote them.
    pub fn from_bytes(mut bytes: &[u8]) -> Result<Self, InvalidSourceName> {
        let malformed = InvalidSourceName::Malformed;
        let mut out = Vec::new();
        while !bytes.is_empty() {
            let (id, rest) = bytes.split_first_chunk::<16>().ok_or(malformed)?;
            let (len, rest) = rest.split_first_chunk::<2>().ok_or(malformed)?;
            let (name, rest) = rest
                .split_at_checked(usize::from(u16::from_be_bytes(*len)))
                .ok_or(malformed)?;
            let id = OrgId::from_bytes(*id).map_err(|_| malformed)?;
            let name = std::str::from_utf8(name).map_err(|_| malformed)?;
            out.push((id, name.to_owned()));
            bytes = rest;
        }
        Self::try_from(out).map_err(|_| malformed)
    }
}

impl TryFrom<Vec<(OrgId, String)>> for SourceNames {
    type Error = InvalidSourceName;

    /// `names` in id order; a repeated id, an empty or invalid name, or more
    /// names than admitted organizations are refused.
    fn try_from(mut names: Vec<(OrgId, String)>) -> Result<Self, InvalidSourceName> {
        names.sort_unstable_by_key(|(id, _)| *id);
        let repeated = names.windows(2).any(|pair| pair[0].0 == pair[1].0);
        if repeated || names.len() > MAX_ADMITTED_SOURCES {
            return Err(InvalidSourceName::Malformed);
        }
        if names
            .iter()
            .any(|(_, name)| name.is_empty() || !Self::valid(name))
        {
            return Err(InvalidSourceName::Name);
        }
        Ok(Self(names))
    }
}

impl From<SourceNames> for Vec<(OrgId, String)> {
    fn from(names: SourceNames) -> Self {
        names.0
    }
}

/// Whose identity a verified Binding Passport certifies, seen from the
/// recipient organization: one the recipient did not issue. The source is
/// read from the passport after its path was accepted, never from a hint of
/// the caller or the browser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// A Personal Profile: no organization issued it.
    Personal,
    /// A Corporate Profile issued by this other organization.
    Corporate(OrgId),
}

impl Origin {
    /// The origin of an identity whose accepted passport names `source` as
    /// its issuing organization, at the recipient organization `recipient`;
    /// `None` for one the recipient issued itself, which is not an outside
    /// identity and is governed by no incoming setting.
    pub fn of(source: Option<OrgId>, recipient: OrgId) -> Option<Self> {
        match source {
            None => Some(Self::Personal),
            Some(source) if source == recipient => None,
            Some(source) => Some(Self::Corporate(source)),
        }
    }
}

/// Which incoming external identities the organization, as the recipient of
/// a federated sign-in, admits. The two kinds are independent, and incoming
/// federated sign-in is available when either is on. Both concern the
/// sign-in of an existing external identity: neither is a registration mode
/// or federation enrollment, and a Profile the organization issued itself is
/// governed by neither. Off until an administrator turns them on.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginSettings {
    /// Personal Profiles are admitted.
    pub allow_personal_profiles: bool,
    /// Corporate Profiles issued by other organizations are admitted, from
    /// the organizations in `admitted_sources` only.
    pub allow_foreign_corporate_profiles: bool,
    /// The organizations whose Corporate Profiles are admitted while
    /// `allow_foreign_corporate_profiles` is on. Admission is a sign-in
    /// decision: it gives no role or permission.
    pub admitted_sources: AdmittedSources,
    /// What must be known of withdrawals before an admitted identity's
    /// Binding Passport is relied on. Admission and this are separate
    /// decisions: the policy admits nobody, and a missing list never makes
    /// the installation more permissive than the policy stored here.
    pub status_policy: super::StatusPolicy,
    /// The number of the change of what these settings admit that left
    /// them: 1 after the first. A change of the names alone keeps it.
    pub revision: u64,
    /// The local names of the admitted organizations: not part of
    /// admission, its revision or its published statement.
    #[serde(default)]
    pub source_names: SourceNames,
    /// Set while these settings are not agreed with what the platform last
    /// accepted from this site: the site states nothing of them, and the
    /// administrator confirms them against the platform's record.
    #[serde(default)]
    pub pending_comparison: Option<PendingComparison>,
}

/// Settings waiting for comparison with what the platform last accepted
/// from the site, and the platform's record they are compared with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingComparison {
    pub reason: ComparisonReason,
    /// What the platform last accepted at every entry of the site; none
    /// until the organization's manager brought it, and until then the
    /// settings cannot be confirmed.
    pub platform: Option<PlatformAdmissions>,
}

impl PendingComparison {
    /// The stored form of `pending`: the reason's code and the platform
    /// record's bytes, each none when absent.
    pub fn columns(pending: Option<&Self>) -> (Option<u8>, Option<Vec<u8>>) {
        pending.map_or((None, None), |pending| {
            (
                Some(pending.reason.code()),
                pending.platform.as_ref().map(PlatformAdmissions::to_bytes),
            )
        })
    }

    /// The comparison stored as [`PendingComparison::columns`] wrote it;
    /// a record without a reason, or an unknown reason, is malformed.
    pub fn from_columns(
        reason: Option<u8>,
        platform: Option<&[u8]>,
    ) -> Result<Option<Self>, InvalidPlatformAdmissions> {
        match (reason, platform) {
            (None, None) => Ok(None),
            (None, Some(_)) => Err(InvalidPlatformAdmissions::Malformed),
            (Some(code), platform) => Ok(Some(Self {
                reason: ComparisonReason::from_code(code)
                    .ok_or(InvalidPlatformAdmissions::Malformed)?,
                platform: platform.map(PlatformAdmissions::from_bytes).transpose()?,
            })),
        }
    }
}

/// What the platform last accepted from one site, one per entry of its
/// registration, sorted by mount and each mount once: the complete set,
/// verified as the site's own statements before it was taken, for the site
/// certificate it was checked against. It stands only while that
/// certificate is the one held.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformAdmissions {
    /// SHA-256 of the site certificate (DER) the record was checked against.
    certificate: [u8; 32],
    entries: Vec<EntryAdmission>,
}

/// What the platform holds for one entry of a site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryAdmission {
    /// The entry, exactly as its mount is written.
    pub mount: String,
    /// The conditions accepted; none when the platform confirmed it holds
    /// none for this entry.
    pub accepted: Option<AcceptedAdmission>,
}

/// The conditions of a statement the platform accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptedAdmission {
    pub revision: u64,
    pub allow_personal_profiles: bool,
    pub allow_foreign_corporate_profiles: bool,
    pub admitted_sources: AdmittedSources,
}

/// Why a platform record of admissions was not taken.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidPlatformAdmissions {
    #[error("the platform record names no entry")]
    Empty,
    #[error("the platform record names the entry {0} twice")]
    Repeated(String),
    #[error("the stored platform record is malformed")]
    Malformed,
}

impl PlatformAdmissions {
    /// The record of `entries`, sorted by mount, checked against the site
    /// certificate `certificate` (DER); refused when it names no entry or
    /// one entry twice.
    pub fn new(
        certificate: &[u8],
        entries: Vec<EntryAdmission>,
    ) -> Result<Self, InvalidPlatformAdmissions> {
        use sha2::Digest;
        Self::with_digest(sha2::Sha256::digest(certificate).into(), entries)
    }

    fn with_digest(
        certificate: [u8; 32],
        mut entries: Vec<EntryAdmission>,
    ) -> Result<Self, InvalidPlatformAdmissions> {
        if entries.is_empty() {
            return Err(InvalidPlatformAdmissions::Empty);
        }
        entries.sort_by(|a, b| a.mount.cmp(&b.mount));
        if let Some(pair) = entries
            .windows(2)
            .find(|pair| pair[0].mount == pair[1].mount)
        {
            return Err(InvalidPlatformAdmissions::Repeated(pair[0].mount.clone()));
        }
        Ok(Self {
            certificate,
            entries,
        })
    }

    /// Whether the record was checked against `held`, the site certificate
    /// (DER) held now; none held stands for no record.
    pub fn is_for(&self, held: Option<&[u8]>) -> bool {
        use sha2::Digest;
        // Digests of a public certificate: no secret, compared plainly.
        held.is_some_and(|held| <[u8; 32]>::from(sha2::Sha256::digest(held)) == self.certificate)
    }

    /// The entries, sorted by mount.
    pub fn entries(&self) -> &[EntryAdmission] {
        &self.entries
    }

    /// The revision settings admitting what `settings` admit take when
    /// confirmed against this record: the platform's highest accepted
    /// revision when every accepted entry admits exactly that, so unchanged
    /// conditions are stated again at their revision, and the next one
    /// otherwise, also when no entry has a statement. The platform takes a
    /// lower revision as superseded and other conditions at a held one as a
    /// conflict, so this is the one revision it accepts at every entry.
    pub fn confirmed_revision(&self, settings: &LoginSettings) -> u64 {
        let mut highest = 0;
        let mut same = true;
        let mut any = false;
        for accepted in self
            .entries
            .iter()
            .filter_map(|entry| entry.accepted.as_ref())
        {
            any = true;
            highest = highest.max(accepted.revision);
            same &= accepted.allow_personal_profiles == settings.allow_personal_profiles
                && accepted.allow_foreign_corporate_profiles
                    == settings.allow_foreign_corporate_profiles
                && accepted.admitted_sources == settings.admitted_sources;
        }
        // Same conditions at different revisions also state the highest:
        // the platform takes the higher one at the lower entries.
        if any && same {
            highest
        } else {
            // A revision counts landed changes, far below the type's end.
            highest + 1
        }
    }

    /// The record as one value: the certificate's digest (32 bytes), then
    /// for each entry its mount's length (2 bytes, big-endian) and bytes,
    /// then 0 for none or 1 followed by the revision (8 bytes, big-endian),
    /// the two switches (1 byte, bit 0 Personal, bit 1 Corporate) and the
    /// admitted sources' length (2 bytes) and bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.certificate.to_vec();
        for entry in &self.entries {
            // A mount is a URL, far shorter than 64 KiB; the length of the
            // sources is at most MAX_ADMITTED_SOURCES * 16.
            out.extend_from_slice(&(entry.mount.len() as u16).to_be_bytes());
            out.extend_from_slice(entry.mount.as_bytes());
            match &entry.accepted {
                None => out.push(0),
                Some(accepted) => {
                    out.push(1);
                    out.extend_from_slice(&accepted.revision.to_be_bytes());
                    out.push(
                        u8::from(accepted.allow_personal_profiles)
                            | (u8::from(accepted.allow_foreign_corporate_profiles) << 1),
                    );
                    let sources = accepted.admitted_sources.to_bytes();
                    out.extend_from_slice(&(sources.len() as u16).to_be_bytes());
                    out.extend_from_slice(&sources);
                }
            }
        }
        out
    }

    /// The record [`PlatformAdmissions::to_bytes`] wrote.
    pub fn from_bytes(mut bytes: &[u8]) -> Result<Self, InvalidPlatformAdmissions> {
        fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Result<&'a [u8], InvalidPlatformAdmissions> {
            if bytes.len() < n {
                return Err(InvalidPlatformAdmissions::Malformed);
            }
            let (head, rest) = bytes.split_at(n);
            *bytes = rest;
            Ok(head)
        }
        let length = |bytes: &mut &[u8]| -> Result<usize, InvalidPlatformAdmissions> {
            let raw = take(bytes, 2)?;
            Ok(usize::from(u16::from_be_bytes([raw[0], raw[1]])))
        };
        let mut certificate = [0; 32];
        certificate.copy_from_slice(take(&mut bytes, 32)?);
        let mut entries = Vec::new();
        while !bytes.is_empty() {
            let n = length(&mut bytes)?;
            let mount = String::from_utf8(take(&mut bytes, n)?.to_vec())
                .map_err(|_| InvalidPlatformAdmissions::Malformed)?;
            let accepted = match take(&mut bytes, 1)?[0] {
                0 => None,
                1 => {
                    let mut revision = [0; 8];
                    revision.copy_from_slice(take(&mut bytes, 8)?);
                    let switches = take(&mut bytes, 1)?[0];
                    if switches > 0b11 {
                        return Err(InvalidPlatformAdmissions::Malformed);
                    }
                    let n = length(&mut bytes)?;
                    let admitted_sources = AdmittedSources::from_bytes(take(&mut bytes, n)?)
                        .map_err(|_| InvalidPlatformAdmissions::Malformed)?;
                    Some(AcceptedAdmission {
                        revision: u64::from_be_bytes(revision),
                        allow_personal_profiles: switches & 1 != 0,
                        allow_foreign_corporate_profiles: switches & 0b10 != 0,
                        admitted_sources,
                    })
                }
                _ => return Err(InvalidPlatformAdmissions::Malformed),
            };
            entries.push(EntryAdmission { mount, accepted });
        }
        let record = Self::with_digest(certificate, entries)
            .map_err(|_| InvalidPlatformAdmissions::Malformed)?;
        Ok(record)
    }
}

/// Why a site's settings wait for comparison with what the platform last
/// accepted from it (federation/federation-architecture.md, recovery of an
/// existing participant).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ComparisonReason {
    /// The site was recovered on an empty store: nothing is admitted, and
    /// its first settings are confirmed against the platform's record of
    /// every mount, so surviving policy is never replaced by startup
    /// defaults or a reset revision.
    Recovered,
    /// The platform answered a publication of these settings with a higher
    /// revision or other conditions at the same one. The settings stay in
    /// force here; the administrator compares again before stating them.
    NotAccepted,
}

impl ComparisonReason {
    /// The stored code of the reason.
    pub const fn code(self) -> u8 {
        match self {
            Self::Recovered => 1,
            Self::NotAccepted => 2,
        }
    }

    /// The reason a stored code names; none for an unknown code.
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Recovered),
            2 => Some(Self::NotAccepted),
            _ => None,
        }
    }
}

impl LoginSettings {
    /// Whether any incoming federated sign-in is admitted: derived, never
    /// stored.
    pub const fn admits_federated_sign_in(&self) -> bool {
        self.admission_open()
            && (self.allow_personal_profiles || self.allow_foreign_corporate_profiles)
    }

    /// Whether these settings decide sign-ins at all: settings of a
    /// recovered site admit nobody until the administrator confirms them
    /// against the platform's record, whatever was saved meanwhile; settings
    /// the platform did not accept keep deciding (federation architecture,
    /// recovery of an existing site).
    pub const fn admission_open(&self) -> bool {
        !matches!(
            self.pending_comparison,
            Some(PendingComparison {
                reason: ComparisonReason::Recovered,
                ..
            })
        )
    }

    /// Whether `other` admits exactly what these settings admit, under the
    /// same policy and revision: what differs, if anything, is the names.
    pub fn same_admission(&self, other: &Self) -> bool {
        self.allow_personal_profiles == other.allow_personal_profiles
            && self.allow_foreign_corporate_profiles == other.allow_foreign_corporate_profiles
            && self.admitted_sources == other.admitted_sources
            && self.status_policy == other.status_policy
            && self.revision == other.revision
            && self.admission_open() == other.admission_open()
    }

    /// Whether a Corporate Profile issued by `source`, another organization,
    /// is admitted: the kind is on and that organization is named.
    pub fn admits_corporate_of(&self, source: OrgId) -> bool {
        self.admission_open()
            && self.allow_foreign_corporate_profiles
            && self.admitted_sources.contains(source)
    }

    /// Whether an outside identity of `origin` is admitted. The two kinds
    /// are decided independently: neither switch stands in for the other.
    pub fn admits(&self, origin: Origin) -> bool {
        match origin {
            Origin::Personal => self.admission_open() && self.allow_personal_profiles,
            Origin::Corporate(source) => self.admits_corporate_of(source),
        }
    }

    /// The platform's record a write from `previous` to `next` confirms:
    /// the one kept with settings that waited for comparison and no longer
    /// wait. The store commits such a write only while the record's
    /// certificate is held, read in the same transaction, so a certificate
    /// held meanwhile makes the confirmation stale.
    pub fn confirmed_record<'a>(
        previous: Option<&'a Self>,
        next: &Self,
    ) -> Option<&'a PlatformAdmissions> {
        if next.pending_comparison.is_some() {
            return None;
        }
        previous?.pending_comparison.as_ref()?.platform.as_ref()
    }

    /// How a write that narrows admission ends the sessions of the outside
    /// identities it no longer admits: an administrator's decision, owing
    /// what every ended session owes.
    pub fn withdrawal_end() -> super::SessionEnd {
        super::SessionEnd::new(super::RevocationReason::Admin, "login_settings")
    }

    /// The origins these settings admit and `next` no longer does: the
    /// sessions of outside identities of those origins end with the write
    /// that narrows admission. `None` stands for no settings, which admit
    /// nothing.
    pub fn withdrawn_by(previous: Option<&Self>, next: &Self) -> Vec<Origin> {
        let Some(previous) = previous else {
            return Vec::new();
        };
        let personal = (previous.admits(Origin::Personal) && !next.admits(Origin::Personal))
            .then_some(Origin::Personal);
        let corporate = previous
            .admitted_sources
            .as_slice()
            .iter()
            .map(|source| Origin::Corporate(*source))
            .filter(|origin| previous.admits(*origin) && !next.admits(*origin));
        personal.into_iter().chain(corporate).collect()
    }
}

#[cfg(test)]
mod tests;
