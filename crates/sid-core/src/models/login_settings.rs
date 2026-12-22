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
}

impl LoginSettings {
    /// Whether any incoming federated sign-in is admitted: derived, never
    /// stored.
    pub const fn admits_federated_sign_in(&self) -> bool {
        self.allow_personal_profiles || self.allow_foreign_corporate_profiles
    }

    /// Whether `other` admits exactly what these settings admit, under the
    /// same policy and revision: what differs, if anything, is the names.
    pub fn same_admission(&self, other: &Self) -> bool {
        self.allow_personal_profiles == other.allow_personal_profiles
            && self.allow_foreign_corporate_profiles == other.allow_foreign_corporate_profiles
            && self.admitted_sources == other.admitted_sources
            && self.status_policy == other.status_policy
            && self.revision == other.revision
    }

    /// Whether a Corporate Profile issued by `source`, another organization,
    /// is admitted: the kind is on and that organization is named.
    pub fn admits_corporate_of(&self, source: OrgId) -> bool {
        self.allow_foreign_corporate_profiles && self.admitted_sources.contains(source)
    }

    /// Whether an outside identity of `origin` is admitted. The two kinds
    /// are decided independently: neither switch stands in for the other.
    pub fn admits(&self, origin: Origin) -> bool {
        match origin {
            Origin::Personal => self.allow_personal_profiles,
            Origin::Corporate(source) => self.admits_corporate_of(source),
        }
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
