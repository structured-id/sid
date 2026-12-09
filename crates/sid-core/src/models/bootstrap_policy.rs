// SPDX-License-Identifier: AGPL-3.0-only
//! How an installation gets its first administrator (enrollment-policy.md,
//! First Administrator).

/// The installation's bootstrap policy, chosen by the installation's
/// configuration, never inferred from its name, host, edition or an empty
/// administrator set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootstrapPolicy {
    /// Its own claim token makes its first administrator.
    SelfManaged,
    /// Administration comes through authorized provisioning by a central
    /// management authority; it never offers a local claim, and once
    /// recorded this never changes.
    CentrallyManaged,
}

impl BootstrapPolicy {
    /// Stable storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SelfManaged => "self_managed",
            Self::CentrallyManaged => "centrally_managed",
        }
    }
}

parse_stored!(
    BootstrapPolicy,
    "bootstrap policy",
    [SelfManaged, CentrallyManaged]
);

impl core::fmt::Display for BootstrapPolicy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The installation's one administrative Work (enrollment-policy.md, Claim
/// binds the prepared administrator account; hosted creator administrator).
/// A self-managed installation prepares it for its claim; a centrally
/// managed one creates it when an administrator takes the site's step that
/// creates its local administrative Work. Its identifier never changes once
/// recorded: not by the
/// claim, a repeat of it or of the step, a restore, a later administrator
/// or the account's removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AdministrativeWork {
    /// The account. No profile holds this identifier before the claim or
    /// the step that created it.
    pub profile: super::ProfileId,
    /// Whether the claim was completed: the account got its sign-in and the
    /// first administrator assignment together.
    pub claimed: bool,
    /// The administrator who took the step that created it, the only one
    /// its first factor is enrolled for; `None` for a Work prepared for a
    /// claim.
    pub holder: Option<super::ProfileId>,
}

/// The outcome of recording an installation as centrally managed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CentralAdoption {
    /// Recorded now; a stored local claim token was removed with it.
    Adopted,
    /// It already was.
    AlreadyCentral,
    /// Refused, nothing changed: the installation already has a local
    /// administrator, so it is a claimed self-managed installation.
    LocalAdministrator,
}
