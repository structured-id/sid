// SPDX-License-Identifier: AGPL-3.0-only
//! The installation's maintenance setting: one level and one revision, and
//! the purpose a mutation commits for, which decides whether it commits
//! while a level other than OFF holds.

/// The maintenance level of a scope. There is exactly one per scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MaintenanceLevel {
    /// No maintenance restriction.
    Off,
    /// Changes are refused; reads, sign-in with the writes it needs, checks
    /// of issued credentials and audit go on.
    Backup,
    /// The backup barrier, and ordinary reads and sign-in are refused too.
    Full,
}

impl MaintenanceLevel {
    /// The level as stores keep it: 0 OFF, 1 BACKUP, 2 FULL.
    pub const fn tag(self) -> i16 {
        match self {
            Self::Off => 0,
            Self::Backup => 1,
            Self::Full => 2,
        }
    }

    /// The level a stored tag names; `None` for a tag no level has.
    pub const fn from_tag(tag: i16) -> Option<Self> {
        match tag {
            0 => Some(Self::Off),
            1 => Some(Self::Backup),
            2 => Some(Self::Full),
            _ => None,
        }
    }
}

/// The stored maintenance setting: its level and its revision, which
/// advances with every committed change and never repeats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaintenanceState {
    pub level: MaintenanceLevel,
    pub revision: u64,
}

impl MaintenanceState {
    /// The setting of a store no transition has touched.
    pub const INITIAL: Self = Self {
        level: MaintenanceLevel::Off,
        revision: 0,
    };
}

/// The stored setting with the holder its current revision was set for: a
/// transition made for a holder names it until the next transition, whoever
/// makes it. Lets that holder tell its own level from one set again since.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaintenanceHolding {
    pub state: MaintenanceState,
    pub holder: Option<String>,
}

/// The outcome of a transition named by its expected revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaintenanceTransition {
    /// Committed: the setting now stored.
    Set(MaintenanceState),
    /// Nothing written: the stored setting is no longer at the expected
    /// revision. The caller decides again from this one.
    Stale(MaintenanceState),
}

/// What a mutation commits for, as its commit decides it under maintenance.
/// A mutation that names nothing is a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MutationPurpose {
    /// A change: refused while any maintenance level holds.
    #[default]
    Change,
    /// A write a sign-in needs (session, challenge, attempt, replay state):
    /// commits at every level; the serving boundary decides whether the
    /// sign-in itself is admitted.
    SignIn,
    /// The use of a credential already issued by the application holding it
    /// (its revocation, its own logout): commits at every level.
    IssuedCredential,
    /// The maintenance transition itself. Set only by a store's own
    /// transition, never by a caller.
    Control,
}

impl MutationPurpose {
    /// Whether a mutation for this purpose commits at `level`.
    pub const fn commits_at(self, level: MaintenanceLevel) -> bool {
        match level {
            MaintenanceLevel::Off => true,
            MaintenanceLevel::Backup | MaintenanceLevel::Full => !matches!(self, Self::Change),
        }
    }
}

#[cfg(test)]
mod tests;
