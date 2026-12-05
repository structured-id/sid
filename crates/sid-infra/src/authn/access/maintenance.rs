// SPDX-License-Identifier: AGPL-3.0-only
//! Maintenance admission at the serving boundary: every served method
//! declares its maintenance purpose (`sid.v1.common.maintenance`), and a call
//! is admitted by that purpose against the installation's level. The level
//! is a projection of the stored setting, refreshed by a task its owner holds;
//! a change still meets the commit barrier of the store, which is the
//! authority.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use sid_core::models::{MaintenanceLevel, MaintenanceState};
use sid_plugin::StorageBackend;

/// The method option holding a method's maintenance purpose.
pub(crate) const MAINTENANCE: &str = "sid.v1.common.maintenance";

/// The maintenance purpose one method declares
/// (`sid.v1.common.MaintenancePurpose`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaintenancePurpose {
    /// A step of signing in.
    SignIn,
    /// A read that changes nothing.
    Read,
    /// A change.
    Change,
    /// The use of a credential already issued, by the application holding it.
    IssuedCredential,
}

impl MaintenancePurpose {
    pub(crate) fn from_wire(number: i32) -> Option<Self> {
        Some(match number {
            1 => Self::SignIn,
            2 => Self::Read,
            3 => Self::Change,
            4 => Self::IssuedCredential,
            _ => return None,
        })
    }

    /// Whether a call of this purpose is admitted at `level`: BACKUP refuses
    /// changes; FULL keeps only the use of issued credentials.
    pub fn admitted_at(self, level: MaintenanceLevel) -> bool {
        match level {
            MaintenanceLevel::Off => true,
            MaintenanceLevel::Backup => self != Self::Change,
            MaintenanceLevel::Full => self == Self::IssuedCredential,
        }
    }
}

/// The installation's maintenance level as this process last read it: the
/// revision and the level packed in one word, so a read never pairs a level
/// with another revision and an older read never replaces a newer one.
#[derive(Debug)]
pub struct MaintenanceProjection {
    /// `revision << 2 | level tag`.
    packed: AtomicU64,
}

/// `state` as the projection holds it.
fn pack(state: MaintenanceState) -> u64 {
    // A revision past 2^62 is never reached: one transition per nanosecond
    // would take a century and a half.
    (state.revision << 2) | u64::from(state.level.tag().unsigned_abs())
}

impl MaintenanceProjection {
    /// A projection of `state`.
    pub fn new(state: MaintenanceState) -> Arc<Self> {
        Arc::new(Self {
            packed: AtomicU64::new(pack(state)),
        })
    }

    /// A projection of the setting `storage` holds now.
    pub async fn load(storage: &dyn StorageBackend) -> sid_core::Result<Arc<Self>> {
        Ok(Self::new(storage.maintenance_state().await?))
    }

    /// The level last read.
    pub fn level(&self) -> MaintenanceLevel {
        let tag = (self.packed.load(Ordering::Acquire) & 0b11) as i16;
        MaintenanceLevel::from_tag(tag).expect("only tags of levels are packed")
    }

    /// Take `state` when it is newer than the one held.
    pub fn apply(&self, state: MaintenanceState) {
        self.packed.fetch_max(pack(state), Ordering::AcqRel);
    }

    /// Read the stored setting every `every` while the projection lives; a
    /// failed read keeps the last level, which the commit barrier backs.
    pub fn spawn_refresh(self: &Arc<Self>, storage: Arc<dyn StorageBackend>, every: Duration) {
        let projection: Weak<Self> = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                let Some(projection) = projection.upgrade() else {
                    return;
                };
                match storage.maintenance_state().await {
                    Ok(state) => projection.apply(state),
                    Err(e) => {
                        tracing::warn!(error = %e, "maintenance level unread; keeping the last")
                    }
                }
            }
        });
    }
}

#[cfg(test)]
mod tests;
