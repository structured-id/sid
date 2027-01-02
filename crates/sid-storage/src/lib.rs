// SPDX-License-Identifier: AGPL-3.0-only
//! StructuredID Storage Backends
//!
//! Provides async, non-blocking storage implementations:
//! - PostgreSQL (sqlx for all CRUD + audit log + migrator) — `storage-pg` feature
//! - SQLite (for embedded-dev mode) — `storage-sqlite` feature
//!
//! All implementations are fully async and work with tokio event loop.

// PostgreSQL backend (default)
#[cfg(feature = "storage-pg")]
pub mod audit_log;
#[cfg(feature = "storage-pg")]
pub mod migrator;
#[cfg(feature = "storage-pg")]
pub mod pg_row;
#[cfg(feature = "storage-pg")]
pub mod postgres;

#[cfg(feature = "storage-pg")]
pub mod postgres_blob;

#[cfg(any(feature = "test-support", all(test, feature = "storage-pg")))]
pub mod testing;

#[cfg(feature = "storage-pg")]
pub use postgres::{
    JobLeaseTable, PgAuditStore, PgHistoryKeyStore, PgOperationStore, PgWorkStore, PostgresBackend,
    try_job_lease,
};
#[cfg(feature = "storage-pg")]
pub use postgres_blob::PostgresBlobStore;

/// PostgreSQL `timestamptz` values: jiff instants written with `.pg()` and
/// decoded columns read back with `.jiff()`, both also for `Option`.
#[cfg(feature = "storage-pg")]
pub(crate) mod pg_time {
    pub(crate) use jiff_sqlx::Timestamp as PgTime;
    use jiff_sqlx::ToSqlx;

    /// An instant as the PostgreSQL codec writes it.
    pub(crate) trait ToPg {
        type Out;
        fn pg(self) -> Self::Out;
    }

    impl ToPg for jiff::Timestamp {
        type Out = PgTime;
        fn pg(self) -> PgTime {
            self.to_sqlx()
        }
    }

    impl ToPg for Option<jiff::Timestamp> {
        type Out = Option<PgTime>;
        fn pg(self) -> Option<PgTime> {
            self.map(ToSqlx::to_sqlx)
        }
    }

    /// A decoded column as the domain's instant.
    pub(crate) trait FromPg {
        type Out;
        fn jiff(self) -> Self::Out;
    }

    impl FromPg for PgTime {
        type Out = jiff::Timestamp;
        fn jiff(self) -> jiff::Timestamp {
            self.to_jiff()
        }
    }

    impl FromPg for Option<PgTime> {
        type Out = Option<jiff::Timestamp>;
        fn jiff(self) -> Option<jiff::Timestamp> {
            self.map(PgTime::to_jiff)
        }
    }
}

/// The portable snapshot: over the storage traits, any backend.
pub mod snapshot;

/// A stored push endpoint digest.
#[cfg(any(
    feature = "storage-pg",
    feature = "storage-sqlite",
    feature = "storage-coordinode",
    feature = "storage-coordinode-network"
))]
pub(crate) fn push_endpoint(
    stored: &[u8],
) -> sid_core::Result<sid_core::models::PushEndpointDigest> {
    <[u8; 32]>::try_from(stored)
        .map(Into::into)
        .map_err(|_| sid_core::Error::Storage("a push endpoint digest is not 32 bytes".into()))
}

#[cfg(any(feature = "storage-pg", feature = "storage-sqlite"))]
mod ceremony_key;

#[cfg(any(feature = "storage-pg", feature = "storage-sqlite"))]
pub mod application_store;
#[cfg(any(
    feature = "storage-pg",
    feature = "storage-sqlite",
    feature = "storage-coordinode",
    feature = "storage-coordinode-network"
))]
mod directory_query;
#[cfg(any(
    feature = "storage-pg",
    feature = "storage-sqlite",
    feature = "storage-coordinode",
    feature = "storage-coordinode-network"
))]
pub mod key_versions;
#[cfg(any(
    feature = "storage-pg",
    feature = "storage-sqlite",
    feature = "storage-coordinode",
    feature = "storage-coordinode-network"
))]
mod policy_evidence;
#[cfg(any(
    feature = "storage-pg",
    feature = "storage-sqlite",
    feature = "storage-coordinode",
    feature = "storage-coordinode-network"
))]
mod stored_page;

/// `config` as the SQL stores keep it: its times at the microseconds their
/// timestamp columns hold, so the content in `data` and the record read
/// back are the same, whatever precision the host clock reports.
#[cfg(any(feature = "storage-pg", feature = "storage-sqlite"))]
fn stored_branding(config: &sid_core::models::BrandingConfig) -> sid_core::models::BrandingConfig {
    let mut stored = config.clone();
    stored.created_at = micros(stored.created_at);
    stored.updated_at = micros(stored.updated_at);
    stored
}

/// `at` truncated to the microsecond, the precision SQL timestamp columns
/// hold.
#[cfg(any(
    feature = "storage-pg",
    feature = "storage-sqlite",
    feature = "storage-coordinode",
    feature = "storage-coordinode-network"
))]
pub(crate) fn micros(at: jiff::Timestamp) -> jiff::Timestamp {
    at.round(
        jiff::TimestampRound::new()
            .smallest(jiff::Unit::Microsecond)
            .mode(jiff::RoundMode::Trunc),
    )
    .expect("truncating an instant stays representable")
}

/// The first instant (UTC) of the month `at` falls in: audit retention
/// removes whole months before it.
#[cfg(any(
    feature = "storage-pg",
    feature = "storage-sqlite",
    feature = "storage-coordinode",
    feature = "storage-coordinode-network"
))]
pub(crate) fn month_start(at: jiff::Timestamp) -> sid_core::Result<jiff::Timestamp> {
    let utc = jiff::tz::TimeZone::UTC;
    at.to_zoned_datetime(utc.clone())
        .date()
        .first_of_month()
        .to_zoned_datetime(utc)
        .map(|z| z.timestamp())
        .map_err(|e| sid_core::Error::Validation(format!("no month start for {at}: {e}")))
}

/// A stored policy duration in whole seconds; a negative one is an error.
#[cfg(any(
    feature = "storage-pg",
    feature = "storage-sqlite",
    feature = "storage-coordinode",
    feature = "storage-coordinode-network"
))]
pub(crate) fn stored_seconds(column: &str, value: i64) -> sid_core::Result<jiff::SignedDuration> {
    if value < 0 {
        return Err(sid_core::Error::Storage(format!(
            "column {column}: {value}"
        )));
    }
    Ok(jiff::SignedDuration::from_secs(value))
}

/// The instant `hours` from now; a window past the representable range is a
/// caller error.
#[cfg(any(
    feature = "storage-pg",
    feature = "storage-sqlite",
    feature = "storage-coordinode",
    feature = "storage-coordinode-network"
))]
pub(crate) fn hours_from_now(hours: i64) -> sid_core::Result<jiff::Timestamp> {
    jiff::SignedDuration::try_from_hours(hours)
        .and_then(|window| jiff::Timestamp::now().checked_add(window).ok())
        .ok_or_else(|| sid_core::Error::Validation(format!("window {hours}h out of range")))
}

/// Refusal of a credential for a federated reference: the identity it
/// refers to authenticates at its issuer and holds none here.
#[cfg(any(
    feature = "storage-pg",
    feature = "storage-sqlite",
    feature = "storage-coordinode",
    feature = "storage-coordinode-network"
))]
const FEDERATED_HOLDS_NO_CREDENTIAL: &str = "a federated reference holds no local credential";

/// Refusal of a login name for a federated reference: it is reached only by
/// the subject its trusted issuer names.
#[cfg(any(
    feature = "storage-pg",
    feature = "storage-sqlite",
    feature = "storage-coordinode",
    feature = "storage-coordinode-network"
))]
const FEDERATED_HOLDS_NO_LOGIN_NAME: &str = "a federated reference holds no local login name";

/// Whether the installation is centrally managed (`bootstrap_policy` holds
/// its row).
#[cfg(any(feature = "storage-pg", feature = "storage-sqlite"))]
const CENTRALLY_MANAGED_SQL: &str = "SELECT EXISTS (SELECT 1 FROM bootstrap_policy)";

/// The installation's enrollment policy row.
#[cfg(any(feature = "storage-pg", feature = "storage-sqlite"))]
const ENROLLMENT_POLICY_SQL: &str = "SELECT mode, allowed_domains, track_source, \
     invite_default_max_uses, invite_default_expiry_hours \
     FROM enrollment_policy WHERE scope = 'installation'";

/// The revision of the installation's enrollment policy row.
#[cfg(any(feature = "storage-pg", feature = "storage-sqlite"))]
const ENROLLMENT_POLICY_REVISION_SQL: &str =
    "SELECT revision FROM enrollment_policy WHERE scope = 'installation'";

/// A stored policy revision as the contract counts it; the schema keeps it
/// at 1 or more.
#[cfg(any(feature = "storage-pg", feature = "storage-sqlite"))]
fn enrollment_policy_revision(stored: Option<i64>) -> sid_core::Result<u64> {
    stored.map_or(Ok(0), |revision| {
        u64::try_from(revision).map_err(|e| {
            sid_core::Error::Storage(format!("stored enrollment policy revision: {e}"))
        })
    })
}

/// The PostgreSQL lock a registration takes on the policy table: registrations
/// share it, and a policy change (`LOCK_ENROLLMENT_POLICY_FOR_CHANGE_SQL`)
/// conflicts with it, so a registration committed after a change was decided
/// under it and one in progress holds the change back until it commits. A
/// table lock rather than a row lock, because the row may not exist yet; and
/// the table is the installation's own, so installations sharing a database
/// in separate schemas never wait on each other.
#[cfg(feature = "storage-pg")]
const LOCK_ENROLLMENT_POLICY_FOR_REGISTRATION_SQL: &str =
    "LOCK TABLE enrollment_policy IN SHARE MODE";

/// The record of a registration's use of invite `invite`, for the invite's
/// own audit chain: same actor and origin as the registration's record.
#[cfg(any(
    feature = "storage-pg",
    feature = "storage-sqlite",
    feature = "storage-coordinode",
    feature = "storage-coordinode-network"
))]
fn invite_use_entry(
    registration: &sid_core::models::AuditEntry,
    invite: sid_core::models::InviteId,
) -> sid_core::models::AuditEntry {
    sid_core::models::AuditEntry {
        action: "invite.use".into(),
        resource: format!("invite:{invite}"),
        ..registration.clone()
    }
}

/// The lock a policy change takes: conflicts with registrations and with
/// another change (PostgreSQL documentation 13.3.1, table-level locks).
#[cfg(feature = "storage-pg")]
const LOCK_ENROLLMENT_POLICY_FOR_CHANGE_SQL: &str =
    "LOCK TABLE enrollment_policy IN SHARE ROW EXCLUSIVE MODE";

/// An enrollment policy write's failure: the schema's refusal of a
/// domain-restricted mode without a domain is the caller's to fix.
#[cfg(any(feature = "storage-pg", feature = "storage-sqlite"))]
fn enrollment_policy_write_error(e: sqlx::Error) -> sid_core::Error {
    let refused = e.as_database_error().is_some_and(|db| {
        db.constraint() == Some("enrollment_policy_domains_for_restricted_mode")
            || db
                .message()
                .contains("enrollment_policy_domains_for_restricted_mode")
    });
    if refused {
        sid_core::Error::Validation(
            "a domain-restricted enrollment mode needs an allowed domain".into(),
        )
    } else {
        sid_core::Error::Storage(format!("set enrollment policy: {e}"))
    }
}

/// The enrollment policy a stored row holds; a value the schema's checks
/// should have refused is an error, never read as a default.
#[cfg(any(feature = "storage-pg", feature = "storage-sqlite"))]
fn enrollment_policy_from_row(
    mode: &str,
    allowed_domains: Vec<String>,
    track_source: bool,
    max_uses: i64,
    expiry_hours: i64,
) -> sid_core::Result<sid_core::models::EnrollmentPolicy> {
    let stored = |what: &str, e: String| {
        sid_core::Error::Storage(format!("stored enrollment policy {what}: {e}"))
    };
    Ok(sid_core::models::EnrollmentPolicy {
        mode: mode.parse().map_err(|e| stored("mode", e))?,
        invite: sid_core::models::InviteConfig {
            default_max_uses: u32::try_from(max_uses)
                .map_err(|e| stored("invite max uses", e.to_string()))?,
            default_expiry_hours: u32::try_from(expiry_hours)
                .map_err(|e| stored("invite expiry", e.to_string()))?,
        },
        allowed_domains,
        track_source,
    })
}

/// How many email keys stay quarantined after the email policy cutover.
#[cfg(any(feature = "storage-pg", feature = "storage-sqlite"))]
const QUARANTINED_EMAIL_KEYS_SQL: &str =
    "SELECT COUNT(*) FROM email_policy_dispositions WHERE disposition = 'quarantined'";

/// Tell the operator, on every start while any remain, that email keys are
/// quarantined: reserved, routing no login and receiving no mail until their
/// owners establish the address again.
#[cfg(any(feature = "storage-pg", feature = "storage-sqlite"))]
fn warn_quarantined_email_keys(count: i64) {
    if count > 0 {
        tracing::warn!(
            quarantined = count,
            "email sign-in handles written before email policy revisions are quarantined \
             (table email_policy_dispositions); their owners sign in another way and \
             confirm the address again"
        );
    }
}

/// Refuse a closure of administrator `closing` when no other administrator
/// (`admins`: id and stored status of each) is active or suspended: the
/// instance would be left without one.
#[cfg(any(
    feature = "storage-pg",
    feature = "storage-sqlite",
    feature = "storage-coordinode",
    feature = "storage-coordinode-network"
))]
fn check_other_administrator(
    closing: sid_core::models::ProfileId,
    admins: &[(sid_core::models::ProfileId, String)],
) -> sid_core::Result<()> {
    let others = admins
        .iter()
        .filter(|(id, status)| *id != closing && usable_administrator(status))
        .count();
    if others == 0 {
        return Err(sid_core::Error::InvalidState(
            "the last administrator cannot request closure: assign another administrator first"
                .into(),
        ));
    }
    Ok(())
}

/// Whether an administrator Profile in the stored `status` still
/// administers: active or suspended, not closing or closed.
#[cfg(any(
    feature = "storage-pg",
    feature = "storage-sqlite",
    feature = "storage-coordinode",
    feature = "storage-coordinode-network"
))]
fn usable_administrator(status: &str) -> bool {
    matches!(status, "active" | "suspended")
}

/// Refuse removing the assignment `removed` when no other live installation
/// administrator assignment (`administrators`: each id and its holder's
/// stored status) belongs to an active or suspended Profile: the
/// installation would be left without a usable administrator. Removing an
/// assignment that is no administrator's is never refused.
#[cfg(any(
    feature = "storage-pg",
    feature = "storage-sqlite",
    feature = "storage-coordinode",
    feature = "storage-coordinode-network"
))]
fn check_other_administrator_assignment(
    removed: sid_core::models::RoleAssignmentId,
    administrators: &[(uuid::Uuid, String)],
) -> sid_core::Result<()> {
    let removed = removed.into_uuid();
    if !administrators.iter().any(|(id, _)| *id == removed) {
        return Ok(());
    }
    let others = administrators
        .iter()
        .filter(|(id, status)| *id != removed && usable_administrator(status))
        .count();
    if others == 0 {
        return Err(sid_core::Error::InvalidState(
            "the last administrator assignment cannot be removed: assign another administrator first"
                .into(),
        ));
    }
    Ok(())
}

/// Refuse a change removing the assignments `removed` when it removed an
/// administrator assignment (`before`, read and locked ahead of the change)
/// and no live administrator assignment of an active or suspended Profile
/// remains after it (`after`, read in the same transaction): one replacing
/// an administrator's term in the same commit keeps the installation usable.
#[cfg(any(
    feature = "storage-pg",
    feature = "storage-sqlite",
    feature = "storage-coordinode",
    feature = "storage-coordinode-network"
))]
fn check_administrator_kept(
    removed: &[sid_core::models::RoleAssignmentId],
    before: &[(uuid::Uuid, String)],
    after: &[(uuid::Uuid, String)],
) -> sid_core::Result<()> {
    let removed_one = removed
        .iter()
        .any(|r| before.iter().any(|(id, _)| *id == r.into_uuid()));
    if removed_one && !after.iter().any(|(_, status)| usable_administrator(status)) {
        return Err(sid_core::Error::InvalidState(
            "the last administrator assignment cannot be removed: assign another administrator first"
                .into(),
        ));
    }
    Ok(())
}

/// The refusal of deleting the installation administrator role while it is
/// assigned: the deletion would take every assignment with it.
#[cfg(any(
    feature = "storage-pg",
    feature = "storage-sqlite",
    feature = "storage-coordinode",
    feature = "storage-coordinode-network"
))]
fn administrator_role_assigned() -> sid_core::Error {
    sid_core::Error::InvalidState(
        "the installation administrator role cannot be deleted while it is assigned".into(),
    )
}

/// An exported record found already stored under its key: `false` when it
/// is the same record, so a repeated import writes nothing, a `Conflict` when
/// another one holds the key. The backends and the portable snapshot both
/// use it, so it is not tied to a backend feature.
fn transfer_repeat<T: PartialEq>(stored: &T, wanted: &T, what: &str) -> sid_core::Result<bool> {
    if stored == wanted {
        Ok(false)
    } else {
        Err(sid_core::Error::Conflict(format!(
            "another {what} is stored under the exported one's key"
        )))
    }
}

/// An application's stored data as the model holds it; the schema keeps it
/// within the model's bound.
#[cfg(any(
    feature = "storage-pg",
    feature = "storage-sqlite",
    feature = "storage-coordinode",
    feature = "storage-coordinode-network"
))]
fn stored_payload(bytes: Vec<u8>) -> sid_core::Result<sid_core::models::ApplicationPayload> {
    sid_core::models::ApplicationPayload::new(bytes)
        .ok_or_else(|| sid_core::Error::Storage("a stored application payload is too long".into()))
}

/// The time before which an IP reputation entry counts as stale for a decay
/// window of `older_than`; a window that no date can express is refused.
#[cfg(any(
    feature = "storage-pg",
    feature = "storage-sqlite",
    feature = "storage-coordinode",
    feature = "storage-coordinode-network"
))]
fn decay_cutoff(older_than: std::time::Duration) -> sid_core::Result<jiff::Timestamp> {
    jiff::Timestamp::now().checked_sub(older_than).map_err(|_| {
        sid_core::Error::Validation(format!("decay window {older_than:?} is out of range"))
    })
}

// SQLite backend (embedded-dev mode)
#[cfg(feature = "storage-sqlite")]
pub mod sqlite;

// SID's records in CoordiNode: the host's embedded database
// (`storage-coordinode`) or a separately running server
// (`storage-coordinode-network`).
#[cfg(any(feature = "storage-coordinode", feature = "storage-coordinode-network"))]
pub mod coordinode;
