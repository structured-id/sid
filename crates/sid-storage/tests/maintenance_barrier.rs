// SPDX-License-Identifier: AGPL-3.0-only
//! The maintenance barrier against a mutation stopped at its last step, on
//! independent connections: a change that read OFF either commits before the
//! transition to BACKUP or not at all. The storage conformance suite runs
//! the same contract through the trait; these scenarios hold a commit open
//! where the trait cannot, at the moment a race would slip through.
//!
//! PostgreSQL needs the SID test stack (port 54399); SQLite runs on a file.
#![cfg(any(
    feature = "storage-pg",
    feature = "storage-sqlite",
    feature = "storage-coordinode"
))]

use std::time::Duration;

use sid_core::models::{
    AuditEntry, MaintenanceLevel, MaintenanceState, MaintenanceTransition, MutationContext,
};
use sid_plugin::StorageBackend;

fn audit(what: &str) -> MutationContext {
    AuditEntry::system("host.item_created", what).into()
}

/// How long a transition is given to finish before it counts as waiting.
const WAIT: Duration = Duration::from_millis(300);

fn raised() -> MaintenanceTransition {
    MaintenanceTransition::Set(MaintenanceState {
        level: MaintenanceLevel::Backup,
        revision: 1,
    })
}

#[cfg(feature = "storage-pg")]
mod postgres {
    use super::*;
    use sid_storage::PostgresBackend;
    use sid_storage::testing::IsolatedPostgres;
    use sqlx::PgPool;

    async fn host_table(pool: &PgPool) {
        sqlx::query("CREATE TABLE host_items (id TEXT PRIMARY KEY)")
            .execute(pool)
            .await
            .unwrap();
    }

    async fn exists(pool: &PgPool, id: &str) -> bool {
        sqlx::query("SELECT 1 FROM host_items WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await
            .unwrap()
            .is_some()
    }

    /// A change finalized under OFF and not yet committed holds the barrier:
    /// a transition on another replica's connection waits for it, so the
    /// change lands before BACKUP is stored and a backup started after the
    /// transition contains it. Bug prevented: a commit that read OFF landing
    /// after the barrier went up.
    #[tokio::test]
    async fn a_transition_waits_for_a_change_already_finalized() {
        let installation = IsolatedPostgres::new().await;
        let writer = installation.backend().pool().clone();
        host_table(&writer).await;
        let replica = PostgresBackend::new(&installation.url(), None)
            .await
            .unwrap();

        let mut tx = writer.begin().await.unwrap();
        sqlx::query("INSERT INTO host_items (id) VALUES ('before')")
            .execute(&mut *tx)
            .await
            .unwrap();
        PostgresBackend::audit_in_tx(&mut tx, "host:before", audit("before"))
            .await
            .unwrap();

        let transition = tokio::spawn(async move {
            replica
                .set_maintenance_state(MaintenanceLevel::Backup, 0, None, audit("raise"))
                .await
        });
        tokio::time::sleep(WAIT).await;
        assert!(
            !transition.is_finished(),
            "the transition must wait for the finalized change"
        );
        tx.commit().await.unwrap();
        assert_eq!(transition.await.unwrap().unwrap(), raised());
        assert!(exists(&writer, "before").await);
    }

    /// A change finalized after the transition committed reads BACKUP and
    /// commits nothing. Bug prevented: a commit admitted on a level read
    /// before the transition.
    #[tokio::test]
    async fn a_change_after_the_transition_commits_nothing() {
        let installation = IsolatedPostgres::new().await;
        let writer = installation.backend().pool().clone();
        host_table(&writer).await;
        let replica = PostgresBackend::new(&installation.url(), None)
            .await
            .unwrap();

        let mut tx = writer.begin().await.unwrap();
        sqlx::query("INSERT INTO host_items (id) VALUES ('after')")
            .execute(&mut *tx)
            .await
            .unwrap();
        assert_eq!(
            replica
                .set_maintenance_state(MaintenanceLevel::Backup, 0, None, audit("raise"))
                .await
                .unwrap(),
            raised()
        );
        let refused = PostgresBackend::audit_in_tx(&mut tx, "host:after", audit("after")).await;
        assert!(
            matches!(refused, Err(sid_core::Error::Maintenance(_))),
            "{refused:?}"
        );
        drop(tx);
        assert!(!exists(&writer, "after").await);
    }

    /// A sign-in that stops authorizing while its commit waits for a
    /// transition to release the barrier fences the commit: the wait is the
    /// finalization's last, so the session's time is checked after it. Bug
    /// prevented: a session-authorized change committing after its session
    /// expired, because its time was checked before the barrier wait.
    #[tokio::test]
    async fn a_sign_in_expiring_while_the_barrier_is_held_fences_the_commit() {
        use sid_core::models::{ActorFence, Profile, Session};

        let installation = IsolatedPostgres::new().await;
        let backend = installation.backend();
        let writer = backend.pool().clone();
        host_table(&writer).await;
        let profile = Profile::new(Some(&format!("fenced-{}", uuid::Uuid::now_v7().simple())));
        backend
            .create_profile(&profile, audit("profile"))
            .await
            .unwrap();
        let session = Session::new(
            profile.id,
            None,
            jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
        );
        backend
            .create_session(&session, audit("session"))
            .await
            .unwrap();
        let fence = ActorFence::Session {
            session: session.id,
            profile: profile.id,
            fresh_until: Some(jiff::Timestamp::now() + jiff::SignedDuration::from_millis(500)),
            assignment: None,
        };

        // A transition in progress holds the barrier exclusively.
        let mut transition = writer.begin().await.unwrap();
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtextextended('sid.maintenance.' || current_schema(), 0))",
        )
        .execute(&mut *transition)
        .await
        .unwrap();
        let change = {
            let writer = writer.clone();
            tokio::spawn(async move {
                let mut tx = writer.begin().await.unwrap();
                sqlx::query("INSERT INTO host_items (id) VALUES ('stale')")
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                PostgresBackend::audit_in_tx(
                    &mut tx,
                    "host:stale",
                    audit("stale").fenced_by(fence),
                )
                .await?;
                tx.commit().await.unwrap();
                Ok::<_, sid_core::Error>(())
            })
        };
        // The change waits at the barrier until its freshness has passed;
        // the transition then ends without changing the level.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(!change.is_finished(), "the change must wait at the barrier");
        transition.rollback().await.unwrap();

        let refused = change.await.unwrap();
        assert!(
            matches!(refused, Err(sid_core::Error::Fenced(_))),
            "{refused:?}"
        );
        assert!(!exists(&writer, "stale").await);
    }
}

#[cfg(feature = "storage-sqlite")]
mod sqlite {
    use super::*;
    use sid_storage::sqlite::SqliteBackend;

    /// A finalized change holds the database's write lock until it commits,
    /// so a transition on the same file waits for it. Bug prevented: a
    /// transition interleaving a write transaction on another connection.
    #[tokio::test]
    async fn a_transition_waits_for_a_change_already_finalized() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sid.db");
        let url = format!("sqlite://{}?mode=rwc", path.display());
        let writer = SqliteBackend::new(&url).await.unwrap();
        let replica = SqliteBackend::new(&url).await.unwrap();
        sqlx::query("CREATE TABLE host_items (id TEXT PRIMARY KEY)")
            .execute(writer.writer())
            .await
            .unwrap();

        let mut tx = SqliteBackend::begin_write_on(writer.writer())
            .await
            .unwrap();
        sqlx::query("INSERT INTO host_items (id) VALUES ('before')")
            .execute(&mut *tx)
            .await
            .unwrap();
        let transition = tokio::spawn(async move {
            replica
                .set_maintenance_state(MaintenanceLevel::Backup, 0, None, audit("raise"))
                .await
        });
        tokio::time::sleep(WAIT).await;
        assert!(
            !transition.is_finished(),
            "the transition must wait for the open change"
        );
        SqliteBackend::commit_mutation(tx, "host:before", audit("before"))
            .await
            .unwrap();
        assert_eq!(transition.await.unwrap().unwrap(), raised());
        let kept: Option<String> = sqlx::query_scalar("SELECT id FROM host_items")
            .fetch_optional(writer.writer())
            .await
            .unwrap();
        assert_eq!(kept.as_deref(), Some("before"));
    }
}

#[cfg(feature = "storage-coordinode")]
mod coordinode {
    use super::*;
    use sid_plugin::conformance::backend::new_email_registration;
    use sid_storage::coordinode::{HostTransaction, HostWriteError};
    use sid_storage::testing::isolated_coordinode;

    /// A change finalized under OFF and committed after the transition is
    /// refused at its commit and, run again, reads BACKUP and commits
    /// nothing. Bug prevented: an optimistic commit decided on OFF landing
    /// past the barrier.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_change_decided_before_the_transition_does_not_commit_after_it() {
        let isolated = isolated_coordinode().await;
        let (backend, db) = (isolated.backend.clone(), isolated.db.clone());
        let registration =
            new_email_registration(&format!("{}@sid.example.com", uuid::Uuid::now_v7()));
        let runtime = tokio::runtime::Handle::current();

        // The host's transaction borrows the database: it is decided, the
        // transition commits meanwhile, and only then does it commit.
        let (committed, again) = tokio::task::spawn_blocking(move || {
            let tx = HostTransaction::begin(&db).unwrap();
            tx.register_profile(&registration, audit("before")).unwrap();
            let transition = runtime
                .block_on(backend.set_maintenance_state(
                    MaintenanceLevel::Backup,
                    0,
                    None,
                    audit("raise"),
                ))
                .unwrap();
            assert_eq!(transition, raised());
            let committed = tx.commit();

            let tx = HostTransaction::begin(&db).unwrap();
            let refused = tx.register_profile(&registration, audit("again"));
            tx.rollback().ok();
            (committed, refused)
        })
        .await
        .unwrap();
        assert!(
            matches!(committed, Err(HostWriteError::Contended)),
            "{committed:?}"
        );
        assert!(
            matches!(
                again,
                Err(HostWriteError::Refused(sid_core::Error::Maintenance(_)))
            ),
            "{again:?}"
        );
    }
}
