// SPDX-License-Identifier: AGPL-3.0-only
//! Integration tests for PostgreSQL backend.
//!
//! These tests require a running PostgreSQL instance.
//! Set DATABASE_URL environment variable to override connection string.
//!
//! Run with: cargo nextest run -p sid-storage --test postgres_integration

mod common;

use sid_core::models::audit::AuditDigest;
use sid_plugin::AuditLog;
use sid_plugin::InstanceSecretStore;
use sid_plugin::storage::StorageBackend;
use sid_storage::PostgresBackend;

use sid_storage::testing::{
    COMPOSE_STORAGE_DATABASE_URL as COMPOSE_DATABASE_URL, in_isolated_postgres,
    storage_database_url as database_url,
};

async fn setup() -> PostgresBackend {
    let backend = sid_storage::testing::prepared_storage_postgres().await;

    // Tests run concurrently against one database, so none of them clears
    // tables: every scenario works on rows it created under unique keys.
    backend
}

/// Regression: releasing a principal whose stored type is not one SID
/// writes read the type as absent, so the release committed and skipped
/// freeing the subject a federated record owned through it. A stored type
/// that cannot be read fails the release, which commits nothing.
#[tokio::test]
async fn a_principal_of_an_unreadable_type_is_not_released() {
    use sid_core::models::{AuditEntry, Principal, PrincipalType, Profile};
    let backend = setup().await;
    // Unique per run: the test database keeps every run's rows.
    let value = format!("unreadable-{}", uuid::Uuid::now_v7().simple());
    let profile = Profile::new(Some(&value));
    backend
        .create_profile(&profile, AuditEntry::system("test", "profile").into())
        .await
        .unwrap();
    let principal = Principal::new(profile.id, PrincipalType::Username, &value);
    backend
        .save_principal(&principal, AuditEntry::system("test", "principal").into())
        .await
        .unwrap();
    let stored = backend
        .get_principal_by_value(PrincipalType::Username, &principal.value)
        .await
        .unwrap()
        .expect("the principal");
    sqlx::query("UPDATE principals SET principal_type = 'nonsense' WHERE id = $1")
        .bind(stored.id.0)
        .execute(backend.pool())
        .await
        .unwrap();

    assert!(
        backend
            .unbind_principal(
                stored.id,
                profile.id,
                AuditEntry::system("test", "unbind").into()
            )
            .await
            .is_err(),
        "an unreadable stored type is no absent one"
    );
    let still: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM principal_bindings WHERE principal_id = $1 AND profile_id = $2",
    )
    .bind(stored.id.0)
    .bind(profile.id)
    .fetch_one(backend.pool())
    .await
    .unwrap();
    assert_eq!(still, 1, "the refused release committed");
}

/// Regression: the stored mail provider read an unknown encryption as
/// STARTTLS, an unknown authentication as none and a port out of range
/// truncated, so a damaged row sent mail some other way. Such a row is a
/// storage error; a known one reads as stored.
#[tokio::test]
async fn a_damaged_mail_provider_row_is_refused() {
    use sid_core::models::{MailServer, SmtpAuthMethod, SmtpEncryption};
    in_isolated_postgres(|backend| async move {
        let pool = backend.pool();
        sqlx::query(
            "INSERT INTO email_provider_config (id, provider, smtp_host, smtp_port, encryption)
             VALUES ($1, 'custom', 'smtp.sid.example.com', 587, 'starttls')",
        )
        .bind(uuid::Uuid::now_v7())
        .execute(pool)
        .await
        .unwrap();
        let read = backend.get_email_provider_config().await.unwrap().unwrap();
        assert_eq!(
            read.server,
            MailServer::Custom {
                host: "smtp.sid.example.com".into(),
                port: 587,
                encryption: SmtpEncryption::Starttls,
            }
        );
        assert_eq!(read.auth_type, SmtpAuthMethod::None);

        for damage in [
            "UPDATE email_provider_config SET encryption = 'tls'",
            "UPDATE email_provider_config SET encryption = 'starttls', auth_type = 'password'",
            "UPDATE email_provider_config SET auth_type = 'none', oauth2_provider = 'azure'",
            "UPDATE email_provider_config SET oauth2_provider = NULL, smtp_port = 70000",
            "UPDATE email_provider_config SET smtp_port = 0",
            "UPDATE email_provider_config SET provider = 'gmail',
                smtp_host = NULL, smtp_port = NULL, encryption = NULL",
        ] {
            sqlx::query(damage).execute(pool).await.unwrap();
            assert!(
                backend.get_email_provider_config().await.is_err(),
                "read as valid after: {damage}"
            );
        }
    })
    .await;
}

// ─── Backend identity ───

#[tokio::test]
async fn test_backend_name() {
    use sid_plugin::storage::StorageBackend;
    assert_eq!(setup().await.name(), "postgres");
}

// ─── Upkeep that finds nothing to do ───

/// Regression: every pass of the period upkeep locked the one boundary row
/// and committed, with nothing to retire, so on a slow disk the replicas'
/// passes and every other user of the row waited for each other's commits.
/// With no ended period a pass neither waits for the row nor writes.
#[tokio::test]
async fn retiring_no_period_does_not_wait_for_the_boundary() {
    use sid_plugin::OperationResultStore;
    in_isolated_postgres(|backend| async move {
        let now = jiff::Timestamp::now();
        backend
            .current_operation_period(now, jiff::SignedDuration::from_hours(1))
            .await
            .unwrap();
        let mut holder = backend.pool().begin().await.unwrap();
        sqlx::query("SELECT issued_through FROM operation_period_state FOR UPDATE")
            .execute(&mut *holder)
            .await
            .unwrap();

        let retired = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            backend.retire_operation_periods(now),
        )
        .await
        .expect("a pass with nothing to retire waited for the boundary row")
        .unwrap();
        assert_eq!(retired, 0);
        holder.rollback().await.unwrap();
    })
    .await;
}

// ─── Reviewed values held through a decision ───

/// An authorization decision share-locks the reviewed profile until it
/// commits (FOR SHARE on its row). A first primary email, which has no row
/// to lock yet, must still wait for that commit: every primary move locks
/// the profile row first. While the share lock is held the write cannot
/// finish; once it is released, it does.
#[tokio::test]
async fn a_first_primary_contact_waits_for_a_held_profile() {
    let backend = setup().await;
    let audit = || sid_core::models::AuditEntry::system("test", "contact").into();
    let profile =
        sid_core::models::Profile::new(Some(&format!("held-{}", uuid::Uuid::now_v7().simple())));
    backend.create_profile(&profile, audit()).await.unwrap();
    let now = jiff::Timestamp::now();
    let email = sid_core::models::ProfileEmail {
        id: sid_core::models::ProfileEmailId::new(),
        profile_id: profile.id,
        email: format!("held-{}@sid.example.com", uuid::Uuid::now_v7().simple()),
        label: sid_core::models::EmailLabel::Personal,
        custom_label: None,
        is_primary: true,
        verified: false,
        verified_at: None,
        code_confirmed_at: None,
        created_at: now,
        updated_at: now,
    };

    let mut held = backend.pool().begin().await.unwrap();
    sqlx::query("SELECT 1 FROM profiles WHERE id = $1 FOR SHARE")
        .bind(profile.id)
        .execute(&mut *held)
        .await
        .unwrap();
    let write = backend.create_profile_email(&email, audit());
    tokio::pin!(write);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(500), &mut write)
            .await
            .is_err(),
        "a first primary email committed past the held profile"
    );
    held.commit().await.unwrap();
    write.await.unwrap();
}

// ─── The storage contract ───

// Every scenario runs in an installation of its own, copied from the run's
// template and dropped afterwards: a scenario about the installation as a
// whole (a cleanup deleting every expired row, its first administrator)
// cannot share the database of the tests beside it.
sid_plugin::storage_conformance!(contract_setup, contract_finish);

async fn contract_setup() -> PostgresBackend {
    sid_storage::testing::isolated_postgres().await
}

async fn contract_finish(backend: PostgresBackend, outcome: Result<(), tokio::task::JoinError>) {
    sid_storage::testing::drop_isolated_postgres(&backend).await;
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic.into_panic());
    }
}

/// The contract's race of starters storing one organization, held open: an
/// index entered between the identifier's and the instance flag's pauses
/// every insert there, so the starters always meet on the identifier. Without
/// the pause they do so about once in forty runs.
#[tokio::test]
async fn starters_meeting_on_the_organizations_identifier_agree() {
    let backend = contract_setup().await;
    // Indexes are entered in the order they were created.
    for statement in [
        "CREATE FUNCTION pause_insert(boolean) RETURNS boolean IMMUTABLE LANGUAGE plpgsql
         AS $$ BEGIN PERFORM pg_sleep(0.2); RETURN $1; END $$",
        "CREATE INDEX organizations_pause ON organizations (pause_insert(is_instance))",
        "DROP INDEX organizations_one_instance",
        "CREATE UNIQUE INDEX organizations_one_instance ON organizations (is_instance)
             WHERE is_instance",
    ] {
        sqlx::query(statement)
            .execute(backend.pool())
            .await
            .unwrap();
    }
    let outcome = tokio::spawn({
        let backend = backend.clone();
        async move {
            sid_plugin::conformance::backend::organization::test_one_instance_organization_stored_by_racing_starters(&backend).await;
        }
    })
    .await;
    contract_finish(backend, outcome).await;
}

#[tokio::test]
async fn test_decay_ip_reputation() {
    let backend = setup().await;
    let pool = backend.pool().clone();
    let age = move |ip: String| {
        let pool = pool.clone();
        Box::pin(async move {
            sqlx::query(
                "UPDATE ip_reputation SET updated_at = NOW() - INTERVAL '2 hours' WHERE ip = $1",
            )
            .bind(ip)
            .execute(&pool)
            .await
            .unwrap();
        }) as std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
    };
    common::cleanup::test_decay_ip_reputation(&backend, &age).await;
}

#[tokio::test]
async fn test_history_archive_preserves_lifecycle() {
    common::password_history::test_history_archive_preserves_lifecycle(&setup().await).await;
}

#[tokio::test]
async fn test_registration_writes_first_history() {
    common::password_history::test_registration_writes_first_history(&setup().await).await;
}

#[tokio::test]
async fn test_history_age_retention() {
    common::password_history::test_history_age_retention(&setup().await).await;
}

#[tokio::test]
async fn test_reset_history_is_compare_and_swap() {
    common::password_history::test_reset_history_is_compare_and_swap(&setup().await).await;
}

// The history write cutoff is database-wide: these scenarios run in an
// installation of their own so the cutoff they raise reaches no scenario
// beside them.

#[tokio::test]
async fn test_history_write_cutoff_fences_registration_and_reset() {
    in_isolated_postgres(|backend| async move {
        common::password_history::test_history_write_cutoff_fences_registration_and_reset(&backend)
            .await
    })
    .await;
}

// ─── Credential store conformance ───

/// Run credential store conformance `scenario` against this backend.
macro_rules! credential_store {
    ($($scenario:ident),* $(,)?) => {$(
        #[tokio::test]
        async fn $scenario() {
            let backend = setup().await;
            sid_plugin::conformance::credential_store::$scenario(
                &common::credential_conformance::ProfileCredentials(&backend),
            )
            .await;
        }
    )*};
}

/// Run credential store conformance `scenario` in an installation of its
/// own: it raises the database-wide history write cutoff.
macro_rules! credential_store_isolated {
    ($($scenario:ident),* $(,)?) => {$(
        #[tokio::test]
        async fn $scenario() {
            in_isolated_postgres(|backend| async move {
                sid_plugin::conformance::credential_store::$scenario(
                    &common::credential_conformance::ProfileCredentials(&backend),
                )
                .await
            })
            .await;
        }
    )*};
}

// ─── Operation result conformance ───

/// Run operation result conformance `scenario`; each one uses namespaces of
/// its own.
macro_rules! operation_result_store {
    ($($scenario:ident),* $(,)?) => {$(
        #[tokio::test]
        async fn $scenario() {
            sid_plugin::conformance::operation_result_store::$scenario(&setup().await).await;
        }
    )*};
}

mod operation_result_store {
    use super::*;

    operation_result_store!(
        recorded_outcome_resolves,
        completed_key_records_nothing,
        concurrent_outcomes_record_once,
        results_travel_between_stores,
        results_are_purged_by_method,
        a_result_is_kept_no_longer_than_its_retention,
        operation_periods_bound_admission,
        a_keyed_creation_binds_one_identifier,
        a_bound_key_completes_only_its_own_command,
        a_binding_lives_with_its_completion,
        bindings_travel_between_stores,
        an_oversized_result_is_refused,
        concurrent_imports_under_one_period_all_land,
    );
}

/// A host's operation store in a schema of its own that holds nothing else,
/// its tables created by its own `ensure_schema`, twice (as replicas starting
/// together would). Dropped by [`drop_schema`] when the scenario ends.
async fn host_operation_store() -> (sid_storage::PgOperationStore, String) {
    let schema = format!("ops_{}", uuid::Uuid::now_v7().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
        .execute(setup().await.pool())
        .await
        .unwrap();
    let store = sid_storage::PgOperationStore::new(schema_pool(&schema).await);
    store.ensure_schema().await.unwrap();
    store.ensure_schema().await.unwrap();
    (store, schema)
}

/// A pool whose connections see `schema` only.
async fn schema_pool(schema: &str) -> sqlx::PgPool {
    let url = database_url();
    let separator = if url.contains('?') { '&' } else { '?' };
    sqlx::PgPool::connect(&format!(
        "{url}{separator}options=-c%20search_path%3D{schema}"
    ))
    .await
    .unwrap()
}

/// Run operation result conformance `scenario` against a host's store.
macro_rules! host_operation_result_store {
    ($($scenario:ident),* $(,)?) => {$(
        #[tokio::test]
        async fn $scenario() {
            let (store, schema) = host_operation_store().await;
            let outcome = tokio::spawn(async move {
                sid_plugin::conformance::operation_result_store::$scenario(&store).await
            })
            .await;
            drop_schema(&schema).await;
            if let Err(panic) = outcome {
                std::panic::resume_unwind(panic.into_panic());
            }
        }
    )*};
}

/// A host's audit store in a schema of its own that holds nothing else, its
/// tables created by its own `ensure_schema`, twice (as replicas starting
/// together would). Dropped by [`drop_schema`] when the scenario ends.
async fn host_audit_store() -> (sid_storage::PgAuditStore, String) {
    let schema = format!("audit_{}", uuid::Uuid::now_v7().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
        .execute(setup().await.pool())
        .await
        .unwrap();
    let store = sid_storage::PgAuditStore::new(schema_pool(&schema).await);
    store.ensure_schema().await.unwrap();
    store.ensure_schema().await.unwrap();
    (store, schema)
}

/// The columns, constraints, indexes and triggers of the audit tables in the
/// schema the connection `pool` names first, one line each, sorted. Monthly
/// partitions are left out: the engine creates the year's ahead, a host this
/// and the next month.
async fn audit_tables(pool: &sqlx::PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT format('%s.%s %s %s %s', table_name, column_name, data_type, is_nullable,
                       coalesce(column_default, ''))
         FROM information_schema.columns
         WHERE table_schema = current_schema()
           AND table_name IN ('audit_chain_heads', 'audit_chain_checkpoints', 'audit_records')
         UNION ALL
         SELECT format('%s %s %s', c.conrelid::regclass::text, c.conname,
                       pg_get_constraintdef(c.oid))
         FROM pg_constraint c JOIN pg_class t ON t.oid = c.conrelid
         WHERE t.relnamespace = current_schema()::regnamespace
           AND t.relname IN ('audit_chain_heads', 'audit_chain_checkpoints', 'audit_records')
         UNION ALL
         SELECT format('%s %s', tablename,
                       regexp_replace(indexdef, ' ON (ONLY )?\\S+\\.', ' ON \\1'))
         FROM pg_indexes
         WHERE schemaname = current_schema()
           AND tablename IN ('audit_chain_heads', 'audit_chain_checkpoints', 'audit_records')
         UNION ALL
         SELECT format('%s %s %s', t.relname, g.tgname, p.proname)
         FROM pg_trigger g JOIN pg_class t ON t.oid = g.tgrelid
         JOIN pg_proc p ON p.oid = g.tgfoid
         WHERE t.relnamespace = current_schema()::regnamespace
           AND t.relname = 'audit_records' AND NOT g.tgisinternal
         ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// A host's audit tables are the engine's: the same columns, defaults,
/// constraints, indexes and append-only triggers, so a host keeps exactly
/// the guarantees the engine's audit chains have.
#[tokio::test]
async fn host_audit_tables_match_the_engine_schema() {
    let (_store, schema) = host_audit_store().await;
    let host = audit_tables(&schema_pool(&schema).await).await;
    let engine = audit_tables(setup().await.pool()).await;
    drop_schema(&schema).await;
    assert!(!engine.is_empty());
    assert_eq!(host, engine);
}

/// A host mutation's audit record commits with the mutation or not at all:
/// rolled back, the chain holds nothing; committed, the chain holds the
/// record and verifies.
#[tokio::test]
async fn a_host_audit_record_commits_with_its_mutation() {
    use sid_core::models::AuditEntry;
    use sid_plugin::audit::AuditLog;

    let (store, schema) = host_audit_store().await;
    let pool = schema_pool(&schema).await;
    let chain = format!("org:{}", uuid::Uuid::now_v7());

    let mut tx = pool.begin().await.unwrap();
    sid_storage::PgAuditStore::record_in_tx(&mut tx, &chain, AuditEntry::system("test", "lost"))
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert!(
        store
            .log()
            .query(&chain, None, None)
            .await
            .unwrap()
            .is_empty()
    );

    let mut tx = pool.begin().await.unwrap();
    sid_storage::PgAuditStore::record_in_tx(&mut tx, &chain, AuditEntry::system("test", "kept"))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let records = store.log().query(&chain, None, None).await.unwrap();
    pool.close().await;
    drop_schema(&schema).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].sequence, 1);
}

/// Audit tables another schema made are refused at the schema check,
/// unchanged, rather than kept as they are.
#[tokio::test]
async fn host_audit_tables_of_another_schema_are_refused() {
    let schema = format!("audit_{}", uuid::Uuid::now_v7().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
        .execute(setup().await.pool())
        .await
        .unwrap();
    let pool = schema_pool(&schema).await;
    sqlx::raw_sql("CREATE TABLE audit_chain_heads (chain_id text PRIMARY KEY)")
        .execute(&pool)
        .await
        .unwrap();
    let refused = sid_storage::PgAuditStore::new(pool.clone())
        .ensure_schema()
        .await;
    let kept: bool = sqlx::query_scalar("SELECT to_regclass('audit_schema') IS NULL")
        .fetch_one(&pool)
        .await
        .unwrap();
    pool.close().await;
    drop_schema(&schema).await;
    assert!(
        matches!(refused, Err(sid_core::Error::InvalidState(_))),
        "{refused:?}"
    );
    assert!(kept, "the refused database was changed");
}

/// A pool of no connections is refused before any is opened, rather than
/// serving a store every query of which waits forever.
#[tokio::test]
async fn a_pool_of_no_connections_is_refused() {
    let refused = PostgresBackend::connect(&database_url(), None, Some(0)).await;
    assert!(
        matches!(refused, Err(sid_core::Error::Validation(_))),
        "{:?}",
        refused.err()
    );
}

/// Regression: a new command under a key whose completion expired waited
/// for a purge removing that completion and its binding, then checked the
/// binding against the snapshot taken before the purge committed, found the
/// old command's binding and was refused as reusing the key. It commits.
#[tokio::test]
async fn a_purge_racing_a_new_command_under_its_key_releases_the_key() {
    use sid_core::models::{OperationCompletion, OperationKey, OperationResourceBinding};
    use sid_plugin::OperationResultStore;

    let (store, schema) = host_operation_store().await;
    let pool = schema_pool(&schema).await;
    let period = store
        .current_operation_period(jiff::Timestamp::now(), jiff::SignedDuration::from_mins(5))
        .await
        .unwrap()
        .period;
    let key = OperationKey::parse(&uuid::Uuid::new_v4().to_string()).unwrap();
    let command = |inputs: &[u8]| {
        OperationCompletion::new(
            "purge-race",
            key.clone(),
            "create",
            inputs,
            b"done".to_vec(),
        )
        .in_period(period)
    };
    // The old command bound the key and completed, its retention already over.
    store
        .bind_operation_resource(&OperationResourceBinding {
            namespace: "purge-race".into(),
            key: key.clone(),
            method: "create".into(),
            fingerprint: sid_core::models::operation::fingerprint(b"old"),
            period: Some(period),
            resource: uuid::Uuid::now_v7(),
        })
        .await
        .unwrap();
    let mut old = pool.begin().await.unwrap();
    sid_storage::PgOperationStore::record_in_tx(
        &mut old,
        &command(b"old")
            .retained_until(jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1)),
    )
    .await
    .unwrap();
    old.commit().await.unwrap();

    // A purge holds both rows deleted while the new command consumes them.
    let mut purge = pool.begin().await.unwrap();
    for table in ["operation_results", "operation_resources"] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {table} WHERE namespace = 'purge-race'"
        )))
        .execute(&mut *purge)
        .await
        .unwrap();
    }
    let new = tokio::spawn({
        let (pool, completion) = (pool.clone(), command(b"new"));
        async move {
            let mut tx = pool.begin().await.unwrap();
            sid_storage::PgOperationStore::record_in_tx(&mut tx, &completion).await?;
            tx.commit()
                .await
                .map_err(|e| sid_core::Error::Storage(e.to_string()))
        }
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    purge.commit().await.unwrap();
    let outcome = new.await.unwrap();
    pool.close().await;
    drop_schema(&schema).await;
    outcome.expect("the new command commits under the released key");
}

/// Regression: every keyed commit under a period counted into one row of
/// that period and held it until its commit, so all keyed mutations of an
/// installation, on every replica, committed one at a time. While one
/// commit is open, commits of other commands under the same period now
/// count and finish beside it: of eight, at least one is not held up.
#[tokio::test]
async fn keyed_commits_under_one_period_do_not_wait_for_each_other() {
    use sid_core::models::{OperationCompletion, OperationKey};
    use sid_plugin::OperationResultStore;

    let (store, schema) = host_operation_store().await;
    let pool = schema_pool(&schema).await;
    let period = store
        .current_operation_period(jiff::Timestamp::now(), jiff::SignedDuration::from_mins(5))
        .await
        .unwrap()
        .period;
    let completion = |inputs: String| {
        OperationCompletion::new(
            "conformance",
            OperationKey::parse(&uuid::Uuid::new_v4().to_string()).unwrap(),
            "keyed",
            inputs.as_bytes(),
            b"done".to_vec(),
        )
        .in_period(period)
    };

    let mut open = pool.begin().await.unwrap();
    sid_storage::PgOperationStore::record_in_tx(&mut open, &completion("open".into()))
        .await
        .unwrap();
    let others = futures::future::join_all((0..8).map(|i| {
        let (pool, completion) = (pool.clone(), completion(format!("other-{i}")));
        async move {
            let mut tx = pool.begin().await.unwrap();
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                sid_storage::PgOperationStore::record_in_tx(&mut tx, &completion),
            )
            .await
            .map(|counted| counted.unwrap())
            .is_ok()
        }
    }))
    .await;
    open.rollback().await.unwrap();
    pool.close().await;
    drop_schema(&schema).await;
    assert!(
        others.iter().any(|counted| *counted),
        "every other commit under the period waited for the open one"
    );
}

/// Regression: a host's operation tables made by an earlier schema were kept
/// as they were (`CREATE ... IF NOT EXISTS`), and its keyed commits failed on
/// the first new column. They are refused at the schema check, unchanged.
#[tokio::test]
async fn host_operation_tables_of_another_schema_are_refused() {
    let schema = format!("ops_{}", uuid::Uuid::now_v7().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
        .execute(setup().await.pool())
        .await
        .unwrap();
    let pool = schema_pool(&schema).await;
    sqlx::raw_sql(
        "CREATE TABLE operation_period_state (id boolean PRIMARY KEY, issued_through bigint);
         INSERT INTO operation_period_state VALUES (true, 0);",
    )
    .execute(&pool)
    .await
    .unwrap();
    let refused = sid_storage::PgOperationStore::new(pool.clone())
        .ensure_schema()
        .await;
    let kept: bool = sqlx::query_scalar("SELECT to_regclass('operation_schema') IS NULL")
        .fetch_one(&pool)
        .await
        .unwrap();
    pool.close().await;
    drop_schema(&schema).await;
    assert!(
        matches!(refused, Err(sid_core::Error::InvalidState(_))),
        "{refused:?}"
    );
    assert!(kept, "the refused database was changed");
}

/// A host replica starting on a current schema takes no lock on the
/// operation tables: its `ensure_schema` finishes while a serving replica's
/// completion write is open on both. Bug prevented: `CREATE INDEX IF NOT
/// EXISTS` locked each table before it found the index, so the start queued
/// behind open writes and they behind it, until PostgreSQL aborted one side
/// as a deadlock.
#[tokio::test]
async fn a_current_operation_schema_is_checked_beside_open_writes() {
    let (store, schema) = host_operation_store().await;
    let pool = schema_pool(&schema).await;
    let mut writing = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE operation_results, operation_resources IN ROW EXCLUSIVE MODE")
        .execute(&mut *writing)
        .await
        .unwrap();
    let checked =
        tokio::time::timeout(std::time::Duration::from_secs(10), store.ensure_schema()).await;
    writing.rollback().await.unwrap();
    pool.close().await;
    drop_schema(&schema).await;
    checked
        .expect("the schema check waited on the open write")
        .unwrap();
}

/// The columns and constraints of the operation tables in the schema the
/// connection `pool` names first, one line each, sorted.
async fn operation_tables(pool: &sqlx::PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT format('%s.%s %s %s %s', table_name, column_name, data_type, is_nullable,
                       coalesce(column_default, ''))
         FROM information_schema.columns
         WHERE table_schema = current_schema()
           AND table_name IN ('operation_period_state', 'operation_periods',
                              'operation_results', 'operation_resources')
         UNION ALL
         SELECT format('%s %s %s', c.conrelid::regclass::text, c.conname,
                       pg_get_constraintdef(c.oid))
         FROM pg_constraint c JOIN pg_class t ON t.oid = c.conrelid
         WHERE t.relnamespace = current_schema()::regnamespace
           AND t.relname IN ('operation_period_state', 'operation_periods',
                             'operation_results', 'operation_resources')
         UNION ALL
         SELECT format('%s %s', tablename, regexp_replace(indexdef, ' ON \\S+\\.', ' ON '))
         FROM pg_indexes
         WHERE schemaname = current_schema()
           AND tablename IN ('operation_period_state', 'operation_periods',
                             'operation_results', 'operation_resources')
         ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// A host's operation tables are the engine's: the same columns, defaults,
/// constraints and indexes, so a host keeps exactly the guarantees the
/// conformance suite proves of the engine.
#[tokio::test]
async fn host_operation_tables_match_the_engine_schema() {
    let (_store, schema) = host_operation_store().await;
    let host = operation_tables(&schema_pool(&schema).await).await;
    let engine = operation_tables(setup().await.pool()).await;
    drop_schema(&schema).await;
    assert!(!engine.is_empty());
    assert_eq!(host, engine);
}

mod host_operation_result_store {
    use super::*;

    host_operation_result_store!(
        recorded_outcome_resolves,
        completed_key_records_nothing,
        concurrent_outcomes_record_once,
        results_travel_between_stores,
        results_are_purged_by_method,
        a_result_is_kept_no_longer_than_its_retention,
        operation_periods_bound_admission,
        a_keyed_creation_binds_one_identifier,
        a_bound_key_completes_only_its_own_command,
        a_binding_lives_with_its_completion,
        bindings_travel_between_stores,
        an_oversized_result_is_refused,
        concurrent_imports_under_one_period_all_land,
    );
}

// ─── Ceremony state conformance ───

/// Run ceremony state conformance `scenario`; each one uses namespaces of
/// its own.
macro_rules! ceremony_state {
    ($($scenario:ident),* $(,)?) => {$(
        #[tokio::test]
        async fn $scenario() {
            sid_plugin::conformance::ceremony_state::$scenario(&setup().await).await;
        }
    )*};
}

mod ceremony_state {
    use super::*;

    ceremony_state!(
        state_is_taken_once,
        concurrent_takers_get_it_once,
        expired_state_is_refused_at_use,
        put_replaces,
        replace_applies_only_to_what_was_read,
        concurrent_replacements_apply_once,
        key_is_admitted_once,
        concurrent_admissions_succeed_once,
        records_move_with_their_deadlines,
        keys_of_every_kind_stay_apart,
        keys_of_every_kind_move,
        events_count_within_their_window,
        concurrent_events_are_counted_once,
        counts_are_read_and_cleared,
        a_counted_event_is_taken_back_from_its_window,
        a_moved_count_gives_back_its_own_event,
        concurrent_events_are_taken_back_once,
        admission_is_confirmed_only_to_its_holder,
        concurrent_holders_admit_once,
    );
}

/// While another transaction holds the row `lock_sql` locks past `ttl`,
/// `write` waits for it; its outcome, evaluated once the lock is released.
async fn after_a_held_row_lock<T>(
    backend: &PostgresBackend,
    lock_sql: &'static str,
    namespace: &str,
    ttl: std::time::Duration,
    write: impl std::future::Future<Output = T>,
) -> T {
    let mut held = backend.pool().begin().await.unwrap();
    sqlx::query(lock_sql)
        .bind(namespace)
        .execute(&mut *held)
        .await
        .unwrap();
    let release = async {
        tokio::time::sleep(ttl * 3).await;
        held.commit().await.unwrap();
    };
    let (outcome, ()) = tokio::join!(write, release);
    outcome
}

const LOCK_STATE: &str =
    "SELECT 1 FROM ceremony_states WHERE namespace = $1 AND key_text = 'k' FOR UPDATE";
const LOCK_COUNT: &str =
    "SELECT 1 FROM ceremony_counts WHERE namespace = $1 AND key_text = 'k' FOR UPDATE";

/// A ceremony state that expires while its replacement or take waits on its
/// row lock is neither replaced nor taken: expiry is judged on the clock
/// when the row is reached, not when the statement began.
#[tokio::test]
async fn test_ceremony_state_expiring_behind_a_row_lock_is_not_used() {
    use sid_plugin::CeremonyStateStore;
    let backend = setup().await;
    let ttl = std::time::Duration::from_millis(300);
    for take in [false, true] {
        let namespace = format!("lock-{}", uuid::Uuid::now_v7());
        backend
            .put_ceremony_state(&namespace, &"k".into(), b"v1", ttl)
            .await
            .unwrap();
        if take {
            let taken = after_a_held_row_lock(
                &backend,
                LOCK_STATE,
                &namespace,
                ttl,
                backend.take_ceremony_state(&namespace, &"k".into()),
            )
            .await
            .unwrap();
            assert_eq!(taken, None, "an expired state was taken");
        } else {
            let replaced = after_a_held_row_lock(
                &backend,
                LOCK_STATE,
                &namespace,
                ttl,
                backend.replace_ceremony_state(&namespace, &"k".into(), b"v1", b"v2", ttl),
            )
            .await
            .unwrap();
            assert!(!replaced, "an expired state was advanced");
        }
    }
}

/// A count whose window ends while the event waits on its row lock opens a
/// new window instead of adding to the ended one.
#[tokio::test]
async fn test_ceremony_count_window_ending_behind_a_row_lock_restarts() {
    use sid_plugin::CeremonyStateStore;
    let backend = setup().await;
    let window = std::time::Duration::from_millis(300);
    let namespace = format!("lock-{}", uuid::Uuid::now_v7());
    backend
        .count_in_window(&namespace, &"k".into(), window)
        .await
        .unwrap();
    // The window that opens behind the lock is long: it must still be open
    // when it is read below, however loaded the machine running the test.
    let reopened = std::time::Duration::from_secs(60);
    let count = after_a_held_row_lock(
        &backend,
        LOCK_COUNT,
        &namespace,
        window,
        backend.count_in_window(&namespace, &"k".into(), reopened),
    )
    .await
    .unwrap();
    assert_eq!(count, 1, "an ended window was added to");
    assert_eq!(
        backend.read_count(&namespace, &"k".into()).await.unwrap(),
        1,
        "the new window ended before it was used"
    );
}

/// An admission taken over after waiting on the row lock past the old one's
/// expiry is live afterwards: its deadline counts from when it was taken.
///
/// The lock is held 1.5 s; the takeover lives 2 s. Checked 1.2 s after the
/// takeover, a deadline counted from when its statement began has passed by
/// about 0.7 s, one counted from when the row was reached has about 0.8 s
/// left, so a slow runner shifts neither across.
#[tokio::test]
async fn test_admission_taken_behind_a_row_lock_stays_live() {
    use sid_plugin::SingleUseAdmissions;
    let backend = setup().await;
    let first = std::time::Duration::from_millis(500);
    let takeover = std::time::Duration::from_secs(2);
    let namespace = format!("lock-{}", uuid::Uuid::now_v7());
    assert!(
        backend
            .admit_once(&namespace, &"k".into(), first)
            .await
            .unwrap()
    );
    let taken = after_a_held_row_lock(
        &backend,
        LOCK_STATE,
        &namespace,
        first,
        backend.admit_once(&namespace, &"k".into(), takeover),
    )
    .await
    .unwrap();
    assert!(taken, "the lapsed admission was not taken over");
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    assert!(
        !backend
            .admit_once(&namespace, &"k".into(), takeover)
            .await
            .unwrap(),
        "the admission taken over had already lapsed"
    );
}

// ─── Instance secret conformance ───

/// Run instance secret conformance `scenario` in an installation of its
/// own: instance secrets are database-wide.
macro_rules! instance_secret_store {
    ($($scenario:ident),* $(,)?) => {$(
        #[tokio::test]
        async fn $scenario() {
            in_isolated_postgres(|backend| async move {
                sid_plugin::conformance::instance_secret_store::$scenario(&backend).await
            })
            .await;
        }
    )*};
}

mod instance_secret_store {
    use super::*;

    instance_secret_store!(
        secret_is_absent_until_stored,
        first_value_is_kept,
        concurrent_inserts_agree,
        replacement_needs_the_stored_value,
        concurrent_replacements_agree,
    );
}

// ─── Sign-in history conformance ───

/// Run sign-in history conformance `scenario` against this backend.
macro_rules! sign_in_history {
    ($($scenario:ident),* $(,)?) => {$(
        #[tokio::test]
        async fn $scenario() {
            let backend = setup().await;
            sid_plugin::conformance::sign_in_history::$scenario(
                &common::sign_in_history_conformance::ProfileSignIns(&backend),
            )
            .await;
        }
    )*};
}

mod sign_in_history {
    use super::*;

    sign_in_history!(
        most_recent_session_is_the_latest,
        seen_address_and_device_are_per_account,
        location_is_designated_at_threshold,
        an_unfinished_sign_in_is_no_history,
        a_session_without_an_address_is_no_location,
        an_ipv6_address_keeps_its_width,
    );
}

/// An address column holds one host, whatever reaches it: a network is
/// refused in the session, event and audit tables, partitions included.
#[tokio::test]
async fn test_address_columns_hold_one_host() {
    let backend = setup().await;
    let profile = common::create_test_profile("host_address");
    backend
        .create_profile(&profile, common::test_audit())
        .await
        .unwrap();

    let session = sqlx::query(
        "INSERT INTO sessions (id, profile_id, ip_address, expires_at)
         VALUES ($1, $2, '10.0.0.0/8', NOW())",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(profile.id)
    .execute(backend.pool())
    .await;
    assert!(session.is_err(), "a network in sessions");

    let event = sqlx::query(
        "INSERT INTO anomaly_events (id, rule_id, profile_id, ip_address)
         VALUES ($1, 'r', $2, '2001:db8::/32')",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(profile.id)
    .execute(backend.pool())
    .await;
    assert!(event.is_err(), "a network in anomaly_events");

    let audit = sqlx::query(
        "INSERT INTO audit_records (id, chain_id, sequence, actor_id, actor_type, action,
             resource, outcome, ip_address, prev_hash, hash)
         VALUES ($1, 'c', 1, 'a', 'system', 'x', 'r', 'success', '10.0.0.0/8', $2, $3)",
    )
    .bind(uuid::Uuid::now_v7().to_string())
    // Well-formed digests, so only the network address can be refused.
    .bind(AuditDigest::GENESIS.as_bytes().as_slice())
    .bind([1u8; 32].as_slice())
    .execute(backend.pool())
    .await;
    assert!(audit.is_err(), "a network in audit_records");
}

// ─── Principal store conformance ───

/// Run principal store conformance `scenario` against this backend.
macro_rules! principal_store {
    ($($scenario:ident),* $(,)?) => {$(
        #[tokio::test]
        async fn $scenario() {
            let backend = setup().await;
            sid_plugin::conformance::principal_store::$scenario(
                &common::principal_conformance::ProfilePrincipals(&backend),
            )
            .await;
        }
    )*};
}

mod principal_store {
    use super::*;

    principal_store!(
        held_principal_resolves_its_owner,
        unknown_principal_resolves_nobody,
        other_type_resolves_nobody,
        other_key_revision_resolves_nobody,
        released_principal_resolves_nobody,
    );
}

mod credential_store {
    use super::*;

    credential_store!(
        revoke_keeps_last_primary,
        credential_deletion,
        single_active_password,
        replace_credential_data_is_compare_and_swap,
        mark_used_only_when_active,
        create_never_replaces,
        label_only_on_active,
        spend_commits_with_its_mutation,
        change_password_is_compare_and_swap,
        reseal_keeps_status,
        replace_password_swaps_only_password,
        replace_recovery_codes_swaps_only_the_set,
        policy_evidence_roundtrip,
        enroll_stores_factor_with_codes,
        history_is_empty_until_written,
        history_rotation_is_published_by_its_commit,
        history_descriptor_conflict_writes_nothing,
        history_commit_is_compare_and_swap,
        history_retains_depth,
        history_of_another_owner_is_refused,
        user_handle_is_created_once,
        concurrent_enrollments_agree_on_one_handle,
        user_handle_resolves_only_at_its_rp,
        user_handle_is_unique_per_rp,
        user_handle_needs_an_owner,
    );

    credential_store_isolated!(
        history_write_cutoff_fences_commits,
        history_write_cutoff_races_a_commit,
        opaque_credentials_are_seen_store_wide,
    );
}

#[tokio::test]
async fn write_cutoff_only_rises() {
    in_isolated_postgres(|backend| async move {
        let keys = sid_storage::PgHistoryKeyStore::new(backend.pool().clone());
        keys.migrate().await.expect("history key migrations");
        sid_plugin::conformance::history_key_store::write_cutoff_only_rises(&keys).await
    })
    .await;
}

// ─── History evaluator's key store ───

/// The evaluator's store over the same test database, with its own
/// migrations applied.
/// The evaluator's store in a schema of its own, for a scenario that cannot
/// keep to its own rows: compaction removes every fence older than a time,
/// whoever wrote it. Dropped by [`drop_schema`] when the scenario ends.
async fn isolated_key_store() -> (sid_storage::PgHistoryKeyStore, String) {
    let schema = format!("hk_{}", uuid::Uuid::now_v7().simple());
    let backend = setup().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
        .execute(backend.pool())
        .await
        .unwrap();
    let url = database_url();
    let separator = if url.contains('?') { '&' } else { '?' };
    let store = sid_storage::PgHistoryKeyStore::connect(&format!(
        "{url}{separator}options=-c%20search_path%3D{schema}"
    ))
    .await
    .unwrap();
    store.migrate().await.unwrap();
    (store, schema)
}

async fn drop_schema(schema: &str) {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA \"{schema}\" CASCADE"
    )))
    .execute(setup().await.pool())
    .await
    .unwrap();
}

async fn key_store() -> sid_storage::PgHistoryKeyStore {
    let backend = setup().await;
    sid_storage::migrator::run_history_key_migrations(backend.pool())
        .await
        .expect("Failed to run history key migrations");
    sid_storage::PgHistoryKeyStore::new(backend.pool().clone())
}

/// Run history key store conformance `scenario` against the shared store.
macro_rules! history_key_store {
    ($($scenario:ident),* $(,)?) => {$(
        #[tokio::test]
        async fn $scenario() {
            sid_plugin::conformance::history_key_store::$scenario(&key_store().await).await;
        }
    )*};
}

history_key_store!(
    first_epoch_never_resets_a_history,
    epoch_is_ensured_once,
    ensures_of_a_known_owner_agree,
    owner_domains_are_separate,
    epoch_rotation,
    window_selects_without_retiring,
    lifecycle_follows_the_live_set,
    stale_live_set_cannot_retire,
    key_archive_round_trip,
    abandoned_enrollment_is_reclaimed,
    cleanup_races_preparation,
    key_versions_are_insert_only,
);

/// Run history key store conformance `scenario` against a store of its own:
/// it changes store-wide state.
macro_rules! history_key_store_isolated {
    ($($scenario:ident),* $(,)?) => {$(
        #[tokio::test]
        async fn $scenario() {
            let (store, schema) = isolated_key_store().await;
            sid_plugin::conformance::history_key_store::$scenario(&store).await;
            drop_schema(&schema).await;
        }
    )*};
}

// `key_records_round_trip` exports and imports every record of the store:
// another scenario's abandoned or purged owner written in between is a
// record the import was not given.
history_key_store_isolated!(
    abandoned_fences_are_compacted,
    purged_owner_keeps_nothing,
    key_records_round_trip,
);

// ─── User directory query ───

/// Seed plain profiles until `backend` holds at least `n`, in one statement
/// and without audit: a scenario that needs only their number does not pay
/// for ten thousand audited writes. Every field but the id is that of a new
/// profile.
async fn seed_profiles(backend: &PostgresBackend, n: u64) {
    let shortfall = n.saturating_sub(backend.count_profiles().await.unwrap());
    let like = sid_core::models::Profile::new(None::<String>);
    sqlx::query(
        "INSERT INTO profiles (
            id, profile_type, roles, status, visibility, max_assurance,
            migration_pending, created_at, updated_at
         )
         SELECT uuidv7(), $2, $3, $4, $5, $6, $7, now(), now()
         FROM generate_series(1, $1)",
    )
    .bind(i64::try_from(shortfall).unwrap())
    .bind(like.profile_type.as_str())
    .bind(like.roles.join(" "))
    .bind(like.status.as_str())
    .bind(like.visibility.as_str())
    .bind(like.max_assurance.as_str())
    .bind(like.migration_pending)
    .execute(backend.pool())
    .await
    .unwrap();
}

#[tokio::test]
async fn test_directory_finds_a_user_beyond_ten_thousand() {
    let backend = setup().await;
    seed_profiles(&backend, common::directory_query::DIRECTORY_BEYOND).await;
    common::directory_query::test_directory_finds_a_user_beyond_ten_thousand(&backend).await;
}

// ─── Client and resource registry conformance ───

/// Run registry conformance `scenario` against this backend.
macro_rules! client_registry {
    ($($scenario:ident),* $(,)?) => {$(
        #[tokio::test]
        async fn $scenario() {
            let backend = setup().await;
            sid_plugin::conformance::client_registry::$scenario(
                &common::registry_conformance::AdminRegistry(&backend),
            )
            .await;
        }
    )*};
}

mod client_registry {
    use super::*;

    client_registry!(
        client_found_by_id,
        resource_found_by_id_and_indicator,
        retired_resource_still_found,
        resource_updated_only_at_its_read_revision,
        resource_access_exact,
    );
}

// ─── Grant store conformance ───

/// Run grant store conformance `scenario` against this backend.
macro_rules! grant_store {
    ($($scenario:ident),* $(,)?) => {$(
        #[tokio::test]
        async fn $scenario() {
            let backend = setup().await;
            sid_plugin::conformance::grant_store::$scenario(
                &common::grant_conformance::ProfileGrants::postgres(&backend),
            )
            .await;
        }
    )*};
}

/// Run entry connection store conformance `scenario` in an installation of
/// its own: every scenario starts from a store that holds no connection.
macro_rules! entry_connection_store {
    ($($scenario:ident),* $(,)?) => {$(
        #[tokio::test]
        async fn $scenario() {
            in_isolated_postgres(|backend| async move {
                sid_plugin::conformance::entry_connection_store::$scenario(&backend).await
            })
            .await;
        }
    )*};
}

entry_connection_store!(
    a_connection_reads_back_as_stored,
    one_issuer_has_one_connection,
    connections_are_listed_in_one_order,
    a_change_applies_over_the_revision_it_read,
    a_change_never_alters_the_registration,
    a_removal_applies_over_the_revision_it_read,
    connection_writes_move_the_login_policy_epoch,
    concurrent_writers_end_at_one_state,
);

/// Run platform CA store conformance `scenario` in an installation of its
/// own: the admitted set is one per database, and every scenario starts from
/// a store that holds none.
macro_rules! platform_ca_store {
    ($($scenario:ident),* $(,)?) => {$(
        #[tokio::test]
        async fn $scenario() {
            in_isolated_postgres(|backend| async move {
                sid_plugin::conformance::platform_ca_store::$scenario(&backend).await
            })
            .await;
        }
    )*};
}

platform_ca_store!(
    anchors_follow_the_published_states,
    a_set_past_its_refresh_time_still_anchors,
    what_is_held_only_narrows,
    an_earlier_signed_set_of_the_held_revision_is_stale,
    only_the_held_revision_anchors,
    an_anchor_answers_for_the_cas_it_issued,
    a_revocation_seen_once_stays,
    status_is_per_generation,
    status_belongs_to_its_generation_certificate,
    a_generation_keeps_its_certificate,
    concurrent_applies_never_widen,
    an_older_set_racing_a_newer_one_leaves_nothing,
    issuer_status_is_evidence_only_in_its_time,
    an_issuers_revocation_seen_once_stays,
    concurrent_issuer_status_keeps_the_newest,
);

#[tokio::test]
async fn a_move_keeps_every_narrowing() {
    in_isolated_postgres(|from| async move {
        in_isolated_postgres(|to| async move {
            sid_plugin::conformance::platform_ca_store::a_move_keeps_every_narrowing(&from, &to)
                .await
        })
        .await
    })
    .await;
}

/// Two changes at once remove the assignment that authorizes them, in an
/// installation with no administrator to queue on: one commits, the other is
/// refused as deciding on what is gone. Both are stopped at that assignment.
/// Bug prevented: each held it shared from its fence and waited for the other
/// to remove it, so PostgreSQL aborted one of them with a storage error.
#[tokio::test]
async fn concurrent_removals_of_their_own_authority_never_deadlock() {
    use sid_core::models::{
        AssignmentFence, AssignmentSet, AssignmentSetChange, AuthorityBasis, ProjectId, Role,
        RoleAssignment, RoleAssignmentPrincipal,
    };
    use sid_plugin::conformance::backend::{create_test_profile, test_audit};
    in_isolated_postgres(|backend| async move {
        backend.ensure_system_project(test_audit()).await.unwrap();
        let mut role = Role::new(ProjectId::SYSTEM, "documents", "Documents");
        role.permissions = vec!["documents:read".into()];
        backend.create_role(&role, test_audit()).await.unwrap();

        for replaces in [true, false] {
            let holder = create_test_profile(&format!("holder_{replaces}"));
            backend.create_profile(&holder, test_audit()).await.unwrap();
            let held = RoleAssignment::new(RoleAssignmentPrincipal::Profile(holder.id), role.id);
            backend
                .create_role_assignment(&held, test_audit())
                .await
                .unwrap();
            let set = AssignmentSet::of(&held);
            let (revision, _) = backend.role_assignment_set(&set).await.unwrap();
            let fence = AssignmentFence {
                basis: AuthorityBasis {
                    assignment: held.id,
                    revision: 0,
                    member: None,
                },
                role: (role.id, role.permissions.iter().cloned().collect()),
                recipient_membership: None,
            };

            let mut stopped = backend.pool().begin().await.unwrap();
            sqlx::query("SELECT 1 FROM role_assignments WHERE id = $1 FOR UPDATE")
                .bind(held.id)
                .execute(&mut *stopped)
                .await
                .unwrap();
            let changes: Vec<_> = (0..2)
                .map(|_| {
                    let (backend, set, fence) = (backend.clone(), set.clone(), fence.clone());
                    let removed = held.id;
                    tokio::spawn(async move {
                        if !replaces {
                            return backend
                                .delete_role_assignment_fenced(removed, &fence, test_audit())
                                .await;
                        }
                        let change = AssignmentSetChange {
                            set,
                            expected_revision: revision,
                            create: vec![],
                            delete: vec![(removed, fence)],
                            hold: vec![],
                        };
                        backend
                            .replace_role_assignments(&change, test_audit())
                            .await
                            .map(|_| true)
                    })
                })
                .collect();
            until_waiting(&backend, 2).await;
            stopped.commit().await.unwrap();

            let mut committed = 0;
            for change in changes {
                match change.await.unwrap() {
                    Ok(true) => committed += 1,
                    Ok(false)
                    | Err(
                        sid_core::Error::Fenced(_) | sid_core::Error::AssignmentSetChanged { .. },
                    ) => {}
                    Err(other) => panic!("replaces: {replaces}: {other}"),
                }
            }
            assert_eq!(committed, 1, "replaces: {replaces}");
        }
    })
    .await;
}

/// Waits until `count` connections of the test's own database wait for a lock.
async fn until_waiting(backend: &PostgresBackend, count: i64) {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity
                 WHERE datname = current_database() AND wait_event_type = 'Lock'",
            )
            .fetch_one(backend.pool())
            .await
            .unwrap();
            if waiting == count {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the changes wait for a lock");
}

/// A role is edited while an assignment of it is removed, the editor's
/// authority being that very assignment or an administrator's: the removal
/// commits, and the edit commits or is refused for its lost authority. The
/// removal is stopped at the assignment authorizing it, before the edit
/// starts. Bug prevented: the removal locked the assignments before the role
/// and the edit the role before its assignment, so each waited for the other
/// and PostgreSQL aborted one of them.
#[tokio::test]
async fn a_removal_never_deadlocks_with_an_edit_of_its_role() {
    use sid_core::models::{
        AssignmentFence, AssignmentSet, AssignmentSetChange, AuthorityBasis, INSTALLATION_SCOPE,
        ProjectId, Role, RoleAssignment, RoleAssignmentPrincipal, RoleEditFence,
    };
    use sid_plugin::conformance::backend::{create_test_profile, test_audit};
    in_isolated_postgres(|backend| async move {
        backend.ensure_system_project(test_audit()).await.unwrap();
        let mut role = Role::new(ProjectId::SYSTEM, "documents", "Documents");
        role.permissions = vec!["documents:read".into()];
        let managers = Role::new(ProjectId::SYSTEM, "managers", "Managers");
        for created in [&role, &managers] {
            backend.create_role(created, test_audit()).await.unwrap();
        }
        let assigned = async |name: &str, role: &Role, scope: Option<&str>| {
            let profile = create_test_profile(name);
            backend
                .create_profile(&profile, test_audit())
                .await
                .unwrap();
            let mut assignment =
                RoleAssignment::new(RoleAssignmentPrincipal::Profile(profile.id), role.id);
            assignment.scope = scope.map(Into::into);
            backend
                .create_role_assignment(&assignment, test_audit())
                .await
                .unwrap();
            assignment
        };
        let basis = |assignment: &RoleAssignment| AuthorityBasis {
            assignment: assignment.id,
            revision: 0,
            member: None,
        };
        let remover = assigned("remover", &managers, None).await;

        for (administrator, replaces) in
            [(false, true), (false, false), (true, true), (true, false)]
        {
            let case = format!("administrator: {administrator}, replaces: {replaces}");
            let held = assigned(&format!("held_{administrator}_{replaces}"), &role, None).await;
            let editor = if administrator {
                let administers = Role::installation_administrator();
                if backend.get_role(administers.id).await.unwrap().is_none() {
                    backend
                        .create_role(&administers, test_audit())
                        .await
                        .unwrap();
                }
                let name = format!("administrator_{replaces}");
                assigned(&name, &administers, Some(INSTALLATION_SCOPE)).await
            } else {
                held.clone()
            };
            let fence = AssignmentFence {
                basis: basis(&remover),
                role: (role.id, role.permissions.iter().cloned().collect()),
                recipient_membership: None,
            };
            let set = AssignmentSet::of(&held);
            let (expected_revision, _) = backend.role_assignment_set(&set).await.unwrap();

            let mut stopped = backend.pool().begin().await.unwrap();
            sqlx::query("SELECT 1 FROM role_assignments WHERE id = $1 FOR UPDATE")
                .bind(remover.id)
                .execute(&mut *stopped)
                .await
                .unwrap();
            let removing = backend.clone();
            let removed = held.id;
            let removal = tokio::spawn(async move {
                if !replaces {
                    return removing
                        .delete_role_assignment_fenced(removed, &fence, test_audit())
                        .await;
                }
                let change = AssignmentSetChange {
                    set,
                    expected_revision,
                    create: vec![],
                    delete: vec![(removed, fence)],
                    hold: vec![],
                };
                removing
                    .replace_role_assignments(&change, test_audit())
                    .await
                    .map(|_| true)
            });
            until_waiting(&backend, 1).await;
            let editing = backend.clone();
            let mut edited = backend.get_role(role.id).await.unwrap().unwrap();
            edited.name = case.clone();
            let authority = RoleEditFence {
                authority: basis(&editor),
                bounded: None,
            };
            let edit = tokio::spawn(async move {
                editing
                    .update_role_fenced(&edited, &authority, test_audit())
                    .await
            });
            until_waiting(&backend, 2).await;
            stopped.commit().await.unwrap();

            assert!(removal.await.unwrap().expect(&case), "{case}");
            match edit.await.unwrap() {
                Ok(true) if administrator => {}
                Err(sid_core::Error::Fenced(_)) if !administrator => {}
                other => panic!("{case}: {other:?}"),
            }
        }
    })
    .await;
}

/// Bug prevented: a set replacement locked the set's revision before the
/// assignments it removes, the reverse of a single removal (the assignment,
/// then its set from the trigger): with a removal of the same assignment
/// between, each waited for the other and PostgreSQL aborted one of them.
#[tokio::test]
async fn a_replacement_never_deadlocks_with_a_removal_of_its_assignment() {
    use sid_core::models::{
        AdminEnvelope, AdminOperation, AssignmentFence, AssignmentSet, AssignmentSetChange,
        AuthorityBasis, ProjectId, RecipientKind, Role, RoleAssignment, RoleAssignmentPrincipal,
    };
    use sid_plugin::conformance::backend::{create_test_profile, test_audit};
    let tag = uuid::Uuid::now_v7().simple().to_string();
    let schema = format!("sets_{tag}");
    // The replacement's connections are found by this name while they wait.
    let application = format!("sets{tag}");
    let url = format!("{}?application_name={application}", database_url());
    let backend = PostgresBackend::new(&url, Some(schema.clone()))
        .await
        .expect("Failed to connect to PostgreSQL. Is the database running?");
    sid_storage::migrator::run_migrations(backend.pool(), Some(&schema))
        .await
        .expect("Failed to run migrations");
    backend.ensure_system_project(test_audit()).await.unwrap();
    let mut role = Role::new(ProjectId::SYSTEM, format!("k{tag}"), format!("n{tag}"));
    role.permissions = vec!["documents:read".into()];
    backend.create_role(&role, test_audit()).await.unwrap();
    let administrator = Role::new(ProjectId::SYSTEM, format!("a{tag}"), format!("m{tag}"));
    backend
        .create_role(&administrator, test_audit())
        .await
        .unwrap();
    let grantor = create_test_profile(&format!("g{tag}"));
    let holder = create_test_profile(&format!("h{tag}"));
    for profile in [&grantor, &holder] {
        backend.create_profile(profile, test_audit()).await.unwrap();
    }
    let basis = RoleAssignment::new(
        RoleAssignmentPrincipal::Profile(grantor.id),
        administrator.id,
    )
    .administering(AdminEnvelope {
        operations: [AdminOperation::Assign, AdminOperation::Revoke].into(),
        roles: [role.id].into(),
        permission_ceiling: ["documents:read".to_string()].into(),
        recipient_kinds: [RecipientKind::Profile].into(),
        recipient_group: None,
        max_validity_secs: None,
    });
    backend
        .create_role_assignment(&basis, test_audit())
        .await
        .unwrap();
    let held = RoleAssignment::new(RoleAssignmentPrincipal::Profile(holder.id), role.id);
    backend
        .create_role_assignment(&held, test_audit())
        .await
        .unwrap();
    let set = AssignmentSet::of(&held);
    let (revision, _) = backend.role_assignment_set(&set).await.unwrap();
    let fence = AssignmentFence {
        basis: AuthorityBasis {
            assignment: basis.id,
            revision: 0,
            member: None,
        },
        role: (role.id, role.permissions.iter().cloned().collect()),
        recipient_membership: None,
    };
    let change = AssignmentSetChange {
        set: set.clone(),
        expected_revision: revision,
        create: vec![],
        delete: vec![(held.id, fence)],
        hold: vec![],
    };

    // A removal holds the assignment, as its DELETE does first.
    let mut removal = backend.pool().begin().await.unwrap();
    sqlx::query("SELECT 1 FROM role_assignments WHERE id = $1 FOR UPDATE")
        .bind(held.id)
        .execute(&mut *removal)
        .await
        .unwrap();
    let replacing = backend.clone();
    let replacement = tokio::spawn(async move {
        replacing
            .replace_role_assignments(&change, test_audit())
            .await
    });
    // The replacement waits for a lock the removal holds.
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity
                 WHERE application_name = $1 AND wait_event_type = 'Lock'",
            )
            .bind(&application)
            .fetch_one(backend.pool())
            .await
            .unwrap();
            if waiting > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the replacement waits for the removal");
    // The removal then takes the set's revision, as its trigger does.
    sqlx::query(
        "UPDATE role_assignment_sets SET revision = revision
         WHERE set_key = role_assignment_set_key($1, NULL, NULL, NULL, NULL, NULL)",
    )
    .bind(holder.id)
    .execute(&mut *removal)
    .await
    .expect("the removal is not aborted");
    removal.commit().await.unwrap();
    assert_eq!(
        replacement.await.unwrap().expect("the replacement commits"),
        revision + 1
    );
}

/// Run grant store conformance `scenario` against this backend in an
/// installation of its own: the login-policy epoch is one per database, and
/// no other scenario advances it.
macro_rules! grant_store_isolated {
    ($($scenario:ident),* $(,)?) => {$(
        #[tokio::test]
        async fn $scenario() {
            in_isolated_postgres(|backend| async move {
                sid_plugin::conformance::grant_store::$scenario(
                    &common::grant_conformance::ProfileGrants::postgres(&backend),
                )
                .await
            })
            .await;
        }
    )*};
}

mod grant_store {
    use super::*;

    grant_store_isolated!(
        session_commits_only_under_the_current_login_policy,
        auth_code_commits_only_under_the_current_login_policy,
        a_policy_write_serializes_with_its_sessions,
    );

    grant_store!(
        session_refused_once_its_owner_is_suspended,
        a_pending_context_takes_no_session_slot,
        a_pending_context_evicts_no_session,
        a_pending_context_completes_once,
        an_expired_pending_context_completes_nothing,
        a_pending_completion_binds_its_passkey_only_with_its_session,
        a_login_policy_fence_is_never_ignored,
        an_assignment_proof_is_never_ignored,
        an_upstream_link_proof_is_never_ignored,
        a_session_commits_only_under_its_current_assignment,
        a_reference_session_commits_only_while_its_snapshot_holds,
        session_refused_after_its_password_changed,
        session_fence_is_the_owners_credential,
        session_fence_serializes_with_a_reset,
        session_fence_serializes_with_a_revocation,
        session_create_never_replaces,
        session_end,
        sessions_listed_per_owner,
        session_end_ends_what_it_authenticated,
        session_end_takes_refresh_tokens,
        session_limit_evicts_oldest,
        session_found_by_browser_secret,
        touch_session_keeps_latest_activity,
        auth_code_roundtrip,
        auth_code_needs_its_authorizing_session,
        auth_code_redeem_once,
        auth_code_concurrent_redeem,
        refresh_token_roundtrip,
        rotate_refresh_token,
        rotate_after_sign_out_is_refused,
        concurrent_rotation,
        native_generation_names_its_credentials,
        native_generation_commits_with_its_session,
        native_generation_rotates_once,
        native_redelivery_ends_with_its_window,
        concurrent_native_rotation,
        native_generations_end_with_their_session,
        session_grants_move_as_stored,
        a_reported_session_is_listed_and_an_unreported_one_is_not,
        only_the_sessions_client_reports_it,
        a_signed_out_session_stays_signed_out,
        concurrent_reports_of_one_session_store_it_once,
    );
}

/// A native generation of session `session` with one credential.
fn native_generation(session: sid_core::models::SessionId) -> sid_core::models::NativeGeneration {
    sid_core::models::NativeGeneration {
        id: uuid::Uuid::now_v7(),
        session_id: session,
        key_jkt: "jkt-lock-order".into(),
        credential_hashes: vec![uuid::Uuid::new_v4().as_bytes().repeat(2)],
        expires_at: jiff::Timestamp::now() + jiff::SignedDuration::from_hours(24),
        created_at: jiff::Timestamp::now(),
    }
}

/// Regression guard: a native rotation waits for its session's end already
/// in progress instead of deadlocking with it. The end holds the session's
/// row and deletes it, cascading to the generations; a rotation that locked
/// its generation before the session would wait on the end while the
/// cascade waits on the rotation, and PostgreSQL would abort one of them,
/// leaving a revoked session active.
#[tokio::test]
async fn test_native_rotation_waits_for_its_sessions_end() {
    use sid_core::models::{NativeExchange, NativeRotation, NativeRotationOutcome};
    use sid_plugin::GrantStore;

    let backend = setup().await;
    let profile = common::create_test_profile("native-lock");
    backend
        .create_profile(&profile, common::test_audit())
        .await
        .unwrap();
    let session = common::create_test_session(profile.id);
    let first = native_generation(session.id);
    backend
        .create_session_atomic(
            &session,
            0,
            None,
            common::test_audit().issuing(first.clone()),
        )
        .await
        .unwrap();

    // The end, as the session store runs it: the session's row first.
    let mut end = backend.pool().begin().await.unwrap();
    sqlx::query("SELECT 1 FROM sessions WHERE id = $1 FOR UPDATE")
        .bind(session.id)
        .execute(&mut *end)
        .await
        .unwrap();
    let rotating = {
        let backend = backend.clone();
        let session = session.id;
        tokio::spawn(async move {
            let successor = native_generation(session);
            backend
                .rotate_native_generation(
                    NativeRotation {
                        presented: first.id,
                        exchange: NativeExchange::from_bytes(uuid::Uuid::new_v4().as_bytes())
                            .unwrap(),
                        successor: &successor,
                        sealed: b"sealed",
                        redeliver_until: jiff::Timestamp::now()
                            + jiff::SignedDuration::from_secs(30),
                    },
                    common::test_audit(),
                )
                .await
        })
    };
    // The rotation takes whatever it locks first while the end holds the row.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    sqlx::query("DELETE FROM sessions WHERE id = $1")
        .bind(session.id)
        .execute(&mut *end)
        .await
        .expect("the session's end is not aborted");
    end.commit().await.unwrap();
    assert_eq!(
        rotating
            .await
            .unwrap()
            .expect("the rotation is not aborted"),
        NativeRotationOutcome::Ended
    );
}

// ─── Audit chain (shared) ───

#[tokio::test]
async fn test_audit_chain_concurrent_appends() {
    let backend = setup().await;
    common::test_audit_chain_concurrent_appends(std::sync::Arc::new(
        sid_storage::audit_log::PostgresAuditLog::new(backend.pool().clone()),
    ))
    .await;
}

#[tokio::test]
async fn test_audit_actor_types_round_trip() {
    let backend = setup().await;
    let log = sid_storage::audit_log::PostgresAuditLog::new(backend.pool().clone());
    common::audit_retention::test_audit_actor_types_round_trip(&log).await;
}

#[tokio::test]
async fn test_audit_retention_keeps_chains_verifiable() {
    // Retention drops every month of its installation that ended before the
    // cut, whoever wrote it: in the shared database it would race the
    // scenarios that create and drop months there, so it runs in its own.
    in_isolated_postgres(|backend| async move {
        let pool = backend.pool().clone();
        let log = sid_storage::audit_log::PostgresAuditLog::new(pool.clone());
        common::audit_retention::test_audit_retention_keeps_chains_verifiable(
            &backend,
            &log,
            |r: sid_core::models::audit::AuditRecord| {
                let pool = pool.clone();
                async move {
                    sqlx::query(
                        "INSERT INTO audit_records (id, timestamp, chain_id, sequence,
                                actor_id, actor_type, action, resource, outcome, metadata,
                                ip_address, device_id, prev_hash, hash)
                             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13,
                                $14)",
                    )
                    .bind(&r.id)
                    .bind(jiff_sqlx::ToSqlx::to_sqlx(r.timestamp))
                    .bind(&r.chain_id)
                    .bind(r.sequence as i64)
                    .bind(&r.actor_id)
                    .bind(r.actor_type.to_string())
                    .bind(&r.action)
                    .bind(&r.resource)
                    .bind(r.outcome.to_string())
                    .bind(&r.metadata)
                    .bind(r.ip_address)
                    .bind(&r.device_id)
                    .bind(r.prev_hash.as_bytes().as_slice())
                    .bind(r.hash.as_bytes().as_slice())
                    .execute(&pool)
                    .await
                    .unwrap();
                }
            },
        )
        .await;
    })
    .await;
}

/// Retention works on the installation's own schema: an expired partition
/// that only another installation's schema in the same database holds is
/// neither listed nor dropped, and does not fail this installation's run.
/// Partitions were listed by bare table name across every schema, so the
/// other schema's month was counted in this one's and the run failed.
#[tokio::test]
async fn test_audit_retention_stays_in_its_schema() {
    let (own, own_schema) = schema_installation("retention_own").await;
    let (other, other_schema) = schema_installation("retention_other").await;
    let outcome = tokio::spawn({
        let (own, other, other_schema) = (own.clone(), other.clone(), other_schema.clone());
        async move {
            let month = jiff::civil::date(2001, 1, 1);
            assert!(other.ensure_audit_partition(month).await.unwrap());

            let cut_before = "2002-01-01T00:00:00Z".parse::<jiff::Timestamp>().unwrap();
            own.drop_expired_audit_records(cut_before, common::test_audit())
                .await
                .expect("retention of this installation's schema");

            let kept: Option<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT to_regclass('\"{other_schema}\".audit_records_2001_01')::text"
            )))
            .fetch_one(other.pool())
            .await
            .unwrap();
            assert!(kept.is_some(), "another schema's partition was dropped");
        }
    })
    .await;
    drop_schema_installation(&other, &other_schema, Ok(())).await;
    drop_schema_installation(&own, &own_schema, outcome).await;
}

/// A month's partition is created in the installation's own schema even when
/// another installation's schema in the same database already has that
/// month. The existence check matched the bare partition name in any schema,
/// so this installation got no partition for the month.
#[tokio::test]
async fn test_audit_partition_is_created_in_its_schema() {
    let (own, own_schema) = schema_installation("partition_own").await;
    let (other, other_schema) = schema_installation("partition_other").await;
    let outcome = tokio::spawn({
        let (own, other, own_schema) = (own.clone(), other.clone(), own_schema.clone());
        async move {
            let month = jiff::civil::date(2001, 1, 1);
            assert!(other.ensure_audit_partition(month).await.unwrap());

            assert!(
                own.ensure_audit_partition(month).await.unwrap(),
                "reported as already existing"
            );
            let created: Option<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT to_regclass('\"{own_schema}\".audit_records_2001_01')::text"
            )))
            .fetch_one(own.pool())
            .await
            .unwrap();
            assert!(created.is_some(), "no partition in this schema");
            assert!(!own.ensure_audit_partition(month).await.unwrap());
        }
    })
    .await;
    drop_schema_installation(&other, &other_schema, Ok(())).await;
    drop_schema_installation(&own, &own_schema, outcome).await;
}

/// A month's partition is created in the installation's own schema even when
/// `public`, which follows it on the search path, already has that month.
/// The existence check resolved the bare partition name through the search
/// path, found `public`'s and created nothing here.
#[tokio::test]
async fn test_audit_partition_ignores_public_on_the_search_path() {
    let shared = setup().await;
    let (own, own_schema) = schema_installation("partition_public").await;
    let outcome = tokio::spawn({
        let (own, own_schema, shared) = (own.clone(), own_schema.clone(), shared.clone());
        async move {
            // A month no other scenario uses, so the shared schema's partition
            // is this test's own.
            let month = jiff::civil::date(1999, 7, 1);
            shared.ensure_audit_partition(month).await.unwrap();
            let created = own.ensure_audit_partition(month).await.unwrap();
            let in_own: Option<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT to_regclass('\"{own_schema}\".audit_records_1999_07')::text"
            )))
            .fetch_one(own.pool())
            .await
            .unwrap();
            sqlx::query("DROP TABLE IF EXISTS public.audit_records_1999_07")
                .execute(shared.pool())
                .await
                .unwrap();
            assert!(created, "reported as already existing");
            assert!(in_own.is_some(), "no partition in this schema");
        }
    })
    .await;
    drop_schema_installation(&own, &own_schema, outcome).await;
}

/// An installation in a schema of its own resolves its names there only: a
/// table that exists only in `public` is not one of its tables. With
/// `public` on the search path an unqualified name missing from the schema
/// reached the host's or another installation's table of that name.
#[tokio::test]
async fn test_a_schema_installation_does_not_resolve_public_tables() {
    let shared = setup().await;
    let (own, own_schema) = schema_installation("no_public").await;
    let table = format!("only_public_{}", uuid::Uuid::now_v7().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE TABLE public.\"{table}\" (id INT)"
    )))
    .execute(shared.pool())
    .await
    .unwrap();
    let outcome = tokio::spawn({
        let (own, table) = (own.clone(), table.clone());
        async move {
            let read = sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT count(*) FROM \"{table}\""
            )))
            .fetch_one(own.pool())
            .await;
            let code = read
                .expect_err("a public table resolved in the installation's schema")
                .as_database_error()
                .and_then(|e| e.code().map(|c| c.into_owned()));
            // 42P01: undefined_table.
            assert_eq!(code.as_deref(), Some("42P01"));
        }
    })
    .await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP TABLE public.\"{table}\""
    )))
    .execute(shared.pool())
    .await
    .unwrap();
    drop_schema_installation(&own, &own_schema, outcome).await;
}

/// Migrations into a schema land in it even when the connection the path
/// was set on is not the one they run on. The migrator set the path on one
/// pooled connection and migrated on another it acquired.
#[tokio::test]
async fn test_migrations_land_in_their_schema_on_any_connection() {
    let shared = setup().await;
    let schema = format!("own_conn_{}", uuid::Uuid::now_v7().simple());
    // Every released connection is closed, so no setting outlives the
    // statement that made it.
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .after_release(|_conn, _meta| Box::pin(async { Ok(false) }))
        .connect(&database_url())
        .await
        .unwrap();
    let migrated = sid_storage::migrator::run_migrations(&pool, Some(&schema)).await;
    let in_schema: Option<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT to_regclass('\"{schema}\".profiles')::text"
    )))
    .fetch_one(shared.pool())
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA \"{schema}\" CASCADE"
    )))
    .execute(shared.pool())
    .await
    .unwrap();
    migrated.unwrap();
    assert!(
        in_schema.is_some(),
        "the migrations did not land in the schema"
    );
}

/// A host keeps the audit partitions of an installation schema it prepared:
/// this and next month's partitions land in that schema, a repeat changes
/// nothing, and the connection's path is restored after the transaction.
/// Bug prevented: the installation's own role, which may create no table,
/// was the only one that ever prepared them.
#[tokio::test]
async fn test_a_host_prepares_an_installation_schemas_audit_partitions() {
    use sqlx::Connection;

    let shared = setup().await;
    let mut conn = shared.pool().acquire().await.unwrap();
    let schema = format!("audit_host_{}", uuid::Uuid::now_v7().simple());
    let mut tx = conn.begin().await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
        .execute(&mut *tx)
        .await
        .unwrap();
    sid_storage::migrator::migrate_schema_in(&mut tx, &schema)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let path_before: String = sqlx::query_scalar("SELECT current_setting('search_path')")
        .fetch_one(&mut *conn)
        .await
        .unwrap();

    let now = jiff::Timestamp::now();
    let this = now
        .to_zoned_datetime(jiff::tz::TimeZone::UTC)
        .date()
        .first_of_month();
    let next = this.checked_add(jiff::Span::new().months(1)).unwrap();
    for _ in 0..2 {
        let mut tx = conn.begin().await.unwrap();
        sid_storage::postgres::PgAuditStore::prepare_partitions_in(&mut tx, &schema, now)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    let partition = |month: jiff::civil::Date| {
        format!(
            "SELECT to_regclass('\"{schema}\".audit_records_{:04}_{:02}')::text",
            month.year(),
            month.month()
        )
    };
    let mut found = Vec::new();
    for month in [this, next] {
        let name: Option<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(partition(month)))
            .fetch_one(&mut *conn)
            .await
            .unwrap();
        found.push(name);
    }
    let path_after: String = sqlx::query_scalar("SELECT current_setting('search_path')")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA \"{schema}\" CASCADE"
    )))
    .execute(&mut *conn)
    .await
    .unwrap();
    assert!(found.iter().all(Option::is_some), "{found:?}");
    assert_eq!(path_after, path_before);
}

/// The engine's schema applied inside a host's transaction lands in the new
/// schema with its migration record when the transaction commits, leaves
/// nothing when it rolls back, and leaves the connection's path as it was.
#[tokio::test]
async fn test_the_engine_schema_applies_inside_a_host_transaction() {
    use sqlx::Connection;

    let shared = setup().await;
    let mut conn = shared.pool().acquire().await.unwrap();
    let path_before: String = sqlx::query_scalar("SELECT current_setting('search_path')")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    let table_in = |schema: &str| {
        format!(
            "SELECT to_regclass('\"{schema}\".profiles')::text, to_regclass('\"{schema}\"._migrations')::text"
        )
    };

    let rolled_back = format!("in_tx_rb_{}", uuid::Uuid::now_v7().simple());
    let mut tx = conn.begin().await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE SCHEMA \"{rolled_back}\""
    )))
    .execute(&mut *tx)
    .await
    .unwrap();
    sid_storage::migrator::migrate_schema_in(&mut tx, &rolled_back)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    let (profiles, record): (Option<String>, Option<String>) =
        sqlx::query_as(sqlx::AssertSqlSafe(table_in(&rolled_back)))
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    assert!(
        profiles.is_none() && record.is_none(),
        "a rolled-back schema left tables"
    );

    let committed = format!("in_tx_ok_{}", uuid::Uuid::now_v7().simple());
    let mut tx = conn.begin().await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE SCHEMA \"{committed}\""
    )))
    .execute(&mut *tx)
    .await
    .unwrap();
    sid_storage::migrator::migrate_schema_in(&mut tx, &committed)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let (profiles, record): (Option<String>, Option<String>) =
        sqlx::query_as(sqlx::AssertSqlSafe(table_in(&committed)))
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    // The history evaluator's store an installation runs in its own
    // database: prepared with the schema, since the role an installation is
    // opened with may create nothing.
    let (epochs, history_record): (Option<String>, Option<String>) =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT to_regclass('\"{committed}\".history_key_epochs')::text, \
             to_regclass('\"{committed}\"._history_key_migrations')::text"
        )))
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    let path_after: String = sqlx::query_scalar("SELECT current_setting('search_path')")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA \"{committed}\" CASCADE"
    )))
    .execute(&mut *conn)
    .await
    .unwrap();
    assert!(
        profiles.is_some(),
        "no engine table in the committed schema"
    );
    assert!(
        record.is_some(),
        "no migration record in the committed schema"
    );
    assert!(
        epochs.is_some() && history_record.is_some(),
        "the history evaluator's store is missing from the committed schema"
    );
    assert_eq!(
        path_after, path_before,
        "the schema path outlived the transaction"
    );
}

/// An installation in a migrated schema of its own on the shared database,
/// for a scenario about installations sharing one database (shared-database
/// mode): what one does in its schema must not reach another's. A scenario
/// about one installation as a whole uses [`in_isolated_postgres`] instead.
async fn schema_installation(prefix: &str) -> (PostgresBackend, String) {
    let schema = format!("{prefix}_{}", uuid::Uuid::now_v7().simple());
    let backend = PostgresBackend::new(&database_url(), Some(schema.clone()))
        .await
        .expect("Failed to connect to PostgreSQL. Is the database running?");
    sid_storage::migrator::run_migrations(backend.pool(), Some(&schema))
        .await
        .expect("migrations in an isolated schema");
    (backend, schema)
}

/// Drop a [`schema_installation`], then report the scenario's outcome.
async fn drop_schema_installation(
    backend: &PostgresBackend,
    schema: &str,
    outcome: Result<(), tokio::task::JoinError>,
) {
    for statement in [
        format!("DROP SCHEMA \"{schema}\" CASCADE"),
        format!("DROP ROLE IF EXISTS \"{schema}_reader\""),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(backend.pool())
            .await
            .unwrap();
    }
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic.into_panic());
    }
}

// ─── Issuer store conformance ───

/// Run issuer store conformance `scenario`, each in an installation of its
/// own: the installation organization has exactly one local issuer.
macro_rules! issuer_store {
    ($($scenario:ident),* $(,)?) => {$(
        #[tokio::test]
        async fn $scenario() {
            in_isolated_postgres(|backend| async move {
                sid_plugin::conformance::issuer_store::$scenario(
                    &common::issuer_conformance::InstanceIssuers(&backend),
                )
                .await
            })
            .await;
        }
    )*};
}

mod issuer_store {
    use super::*;

    issuer_store!(
        issuer_provisioned_once,
        foreign_first_key_refused,
        unknown_handle_names_nothing,
        unknown_organization_refused,
        issuer_restored_as_stored,
        issuer_restore_never_replaces,
        a_handle_and_url_stay_their_issuers,
        a_standby_key_is_created_once,
        a_key_publication_is_recorded_once,
        a_standby_key_is_activated_once,
        two_prepared_keys_are_chosen_by_kid,
        each_algorithm_keeps_its_own_active_key,
    );
}

/// Runs in an installation of its own: it makes the installation invite-only.
#[tokio::test]
async fn test_invite_spent_once_by_concurrent_registrations() {
    in_isolated_postgres(|backend| async move {
        let log = sid_storage::audit_log::PostgresAuditLog::new(backend.pool().clone());
        common::enrollment_policy::test_invite_spent_once_by_concurrent_registrations(
            &backend, &log,
        )
        .await
    })
    .await;
}

/// A self-registration of a fresh username under the stored policy.
fn self_registration(name: &str) -> sid_core::models::NewRegistration {
    sid_core::models::NewRegistration::new(
        common::create_test_profile(name),
        sid_core::models::SignupIdentifier::Username(name),
        None,
    )
    .unwrap()
    .admitted_by(sid_core::models::EnrollmentGate {
        email: None,
        invite: None,
        mailbox_confirmed_by: None,
    })
}

/// The lock between a policy change and the registrations it governs is the
/// installation's own: a change held open in one schema holds back that
/// installation's registrations and no other installation's in the same
/// database (regression: one database-wide advisory lock stalled every
/// installation's signups behind any one's policy change).
#[tokio::test]
async fn test_enrollment_policy_lock_is_per_installation() {
    let (own, own_schema) = schema_installation("enrolllock_own").await;
    let (other, other_schema) = schema_installation("enrolllock_other").await;
    let outcome = tokio::spawn({
        let (own, other) = (own.clone(), other.clone());
        async move {
            let tag = uuid::Uuid::now_v7().simple().to_string();
            // A policy change in progress in `own`: the lock it holds until
            // it commits.
            let mut change = own.pool().begin().await.unwrap();
            sqlx::query("LOCK TABLE enrollment_policy IN SHARE ROW EXCLUSIVE MODE")
                .execute(&mut *change)
                .await
                .unwrap();

            let elsewhere_name = format!("lock_b_{}", &tag[..12]);
            let elsewhere = self_registration(&elsewhere_name);
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                other.register_profile(&elsewhere, common::test_audit()),
            )
            .await
            .expect("another installation's registration waited on this policy change")
            .unwrap();

            let here_name = format!("lock_a_{}", &tag[..12]);
            let here = self_registration(&here_name);
            assert!(
                tokio::time::timeout(
                    std::time::Duration::from_millis(500),
                    own.register_profile(&here, common::test_audit()),
                )
                .await
                .is_err(),
                "a registration did not wait for its installation's policy change"
            );
            change.rollback().await.unwrap();
        }
    })
    .await;
    drop_schema_installation(&other, &other_schema, Ok(())).await;
    drop_schema_installation(&own, &own_schema, outcome).await;
}

/// A replica of an older build inserting the first claim while the adoption
/// runs (no claim row exists yet to lock): the adoption waits for that
/// insertion and removes the claim, so none is left usable beside the
/// central policy. Runs in an installation of its own: an installation's
/// first claim.
#[tokio::test]
async fn test_adoption_serializes_with_first_claim_insertion() {
    use sid_core::models::{BootstrapPolicy, CentralAdoption, InstanceSecret};
    in_isolated_postgres(|backend| {
        async move {
            // The older replica's insertion, held open.
            let mut older = backend.pool().begin().await.unwrap();
            sqlx::query("INSERT INTO instance_secrets (name, sealed) VALUES ($1, $2)")
                .bind(InstanceSecret::AdminClaim.as_str())
                .bind(vec![7u8; 16])
                .execute(&mut *older)
                .await
                .unwrap();
            let adoption = tokio::spawn({
                let backend = backend.clone();
                async move { backend.adopt_central_management(common::test_audit()).await }
            });
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            older.commit().await.unwrap();

            assert_eq!(adoption.await.unwrap().unwrap(), CentralAdoption::Adopted);
            assert_eq!(
                backend.bootstrap_policy().await.unwrap(),
                BootstrapPolicy::CentrallyManaged
            );
            assert!(
                backend
                    .get_instance_secret(InstanceSecret::AdminClaim)
                    .await
                    .unwrap()
                    .is_none(),
                "a claim was left usable beside the central policy"
            );
        }
    })
    .await;
}

// ─── Durable work ───

/// Run work store conformance `scenario` against the store `$store` builds.
macro_rules! work_store {
    ($store:expr; $($scenario:ident),* $(,)?) => {$(
        #[tokio::test]
        async fn $scenario() {
            sid_plugin::conformance::work_store::$scenario(&$store).await;
        }
    )*};
}

/// The work store conformance, on the backend's own work store and on the
/// standalone one a service without the identity schema uses.
macro_rules! work_store_conformance {
    ($store:expr) => {
        work_store!(
            $store;
            enqueue_is_idempotent,
            concurrent_enqueue_stores_once,
            concurrent_enqueues_of_a_kind_are_all_stored,
            claim_carries_creation_and_due_times,
            ended_work_is_purged,
            work_of_a_kind_is_reported,
            live_lease_is_exclusive,
            lease_fences_stale_worker,
            retries_then_fails,
            dead_letter_alert_commits_with_failure,
            cancelled_work_ends_without_an_alert,
            failed_work_is_listed_from_the_latest,
            failed_work_of_one_instant_is_paged_by_id,
            replayed_failed_work_is_owed_one_more_attempt, plan_and_progress_reach_every_later_attempt,
            only_failed_work_in_its_validity_is_replayed,
            concurrent_replays_owe_one_attempt,
            expired_and_future_are_not_claimed,
            abandoned_last_attempt_fails,
            concurrent_claims_do_not_overlap,
            a_kind_named_twice_claims_each_item_once,
            export_import_round_trip,
            completion_commits_with_follow_up_work,
            stale_completion_owes_nothing,
            completions_together_are_fenced_one_by_one,
            completions_together_fence_each_claim_of_one_work,
            completion_owing_a_stored_child_keeps_it,
            concurrent_completions_owing_work_all_commit,
        );
    };
}

mod work_store_backend {
    use super::*;

    work_store_conformance!(setup().await);
}

mod work_store_standalone {
    use super::*;

    work_store_conformance!(work_store().await);
}

// ─── Background job locks (two instances: two pools on one database) ───

#[tokio::test]
async fn test_commit_survives_restart() {
    common::restart::test_commit_survives_restart(setup).await;
}

/// A batch read naming no profile answers nothing without the database,
/// whose pool is closed here: a read naming one fails.
/// Bug prevented: an empty batch ran its query, so a caller with nothing to
/// read failed on an unavailable database.
#[tokio::test]
async fn an_empty_batch_needs_no_database() {
    use sid_core::models::{ProfileId, RoleId};

    let backend = PostgresBackend::new(&database_url(), None)
        .await
        .expect("the test database");
    backend.pool().close().await;

    assert!(
        backend
            .profiles_by_ids(&[ProfileId::generate()])
            .await
            .is_err()
    );
    assert_eq!(backend.profiles_by_ids(&[]).await.unwrap(), []);
    assert!(
        backend
            .role_assignments_of_profiles(RoleId::generate(), &[])
            .await
            .unwrap()
            .is_empty()
    );
}

// ─── Instance namespaces (two schemas, each served by a login role of its own) ───

/// An instance whose schema is owned by a login role that holds no right on
/// any other instance's schema; its engine connects and migrates as that role.
/// The host prepares the schema and its reader role, which an account without
/// the database's CREATE and CREATEROLE rights cannot make.
struct OwnInstance {
    backend: PostgresBackend,
    schema: String,
    role: String,
    /// The test database's URL, signed in as `role`.
    url: String,
}

async fn own_instance(admin: &sqlx::PgPool, prefix: &str) -> OwnInstance {
    let schema = format!("{prefix}_{}", uuid::Uuid::now_v7().simple());
    let role = format!("{schema}_owner");
    let password = uuid::Uuid::new_v4().simple().to_string();
    for statement in [
        format!("CREATE ROLE \"{role}\" LOGIN PASSWORD '{password}'"),
        format!("CREATE SCHEMA \"{schema}\" AUTHORIZATION \"{role}\""),
        format!("CREATE ROLE \"{schema}_reader\" NOLOGIN"),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(admin)
            .await
            .unwrap();
    }
    let mut url = url::Url::parse(&database_url()).expect("the test database URL parses");
    url.set_username(&role).unwrap();
    url.set_password(Some(&password)).unwrap();
    let url: String = url.into();
    let backend = PostgresBackend::new(&url, Some(schema.clone()))
        .await
        .expect("the instance's role connects");
    sid_storage::migrator::run_migrations(backend.pool(), Some(&schema))
        .await
        .expect("the instance's role migrates its own schema");
    OwnInstance {
        backend,
        schema,
        role,
        url,
    }
}

async fn drop_own_instances(admin: &sqlx::PgPool, instances: Vec<OwnInstance>) {
    for instance in &instances {
        instance.backend.pool().close().await;
    }
    for instance in &instances {
        for statement in [
            format!("DROP SCHEMA \"{}\" CASCADE", instance.schema),
            format!("DROP ROLE \"{}_reader\"", instance.schema),
            format!("DROP ROLE \"{}\"", instance.role),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(statement))
                .execute(admin)
                .await
                .unwrap();
        }
    }
}

/// The database account of one instance reaching for another instance's
/// schema with plain SQL, past the engine.
struct ForeignSchema {
    pool: sqlx::PgPool,
    schema: String,
}

#[async_trait::async_trait]
impl common::namespace::NativeNamespaces for ForeignSchema {
    async fn reach(&self, access: common::namespace::Reach) -> common::namespace::Answer {
        use common::namespace::{Answer, Reach};
        let table = format!("\"{}\".profiles", self.schema);
        let result = match access {
            Reach::Read(id) => sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT id FROM {table} WHERE id = $1"
            )))
            .bind(id.into_uuid())
            .fetch_optional(&self.pool)
            .await
            .map(|_| ()),
            Reach::Query => sqlx::query(sqlx::AssertSqlSafe(format!("SELECT id FROM {table}")))
                .fetch_all(&self.pool)
                .await
                .map(|_| ()),
            Reach::Write(id) => sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE {table} SET given_name = 'changed' WHERE id = $1"
            )))
            .bind(id.into_uuid())
            .execute(&self.pool)
            .await
            .map(|_| ()),
        };
        match result {
            Ok(()) => Answer::Reached,
            // SQLSTATE 42501 insufficient_privilege: PostgreSQL refused the
            // role any right on the other schema.
            Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42501") => {
                Answer::Refused
            }
            Err(e) => panic!("the probe failed otherwise than refused: {e}"),
        }
    }
}

/// Due work on an instance's own schema, as a hosted site's store holds it:
/// the shared test schema holds other scenarios' work.
#[tokio::test]
async fn test_due_work_is_reported_on_its_own_schema() {
    let admin = setup().await;
    let own = own_instance(admin.pool(), "due").await;
    let outcome = tokio::spawn({
        let backend = own.backend.clone();
        async move {
            sid_plugin::conformance::work_store::due_work_is_reported_on_its_own_store(&backend)
                .await
        }
    })
    .await;
    drop_own_instances(admin.pool(), vec![own]).await;
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic.into_panic());
    }
}

#[tokio::test]
async fn test_instances_are_isolated() {
    let admin = setup().await;
    let a = own_instance(admin.pool(), "ns_a").await;
    let b = own_instance(admin.pool(), "ns_b").await;
    let outcome = tokio::spawn({
        let (a, b) = (a.backend.clone(), b.backend.clone());
        async move { common::namespace::test_instances_are_isolated(&a, &b).await }
    })
    .await;
    drop_own_instances(admin.pool(), vec![a, b]).await;
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic.into_panic());
    }
}

#[tokio::test]
async fn test_native_namespace_refuses_the_other_instance() {
    let admin = setup().await;
    let a = own_instance(admin.pool(), "nsn_a").await;
    let b = own_instance(admin.pool(), "nsn_b").await;
    let probe = ForeignSchema {
        pool: sqlx::PgPool::connect(&b.url).await.unwrap(),
        schema: a.schema.clone(),
    };
    let outcome = tokio::spawn({
        let a = a.backend.clone();
        async move {
            common::namespace::test_native_namespace_refuses_the_other_instance(&a, &probe).await;
            probe.pool.close().await;
        }
    })
    .await;
    drop_own_instances(admin.pool(), vec![a, b]).await;
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic.into_panic());
    }
}

/// `url` with its database replaced by `database`; its connection parameters
/// stay as they are.
fn with_database(url: &str, database: &str) -> String {
    let mut parsed = url::Url::parse(url).expect("the test database URL parses");
    parsed.set_path(database);
    parsed.into()
}

/// The database `url` names.
fn database_of(url: &str) -> String {
    let parsed = url::Url::parse(url).expect("the test database URL parses");
    parsed.path().trim_start_matches('/').to_owned()
}

/// Run PostgreSQL client `tool` on `database` of the configured test server.
/// The Compose server runs its own client, whose version is the server's; a
/// server named by URL is reached by the client on `PATH`, which must match
/// that server's version.
fn pg_tool(tool: &str, database: &str, args: &[&str], input: Option<&[u8]>) -> Vec<u8> {
    use std::io::Write as _;
    use std::process::{Command, Stdio};
    let url = database_url();
    let mut command = if url == COMPOSE_DATABASE_URL {
        let mut command = Command::new("docker");
        command.args(["exec", "-i", "sid-test-postgres", tool, "-U", "sid"]);
        if matches!(tool, "createdb" | "dropdb") {
            command.arg(database);
        } else {
            command.args(["-d", database]);
        }
        command
    } else {
        let mut command = Command::new(tool);
        if matches!(tool, "createdb" | "dropdb") {
            command.args(["--maintenance-db", &url, database]);
        } else {
            command.args(["--dbname", &with_database(&url, database)]);
        }
        command
    };
    let mut child = command
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("{tool} cannot run: {e}"));
    let mut stdin = child.stdin.take().unwrap();
    if let Some(input) = input {
        stdin.write_all(input).unwrap();
    }
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{tool} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

/// `pg_dump` of the store's schema is the backup; the restore loads it with
/// `pg_restore` into a database of its own and opens a store there.
#[tokio::test]
async fn test_restore_returns_the_backed_up_state() {
    let schema_name = format!("backup_{}", uuid::Uuid::now_v7().simple());
    let schema = schema_name.as_str();
    let live = PostgresBackend::new(&database_url(), Some(schema.to_owned()))
        .await
        .unwrap();
    sid_storage::migrator::run_migrations(live.pool(), Some(schema))
        .await
        .unwrap();
    let log = sid_storage::audit_log::PostgresAuditLog::new(live.pool().clone());
    let source = database_of(&database_url());
    let restored_name = format!("restore_{}", uuid::Uuid::now_v7().simple());
    let restored_db = restored_name.as_str();
    common::backup::test_restore_returns_the_backed_up_state(
        &live,
        &log,
        || async { pg_tool("pg_dump", &source, &["--schema", schema, "-Fc"], None) },
        |dump: Vec<u8>| async move {
            pg_tool("createdb", restored_db, &[], None);
            pg_tool("pg_restore", restored_db, &[], Some(&dump));
            let url = with_database(&database_url(), restored_db);
            let restored = PostgresBackend::new(&url, Some(schema.to_owned()))
                .await
                .unwrap();
            let log = sid_storage::audit_log::PostgresAuditLog::new(restored.pool().clone());
            (restored, log)
        },
    )
    .await;

    // The restored store was dropped with the scenario; `--force` ends any
    // connection its pool has not closed yet.
    pg_tool("dropdb", restored_db, &["--force"], None);
    drop(live);
    drop_schema(schema).await;
}

#[tokio::test]
async fn test_job_lock_exclusive_across_instances() {
    common::job_lock::test_job_lock_exclusive_across_instances(&setup().await, &setup().await)
        .await;
}

#[tokio::test]
async fn test_dropped_job_lock_is_freed() {
    common::job_lock::test_dropped_job_lock_is_freed(&setup().await, &setup().await).await;
}

#[tokio::test]
async fn test_job_locks_are_per_job() {
    common::job_lock::test_job_locks_are_per_job(&setup().await, &setup().await).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn test_concurrent_job_lock_taken_once() {
    common::job_lock::test_concurrent_job_lock_taken_once(&setup().await, &setup().await).await;
}

#[tokio::test]
async fn test_export_archive_lives_with_its_ready_job() {
    common::export_job::test_export_archive_lives_with_its_ready_job(
        &setup().await,
        &setup().await,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn test_held_job_locks_leave_the_store_usable() {
    common::job_lock::test_held_job_locks_leave_the_store_usable(&setup().await).await;
}

/// A database created from different migration SQL is refused, not reported
/// up to date: before the first stable release a schema change edits the
/// initial migration and such a database is recreated. A tracking table
/// without the recorded digests is refused the same way.
#[tokio::test]
async fn test_a_database_from_other_migration_sql_is_refused() {
    let schema = format!("mig_{}", uuid::Uuid::now_v7().simple());
    let backend = PostgresBackend::new(&database_url(), Some(schema.clone()))
        .await
        .expect("Failed to connect to PostgreSQL. Is the database running?");
    let pool = backend.pool();
    sid_storage::migrator::run_migrations(pool, Some(&schema))
        .await
        .expect("a fresh database migrates");
    sid_storage::migrator::run_migrations(pool, Some(&schema))
        .await
        .expect("the same SQL again is up to date");

    // As if the initial migration had been applied from an earlier file.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE \"{schema}\"._migrations SET checksum = sha256('earlier'::bytea)"
    )))
    .execute(pool)
    .await
    .unwrap();
    let refused = sid_storage::migrator::run_migrations(pool, Some(&schema))
        .await
        .expect_err("a database from other SQL is refused");
    assert!(
        refused.to_string().contains("20260314_001_initial_schema"),
        "{refused}"
    );

    // A tracking table from before the digests were recorded.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ALTER TABLE \"{schema}\"._migrations DROP COLUMN checksum"
    )))
    .execute(pool)
    .await
    .unwrap();
    let refused = sid_storage::migrator::run_migrations(pool, Some(&schema))
        .await
        .expect_err("a database without digests is refused");
    assert!(refused.to_string().contains("recreated"), "{refused}");
}

/// Shared-database mode (schema isolation): every migration runs in the
/// configured schema, which ends with the read-only `profiles_view` the
/// application reads through, granted to the `<schema>_reader` role.
#[tokio::test]
async fn test_schema_isolation_exposes_profiles_view() {
    let schema = format!("iso_{}", uuid::Uuid::now_v7().simple());
    let reader = format!("{schema}_reader");
    let backend = PostgresBackend::new(&database_url(), Some(schema.clone()))
        .await
        .expect("Failed to connect to PostgreSQL. Is the database running?");

    let migrated = sid_storage::migrator::run_migrations(backend.pool(), Some(&schema)).await;

    let columns: Vec<String> = sqlx::query_scalar(
        "SELECT column_name::text FROM information_schema.columns
         WHERE table_schema = $1 AND table_name = 'profiles_view'
         ORDER BY ordinal_position",
    )
    .bind(&schema)
    .fetch_all(backend.pool())
    .await
    .unwrap();
    let granted: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.role_table_grants
         WHERE grantee = $1 AND table_schema = $2 AND table_name = 'profiles_view'
           AND privilege_type = 'SELECT')",
    )
    .bind(&reader)
    .bind(&schema)
    .fetch_one(backend.pool())
    .await
    .unwrap();

    for statement in [
        format!("DROP SCHEMA \"{schema}\" CASCADE"),
        format!("DROP ROLE IF EXISTS \"{reader}\""),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(backend.pool())
            .await
            .unwrap();
    }

    migrated.expect("migrations in an isolated schema");
    assert_eq!(
        columns,
        [
            "id",
            "display_name",
            "email",
            "profile_status",
            "created_at",
            "updated_at"
        ]
    );
    assert!(granted, "the reader role can SELECT the view");
}

// ─── Durable work in a service's own database (PgWorkStore) ───

/// A standalone work store over the same test database, with only its own
/// schema ensured, as a delivery service opens it.
async fn work_store() -> sid_storage::PgWorkStore {
    let pool = sqlx::PgPool::connect(&database_url())
        .await
        .expect("Failed to connect to PostgreSQL. Is the database running?");
    let store = sid_storage::PgWorkStore::new(pool);
    store.ensure_schema().await.expect("work schema");
    store
}

/// Replicas starting together each ensure the work schema of an empty
/// database: every one of them comes up. `CREATE TABLE IF NOT EXISTS` alone
/// races on the catalog (`pg_type_typname_nsp_index`) and fails all but one.
#[tokio::test]
async fn test_work_store_schema_is_ensured_by_concurrent_replicas() {
    use sqlx::Connection;
    use sqlx::postgres::PgConnectOptions;

    let mut conn = sqlx::PgConnection::connect(&database_url())
        .await
        .expect("Failed to connect to PostgreSQL. Is the database running?");
    let schema = format!("work_{}", uuid::Uuid::now_v7().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
        .execute(&mut conn)
        .await
        .unwrap();
    let options: PgConnectOptions = database_url().parse().unwrap();
    let options = options.options([("search_path", schema.as_str())]);
    let mut replicas = Vec::new();
    for _ in 0..8 {
        let pool = sqlx::PgPool::connect_with(options.clone()).await.unwrap();
        replicas.push(sid_storage::PgWorkStore::new(pool));
    }
    let mut starts = tokio::task::JoinSet::new();
    for store in replicas {
        starts.spawn(async move { store.ensure_schema().await });
    }
    while let Some(result) = starts.join_next().await {
        result
            .unwrap()
            .expect("a replica failed to ensure the work schema");
    }
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA \"{schema}\" CASCADE"
    )))
    .execute(&mut conn)
    .await
    .unwrap();
}

// ─── Notification Preferences ───

#[tokio::test]
async fn test_notification_preferences_round_trip() {
    common::notification::test_notification_preferences_round_trip(&setup().await).await;
}

#[tokio::test]
async fn test_notification_preferences_replace() {
    common::notification::test_notification_preferences_replace(&setup().await).await;
}

// ─── Audit Log Partitioning ───

#[tokio::test]
async fn test_audit_records_partitioned_table_exists() {
    let backend = setup().await;
    let pool = backend.pool();

    // Verify audit_records is a partitioned table. The name resolves through
    // this connection's search path: a bare `relname` match would also find
    // the copies other tests create in their own schemas and drop
    // concurrently.
    let row: (String,) = sqlx::query_as("SELECT pg_get_partkeydef('audit_records'::regclass)")
        .fetch_one(pool)
        .await
        .unwrap();

    assert!(
        row.0.contains("timestamp"),
        "audit_records should be partitioned by timestamp, got: {}",
        row.0
    );
}

#[tokio::test]
async fn test_audit_insert_lands_in_partition() {
    let backend = setup().await;
    let pool = backend.pool();

    // Insert an audit record with a known timestamp (current month).
    let record_id = uuid::Uuid::now_v7().to_string();
    let now = jiff::Timestamp::now();

    sqlx::query(
        "INSERT INTO audit_records (id, timestamp, chain_id, sequence, actor_id, actor_type,
         action, resource, outcome, prev_hash, hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(&record_id)
    .bind(jiff_sqlx::ToSqlx::to_sqlx(now))
    .bind("profile:test_partition")
    .bind(1i64)
    .bind("system")
    .bind("system")
    .bind("test.partition")
    .bind("test-resource")
    .bind("success")
    .bind(AuditDigest::GENESIS.as_bytes().as_slice())
    .bind([1u8; 32].as_slice())
    .execute(pool)
    .await
    .unwrap();

    // Verify we can read it back from the partitioned table.
    let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM audit_records WHERE id = $1")
        .bind(&record_id)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(count.0, 1);

    // Verify the record is in a specific partition (not default).
    let partition: (String,) =
        sqlx::query_as("SELECT tableoid::regclass::text FROM audit_records WHERE id = $1")
            .bind(&record_id)
            .fetch_one(pool)
            .await
            .unwrap();

    // The partition of the month the record was written in, not the default one.
    assert_eq!(partition.0, now.strftime("audit_records_%Y_%m").to_string());
}

/// A new installation holds the partitions of the month it is created in and
/// of the next one before its maintenance first runs. Bug prevented: a schema
/// listing fixed months sends the first records of a later year to the
/// default partition.
#[tokio::test]
async fn test_a_new_schema_has_this_and_next_months_audit_partitions() {
    let created_in = jiff::Timestamp::now();
    let (own, own_schema) = schema_installation("partition_new").await;
    let outcome = tokio::spawn({
        let (own, own_schema) = (own.clone(), own_schema.clone());
        async move {
            let this = created_in.to_zoned_datetime(jiff::tz::TimeZone::UTC).date();
            let next = this.first_of_month() + jiff::Span::new().months(1);
            for month in [this, next] {
                let partition = month.strftime("audit_records_%Y_%m");
                let held: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                    "SELECT to_regclass('\"{own_schema}\".{partition}') IS NOT NULL"
                )))
                .fetch_one(own.pool())
                .await
                .unwrap();
                assert!(held, "no {partition} in a new schema");
            }
        }
    })
    .await;
    drop_schema_installation(&own, &own_schema, outcome).await;
}

/// A month whose records were written before its partition existed gets the
/// partition: its records move there unchanged, another month's stay where
/// they are, and every record remains append-only. Bug prevented: PostgreSQL
/// refuses a partition whose rows the default one holds, so the month could
/// never be prepared, removed by retention or imported.
#[tokio::test]
async fn test_audit_partition_takes_its_records_from_the_default_one() {
    let (own, own_schema) = schema_installation("partition_parked").await;
    let outcome = tokio::spawn({
        let own = own.clone();
        async move {
            let pool = own.pool();
            let write = async |at: &str| {
                let id = uuid::Uuid::now_v7().to_string();
                sqlx::query(
                    "INSERT INTO audit_records (id, timestamp, chain_id, sequence, actor_id,
                     actor_type, action, resource, outcome, prev_hash, hash)
                     VALUES ($1, $2::text::timestamptz, $1, 1, 'system', 'system',
                             'test.parked', 'test-resource', 'success', $3, $4)",
                )
                .bind(&id)
                .bind(at)
                .bind(AuditDigest::GENESIS.as_bytes().as_slice())
                .bind([1u8; 32].as_slice())
                .execute(pool)
                .await
                .unwrap();
                id
            };
            let stored = async |id: &str| -> (String, String) {
                sqlx::query_as(
                    "SELECT tableoid::regclass::text, to_jsonb(r)::text
                     FROM audit_records r WHERE id = $1",
                )
                .bind(id)
                .fetch_one(pool)
                .await
                .unwrap()
            };
            let first = write("2002-03-01T00:00:00Z").await;
            let last = write("2002-03-31T23:59:59.999999Z").await;
            let other = write("2002-04-01T00:00:00Z").await;
            let before = (stored(&first).await, stored(&last).await);
            assert_eq!(before.0.0, "audit_records_default");

            let month = jiff::civil::date(2002, 3, 1);
            assert!(own.ensure_audit_partition(month).await.unwrap());
            assert!(!own.ensure_audit_partition(month).await.unwrap());

            for (id, (_, content)) in [(&first, before.0), (&last, before.1)] {
                assert_eq!(
                    stored(id).await,
                    ("audit_records_2002_03".to_owned(), content)
                );
            }
            assert_eq!(stored(&other).await.0, "audit_records_default");
            // The default partition still takes a month with no partition.
            let later = write("2002-05-10T00:00:00Z").await;
            assert_eq!(stored(&later).await.0, "audit_records_default");
            for id in [&first, &other, &later] {
                for change in [
                    "UPDATE audit_records SET action = 'changed' WHERE id = $1",
                    "DELETE FROM audit_records WHERE id = $1",
                ] {
                    let refused = sqlx::query(change).bind(id).execute(pool).await;
                    assert!(
                        refused
                            .as_ref()
                            .is_err_and(|e| e.to_string().contains("append-only")),
                        "{change}: {refused:?}"
                    );
                }
            }
        }
    })
    .await;
    drop_schema_installation(&own, &own_schema, outcome).await;
}

/// Replicas that run partition maintenance at the same moment all succeed and
/// exactly one creates the month: the existence check and the creation are
/// one step, not a check another caller can pass before the table appears.
#[tokio::test]
async fn test_audit_create_partition_concurrent_callers() {
    let backend = setup().await;
    let pool = backend.pool().clone();
    // A month no earlier run of this test created: the database outlives runs.
    let year = 3000 + i32::try_from(uuid::Uuid::now_v7().as_u128() % 5000).unwrap();

    let mut callers = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let pool = pool.clone();
        callers.spawn(async move {
            sqlx::query_scalar::<_, String>("SELECT create_audit_partition($1, 7)")
                .bind(year)
                .fetch_one(&pool)
                .await
        });
    }
    let mut created = 0;
    while let Some(outcome) = callers.join_next().await {
        let outcome = outcome
            .expect("caller task")
            .expect("a concurrent caller must not fail");
        if outcome.ends_with("(created)") {
            created += 1;
        }
    }
    assert_eq!(created, 1, "exactly one caller creates the partition");
}

#[tokio::test]
async fn test_audit_create_partition_function() {
    let backend = setup().await;
    let pool = backend.pool();

    // A month no other test writes to, left by an earlier run of this one.
    let _ = sqlx::query("DROP TABLE IF EXISTS audit_records_1998_03")
        .execute(pool)
        .await;

    // Call create_audit_partition for a month without a partition.
    let result: (String,) = sqlx::query_as("SELECT create_audit_partition(1998, 3)")
        .fetch_one(pool)
        .await
        .unwrap();
    assert!(
        result.0.contains("created"),
        "Expected partition creation, got: {}",
        result.0
    );

    // Calling again should return "already exists".
    let result2: (String,) = sqlx::query_as("SELECT create_audit_partition(1998, 3)")
        .fetch_one(pool)
        .await
        .unwrap();
    assert!(
        result2.0.contains("already exists"),
        "Expected already exists, got: {}",
        result2.0
    );

    // Insert into the new partition.
    let record_id = uuid::Uuid::now_v7().to_string();
    sqlx::query(
        "INSERT INTO audit_records (id, timestamp, chain_id, sequence, actor_id, actor_type,
         action, resource, outcome, prev_hash, hash)
         VALUES ($1, '1998-03-15'::timestamptz, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(&record_id)
    .bind("profile:test_1998")
    .bind(1i64)
    .bind("system")
    .bind("system")
    .bind("test.future")
    .bind("test-resource")
    .bind("success")
    .bind(AuditDigest::GENESIS.as_bytes().as_slice())
    .bind([1u8; 32].as_slice())
    .execute(pool)
    .await
    .unwrap();

    let partition: (String,) =
        sqlx::query_as("SELECT tableoid::regclass::text FROM audit_records WHERE id = $1")
            .bind(&record_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(partition.0, "audit_records_1998_03");
}

#[tokio::test]
async fn test_audit_append_only_trigger_on_partitioned() {
    let backend = setup().await;
    let pool = backend.pool();

    // Insert a record.
    let record_id = uuid::Uuid::now_v7().to_string();
    sqlx::query(
        "INSERT INTO audit_records (id, timestamp, chain_id, sequence, actor_id, actor_type,
         action, resource, outcome, prev_hash, hash)
         VALUES ($1, now(), $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(&record_id)
    .bind("profile:test_immutable")
    .bind(1i64)
    .bind("system")
    .bind("system")
    .bind("test.immutable")
    .bind("test-resource")
    .bind("success")
    .bind(AuditDigest::GENESIS.as_bytes().as_slice())
    .bind([1u8; 32].as_slice())
    .execute(pool)
    .await
    .unwrap();

    // UPDATE should fail (append-only trigger).
    let update_result = sqlx::query("UPDATE audit_records SET outcome = 'tampered' WHERE id = $1")
        .bind(&record_id)
        .execute(pool)
        .await;

    assert!(
        update_result.is_err(),
        "UPDATE on audit_records should fail (append-only)"
    );

    // DELETE should fail (append-only trigger).
    let delete_result = sqlx::query("DELETE FROM audit_records WHERE id = $1")
        .bind(&record_id)
        .execute(pool)
        .await;

    assert!(
        delete_result.is_err(),
        "DELETE on audit_records should fail (append-only)"
    );
}

// ─── BlobStore (PostgresBlobStore) ───

/// Run blob store conformance `scenario` against `PostgresBlobStore`.
macro_rules! blob_store {
    ($($scenario:ident),* $(,)?) => {$(
        #[tokio::test]
        async fn $scenario() {
            let backend = setup().await;
            let store = sid_storage::PostgresBlobStore::new(backend.pool().clone());
            sid_plugin::conformance::blob_store::$scenario(&backend, &store).await;
        }
    )*};
}

mod blob_store {
    use super::*;

    blob_store!(
        put_and_get,
        write_names_the_version_it_replaces,
        delete_is_visible_in_metadata,
    );

    #[tokio::test]
    async fn absent_blob_reads_as_none() {
        let backend = setup().await;
        let store = sid_storage::PostgresBlobStore::new(backend.pool().clone());
        sid_plugin::conformance::blob_store::absent_blob_reads_as_none(&store).await;
    }
}

// ─── EP-6 Audit Wiring Verification ───

/// Verify that previously non-audited write methods now produce audit records.
/// Tests: create_oauth2_client, create_role, create_group, add_to_group, create_role_assignment.
#[tokio::test]
async fn test_ep6_audit_wiring_produces_records() {
    let backend = setup().await;
    let audit_log = sid_storage::audit_log::PostgresAuditLog::new(backend.pool().clone());

    let audit: sid_core::models::MutationContext =
        sid_core::models::AuditEntry::system("ep6_test", "verify_wiring").into();

    // 1. create_oauth2_client produces an audit entry
    backend.ensure_system_project(audit.clone()).await.unwrap();
    let client = common::create_test_oauth2_client(&format!("ep6-audit-{}", uuid::Uuid::now_v7()));
    let app = common::application::application_of(&client);
    backend
        .create_application(&app, None, None, audit.clone())
        .await
        .unwrap();
    let chain_id = format!("application:{}", app.id);
    assert!(
        audit_log
            .verify_chain(&chain_id)
            .await
            .unwrap()
            .records_verified
            > 0,
        "create_application should produce audit entry for chain '{chain_id}'",
    );
    backend
        .create_oauth2_client(&client, audit.clone())
        .await
        .unwrap();

    // Verify audit chain exists for oauth2_client
    let chain_id = format!("oauth2_client:{}", client.client_id);
    let chain_result = audit_log.verify_chain(&chain_id).await.unwrap();
    assert!(
        chain_result.records_verified > 0,
        "create_oauth2_client should produce audit entry for chain '{}'",
        chain_id,
    );

    // 2. create_group
    let group = sid_core::models::Group {
        id: sid_core::models::GroupId::generate(),
        project_id: sid_core::models::ProjectId::SYSTEM,
        parent_group_id: None,
        name: format!("ep6-group-{}", uuid::Uuid::now_v7()),
        description: Some("EP6 test group".into()),
        created_at: jiff::Timestamp::now(),
        updated_at: jiff::Timestamp::now(),
    };
    backend.create_group(&group, audit.clone()).await.unwrap();
    let chain_id = format!("group:{}", group.id);
    let chain_result = audit_log.verify_chain(&chain_id).await.unwrap();
    assert!(
        chain_result.records_verified > 0,
        "create_group should produce audit entry for chain '{}'",
        chain_id,
    );

    // 4. delete_oauth2_client — was _audit, now should audit
    backend
        .delete_oauth2_client(&client.client_id, audit.clone())
        .await
        .unwrap();
    let chain_id = format!("oauth2_client:{}", client.client_id);
    let chain_result = audit_log.verify_chain(&chain_id).await.unwrap();
    assert!(
        chain_result.records_verified >= 2,
        "delete_oauth2_client should add second audit entry (save + delete), got {}",
        chain_result.records_verified,
    );
}

// ─── Password Reset Session CRUD ───

#[tokio::test]
async fn test_reset_session_save_get_update() {
    let backend = setup().await;
    let audit = common::test_audit();

    let profile = common::create_test_profile("reset_test");
    backend
        .create_profile(&profile, audit.clone())
        .await
        .unwrap();

    let session = sid_core::models::PasswordResetSession::new(
        profile.id,
        "reset@sid.example.com".into(),
        "reset@sid.example.com".into(),
        common::own_page("reset/new"),
        [0xA7; 32],
    );
    backend
        .create_reset_session(&session, audit.clone())
        .await
        .unwrap();

    // Get
    let loaded = backend
        .get_reset_session(session.id)
        .await
        .unwrap()
        .expect("session should exist");
    assert_eq!(loaded.profile_id, profile.id);
    assert_eq!(loaded.email, "reset@sid.example.com");
    assert_eq!(loaded.status, sid_core::models::ResetSessionStatus::Pending);

    // Verify
    assert!(
        backend
            .verify_reset_session(session.id, audit.clone())
            .await
            .unwrap()
    );

    let updated = backend
        .get_reset_session(session.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        updated.status,
        sid_core::models::ResetSessionStatus::Verified
    );
    assert!(updated.verified_at.is_some());

    // Count active
    let count = backend
        .count_active_reset_sessions(profile.id)
        .await
        .unwrap();
    assert_eq!(count, 1);
}

// ─── Audit chain, profiles (shared) ───

#[tokio::test]
async fn test_audit_chain_links_records() {
    let backend = setup().await;
    let log = sid_storage::audit_log::PostgresAuditLog::new(backend.pool().clone());
    common::audit_chain::test_audit_chain_links_records(&log).await;
}

#[tokio::test]
async fn test_audit_chains_are_independent() {
    let backend = setup().await;
    let log = sid_storage::audit_log::PostgresAuditLog::new(backend.pool().clone());
    common::audit_chain::test_audit_chains_are_independent(&log).await;
}

#[tokio::test]
async fn test_audit_chain_moves_as_stored() {
    let backend = setup().await;
    let log = sid_storage::audit_log::PostgresAuditLog::new(backend.pool().clone());
    common::audit_chain::test_audit_chain_moves_as_stored(&log).await;
}

#[tokio::test]
async fn test_mutations_leave_their_audit_chain() {
    let backend = setup().await;
    let log = sid_storage::audit_log::PostgresAuditLog::new(backend.pool().clone());
    common::audit_chain::test_mutations_leave_their_audit_chain(&backend, &log).await;
}

#[tokio::test]
async fn test_profile_without_username_round_trip() {
    common::test_profile_without_username_round_trip(&setup().await).await;
}

// ─── Email policy revisions ───

/// Keys written under a revision that is no longer active are kept,
/// quarantined with a recorded reason, and can be repaired. In an
/// installation of its own: the test moves the installation's active revision.
#[tokio::test]
async fn test_stale_email_keys_are_quarantined_and_reconciled() {
    in_isolated_postgres(stale_email_keys_are_quarantined_and_reconciled).await;
}

async fn stale_email_keys_are_quarantined_and_reconciled(backend: PostgresBackend) {
    use common::email_policy::{STALE_REVISION, stale_rows};
    use sid_core::models::INSTALLATION_EMAIL_POLICY_REVISION;

    let domain = "stale.sid.example.com";
    let activate = |revision: i64| {
        sqlx::query(
            "UPDATE email_policy_activations SET revision = $1 WHERE scope = 'installation'",
        )
        .bind(revision)
    };
    activate(STALE_REVISION)
        .execute(backend.pool())
        .await
        .unwrap();
    let mut stale = Vec::new();
    for row in stale_rows(domain) {
        let profile = common::create_test_profile("stale");
        backend
            .create_profile(&profile, common::test_audit())
            .await
            .unwrap();
        let contact_id = match &row.contact {
            Some(address) => Some(stale_contact(&backend, profile.id, address).await),
            None => None,
        };
        let principal_id = uuid::Uuid::now_v7();
        sqlx::query(
            "INSERT INTO principals (id, principal_type, value, verified, verified_at,
                 assigned_profile_id, assignment_revision, email_policy_revision,
                 created_at, updated_at)
             VALUES ($1, 'email', $2, $3, CASE WHEN $3 THEN NOW() END, $4, 1, $5, NOW(), NOW())",
        )
        .bind(principal_id)
        .bind(&row.key)
        .bind(row.verified)
        .bind(profile.id)
        .bind(STALE_REVISION)
        .execute(backend.pool())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO principal_bindings (id, principal_id, profile_id, is_primary,
                 source_field, source_email_id, created_at)
             VALUES ($1, $2, $3, TRUE, 'email', $4, NOW())",
        )
        .bind(uuid::Uuid::now_v7())
        .bind(principal_id)
        .bind(profile.id)
        .bind(contact_id)
        .execute(backend.pool())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO email_policy_dispositions
                 (principal_id, from_revision, to_revision, disposition, reason)
             VALUES ($1, $2, $3, 'quarantined', 'no_source_evidence')",
        )
        .bind(principal_id)
        .bind(STALE_REVISION)
        .bind(INSTALLATION_EMAIL_POLICY_REVISION)
        .execute(backend.pool())
        .await
        .unwrap();
        stale.push((row.key, profile.id));
    }
    activate(INSTALLATION_EMAIL_POLICY_REVISION)
        .execute(backend.pool())
        .await
        .unwrap();

    common::email_policy::stale_keys_are_quarantined(&backend, &stale, domain).await;
    common::email_policy::stale_keys_are_reconciled(&backend, &stale).await;
    let migrated: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM email_policy_dispositions WHERE disposition = 'migrated'",
    )
    .fetch_one(backend.pool())
    .await
    .unwrap();
    assert_eq!(migrated, 2, "the repaired key and the race winner");
}

/// A contact row of a stale key.
async fn stale_contact(
    backend: &PostgresBackend,
    profile: sid_core::models::ProfileId,
    address: &str,
) -> uuid::Uuid {
    let now = jiff::Timestamp::now();
    let contact = sid_core::models::ProfileEmail {
        id: sid_core::models::ProfileEmailId::new(),
        profile_id: profile,
        email: address.to_string(),
        label: sid_core::models::EmailLabel::Personal,
        custom_label: None,
        is_primary: true,
        verified: false,
        verified_at: None,
        code_confirmed_at: None,
        created_at: now,
        updated_at: now,
    };
    backend
        .create_profile_email(&contact, common::test_audit())
        .await
        .unwrap();
    contact.id.0
}
