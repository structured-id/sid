// SPDX-License-Identifier: AGPL-3.0-only
//! A prepared data export belongs to the installation's store: every process
//! of the installation serves the same archive, a repeat of the ready export
//! answers with it and never rebuilds it from changed data, and another
//! installation's store never reaches it.
#![cfg(feature = "storage-pg")]

use std::sync::Arc;

use sha2::{Digest, Sha256};
use sid_authn::data_export::DataExportService;
use sid_core::models::{AuditEntry, ExportFormat, Profile, ProfileStatus};
use sid_plugin::StorageBackend;

fn database_url() -> String {
    std::env::var("SID_TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://sid:sid_dev@localhost:54399/sid".into())
}

/// A migrated schema of its own and its name.
async fn installation_schema() -> String {
    let schema = format!("export_{}", uuid::Uuid::new_v4().simple());
    let backend =
        sid_storage::PostgresBackend::connect(&database_url(), Some(schema.clone()), None)
            .await
            .unwrap();
    sid_storage::migrator::run_migrations(backend.pool(), Some(&schema))
        .await
        .unwrap();
    schema
}

/// One process's store over `schema`: a connection pool of its own.
async fn process_store(schema: &str) -> Arc<dyn StorageBackend> {
    Arc::new(
        sid_storage::PostgresBackend::connect(&database_url(), Some(schema.to_owned()), Some(2))
            .await
            .unwrap(),
    )
}

/// Drop `schema` and what it holds.
async fn drop_schema(schema: &str) {
    let owner = sid_storage::PostgresBackend::connect(&database_url(), None, Some(1))
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA \"{schema}\" CASCADE"
    )))
    .execute(owner.pool())
    .await
    .unwrap();
}

/// Bug prevented: the archive was a file of the process that prepared it, so
/// a download reaching another replica found nothing, and a moved
/// installation lost every ready export.
#[tokio::test]
async fn a_prepared_export_is_served_by_every_process_of_its_installation() {
    let (schema, neighbour_schema) = (installation_schema().await, installation_schema().await);
    let (a, b) = (process_store(&schema).await, process_store(&schema).await);
    let neighbour = process_store(&neighbour_schema).await;

    let mut owner = Profile::new(Some("exporting-owner"));
    owner.status = ProfileStatus::Active;
    owner.given_name = Some("Before".into());
    a.create_profile(&owner, AuditEntry::system("test", "profile").into())
        .await
        .unwrap();

    let on_a = DataExportService::new(a.clone());
    let on_b = DataExportService::new(b.clone());
    let job = on_a
        .prepare_export(owner.id, ExportFormat::Json, "owner", |_| None)
        .await
        .unwrap();

    // Another process reads the very bytes the job was prepared with.
    let (archive, read_job) = on_b.read_export_archive(owner.id).await.unwrap();
    assert_eq!(read_job.id, job.id);
    assert_eq!(
        Some(hex::encode(Sha256::digest(&archive))),
        job.checksum_sha256
    );
    assert!(String::from_utf8_lossy(&archive).contains("Before"));

    // Changed data afterwards: the ready export is answered as prepared.
    let mut changed = a.get_profile(owner.id).await.unwrap().unwrap();
    changed.given_name = Some("After".into());
    assert!(
        a.update_profile(&changed, AuditEntry::system("test", "rename").into())
            .await
            .unwrap()
    );
    let repeated = on_b
        .prepare_export(owner.id, ExportFormat::Json, "owner", |_| None)
        .await
        .unwrap();
    assert_eq!(repeated.id, job.id, "a ready export was prepared again");
    let (again, _) = on_a.read_export_archive(owner.id).await.unwrap();
    assert_eq!(again, archive, "the archive changed with the source data");

    // Another installation's store has no such export.
    let from_neighbour = DataExportService::new(neighbour)
        .read_export_archive(owner.id)
        .await;
    assert!(
        matches!(from_neighbour, Err(sid_core::Error::NotFound(_))),
        "{from_neighbour:?}"
    );

    drop_schema(&schema).await;
    drop_schema(&neighbour_schema).await;
}
