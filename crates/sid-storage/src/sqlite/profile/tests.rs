// SPDX-License-Identifier: AGPL-3.0-only
//! Reading a principal's binding columns.

use super::*;

/// A principal row bound to a profile, with the binding flag and source
/// field as `binding` gives them.
async fn principal_row(backend: &SqliteBackend, binding: &str) -> sqlx::sqlite::SqliteRow {
    let at = fmt_dt(&jiff::Timestamp::now());
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT x'0192f3a47c1e7b2a9d4e3f5a6b7c8d9e' AS id, 'email' AS principal_type,
                'a@sid.example.com' AS value, 0 AS verified, NULL AS verified_at,
                NULL AS verification_expires, NULL AS assigned_profile_id,
                0 AS assignment_revision, NULL AS email_policy_revision,
                NULL AS issuing_organization,
                x'0192f3a47c1e7b2a9d4e3f5a6b7c8d9f' AS pb_profile_id,
                NULL AS pb_source_email_id, NULL AS pb_source_phone_id,
                ?1 AS created_at, ?1 AS updated_at, {binding}"
    )))
    .bind(at)
    .fetch_one(&backend.pool)
    .await
    .unwrap()
}

/// A binding flag the store holds as something else is a storage error.
/// Bug prevented: it read as "not primary", and the principal lost its
/// primary standing without any sign of the damage.
#[tokio::test]
async fn an_unreadable_binding_flag_is_a_storage_error() {
    let backend = SqliteBackend::new_in_memory().await.unwrap();
    let row = principal_row(
        &backend,
        "'garbage' AS pb_is_primary, NULL AS pb_source_field",
    )
    .await;
    assert!(matches!(row_to_principal(&row), Err(SidError::Storage(_))));
}

/// A source field the store holds as something else is a storage error,
/// never an absent one.
#[tokio::test]
async fn an_unreadable_source_field_is_a_storage_error() {
    let backend = SqliteBackend::new_in_memory().await.unwrap();
    let row = principal_row(&backend, "1 AS pb_is_primary, x'00' AS pb_source_field").await;
    assert!(matches!(row_to_principal(&row), Err(SidError::Storage(_))));
}

/// A readable binding reads as stored.
#[tokio::test]
async fn a_binding_reads_as_stored() {
    let backend = SqliteBackend::new_in_memory().await.unwrap();
    let row = principal_row(&backend, "1 AS pb_is_primary, 'work' AS pb_source_field").await;
    let principal = row_to_principal(&row).unwrap();
    assert!(principal.is_primary);
    assert_eq!(principal.source_field.as_deref(), Some("work"));
}
