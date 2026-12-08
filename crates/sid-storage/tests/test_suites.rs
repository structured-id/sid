// SPDX-License-Identifier: AGPL-3.0-only
//! A suite of isolated test installations prepares its template and removes
//! only its own leftover copies: a database named with another suite's
//! prefix, as a concurrent run of another workspace leaves it, survives.
//! Runs on the SID test PostgreSQL (port 54399) with a suite of its own, so
//! it touches no database of the engine's suite.

#![cfg(feature = "test-support")]

use sid_storage::testing::{Suite, TestDatabase};

/// The suite under test; nothing else uses these names.
const SUITE: Suite = Suite::new(
    "sid_suitecheck_template",
    "sid_suitecheck_",
    "SID_SUITECHECK_TEST_DATABASE_PREPARED",
);

async fn admin() -> sqlx::PgPool {
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&TestDatabase::Engine.url())
        .await
        .expect("PostgreSQL on port 54399 (docker-compose.test.yml)")
}

async fn exists(admin: &sqlx::PgPool, name: &str) -> bool {
    sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)")
        .bind(name)
        .fetch_one(admin)
        .await
        .unwrap()
}

async fn create(admin: &sqlx::PgPool, name: &str) {
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE \"{name}\"")))
        .execute(admin)
        .await
        .unwrap();
}

async fn drop_database(admin: &sqlx::PgPool, name: &str) {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)"
    )))
    .execute(admin)
    .await
    .unwrap();
}

/// Preparing the suite removes its own leftover copy and keeps another
/// suite's database; the template it creates holds the engine's schema.
/// Bug prevented: one workspace's test run dropping the installations of
/// another run on the same test server, as a shared copy prefix did.
#[tokio::test]
async fn a_suite_removes_only_its_own_leftovers() {
    let admin = admin().await;
    let own = format!("sid_suitecheck_{}", uuid::Uuid::now_v7().simple());
    let foreign = format!("sid_suiteother_{}", uuid::Uuid::now_v7().simple());
    create(&admin, &own).await;
    create(&admin, &foreign).await;

    let url = SUITE
        .prepare_template()
        .await
        .expect("the suite's template");

    assert!(!exists(&admin, &own).await, "its leftover copy is removed");
    assert!(
        exists(&admin, &foreign).await,
        "another suite's database stays"
    );
    let template = sid_storage::PostgresBackend::new(&url, None)
        .await
        .expect("the template");
    let migrated: i64 = sqlx::query_scalar("SELECT count(*) FROM _migrations")
        .fetch_one(template.pool())
        .await
        .expect("the engine's migrations applied");
    assert!(migrated > 0);
    template.pool().close().await;

    drop_database(&admin, &foreign).await;
    drop_database(&admin, "sid_suitecheck_template").await;
}
