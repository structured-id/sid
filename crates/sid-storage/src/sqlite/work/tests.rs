// SPDX-License-Identifier: AGPL-3.0-only

use super::*;

/// The detail lines of `sql`'s query plan with `params` bound in order (the
/// plan is not executed, so text stands for every value).
async fn plan(backend: &SqliteBackend, sql: &str, params: &[&str]) -> Vec<String> {
    // Built from this module's own statement constants, no outside input.
    let explained = sqlx::AssertSqlSafe(format!("EXPLAIN QUERY PLAN {sql}"));
    let mut query = sqlx::query_as::<_, (i64, i64, i64, String)>(explained);
    for param in params {
        query = query.bind(*param);
    }
    query
        .fetch_all(&backend.pool)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.3)
        .collect()
}

/// A backend on a file: reads there have connections of their own, while an
/// in-memory database shares its one connection between reads and writes.
async fn on_file() -> (tempfile::TempDir, SqliteBackend) {
    let dir = tempfile::tempdir().unwrap();
    let path = format!("sqlite://{}", dir.path().join("sid.db").display());
    let backend = SqliteBackend::new(&path).await.unwrap();
    (dir, backend)
}

/// A claim that waited for the writer reads the clock once it holds the
/// write lock: work whose validity ended during the wait is expired and not
/// handed out, and the lease of the work it does claim starts then. Bug
/// prevented: both judged by the time the claim was called, so a worker got
/// expired work, or a lease already over.
#[tokio::test]
async fn a_claim_that_waited_for_the_writer_uses_the_time_it_got_it() {
    let (_dir, backend) = on_file().await;
    let kind = WorkKind::new("test.waited").unwrap();
    let start = jiff::Timestamp::now();
    let validity_end = start + jiff::SignedDuration::from_secs(1);
    let mut ending = NewWork::new(kind.clone(), vec![]);
    ending.expires_at = Some(validity_end);
    let lasting = NewWork::new(kind.clone(), vec![]);
    for work in [&ending, &lasting] {
        assert!(backend.enqueue_work(work).await.unwrap());
    }

    let writing = backend.writer.acquire().await.unwrap();
    let lease = std::time::Duration::from_secs(1);
    let kinds = [kind];
    let (claimed, released_at) = tokio::join!(backend.claim_work(&kinds, "w", 10, lease), async {
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        let released_at = jiff::Timestamp::now();
        drop(writing);
        released_at
    });
    let claimed: Vec<WorkId> = claimed.unwrap().into_iter().map(|work| work.id).collect();
    assert_eq!(claimed, [lasting.id]);
    let expired = backend.get_work(ending.id).await.unwrap().unwrap();
    assert_eq!(expired.state, WorkState::Expired);
    let lease_until: String =
        sqlx::query_scalar("SELECT lease_until FROM durable_work WHERE id = ?")
            .bind(lasting.id.0)
            .fetch_one(&backend.pool)
            .await
            .unwrap();
    let least = fmt_dt(&(released_at + jiff::SignedDuration::from_secs(1)));
    assert!(lease_until >= least, "{lease_until} is before {least}");
}

/// A claim finding nothing due only reads: it answers while a writer holds
/// the one writing connection, though work of its kind is stored for later.
/// Bug prevented: idle workers taking the database's only write lock every
/// few seconds for no result.
#[tokio::test]
async fn an_idle_claim_waits_for_no_writer() {
    let (_dir, backend) = on_file().await;
    let kind = WorkKind::new("test.idle").unwrap();
    let mut later = NewWork::new(kind.clone(), vec![]);
    later.not_before = Some(jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1));
    assert!(backend.enqueue_work(&later).await.unwrap());

    let _writing = backend.writer.acquire().await.unwrap();
    let minute = std::time::Duration::from_secs(60);
    let claimed = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        backend.claim_work(&[kind], "w", 10, minute),
    )
    .await
    .expect("an idle claim waited for the writer")
    .unwrap();
    assert!(claimed.is_empty());
}

/// Every statement a claim runs searches its own index by kind and time,
/// never reading the open backlog or the whole table: the claim holds the
/// write lock, and reading every open item made each claim as slow as the
/// backlog was long. The due and lapsed reads come from the index in order,
/// with no sort of the matching items.
#[tokio::test]
async fn a_claim_reads_only_due_work_through_its_indexes() {
    let backend = SqliteBackend::new_in_memory().await.unwrap();
    let (now, kinds) = ("2026-01-01T00:00:00Z", r#"["kind.a"]"#);
    for (name, sql, params, index) in [
        (
            "expire",
            EXPIRE_SQL,
            vec![now, kinds, now],
            "idx_durable_work_expiry (kind=? AND expires_at",
        ),
        (
            "scan, expired",
            SCAN_SQL,
            vec![kinds, now],
            "idx_durable_work_expiry (kind=? AND expires_at",
        ),
        (
            "scan, due",
            SCAN_SQL,
            vec![kinds, now],
            "idx_durable_work_due (kind=? AND not_before",
        ),
        (
            "scan, lapsed",
            SCAN_SQL,
            vec![kinds, now],
            "idx_durable_work_lease (kind=? AND lease_until",
        ),
        (
            "due",
            DUE_SQL,
            vec!["kind.a", now, "32"],
            "idx_durable_work_due (kind=? AND not_before",
        ),
        (
            "lapsed",
            LAPSED_SQL,
            vec!["kind.a", now, "32"],
            "idx_durable_work_lease (kind=? AND lease_until",
        ),
        (
            "failed",
            FAILED_SQL,
            vec!["kind.a", "32"],
            "idx_durable_work_failed (kind=?",
        ),
        (
            "failed after",
            FAILED_AFTER_SQL,
            vec!["kind.a", now, "id", "32"],
            "idx_durable_work_failed (kind=?",
        ),
    ] {
        let details = plan(&backend, sql, &params).await;
        assert!(
            details.iter().any(|d| d.contains(index)),
            "{name}: {details:?}"
        );
        assert!(
            !details.iter().any(|d| d == "SCAN durable_work"),
            "{name}: {details:?}"
        );
        assert!(
            !details.iter().any(|d| d.contains("TEMP B-TREE")),
            "{name}: {details:?}"
        );
    }
}
