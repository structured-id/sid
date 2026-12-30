// SPDX-License-Identifier: AGPL-3.0-only
use std::time::Duration;

use super::*;

async fn pool() -> PgPool {
    crate::testing::prepared_storage_postgres()
        .await
        .pool()
        .clone()
}

/// A kind no other test uses.
fn fresh_kind() -> WorkKind {
    WorkKind::new(&format!("test.work_{}", uuid::Uuid::now_v7().simple())).unwrap()
}

/// Mutations owing work of one kind do not wait on each other: while one is
/// still uncommitted, another owing the same kind commits at once. Admission
/// under a per-kind lock made every writer of a kind wait for the one ahead
/// of it to commit, and the waiters held the pool's connections.
#[tokio::test]
async fn mutations_owing_one_kind_commit_independently() {
    let pool = pool().await;
    let kind = fresh_kind();

    let mut first = pool.begin().await.unwrap();
    insert_owed_work_in_tx(&mut first, &[NewWork::new(kind.clone(), vec![])])
        .await
        .unwrap();
    let second = NewWork::new(kind.clone(), vec![]);
    let committed = tokio::time::timeout(Duration::from_secs(5), async {
        let mut tx = pool.begin().await.unwrap();
        insert_owed_work_in_tx(&mut tx, std::slice::from_ref(&second)).await?;
        tx.commit()
            .await
            .map_err(|e| SidError::Storage(e.to_string()))
    })
    .await;
    assert!(
        matches!(committed, Ok(Ok(()))),
        "the second mutation waited for the first: {committed:?}"
    );
    first.commit().await.unwrap();

    let store = PgWorkStore::new(pool);
    assert!(store.get_work(second.id).await.unwrap().is_some());
}

/// The plan of `sql` with the claim's parameters bound for `kinds`.
async fn plan(pool: &PgPool, sql: &str, kinds: &[&str]) -> String {
    // Built from this module's own statement constants, no outside input.
    let explained = sqlx::AssertSqlSafe(format!("EXPLAIN {sql}"));
    let mut query = sqlx::query_scalar::<_, String>(explained).bind(kinds);
    if sql.contains("$2") {
        query = query.bind("worker").bind(60.0_f64).bind(32_i64);
    }
    query.fetch_all(pool).await.unwrap().join("\n")
}

/// Every statement a claim runs reads its own index by kind and time, not
/// every open item: with thousands of items owed, the sweeps read each open
/// row and the due read sorted them all to take 32, so the claim loop slowed
/// with the backlog and bounded the drain.
#[tokio::test]
async fn a_claim_reads_only_due_work_through_its_indexes() {
    let pool = pool().await;
    let kinds = [fresh_kind(), fresh_kind()];
    for kind in &kinds {
        sqlx::query(
            "INSERT INTO durable_work (id, kind, payload, max_attempts, not_before)
             SELECT gen_random_uuid(), $1, '\\x00', 7, NOW() - (g || ' ms')::interval
             FROM generate_series(1, 3000) g",
        )
        .bind(kind.as_str())
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query("ANALYZE durable_work")
        .execute(&pool)
        .await
        .unwrap();
    let kinds: Vec<&str> = kinds.iter().map(WorkKind::as_str).collect();
    for (name, sql, index) in [
        ("expire", EXPIRE_SQL, "idx_durable_work_expiry"),
        ("due", CLAIM_SQL, "idx_durable_work_due"),
    ] {
        let plan = plan(&pool, sql, &kinds).await;
        assert!(plan.contains(index), "{name}: {plan}");
        assert!(!plan.contains("Seq Scan on durable_work"), "{name}: {plan}");
    }
    let claim = plan(&pool, CLAIM_SQL, &kinds).await;
    assert!(claim.contains("idx_durable_work_lease"), "{claim}");
    let scan = plan(&pool, SCAN_SQL, &kinds).await;
    for index in [
        "idx_durable_work_expiry",
        "idx_durable_work_due",
        "idx_durable_work_lease",
    ] {
        assert!(scan.contains(index), "{index}: {scan}");
    }
    assert!(!scan.contains("Seq Scan on durable_work"), "{scan}");
}

/// A claim finding nothing due only reads: it takes no write lock on the
/// table, though work of its kind is stored for later. Bug prevented: idle
/// workers running an update every few seconds for no result.
#[tokio::test]
async fn an_idle_claim_takes_no_write_lock() {
    let pool = pool().await;
    let kind = fresh_kind();
    let mut later = NewWork::new(kind.clone(), vec![]);
    later.not_before = Some(jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1));
    assert!(enqueue(&pool, &later).await.unwrap());

    // The locks a transaction took are held until it ends.
    let mut tx = pool.begin().await.unwrap();
    let claimed = claim(&mut tx, &[kind], "w", 10, Duration::from_secs(60))
        .await
        .unwrap();
    assert!(claimed.is_empty());
    let write_locks: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pg_locks WHERE pid = pg_backend_pid()
             AND relation = 'durable_work'::regclass AND mode = 'RowExclusiveLock'",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(write_locks, 0, "an idle claim wrote");
}

/// The listing of a kind's failed work reads its pages in order from the
/// failed index: no read of the kind's whole history and no sort, however
/// many dead letters and finished items it holds.
#[tokio::test]
async fn failed_work_is_listed_through_its_index() {
    let pool = pool().await;
    let kind = fresh_kind();
    for state in ["failed", "completed"] {
        sqlx::query(
            "INSERT INTO durable_work (id, kind, payload, max_attempts, state, not_before,
                 updated_at)
             SELECT gen_random_uuid(), $1, '\\x00', 1, $2, NOW(),
                 NOW() - (g || ' ms')::interval
             FROM generate_series(1, 3000) g",
        )
        .bind(kind.as_str())
        .bind(state)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query("ANALYZE durable_work")
        .execute(&pool)
        .await
        .unwrap();
    let first: Vec<String> =
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("EXPLAIN {FAILED_SQL}")))
            .bind(kind.as_str())
            .bind(32_i64)
            .fetch_all(&pool)
            .await
            .unwrap();
    let later: Vec<String> =
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("EXPLAIN {FAILED_AFTER_SQL}")))
            .bind(kind.as_str())
            .bind(32_i64)
            .bind(jiff::Timestamp::now().pg())
            .bind(uuid::Uuid::now_v7())
            .fetch_all(&pool)
            .await
            .unwrap();
    for (name, plan) in [("first", first.join("\n")), ("later", later.join("\n"))] {
        assert!(plan.contains("idx_durable_work_failed"), "{name}: {plan}");
        assert!(!plan.contains("Seq Scan on durable_work"), "{name}: {plan}");
        assert!(!plan.contains("Sort"), "{name}: {plan}");
    }
}

/// The claim statement itself never hands out work past its validity: such
/// work can lapse after the sweep ran and before the claim, which runs as
/// its own statement with a later clock (it once relied on the sweep, and
/// claimed expired work). A lapsed last attempt is handed out beyond its
/// maximum, never as an attempt to run, for its worker to end it with its
/// dead-letter alert.
#[tokio::test]
async fn the_claim_skips_expired_work_and_marks_an_exhausted_one() {
    let pool = pool().await;
    let kind = fresh_kind();
    let rows = [
        // A last attempt whose lease ran out.
        "INSERT INTO durable_work (id, kind, payload, max_attempts, attempts, state,
             lease_until, not_before)
         VALUES (gen_random_uuid(), $1, '\\x00', 1, 1, 'claimed',
             NOW() - interval '1 second', NOW() - interval '1 minute')",
        // Due, but past its validity.
        "INSERT INTO durable_work (id, kind, payload, max_attempts, not_before, expires_at)
         VALUES (gen_random_uuid(), $1, '\\x00', 3, NOW() - interval '1 minute',
             NOW() - interval '1 second')",
        // A lapsed lease, not yet past its validity, an attempt left: claimable.
        "INSERT INTO durable_work (id, kind, payload, max_attempts, attempts, state,
             lease_until, not_before, expires_at)
         VALUES (gen_random_uuid(), $1, '\\x00', 3, 1, 'claimed',
             NOW() - interval '1 second', NOW() - interval '1 minute',
             NOW() + interval '1 hour')",
    ];
    for sql in rows {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(kind.as_str())
            .execute(&pool)
            .await
            .unwrap();
    }
    let claimed = sqlx::query(CLAIM_SQL)
        .bind(vec![kind.as_str()])
        .bind("w")
        .bind(60.0_f64)
        .bind(10_i64)
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(
        claimed.len(),
        2,
        "expired work was claimed, or other work not"
    );
    let mut handed: Vec<(i32, i32)> = claimed
        .iter()
        .map(|row| {
            (
                row.try_get("attempts").unwrap(),
                row.try_get("max_attempts").unwrap(),
            )
        })
        .collect();
    handed.sort_unstable();
    // The exhausted one beyond its maximum; the other on its next attempt.
    assert_eq!(handed, vec![(2, 1), (2, 3)]);
}

/// A host's own state change and the work it owes commit together through
/// `owe_in_tx`: rolled back, neither is stored; committed, the work is.
#[tokio::test]
async fn owed_work_commits_with_the_host_transaction() {
    let pool = pool().await;
    let kind = fresh_kind();
    let dropped = NewWork::new(kind.clone(), vec![1]);
    let mut tx = pool.begin().await.unwrap();
    PgWorkStore::owe_in_tx(&mut tx, std::slice::from_ref(&dropped))
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    let kept = NewWork::new(kind, vec![2]);
    let mut tx = pool.begin().await.unwrap();
    PgWorkStore::owe_in_tx(&mut tx, std::slice::from_ref(&kept))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let store = PgWorkStore::new(pool);
    assert!(store.get_work(dropped.id).await.unwrap().is_none());
    assert!(store.get_work(kept.id).await.unwrap().is_some());
}

/// Two mutations owing the same kinds, named in opposite orders, both commit
/// while both are open: inserts of distinct work never wait on each other.
#[tokio::test]
async fn owed_work_of_several_kinds_does_not_deadlock() {
    let pool = pool().await;
    let (a, b) = (fresh_kind(), fresh_kind());
    let owe = |kinds: Vec<WorkKind>| {
        let pool = pool.clone();
        tokio::spawn(async move {
            let mut tx = pool.begin().await.unwrap();
            let works: Vec<NewWork> = kinds.into_iter().map(|k| NewWork::new(k, vec![])).collect();
            insert_owed_work_in_tx(&mut tx, &works).await?;
            tokio::time::sleep(Duration::from_millis(100)).await;
            tx.commit()
                .await
                .map_err(|e| SidError::Storage(e.to_string()))
        })
    };
    let first = owe(vec![a.clone(), b.clone()]);
    let second = owe(vec![b, a]);
    first.await.unwrap().unwrap();
    second.await.unwrap().unwrap();
}

/// Work owed twice in one batch, or already stored, is stored once: the
/// batch insert keeps the first and skips the rest.
#[tokio::test]
async fn owed_work_already_stored_is_kept_once() {
    let pool = pool().await;
    let kind = fresh_kind();
    let item = NewWork::new(kind, vec![3]);
    let store = PgWorkStore::new(pool.clone());
    assert!(store.enqueue_work(&item).await.unwrap());
    let mut tx = pool.begin().await.unwrap();
    insert_owed_work_in_tx(&mut tx, &[item.clone(), item.clone()])
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM durable_work WHERE id = $1")
        .bind(item.id.0)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, 1);
}
