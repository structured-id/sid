// SPDX-License-Identifier: AGPL-3.0-only

use serde::{Deserialize, Serialize};

use std::sync::Arc;

use super::{
    Decision, Params, Row, Store, claim_first, document, get_document, get_text, hold_first,
    in_transaction,
};

/// A fresh in-memory database and the embedded store over it.
fn embedded() -> (Arc<coordinode_embed::Database>, Store) {
    let db = Arc::new(coordinode_embed::Database::open_in_memory().unwrap());
    (db.clone(), Store::Embedded(db))
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
enum Shape {
    Plain,
    Tagged(String),
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Sparse {
    first: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    skipped: Option<Shape>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kept: Option<String>,
    shapes: Vec<Shape>,
}

fn round_trip<T: Serialize + serde::de::DeserializeOwned>(value: &T) -> T {
    let mut row = Row::new();
    row.insert("doc".into(), document(value, "doc").unwrap());
    get_document(&row, "doc").unwrap()
}

/// A field left out of a document never shifts the fields after it into its
/// place: a mapping with a condition but no transform once read its
/// condition as the transform.
#[test]
fn skipped_fields_keep_the_rest_in_place() {
    let sparse = Sparse {
        first: "a".into(),
        skipped: None,
        kept: Some("scope:email".into()),
        shapes: vec![Shape::Plain, Shape::Tagged("x".into())],
    };
    assert_eq!(round_trip(&sparse), sparse);
}

/// Run `query` in a transaction of its own and commit it.
fn write(db: &coordinode_embed::Database, query: &str) {
    let id = db.begin_transaction().unwrap();
    db.execute_in_transaction(id, query, None).unwrap();
    db.commit_transaction(id).unwrap();
}

/// A transaction begun after a commit was answered reads that commit, also
/// while an unrelated commit that started earlier has not landed yet: work
/// just claimed was once not found by its own completion, and a job lock just
/// taken was reported expired, whenever another commit was slow to land.
#[test]
fn a_transaction_reads_what_was_committed_before_it_began() {
    let (db, store) = embedded();
    let (admitted, started) = std::sync::mpsc::channel();
    let (committed, release) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|scope| {
        let slow = db.clone();
        scope.spawn(move || {
            let pending = slow.engine().pending_commits();
            let (_, landing) = pending.admit_direct(|| slow.read_ts().as_raw());
            admitted.send(()).unwrap();
            // Still landing well after the store stops waiting for it when a
            // transaction names no commit it must see.
            release.recv().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(300));
            drop(landing);
        });
        started.recv().unwrap();
        write(&db, "CREATE (p:SidProbe {k: 5, v: 'committed'})");
        committed.send(()).unwrap();
        let read = |tx: &super::Statements<'_>| {
            let rows = tx.run(
                "MATCH (p:SidProbe) WHERE p.k = 5 RETURN p.v AS v",
                Params::default(),
            )?;
            rows.first().map(|row| get_text(row, "v")).transpose()
        };
        let seen = in_transaction(&store, None, |tx| read(tx).map(Decision::Abandon)).unwrap();
        assert_eq!(seen.as_deref(), Some("committed"));
    });
}

/// A decision built on a node another commit changed after the transaction's
/// snapshot runs again on the current node: holding the node must not pin
/// the newer version under a decision made from the older one.
#[test]
fn a_decision_on_a_node_changed_after_the_snapshot_runs_again() {
    let (db, store) = embedded();
    write(&db, "CREATE (p:SidProbe {k: 1, v: 'old'})");
    let attempts = std::cell::Cell::new(0);
    let seen = in_transaction(&store, None, |tx| {
        attempts.set(attempts.get() + 1);
        let rows = tx.run(
            "MATCH (p:SidProbe) WHERE p.k = 1 RETURN p.v AS v, id(p) AS node",
            Params::default(),
        )?;
        let v = get_text(&rows[0], "v")?;
        if attempts.get() == 1 {
            // Another writer commits between this read and the hold.
            write(&db, "MATCH (p:SidProbe) WHERE p.k = 1 SET p.v = 'new'");
        }
        if !hold_first(tx, &rows)? {
            return Ok(Decision::Abandon(None));
        }
        Ok(Decision::Commit(Some(v)))
    })
    .unwrap();
    assert_eq!(seen.as_deref(), Some("new"));
    assert_eq!(attempts.get(), 2);
}

/// Create a child of parent `k` in a transaction of its own, claiming the
/// parent as a child creation does.
fn create_child(store: &Store, k: i64) {
    in_transaction(store, None, |tx| {
        let rows = tx.run(
            &format!("MATCH (p:SidProbe) WHERE p.k = {k} RETURN id(p) AS node"),
            Params::default(),
        )?;
        if !claim_first(tx, &rows)? {
            return Ok(Decision::Abandon(()));
        }
        tx.run(
            &format!("CREATE (c:SidProbeChild {{parent: {k}}})"),
            Params::default(),
        )?;
        Ok(Decision::Commit(()))
    })
    .unwrap();
}

/// A deletion that decides from the children it reads sees a child created
/// after its read: the child's claim on the parent makes the deletion run
/// again, so no child outlives its parent (the foreign key of a SQL store).
#[test]
fn a_child_created_during_its_parents_deletion_is_seen() {
    let (db, store) = embedded();
    write(&db, "CREATE (p:SidProbe {k: 2})");
    let attempts = std::cell::Cell::new(0);
    let deleted = in_transaction(&store, None, |tx| {
        attempts.set(attempts.get() + 1);
        let children = tx.run(
            "MATCH (c:SidProbeChild) WHERE c.parent = 2 RETURN c.parent AS p",
            Params::default(),
        )?;
        if attempts.get() == 1 {
            // A child is created and committed between the read and the delete.
            create_child(&store, 2);
        }
        if !children.is_empty() {
            return Ok(Decision::Abandon(false));
        }
        tx.run(
            "MATCH (p:SidProbe) WHERE p.k = 2 DETACH DELETE p",
            Params::default(),
        )?;
        Ok(Decision::Commit(true))
    })
    .unwrap();
    assert!(
        !deleted,
        "the parent was deleted under a child created meanwhile"
    );
    assert_eq!(attempts.get(), 2);
}

/// Create a child of probe `k` that writes its parent's turn, committed in a
/// transaction of its own; false when the parent is gone.
fn create_child_writing_parent(store: &Store, k: i64) -> bool {
    in_transaction(store, None, |tx| {
        let rows = tx.run(
            &format!(
                "MATCH (p:SidProbe) WHERE p.k = {k} SET p.turn = coalesce(p.turn, 0) + 1
                 RETURN p.k AS k"
            ),
            Params::default(),
        )?;
        if rows.is_empty() {
            return Ok(Decision::Abandon(false));
        }
        tx.run(
            &format!("CREATE (c:SidProbeChild {{parent: {k}}})"),
            Params::default(),
        )?;
        Ok(Decision::Commit(true))
    })
    .unwrap()
}

/// Writing the parent is enough for a child: a deletion that read the
/// children before the child committed runs again and sees it.
#[test]
fn a_child_writing_its_parent_during_the_deletion_is_seen() {
    let (db, store) = embedded();
    write(&db, "CREATE (p:SidProbe {k: 3})");
    let attempts = std::cell::Cell::new(0);
    let deleted = in_transaction(&store, None, |tx| {
        attempts.set(attempts.get() + 1);
        let children = tx.run(
            "MATCH (c:SidProbeChild) WHERE c.parent = 3 RETURN c.parent AS p",
            Params::default(),
        )?;
        if attempts.get() == 1 {
            assert!(create_child_writing_parent(&store, 3));
        }
        if !children.is_empty() {
            return Ok(Decision::Abandon(false));
        }
        tx.run(
            "MATCH (p:SidProbe) WHERE p.k = 3 DETACH DELETE p",
            Params::default(),
        )?;
        Ok(Decision::Commit(true))
    })
    .unwrap();
    assert!(
        !deleted,
        "the parent was deleted under a child created meanwhile"
    );
    assert_eq!(attempts.get(), 2);
}

/// A child written after its parent's deletion committed finds no parent.
#[test]
fn a_child_after_the_parents_deletion_finds_none() {
    let (db, store) = embedded();
    write(&db, "CREATE (p:SidProbe {k: 4})");
    write(&db, "MATCH (p:SidProbe) WHERE p.k = 4 DETACH DELETE p");
    assert!(!create_child_writing_parent(&store, 4));
}

/// A free-form JSON value reads back as written, numbers keeping their kind.
#[test]
fn json_values_round_trip() {
    let value = serde_json::json!({"n": 5, "neg": -3, "f": 1.5, "s": "t", "a": [true, null]});
    assert_eq!(round_trip(&value), value);
}

/// The pause before a run again doubles with the round up to its cap and
/// varies within it: two changes that conflict with each other wake at
/// different times, and a long-held claim is waited out with few runs. Bug
/// prevented: both slept the same fixed pause, woke together and conflicted
/// again every round until the retries ran out; or the pause stayed so short
/// that a writer under load gave up before the claim it waited on ended.
#[test]
fn retry_pauses_grow_and_differ() {
    let micros = std::time::Duration::from_micros;
    for (attempt, base) in [
        (1u32, micros(50)),
        (5, micros(800)),
        (10, micros(25_600)),
        // Capped from the tenth round on.
        (64, micros(25_600)),
    ] {
        let pauses: Vec<_> = (0..32).map(|_| super::retry_pause(attempt)).collect();
        assert!(
            pauses.iter().all(|p| *p >= base && *p < base * 2),
            "{pauses:?}"
        );
        assert!(
            pauses.windows(2).any(|w| w[0] != w[1]),
            "round {attempt}: every pause the same"
        );
    }
}
