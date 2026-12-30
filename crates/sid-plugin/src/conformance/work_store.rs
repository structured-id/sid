// SPDX-License-Identifier: AGPL-3.0-only
//! [`WorkStore`] scenarios: durable work admission, leases, retries, failure
//! and export. Each scenario uses its own work kind, so scenarios sharing one
//! database never see each other's work.

use jiff::{SignedDuration as Duration, Timestamp};
use sid_core::models::{
    EndedWork, NewWork, WorkCompletion, WorkFailure, WorkId, WorkKind, WorkState,
};
use std::collections::HashSet;
use std::slice::from_ref;
use std::time::Duration as StdDuration;
use uuid::Uuid;

use crate::WorkStore;

const LEASE: StdDuration = StdDuration::from_secs(60);
const SHORT_LEASE: StdDuration = StdDuration::from_millis(300);
const PAST_SHORT_LEASE: StdDuration = StdDuration::from_millis(450);

fn unique_kind(scenario: &str) -> WorkKind {
    WorkKind::new(&format!("test.{scenario}.{}", Uuid::now_v7().simple()))
        .expect("a valid work kind")
}

fn work(kind: &WorkKind) -> NewWork {
    NewWork::new(kind.clone(), b"payload".to_vec())
}

fn retry(error: &str, at: Timestamp) -> WorkFailure {
    WorkFailure {
        error: error.to_string(),
        ambiguous: false,
        retry_at: Some(at),
        on_dead: None,
        cancelled: false,
        progress: None,
    }
}

/// The same work enqueued twice is stored once: a retried command owes
/// nothing new.
pub async fn enqueue_is_idempotent(store: &dyn WorkStore) {
    let kind = unique_kind("dedup");
    let item = work(&kind);
    assert!(store.enqueue_work(&item).await.unwrap());
    assert!(
        !store.enqueue_work(&item).await.unwrap(),
        "the same obligation was stored twice"
    );

    let record = store.get_work(item.id).await.unwrap().unwrap();
    assert_eq!(record.state, WorkState::Pending);
    assert_eq!(record.attempts, 0);
    assert_eq!(record.kind, kind);
    assert!(!record.ambiguous);
    assert!(record.result.is_none());
    assert_eq!(
        store
            .claim_work(&[kind], "w", 10, LEASE)
            .await
            .unwrap()
            .len(),
        1
    );
}

/// The same obligation enqueued concurrently is stored exactly once.
pub async fn concurrent_enqueue_stores_once(store: &dyn WorkStore) {
    let kind = unique_kind("concurrent_enqueue");
    let item = work(&kind);
    let enqueue = || store.enqueue_work(&item);
    let (a, b, c) = tokio::join!(enqueue(), enqueue(), enqueue());
    let stored = [a, b, c]
        .into_iter()
        .map(|r| r.unwrap())
        .filter(|inserted| *inserted)
        .count();
    assert_eq!(stored, 1);
    assert_eq!(
        store
            .claim_work(&[kind], "w", 10, LEASE)
            .await
            .unwrap()
            .len(),
        1
    );
}

/// Distinct work of one kind enqueued at once (replicas accepting it
/// together) is all stored and all claimable: the store neither refuses work
/// for its backlog nor makes writers of a kind wait on each other.
pub async fn concurrent_enqueues_of_a_kind_are_all_stored(store: &dyn WorkStore) {
    let kind = unique_kind("concurrent_kind");
    let items: Vec<NewWork> = (0..64).map(|_| work(&kind)).collect();
    let results =
        futures::future::join_all(items.iter().map(|item| store.enqueue_work(item))).await;
    assert!(results.iter().all(|r| matches!(r, Ok(true))), "{results:?}");
    let claimed = store
        .claim_work(from_ref(&kind), "w", 100, LEASE)
        .await
        .unwrap();
    let claimed: HashSet<WorkId> = claimed.iter().map(|c| c.id).collect();
    let stored: HashSet<WorkId> = items.iter().map(|i| i.id).collect();
    assert_eq!(claimed, stored);
}

/// A claim carries when the work was stored and when the claimed attempt was
/// due: the stored due time first, the retry time a failed attempt set after.
pub async fn claim_carries_creation_and_due_times(store: &dyn WorkStore) {
    let kind = unique_kind("claim_times");
    let item = work(&kind);
    store.enqueue_work(&item).await.unwrap();
    let record = store.get_work(item.id).await.unwrap().unwrap();
    let first = store
        .claim_work(from_ref(&kind), "w", 1, LEASE)
        .await
        .unwrap()
        .remove(0);
    assert_eq!(first.created_at, record.created_at);
    assert_eq!(first.due_at, record.not_before);

    // The store keeps its own time precision; the retry time is read back
    // from the record rather than compared with the value passed in.
    let retry_at = Timestamp::now() + Duration::from_millis(200);
    assert!(
        store
            .fail_work(first.id, first.generation, &retry("down", retry_at))
            .await
            .unwrap()
    );
    let retried = store.get_work(item.id).await.unwrap().unwrap();
    assert!(retried.not_before > record.not_before);
    tokio::time::sleep(StdDuration::from_millis(300)).await;
    let second = store
        .claim_work(from_ref(&kind), "w", 1, LEASE)
        .await
        .unwrap()
        .remove(0);
    assert_eq!(second.attempt, 2);
    assert_eq!(second.created_at, record.created_at);
    assert_eq!(second.due_at, retried.not_before);
}

/// Ended work of a kind is dropped once older than asked; open work, newer
/// ended work and other kinds stay.
pub async fn ended_work_is_purged(store: &dyn WorkStore) {
    let kind = unique_kind("purge");
    let (done, open) = (work(&kind), work(&kind));
    store.enqueue_work(&done).await.unwrap();
    let claimed = store
        .claim_work(from_ref(&kind), "w", 1, LEASE)
        .await
        .unwrap();
    assert!(
        store
            .complete_work(claimed[0].id, claimed[0].generation, None)
            .await
            .unwrap()
    );
    store.enqueue_work(&open).await.unwrap();
    let other = unique_kind("purge_other");
    let theirs = work(&other);
    store.enqueue_work(&theirs).await.unwrap();

    let dead = work(&kind);
    store.enqueue_work(&dead).await.unwrap();
    // Both open items are claimed; the one to stay open goes back.
    let claimed_open = store
        .claim_work(from_ref(&kind), "w", 2, LEASE)
        .await
        .unwrap();
    for held in &claimed_open {
        let failure = WorkFailure {
            retry_at: (held.id == open.id).then(Timestamp::now),
            ..retry("refused", Timestamp::now())
        };
        assert!(
            store
                .fail_work(held.id, held.generation, &failure)
                .await
                .unwrap()
        );
    }

    let purge = async |ended, before| store.purge_ended_work(&kind, ended, before).await.unwrap();
    let earlier = Timestamp::now() - Duration::from_hours(1);
    assert_eq!(purge(EndedWork::Any, earlier).await, 0);
    let later = Timestamp::now() + Duration::from_secs(5);
    assert_eq!(purge(EndedWork::AllButFailed, later).await, 1);
    assert!(store.get_work(claimed[0].id).await.unwrap().is_none());
    assert!(
        store.get_work(dead.id).await.unwrap().is_some(),
        "the record of an unmet obligation"
    );
    assert_eq!(purge(EndedWork::Any, later).await, 1);
    assert!(store.get_work(dead.id).await.unwrap().is_none());
    assert!(
        store.get_work(open.id).await.unwrap().is_some(),
        "open work"
    );
    assert!(store.get_work(theirs.id).await.unwrap().is_some());
}

/// A kind is reported as having work once any of it is stored, whatever its
/// state (open or ended), until it is purged; another kind's work does not
/// count for it.
pub async fn work_of_a_kind_is_reported(store: &dyn WorkStore) {
    let kind = unique_kind("has_kind");
    assert!(
        !store.has_work_of_kind(&kind).await.unwrap(),
        "nothing stored yet"
    );
    store
        .enqueue_work(&work(&unique_kind("has_kind_other")))
        .await
        .unwrap();
    assert!(
        !store.has_work_of_kind(&kind).await.unwrap(),
        "another kind's work"
    );

    store.enqueue_work(&work(&kind)).await.unwrap();
    assert!(store.has_work_of_kind(&kind).await.unwrap(), "pending work");
    let claimed = store
        .claim_work(from_ref(&kind), "w", 1, LEASE)
        .await
        .unwrap();
    assert!(store.has_work_of_kind(&kind).await.unwrap(), "claimed work");
    assert!(
        store
            .complete_work(claimed[0].id, claimed[0].generation, None)
            .await
            .unwrap()
    );
    assert!(store.has_work_of_kind(&kind).await.unwrap(), "ended work");

    let later = Timestamp::now() + Duration::from_secs(5);
    store
        .purge_ended_work(&kind, EndedWork::Any, later)
        .await
        .unwrap();
    assert!(!store.has_work_of_kind(&kind).await.unwrap(), "purged");
}

/// On a store of its own (one holding no other scenario's work, as a hosted
/// site's is): due work is reported until it ends, work not yet due is not,
/// and claimed work is reported again once its lease ran out. Nothing is
/// claimed by asking. Bug prevented: a host bringing up a store's worker only
/// for due work, and the work never run because it was not reported, or a
/// probe that claimed it away from the worker.
pub async fn due_work_is_reported_on_its_own_store(store: &dyn WorkStore) {
    assert!(!store.has_due_work().await.unwrap(), "nothing stored");
    let kind = unique_kind("due");
    let mut later = work(&kind);
    later.not_before = Some(Timestamp::now() + Duration::from_hours(1));
    store.enqueue_work(&later).await.unwrap();
    assert!(!store.has_due_work().await.unwrap(), "work not yet due");

    let due = work(&kind);
    store.enqueue_work(&due).await.unwrap();
    assert!(store.has_due_work().await.unwrap(), "due work");
    assert!(
        store.has_due_work().await.unwrap(),
        "asking claimed nothing"
    );

    let claimed = store
        .claim_work(from_ref(&kind), "w", 10, SHORT_LEASE)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1, "the due item alone");
    tokio::time::sleep(PAST_SHORT_LEASE).await;
    assert!(
        store.has_due_work().await.unwrap(),
        "claimed work whose lease ran out"
    );
    let reclaimed = store
        .claim_work(from_ref(&kind), "w", 10, LEASE)
        .await
        .unwrap();
    assert!(
        store
            .complete_work(reclaimed[0].id, reclaimed[0].generation, None)
            .await
            .unwrap()
    );
    assert!(
        !store.has_due_work().await.unwrap(),
        "ended work, the rest not yet due"
    );
}

/// Work under a live lease is not handed to another worker, however many
/// times it asks.
pub async fn live_lease_is_exclusive(store: &dyn WorkStore) {
    let kind = unique_kind("live_lease");
    store.enqueue_work(&work(&kind)).await.unwrap();
    let first = store
        .claim_work(from_ref(&kind), "w1", 10, LEASE)
        .await
        .unwrap();
    assert_eq!(first.len(), 1);
    for worker in ["w2", "w3", "w1"] {
        assert!(
            store
                .claim_work(from_ref(&kind), worker, 10, LEASE)
                .await
                .unwrap()
                .is_empty(),
            "claimed work was handed out twice under a live lease ({worker})"
        );
    }
}

/// A claim is held for its lease; once the lease runs out another worker
/// claims the work under a new generation, and the first holder's outcome
/// is refused.
pub async fn lease_fences_stale_worker(store: &dyn WorkStore) {
    let kind = unique_kind("lease");
    let item = work(&kind);
    store.enqueue_work(&item).await.unwrap();

    let claimed_at = std::time::Instant::now();
    let first = store
        .claim_work(from_ref(&kind), "w1", 10, SHORT_LEASE)
        .await
        .unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].attempt, 1);
    assert_eq!(first[0].payload, b"payload");
    let early = store
        .claim_work(from_ref(&kind), "w2", 10, LEASE)
        .await
        .unwrap();
    // On a loaded host the short lease may already have run out here, and
    // then a second claim is correct; only one made inside the lease is not.
    // A long lease's exclusivity is `live_lease_is_exclusive`.
    if !early.is_empty() {
        assert!(
            claimed_at.elapsed() >= SHORT_LEASE,
            "claimed work was handed out twice under a live lease"
        );
        return;
    }

    tokio::time::sleep(PAST_SHORT_LEASE).await;
    let second = store
        .claim_work(from_ref(&kind), "w2", 10, LEASE)
        .await
        .unwrap();
    assert_eq!(second.len(), 1, "abandoned work was not reclaimed");
    assert_eq!(second[0].attempt, 2);
    assert!(second[0].generation > first[0].generation);

    assert!(
        !store
            .complete_work(item.id, first[0].generation, Some("stale"))
            .await
            .unwrap()
    );
    assert!(
        !store
            .fail_work(
                item.id,
                first[0].generation,
                &retry("stale", Timestamp::now())
            )
            .await
            .unwrap()
    );
    let record = store.get_work(item.id).await.unwrap().unwrap();
    assert_eq!(
        record.state,
        WorkState::Claimed,
        "a stale worker changed the work"
    );
    assert!(record.result.is_none());

    assert!(
        store
            .complete_work(item.id, second[0].generation, Some("receipt-2"))
            .await
            .unwrap()
    );
    assert!(
        !store
            .complete_work(item.id, second[0].generation, None)
            .await
            .unwrap()
    );
    let record = store.get_work(item.id).await.unwrap().unwrap();
    assert_eq!(record.state, WorkState::Completed);
    assert_eq!(record.result.as_deref(), Some("receipt-2"));
    assert!(
        store
            .claim_work(&[kind], "w3", 10, LEASE)
            .await
            .unwrap()
            .is_empty()
    );
}

/// A failed attempt makes the work due again at its retry time; the last
/// failed attempt ends it as failed, with its error kept.
pub async fn retries_then_fails(store: &dyn WorkStore) {
    let kind = unique_kind("retry");
    let mut item = work(&kind);
    item.max_attempts = 2;
    store.enqueue_work(&item).await.unwrap();

    let first = store
        .claim_work(from_ref(&kind), "w", 10, LEASE)
        .await
        .unwrap();
    let later = Timestamp::now() + Duration::from_hours(1);
    assert!(
        store
            .fail_work(item.id, first[0].generation, &retry("smtp 451", later))
            .await
            .unwrap()
    );
    let record = store.get_work(item.id).await.unwrap().unwrap();
    assert_eq!(record.state, WorkState::Pending);
    assert_eq!(record.last_error.as_deref(), Some("smtp 451"));
    assert!(
        store
            .claim_work(from_ref(&kind), "w", 10, LEASE)
            .await
            .unwrap()
            .is_empty(),
        "work was retried before its retry time"
    );

    // A retry already due is handed out again, and the last attempt ends it.
    // The retry time comes from this process's clock, so "due" is set in the
    // past rather than at a now the store's clock may not have reached.
    let now = Timestamp::now() - Duration::from_secs(5);
    let mut next = work(&kind);
    next.max_attempts = 2;
    store.enqueue_work(&next).await.unwrap();
    let a = store
        .claim_work(from_ref(&kind), "w", 10, LEASE)
        .await
        .unwrap();
    assert!(
        store
            .fail_work(next.id, a[0].generation, &retry("timeout", now))
            .await
            .unwrap()
    );
    let b = store
        .claim_work(from_ref(&kind), "w", 10, LEASE)
        .await
        .unwrap();
    assert_eq!(b.len(), 1);
    assert_eq!(b[0].attempt, 2);
    assert!(
        store
            .fail_work(next.id, b[0].generation, &retry("timeout", now))
            .await
            .unwrap()
    );

    let record = store.get_work(next.id).await.unwrap().unwrap();
    assert_eq!(
        record.state,
        WorkState::Failed,
        "attempts ran out but work stayed open"
    );
    assert_eq!(record.attempts, 2);
    assert!(
        store
            .claim_work(&[kind], "w", 10, LEASE)
            .await
            .unwrap()
            .is_empty()
    );
}

/// A permanent failure ends the work at once, and its dead-letter alert is
/// stored with it; a failure that leaves the work alive stores no alert, and
/// an ambiguous attempt is kept distinguishable.
pub async fn dead_letter_alert_commits_with_failure(store: &dyn WorkStore) {
    let kind = unique_kind("dead");
    let alert_kind = unique_kind("dead_alert");
    let item = work(&kind);
    store.enqueue_work(&item).await.unwrap();
    let alert = work(&alert_kind);

    // Alive after this failure: the offered alert is not stored.
    let first = store
        .claim_work(from_ref(&kind), "w", 10, LEASE)
        .await
        .unwrap();
    let failure = WorkFailure {
        error: "reply lost".into(),
        ambiguous: true,
        // Already due, whatever the store's clock says.
        retry_at: Some(Timestamp::now() - Duration::from_secs(5)),
        on_dead: Some(alert.clone()),
        cancelled: false,
        progress: None,
    };
    assert!(
        store
            .fail_work(item.id, first[0].generation, &failure)
            .await
            .unwrap()
    );
    let record = store.get_work(item.id).await.unwrap().unwrap();
    assert_eq!(record.state, WorkState::Pending);
    assert!(
        record.ambiguous,
        "an ambiguous attempt was recorded as a clean failure"
    );
    assert!(
        store.get_work(alert.id).await.unwrap().is_none(),
        "an alert was raised for work that is still alive"
    );

    // Permanent: failed now, whatever attempts remain, with its alert.
    let second = store
        .claim_work(from_ref(&kind), "w", 10, LEASE)
        .await
        .unwrap();
    let failure = WorkFailure {
        error: "mailbox does not exist".into(),
        ambiguous: false,
        retry_at: None,
        on_dead: Some(alert.clone()),
        cancelled: false,
        progress: None,
    };
    assert!(
        store
            .fail_work(item.id, second[0].generation, &failure)
            .await
            .unwrap()
    );
    let record = store.get_work(item.id).await.unwrap().unwrap();
    assert_eq!(record.state, WorkState::Failed);
    assert_eq!(record.attempts, 2);
    assert!(!record.ambiguous);
    let stored = store
        .get_work(alert.id)
        .await
        .unwrap()
        .expect("dead work lost its alert");
    assert_eq!(stored.state, WorkState::Pending);
    assert_eq!(stored.kind, alert_kind);
}

/// End `item` of `kind` failed for good with `error`, by one claimed attempt.
async fn kill(store: &dyn WorkStore, kind: &WorkKind, id: WorkId, error: &str) {
    let claimed = store
        .claim_work(from_ref(kind), "w", 100, LEASE)
        .await
        .unwrap();
    let claim = claimed
        .iter()
        .find(|c| c.id == id)
        .expect("the work to end was not claimable");
    let failure = WorkFailure {
        error: error.into(),
        ambiguous: false,
        retry_at: None,
        on_dead: None,
        cancelled: false,
        progress: None,
    };
    assert!(
        store
            .fail_work(id, claim.generation, &failure)
            .await
            .unwrap()
    );
}

/// Failed work of a kind is listed from the most recently failed, page by
/// page without a repeat or a gap, with its payload; work in any other state
/// and failed work of another kind are not in it.
/// Bug prevented: a dead letter existed only as a state on its row, with no
/// way to find it.
pub async fn failed_work_is_listed_from_the_latest(store: &dyn WorkStore) {
    let kind = unique_kind("failed_list");
    let other = unique_kind("failed_list_other");
    let mut dead = Vec::new();
    for n in 0..5u8 {
        let mut item = work(&kind);
        item.payload = vec![n];
        store.enqueue_work(&item).await.unwrap();
        kill(store, &kind, item.id, "gone").await;
        dead.push(item);
    }
    // Still open, done, and dead under another kind: none is listed.
    store.enqueue_work(&work(&kind)).await.unwrap();
    let done = work(&kind);
    store.enqueue_work(&done).await.unwrap();
    let claimed = store
        .claim_work(from_ref(&kind), "w", 100, LEASE)
        .await
        .unwrap();
    let claim = claimed.iter().find(|c| c.id == done.id).unwrap();
    assert!(
        store
            .complete_work(done.id, claim.generation, None)
            .await
            .unwrap()
    );
    let foreign = work(&other);
    store.enqueue_work(&foreign).await.unwrap();
    kill(store, &other, foreign.id, "gone").await;

    let mut listed = Vec::new();
    let mut after = None;
    loop {
        let page = store.list_failed_work(&kind, after, 2).await.unwrap();
        assert!(page.len() <= 2, "a page exceeded its limit");
        let Some(last) = page.last() else { break };
        after = Some(sid_core::models::FailedWorkCursor::after(&last.record));
        listed.extend(page);
    }
    assert_eq!(listed.len(), 5, "{listed:?}");
    let ids: HashSet<WorkId> = listed.iter().map(|w| w.record.id).collect();
    assert_eq!(ids, dead.iter().map(|w| w.id).collect::<HashSet<_>>());
    for item in &listed {
        assert_eq!(item.record.state, WorkState::Failed);
        assert_eq!(item.record.last_error.as_deref(), Some("gone"));
        let owed = dead.iter().find(|w| w.id == item.record.id).unwrap();
        assert_eq!(item.payload, owed.payload);
    }
    assert!(
        listed.windows(2).all(|w| {
            (w[0].record.updated_at, w[0].record.id.0) > (w[1].record.updated_at, w[1].record.id.0)
        }),
        "failed work was not listed from the latest"
    );
    assert!(
        store
            .list_failed_work(&kind, None, 0)
            .await
            .unwrap()
            .is_empty()
    );
}

/// Work that failed at one and the same instant is still listed page by page
/// without a repeat or a gap: the id places items the time does not.
/// Bug prevented: a page boundary inside a group of equal failure times
/// skipped the rest of the group or gave it again.
pub async fn failed_work_of_one_instant_is_paged_by_id(store: &dyn WorkStore) {
    use sid_core::models::{FailedWorkCursor, WorkRecord, WorkSnapshot};
    let kind = unique_kind("failed_same_instant");
    // A whole second, kept exactly by every store's time precision.
    let at = Timestamp::from_second(Timestamp::now().as_second() - 60).unwrap();
    let mut ids = Vec::new();
    for n in 0..5u8 {
        let id = WorkId::new();
        let record = WorkRecord {
            id,
            kind: kind.clone(),
            state: WorkState::Failed,
            attempts: 1,
            max_attempts: 1,
            generation: 1,
            last_error: Some("gone".into()),
            ambiguous: false,
            result: None,
            not_before: at,
            expires_at: None,
            created_at: at,
            updated_at: at,
        };
        let moved = WorkSnapshot {
            record,
            payload: vec![n],
        };
        assert!(store.import_work(&moved).await.unwrap());
        ids.push(id);
    }

    let mut listed = Vec::new();
    let mut after = None;
    loop {
        let page = store.list_failed_work(&kind, after, 2).await.unwrap();
        assert!(page.len() <= 2, "a page exceeded its limit");
        let Some(last) = page.last() else { break };
        after = Some(FailedWorkCursor::after(&last.record));
        listed.extend(page.into_iter().map(|w| w.record.id));
    }
    ids.sort_unstable_by_key(|id| std::cmp::Reverse(id.0));
    assert_eq!(listed, ids);
}

/// Replayed failed work is the same work due again for exactly one attempt:
/// it keeps its id, payload, recorded attempts and last error, leaves the
/// failed listing, and fails again, with its alert, when that attempt does.
/// Bug prevented: a dead letter could only be re-sent as new work, losing
/// the logical delivery its receiver deduplicates.
pub async fn replayed_failed_work_is_owed_one_more_attempt(store: &dyn WorkStore) {
    let kind = unique_kind("replay");
    let alert_kind = unique_kind("replay_alert");
    let mut item = work(&kind);
    item.max_attempts = 2;
    store.enqueue_work(&item).await.unwrap();
    kill(store, &kind, item.id, "refused").await;

    assert_eq!(
        store.replay_failed_work(item.id, &kind).await.unwrap(),
        sid_core::models::WorkReplay::Owed
    );
    let record = store.get_work(item.id).await.unwrap().unwrap();
    assert_eq!(record.state, WorkState::Pending);
    assert_eq!(record.attempts, 1);
    assert_eq!(record.max_attempts, 2);
    assert_eq!(record.last_error.as_deref(), Some("refused"));
    assert!(
        store
            .list_failed_work(&kind, None, 10)
            .await
            .unwrap()
            .is_empty()
    );

    // The one attempt: a retry time does not keep it alive past it.
    let claimed = store
        .claim_work(from_ref(&kind), "w", 10, LEASE)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].id, item.id);
    assert_eq!(claimed[0].payload, item.payload);
    assert_eq!(claimed[0].attempt, 2);
    let alert = work(&alert_kind);
    let mut failure = retry("still refused", Timestamp::now());
    failure.on_dead = Some(alert.clone());
    assert!(
        store
            .fail_work(item.id, claimed[0].generation, &failure)
            .await
            .unwrap()
    );
    let record = store.get_work(item.id).await.unwrap().unwrap();
    assert_eq!(record.state, WorkState::Failed);
    assert_eq!(record.attempts, 2);
    assert!(
        store.get_work(alert.id).await.unwrap().is_some(),
        "replayed work died again without its alert"
    );

    // Each replay gives one attempt beyond those used, whatever the first
    // maximum was.
    assert_eq!(
        store.replay_failed_work(item.id, &kind).await.unwrap(),
        sid_core::models::WorkReplay::Owed
    );
    let record = store.get_work(item.id).await.unwrap().unwrap();
    assert_eq!((record.attempts, record.max_attempts), (2, 3));
}

/// The payload of `item`, claimed for one more attempt.
async fn claim_one(store: &dyn WorkStore, kind: &WorkKind, id: WorkId) -> (i64, Vec<u8>) {
    let mut claimed = store
        .claim_work(from_ref(kind), "w", 10, LEASE)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    let claim = claimed.remove(0);
    assert_eq!(claim.id, id);
    (claim.generation, claim.payload)
}

/// A plan recorded under a claim is what every later attempt gets, and so is
/// the progress a failed attempt records, through the last attempt and a
/// replay; the work keeps its identity throughout. Neither is written by a
/// claim that is no longer current.
/// Bug prevented: a retry that fixed its receivers anew, or handed work again
/// to the receivers that had already taken it.
pub async fn plan_and_progress_reach_every_later_attempt(store: &dyn WorkStore) {
    let kind = unique_kind("progress");
    let mut item = work(&kind);
    item.max_attempts = 2;
    store.enqueue_work(&item).await.unwrap();
    let past = || Timestamp::now() - Duration::from_secs(5);

    let (first, payload) = claim_one(store, &kind, item.id).await;
    assert_eq!(payload, item.payload);
    assert!(
        store
            .record_work_plan(item.id, first, b"plan")
            .await
            .unwrap()
    );
    let record = store.get_work(item.id).await.unwrap().unwrap();
    assert_eq!(record.state, WorkState::Claimed, "the plan ended the claim");
    assert_eq!(record.generation, first);
    // A failure without progress leaves the plan.
    assert!(
        store
            .fail_work(item.id, first, &retry("down", past()))
            .await
            .unwrap()
    );
    assert!(
        !store
            .record_work_plan(item.id, first, b"stale")
            .await
            .unwrap(),
        "a claim that ended recorded a plan"
    );

    let (second, payload) = claim_one(store, &kind, item.id).await;
    assert_eq!(payload, b"plan");
    let progress = |payload: &[u8]| WorkFailure {
        progress: Some(payload.to_vec()),
        ..retry("one refused", past())
    };
    assert!(
        !store
            .fail_work(item.id, first, &progress(b"stale"))
            .await
            .unwrap()
    );
    assert!(
        store
            .fail_work(item.id, second, &progress(b"one accepted"))
            .await
            .unwrap()
    );
    let failed = store.list_failed_work(&kind, None, 10).await.unwrap();
    assert_eq!(failed.len(), 1, "the last attempt did not end the work");
    assert_eq!(failed[0].payload, b"one accepted");

    assert_eq!(
        store.replay_failed_work(item.id, &kind).await.unwrap(),
        sid_core::models::WorkReplay::Owed
    );
    let (_, payload) = claim_one(store, &kind, item.id).await;
    assert_eq!(payload, b"one accepted", "a replay lost the progress");
    assert!(
        !store.enqueue_work(&item).await.unwrap(),
        "a changed payload changed the work's identity"
    );
}

/// Only failed work of the named kind within its validity is replayed:
/// open, done and expired work, work of another kind and an unknown id are
/// answered apart and left as they were.
pub async fn only_failed_work_in_its_validity_is_replayed(store: &dyn WorkStore) {
    use sid_core::models::WorkReplay;
    let kind = unique_kind("replay_refused");
    let other = unique_kind("replay_refused_other");

    assert_eq!(
        store
            .replay_failed_work(WorkId::new(), &kind)
            .await
            .unwrap(),
        WorkReplay::Absent
    );

    let open = work(&kind);
    store.enqueue_work(&open).await.unwrap();
    assert_eq!(
        store.replay_failed_work(open.id, &kind).await.unwrap(),
        WorkReplay::NotFailed
    );
    let record = store.get_work(open.id).await.unwrap().unwrap();
    assert_eq!((record.state, record.max_attempts), (WorkState::Pending, 5));

    // Dead under its own kind, asked for under another.
    kill(store, &kind, open.id, "gone").await;
    assert_eq!(
        store.replay_failed_work(open.id, &other).await.unwrap(),
        WorkReplay::Absent
    );
    assert_eq!(
        store.get_work(open.id).await.unwrap().unwrap().state,
        WorkState::Failed
    );

    // Dead, and past its validity before it is asked for again.
    let mut brief = work(&kind);
    brief.expires_at = Some(Timestamp::now() + Duration::from_secs(2));
    store.enqueue_work(&brief).await.unwrap();
    kill(store, &kind, brief.id, "gone").await;
    tokio::time::sleep(StdDuration::from_millis(2200)).await;
    assert_eq!(
        store.replay_failed_work(brief.id, &kind).await.unwrap(),
        WorkReplay::Expired
    );
    assert_eq!(
        store.get_work(brief.id).await.unwrap().unwrap().state,
        WorkState::Failed
    );
}

/// Replays of one dead item asked at once give it one attempt, not one each:
/// exactly one is answered as owed.
pub async fn concurrent_replays_owe_one_attempt(store: &dyn WorkStore) {
    use sid_core::models::WorkReplay;
    let kind = unique_kind("replay_race");
    let item = work(&kind);
    store.enqueue_work(&item).await.unwrap();
    kill(store, &kind, item.id, "gone").await;

    let replay = || store.replay_failed_work(item.id, &kind);
    let (a, b, c) = tokio::join!(replay(), replay(), replay());
    let answers = [a.unwrap(), b.unwrap(), c.unwrap()];
    let owed = answers.iter().filter(|a| **a == WorkReplay::Owed).count();
    assert_eq!(owed, 1, "{answers:?}");
    assert!(
        answers
            .iter()
            .all(|a| matches!(a, WorkReplay::Owed | WorkReplay::NotFailed)),
        "{answers:?}"
    );
    let record = store.get_work(item.id).await.unwrap().unwrap();
    assert_eq!(
        (record.state, record.attempts, record.max_attempts),
        (WorkState::Pending, 1, 2)
    );
}

/// Work that is no longer owed ends cancelled with its reason, whatever
/// attempts remain: it is neither done nor a dead letter, so the alert
/// offered with it is not stored and it is never handed out again.
/// Bug prevented: a delivery whose target was removed was recorded as
/// completed, reading as a delivered logout.
pub async fn cancelled_work_ends_without_an_alert(store: &dyn WorkStore) {
    let kind = unique_kind("cancelled");
    let alert_kind = unique_kind("cancelled_alert");
    let item = work(&kind);
    store.enqueue_work(&item).await.unwrap();
    let alert = work(&alert_kind);

    let claimed = store
        .claim_work(from_ref(&kind), "w", 10, LEASE)
        .await
        .unwrap();
    let failure = WorkFailure {
        error: "client removed".into(),
        ambiguous: false,
        // A retry time does not keep cancelled work alive.
        retry_at: Some(Timestamp::now() - Duration::from_secs(5)),
        on_dead: Some(alert.clone()),
        cancelled: true,
        progress: None,
    };
    assert!(
        store
            .fail_work(item.id, claimed[0].generation, &failure)
            .await
            .unwrap()
    );

    let record = store.get_work(item.id).await.unwrap().unwrap();
    assert_eq!(record.state, WorkState::Cancelled);
    assert_eq!(record.last_error.as_deref(), Some("client removed"));
    assert!(record.result.is_none());
    assert!(
        store.get_work(alert.id).await.unwrap().is_none(),
        "cancelled work raised a dead-letter alert"
    );
    assert!(
        store
            .claim_work(from_ref(&kind), "w", 10, LEASE)
            .await
            .unwrap()
            .is_empty(),
        "cancelled work was handed out again"
    );
}

/// Work past its expiry is recorded expired and never handed out; work not
/// yet due is not handed out either.
pub async fn expired_and_future_are_not_claimed(store: &dyn WorkStore) {
    let kind = unique_kind("expiry");
    let mut expired = work(&kind);
    expired.expires_at = Some(Timestamp::now() - Duration::from_secs(1));
    store.enqueue_work(&expired).await.unwrap();
    let mut future = work(&kind);
    future.not_before = Some(Timestamp::now() + Duration::from_hours(1));
    store.enqueue_work(&future).await.unwrap();

    assert!(
        store
            .claim_work(&[kind], "w", 10, LEASE)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store.get_work(expired.id).await.unwrap().unwrap().state,
        WorkState::Expired
    );
    assert_eq!(
        store.get_work(future.id).await.unwrap().unwrap().state,
        WorkState::Pending
    );
}

/// Work abandoned on its last attempt is never ended by the store alone,
/// which would lose its dead-letter alert: it is claimed once more, beyond
/// its maximum, and its worker's failure ends it with the alert. The first
/// claim's late outcome is refused, and the ended work is not claimed again.
pub async fn abandoned_last_attempt_fails(store: &dyn WorkStore) {
    let kind = unique_kind("abandoned");
    let alert_kind = unique_kind("abandoned_alert");
    let mut item = work(&kind);
    item.max_attempts = 1;
    store.enqueue_work(&item).await.unwrap();
    let first = store
        .claim_work(from_ref(&kind), "w1", 10, SHORT_LEASE)
        .await
        .unwrap();
    assert_eq!(first.len(), 1);

    tokio::time::sleep(PAST_SHORT_LEASE).await;
    let disposal = store
        .claim_work(from_ref(&kind), "w2", 10, LEASE)
        .await
        .unwrap();
    assert_eq!(disposal.len(), 1, "the abandoned last attempt was dropped");
    assert_eq!(disposal[0].id, item.id);
    assert!(
        disposal[0].attempt > disposal[0].max_attempts,
        "an abandoned last attempt was handed out as one to run: {:?}",
        disposal[0]
    );
    assert_eq!(
        store.get_work(item.id).await.unwrap().unwrap().state,
        WorkState::Claimed,
        "the store ended the work without its alert"
    );
    assert!(
        !store
            .complete_work(item.id, first[0].generation, Some("late"))
            .await
            .unwrap(),
        "the abandoned claim's outcome was recorded"
    );

    let alert = work(&alert_kind);
    let failure = WorkFailure {
        error: "lease expired on the last attempt".into(),
        ambiguous: true,
        retry_at: None,
        on_dead: Some(alert.clone()),
        cancelled: false,
        progress: None,
    };
    assert!(
        store
            .fail_work(item.id, disposal[0].generation, &failure)
            .await
            .unwrap()
    );
    let record = store.get_work(item.id).await.unwrap().unwrap();
    assert_eq!(record.state, WorkState::Failed);
    assert!(record.ambiguous);
    assert!(
        store.get_work(alert.id).await.unwrap().is_some(),
        "the abandoned work's failure lost its alert"
    );
    assert!(
        store
            .claim_work(&[kind], "w3", 10, LEASE)
            .await
            .unwrap()
            .is_empty()
    );
}

/// Concurrent workers never receive the same work: every item goes to
/// exactly one of them.
pub async fn concurrent_claims_do_not_overlap(store: &dyn WorkStore) {
    let kind = unique_kind("concurrent");
    let mut ids: HashSet<WorkId> = HashSet::new();
    for _ in 0..12 {
        let item = work(&kind);
        ids.insert(item.id);
        store.enqueue_work(&item).await.unwrap();
    }
    let kinds = [kind.clone()];
    let claim = |worker: &'static str| store.claim_work(&kinds, worker, 5, LEASE);
    let (a, b, c, d) = tokio::join!(claim("w1"), claim("w2"), claim("w3"), claim("w4"));

    let mut seen = HashSet::new();
    for batch in [a, b, c, d] {
        for claimed in batch.unwrap() {
            assert!(seen.insert(claimed.id), "work {} claimed twice", claimed.id);
        }
    }
    assert_eq!(seen, ids, "some work was not claimed by anyone");
}

/// The kinds a claim names are a set: a kind named twice yields each of its
/// items once. Read twice, one item was claimed twice in one call, its
/// first claim already stale and its attempts counted twice.
pub async fn a_kind_named_twice_claims_each_item_once(store: &dyn WorkStore) {
    let kind = unique_kind("twice");
    let item = work(&kind);
    store.enqueue_work(&item).await.unwrap();
    let claimed = store
        .claim_work(&[kind.clone(), kind], "w", 2, LEASE)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1, "{claimed:?}");
    assert_eq!(claimed[0].id, item.id);
    assert_eq!(claimed[0].attempt, 1);
}

/// Export carries every piece of work with its payload and outcome; import
/// stores it as it was, except that a claim does not travel (claimed work is
/// due again with the attempts it used), and importing
/// the same work twice stores it once.
pub async fn export_import_round_trip(store: &dyn WorkStore) {
    let kind = unique_kind("export");
    let mut items = Vec::new();
    for max_attempts in [3, 3, 3, 3, 1] {
        let mut item = work(&kind);
        item.max_attempts = max_attempts;
        store.enqueue_work(&item).await.unwrap();
        items.push(item);
    }
    let claimed = store
        .claim_work(from_ref(&kind), "w", 10, LEASE)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 5);
    let generation = |id: WorkId| claimed.iter().find(|c| c.id == id).unwrap().generation;
    // items[0] completed, items[1] failed, items[2] pending again, items[3]
    // and items[4] (its last attempt) still claimed.
    store
        .complete_work(items[0].id, generation(items[0].id), Some("receipt"))
        .await
        .unwrap();
    let permanent = WorkFailure {
        error: "refused".into(),
        ambiguous: true,
        retry_at: None,
        on_dead: None,
        cancelled: false,
        progress: None,
    };
    store
        .fail_work(items[1].id, generation(items[1].id), &permanent)
        .await
        .unwrap();
    let later = Timestamp::now() + Duration::from_hours(1);
    store
        .fail_work(items[2].id, generation(items[2].id), &retry("busy", later))
        .await
        .unwrap();

    let exported: Vec<_> = store
        .export_work()
        .await
        .unwrap()
        .into_iter()
        .filter(|w| w.record.kind == kind)
        .collect();
    assert_eq!(exported.len(), 5, "export missed work");
    assert!(exported.iter().all(|w| w.payload == b"payload"));
    for snapshot in &exported {
        assert!(
            !store.import_work(snapshot).await.unwrap(),
            "importing existing work stored it again"
        );
    }

    // Carried to fresh ids, as into another store.
    let mut expected = Vec::new();
    for snapshot in &exported {
        let mut moved = snapshot.clone();
        moved.record.id = WorkId::new();
        assert!(store.import_work(&moved).await.unwrap());
        assert!(!store.import_work(&moved).await.unwrap());
        expected.push((moved.record.id, moved.at_rest()));
    }
    for (id, want) in expected {
        let got = store.get_work(id).await.unwrap().unwrap();
        assert_eq!(got.state, want.state);
        assert_eq!(got.attempts, want.attempts);
        assert_eq!(got.max_attempts, want.max_attempts);
        assert_eq!(got.last_error, want.last_error);
        assert_eq!(got.ambiguous, want.ambiguous);
        assert_eq!(got.result, want.result);
        assert_eq!(
            got.not_before.as_millisecond(),
            want.not_before.as_millisecond()
        );
    }
    let states: Vec<_> = exported.iter().map(|w| w.at_rest().state).collect();
    assert!(!states.contains(&WorkState::Claimed), "a claim travelled");
    assert!(states.contains(&WorkState::Completed) && states.contains(&WorkState::Failed));
}

/// A claimed parent and its `kind`.
async fn claimed_parent(store: &dyn WorkStore, scenario: &str) -> sid_core::models::ClaimedWork {
    let kind = unique_kind(scenario);
    store.enqueue_work(&work(&kind)).await.unwrap();
    store
        .claim_work(&[kind], "w", 1, LEASE)
        .await
        .unwrap()
        .pop()
        .expect("the parent is claimed")
}

/// A completion owing follow-up work commits both: the parent completed with
/// its result, every child pending.
pub async fn completion_commits_with_follow_up_work(store: &dyn WorkStore) {
    let parent = claimed_parent(store, "owing_parent").await;
    let children = unique_kind("owing_child");
    let owed = [work(&children), work(&children)];

    assert!(
        store
            .complete_work_owing(parent.id, parent.generation, Some("planned"), &owed)
            .await
            .unwrap()
    );

    let record = store.get_work(parent.id).await.unwrap().unwrap();
    assert_eq!(record.state, WorkState::Completed);
    assert_eq!(record.result.as_deref(), Some("planned"));
    for child in &owed {
        let record = store.get_work(child.id).await.unwrap().unwrap();
        assert_eq!(record.state, WorkState::Pending);
    }
}

/// A completion by a stale claim writes neither the completion nor the
/// children: the current holder still owns the parent.
pub async fn stale_completion_owes_nothing(store: &dyn WorkStore) {
    let parent = claimed_parent(store, "owing_stale").await;
    let child = work(&unique_kind("owing_stale_child"));

    assert!(
        !store
            .complete_work_owing(parent.id, parent.generation + 1, None, from_ref(&child))
            .await
            .unwrap()
    );

    let record = store.get_work(parent.id).await.unwrap().unwrap();
    assert_eq!(record.state, WorkState::Claimed);
    assert!(store.get_work(child.id).await.unwrap().is_none());
}

/// Completions recorded together are each fenced by their own claim: a
/// stale one is refused alone and stores none of its owed work, while the
/// others complete with theirs, and the answer keeps their order.
pub async fn completions_together_are_fenced_one_by_one(store: &dyn WorkStore) {
    let first = claimed_parent(store, "together_first").await;
    let stale = claimed_parent(store, "together_stale").await;
    let last = claimed_parent(store, "together_last").await;
    let child = |name: &str| work(&unique_kind(name));
    let (first_child, stale_child, last_child) = (
        child("together_first_child"),
        child("together_stale_child"),
        child("together_last_child"),
    );
    let completion =
        |of: &sid_core::models::ClaimedWork, generation, owed: &NewWork| WorkCompletion {
            id: of.id,
            generation,
            result: Some("receipt".into()),
            owed: vec![owed.clone()],
        };

    let done = store
        .complete_works(&[
            completion(&first, first.generation, &first_child),
            completion(&stale, stale.generation + 1, &stale_child),
            completion(&last, last.generation, &last_child),
        ])
        .await
        .unwrap();
    assert_eq!(done, [true, false, true]);

    for (parent, owed) in [(&first, &first_child), (&last, &last_child)] {
        let record = store.get_work(parent.id).await.unwrap().unwrap();
        assert_eq!(record.state, WorkState::Completed);
        assert_eq!(record.result.as_deref(), Some("receipt"));
        let child = store.get_work(owed.id).await.unwrap().unwrap();
        assert_eq!(child.state, WorkState::Pending);
    }
    let record = store.get_work(stale.id).await.unwrap().unwrap();
    assert_eq!(record.state, WorkState::Claimed);
    assert!(store.get_work(stale_child.id).await.unwrap().is_none());
    assert_eq!(store.complete_works(&[]).await.unwrap(), Vec::<bool>::new());
}

/// Two attempts at one work in one batch, its lapsed claim and the claim
/// that took it over (attempts overlap once a lease runs out), in either
/// order: only the current claim completes, with its own owed work; the
/// lapsed one is refused and its owed work is not stored.
pub async fn completions_together_fence_each_claim_of_one_work(store: &dyn WorkStore) {
    for (scenario, current_first) in [("overlap_late", false), ("overlap_early", true)] {
        let kind = unique_kind(scenario);
        store.enqueue_work(&work(&kind)).await.unwrap();
        let lapsed = store
            .claim_work(from_ref(&kind), "w1", 1, SHORT_LEASE)
            .await
            .unwrap()
            .remove(0);
        tokio::time::sleep(PAST_SHORT_LEASE).await;
        let current = store
            .claim_work(from_ref(&kind), "w2", 1, LEASE)
            .await
            .unwrap()
            .remove(0);
        assert_eq!(current.id, lapsed.id);
        assert!(current.generation > lapsed.generation);
        let (lapsed_child, current_child) = (
            work(&unique_kind(&format!("{scenario}_old"))),
            work(&unique_kind(&format!("{scenario}_new"))),
        );
        let lapsed_done = WorkCompletion {
            id: lapsed.id,
            generation: lapsed.generation,
            result: Some("late".into()),
            owed: vec![lapsed_child.clone()],
        };
        let current_done = WorkCompletion {
            id: current.id,
            generation: current.generation,
            result: Some("done".into()),
            owed: vec![current_child.clone()],
        };

        let (batch, expected) = if current_first {
            ([current_done, lapsed_done], [true, false])
        } else {
            ([lapsed_done, current_done], [false, true])
        };
        assert_eq!(
            store.complete_works(&batch).await.unwrap(),
            expected,
            "{scenario}"
        );

        let record = store.get_work(current.id).await.unwrap().unwrap();
        assert_eq!(record.state, WorkState::Completed, "{scenario}");
        assert_eq!(record.result.as_deref(), Some("done"), "{scenario}");
        assert!(
            store.get_work(current_child.id).await.unwrap().is_some(),
            "{scenario}: the current claim's owed work is missing"
        );
        assert!(
            store.get_work(lapsed_child.id).await.unwrap().is_none(),
            "{scenario}: the lapsed claim's owed work was stored"
        );
    }
}

/// A completion owing a child already stored (the same obligation again,
/// from a retried handler) and a fresh one commits: the stored child is kept
/// as it was, the fresh one is pending.
pub async fn completion_owing_a_stored_child_keeps_it(store: &dyn WorkStore) {
    let parent = claimed_parent(store, "owing_stored").await;
    let children = unique_kind("owing_stored_child");
    let stored = work(&children);
    store.enqueue_work(&stored).await.unwrap();
    let claimed = store
        .claim_work(from_ref(&children), "w", 1, LEASE)
        .await
        .unwrap();
    let fresh = work(&children);

    assert!(
        store
            .complete_work_owing(
                parent.id,
                parent.generation,
                None,
                &[stored.clone(), fresh.clone()],
            )
            .await
            .unwrap()
    );
    let record = store.get_work(parent.id).await.unwrap().unwrap();
    assert_eq!(record.state, WorkState::Completed);
    let kept = store.get_work(stored.id).await.unwrap().unwrap();
    assert_eq!(kept.state, WorkState::Claimed, "the stored child was reset");
    assert_eq!(kept.generation, claimed[0].generation);
    assert_eq!(
        store.get_work(fresh.id).await.unwrap().unwrap().state,
        WorkState::Pending
    );
}

/// Parents of one kind completing at once, each owing a child of another
/// kind and some owing a child of their own kind, all commit: completions do
/// not wait on each other in a cycle, and none is refused for the backlog.
pub async fn concurrent_completions_owing_work_all_commit(store: &dyn WorkStore) {
    let parents_kind = unique_kind("owing_race");
    for _ in 0..8 {
        store.enqueue_work(&work(&parents_kind)).await.unwrap();
    }
    let parents = store
        .claim_work(from_ref(&parents_kind), "w", 8, LEASE)
        .await
        .unwrap();
    assert_eq!(parents.len(), 8);
    let children = unique_kind("owing_race_child");
    let owed: Vec<Vec<NewWork>> = parents
        .iter()
        .enumerate()
        .map(|(i, _)| {
            let mut owed = vec![work(&children)];
            if i % 2 == 0 {
                owed.push(work(&parents_kind));
            }
            owed
        })
        .collect();

    let results =
        futures::future::join_all(parents.iter().zip(&owed).map(|(parent, owed)| {
            store.complete_work_owing(parent.id, parent.generation, None, owed)
        }))
        .await;

    assert!(results.iter().all(|r| matches!(r, Ok(true))), "{results:?}");
    for parent in &parents {
        let record = store.get_work(parent.id).await.unwrap().unwrap();
        assert_eq!(record.state, WorkState::Completed);
    }
    for child in owed.iter().flatten() {
        let record = store.get_work(child.id).await.unwrap().unwrap();
        assert_eq!(record.state, WorkState::Pending);
    }
}
