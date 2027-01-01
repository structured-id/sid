// SPDX-License-Identifier: AGPL-3.0-only
//! [`CeremonyStateStore`] scenarios: state is taken once across concurrent
//! callers, expires on the store's clock at use, is replaced only from what
//! was read, and a key is admitted once while its admission lives. A store
//! keeping durable work beside its states ([`WorkStore`]) commits a state
//! with the work it owes, or neither.

use std::time::Duration;

use sid_core::models::{CeremonyKey, NewWork, WorkKind};
use uuid::Uuid;

use crate::{CeremonyStateStore, WorkStore};

const LONG: Duration = Duration::from_secs(300);
const SHORT: Duration = Duration::from_millis(1500);

fn namespace() -> String {
    format!("conformance:{}", Uuid::now_v7())
}

fn key() -> CeremonyKey<'static> {
    Uuid::now_v7().into()
}

/// Work of a kind no other scenario owes, carrying `payload`.
fn owed(payload: &[u8]) -> NewWork {
    let kind = format!("test.ceremony_owing.{}", Uuid::now_v7().simple());
    NewWork::new(WorkKind::new(&kind).unwrap(), payload.to_vec())
}

/// A state stored with the work it owes commits both; `works` is the durable
/// work of the same store.
pub async fn a_state_commits_with_its_owed_work(
    states: &dyn CeremonyStateStore,
    works: &dyn WorkStore,
) {
    let (ns, key, work) = (namespace(), key(), owed(b"mail"));
    states
        .put_ceremony_state_owing(&ns, &key, b"state", LONG, &work)
        .await
        .unwrap();
    assert_eq!(
        states.read_ceremony_state(&ns, &key).await.unwrap(),
        Some(b"state".to_vec())
    );
    assert!(works.get_work(work.id).await.unwrap().is_some());
}

/// A replacement commits with its owed work; one from a state no longer
/// held stores neither.
pub async fn a_replacement_commits_with_its_owed_work(
    states: &dyn CeremonyStateStore,
    works: &dyn WorkStore,
) {
    let (ns, key) = (namespace(), key());
    states
        .put_ceremony_state(&ns, &key, b"first", LONG)
        .await
        .unwrap();
    let (stale, work) = (owed(b""), owed(b"mail"));
    assert!(
        !states
            .replace_ceremony_state_owing(&ns, &key, b"other", b"second", LONG, &stale)
            .await
            .unwrap()
    );
    assert!(works.get_work(stale.id).await.unwrap().is_none());
    assert!(
        states
            .replace_ceremony_state_owing(&ns, &key, b"first", b"second", LONG, &work)
            .await
            .unwrap()
    );
    assert_eq!(
        states.read_ceremony_state(&ns, &key).await.unwrap(),
        Some(b"second".to_vec())
    );
    assert!(works.get_work(work.id).await.unwrap().is_some());
}

/// Of two concurrent replacements of one state exactly one commits, with
/// its own work: the other owes nothing.
pub async fn concurrent_replacements_owe_once(
    states: &dyn CeremonyStateStore,
    works: &dyn WorkStore,
) {
    let (ns, key) = (namespace(), key());
    states
        .put_ceremony_state(&ns, &key, b"first", LONG)
        .await
        .unwrap();
    let (a, b) = (owed(b"a"), owed(b"b"));
    let (ra, rb) = futures::future::join(
        states.replace_ceremony_state_owing(&ns, &key, b"first", b"a", LONG, &a),
        states.replace_ceremony_state_owing(&ns, &key, b"first", b"b", LONG, &b),
    )
    .await;
    let (ra, rb) = (ra.unwrap(), rb.unwrap());
    assert!(ra ^ rb, "first: {ra}, second: {rb}");
    let (winner, loser) = if ra { (&a, &b) } else { (&b, &a) };
    assert_eq!(
        states.read_ceremony_state(&ns, &key).await.unwrap(),
        Some(winner.payload.clone())
    );
    assert!(works.get_work(winner.id).await.unwrap().is_some());
    assert!(works.get_work(loser.id).await.unwrap().is_none());
}

/// Distinct keys of every kind, some sharing their characters or bytes: one
/// identifier as itself, its bytes and its text; bytes outside UTF-8; the
/// empty key as bytes and as text.
fn kinds() -> [CeremonyKey<'static>; 6] {
    let id = Uuid::now_v7();
    [
        id.into(),
        id.as_bytes().to_vec().into(),
        id.to_string().into(),
        vec![0xff, 0x00, 0xc3, 0x28].into(),
        Vec::new().into(),
        String::new().into(),
    ]
}

/// A key of any kind holds its own state, admission and count: none answers
/// for a key of another kind with the same characters or bytes. Bug
/// prevented: a store that folds the kinds together handing one ceremony
/// another's state.
pub async fn keys_of_every_kind_stay_apart(store: &dyn CeremonyStateStore) {
    let (states, admissions) = (namespace(), namespace());
    let keys = kinds();
    for (n, key) in (1u8..).zip(&keys) {
        store
            .put_ceremony_state(&states, key, &[n], LONG)
            .await
            .unwrap();
        assert!(store.admit_once(&admissions, key, LONG).await.unwrap());
        assert!(!store.admit_once(&admissions, key, LONG).await.unwrap());
        for _ in 0..n {
            store.count_in_window(&states, key, LONG).await.unwrap();
        }
    }
    for (n, key) in (1u8..).zip(&keys) {
        let held = store.read_ceremony_state(&states, key).await.unwrap();
        assert_eq!(held, Some(vec![n]), "{key:?}");
        let count = store.read_count(&states, key).await.unwrap();
        assert_eq!(count, u64::from(n), "{key:?}");
    }
    for (n, key) in (1u8..).zip(&keys) {
        let taken = store.take_ceremony_state(&states, key).await.unwrap();
        assert_eq!(taken, Some(vec![n]), "{key:?}");
        store.clear_count(&states, key).await.unwrap();
        assert_eq!(store.read_count(&states, key).await.unwrap(), 0);
        for (later, other) in (1u8..).zip(&keys).skip(n.into()) {
            let held = store.read_ceremony_state(&states, other).await.unwrap();
            assert_eq!(held, Some(vec![later]), "{key:?} took {other:?}");
            let count = store.read_count(&states, other).await.unwrap();
            assert_eq!(count, u64::from(later), "{key:?} cleared {other:?}");
        }
    }
}

/// Keys of every kind are exported as the keys they are, hold where they are
/// imported, and an import repeated changes no deadline and no count. Bug
/// prevented: a store that rebuilds a key as text refusing or altering bytes.
pub async fn keys_of_every_kind_move(store: &dyn CeremonyStateStore) {
    keys_of_every_kind_move_within(store, jiff::SignedDuration::ZERO).await;
}

/// [`keys_of_every_kind_move`] for a store that keeps its deadlines on a
/// monotonic clock and so reads them back as absolute times only up to
/// `drift`. A store holding absolute deadlines has none.
pub async fn keys_of_every_kind_move_within(
    store: &dyn CeremonyStateStore,
    drift: jiff::SignedDuration,
) {
    let (states, moved_ns) = (namespace(), namespace());
    let keys = kinds();
    for (n, key) in (1u8..).zip(&keys) {
        store
            .put_ceremony_state(&states, key, &[n], LONG)
            .await
            .unwrap();
        for _ in 0..n {
            store.count_in_window(&states, key, LONG).await.unwrap();
        }
    }

    let mut ours = store.export_ceremony_state().await.unwrap();
    ours.states.retain(|s| s.namespace == states);
    ours.counts.retain(|c| c.namespace == states);
    assert_eq!((ours.states.len(), ours.counts.len()), (6, 6));
    for state in &mut ours.states {
        state.namespace.clone_from(&moved_ns);
    }
    for count in &mut ours.counts {
        count.namespace.clone_from(&moved_ns);
    }
    assert_eq!(store.import_ceremony_state(&ours).await.unwrap(), 12);
    // Repeated, it stores nothing: deadlines and counts stay as they moved.
    assert_eq!(store.import_ceremony_state(&ours).await.unwrap(), 0);
    let mut again = store.export_ceremony_state().await.unwrap();
    again.states.retain(|s| s.namespace == moved_ns);
    again.counts.retain(|c| c.namespace == moved_ns);
    let same = |a: jiff::Timestamp, b: jiff::Timestamp| a.duration_since(b).abs() <= drift;
    assert_eq!((again.states.len(), again.counts.len()), (6, 6));
    for state in &ours.states {
        let kept = again.states.iter().any(|s| {
            s.key == state.key && s.value == state.value && same(s.expires_at, state.expires_at)
        });
        assert!(kept, "{state:?}");
    }
    for count in &ours.counts {
        let kept = again.counts.iter().any(|c| {
            c.key == count.key && c.count == count.count && same(c.window_ends, count.window_ends)
        });
        assert!(kept, "{count:?}");
    }

    for (n, key) in (1u8..).zip(&keys) {
        let taken = store.take_ceremony_state(&moved_ns, key).await.unwrap();
        assert_eq!(taken, Some(vec![n]), "{key:?}");
        let count = store.read_count(&moved_ns, key).await.unwrap();
        assert_eq!(count, u64::from(n), "{key:?}");
    }
}

/// Stored state reads back, is taken once, and is gone after the take; the
/// same key in another namespace holds nothing.
pub async fn state_is_taken_once(store: &dyn CeremonyStateStore) {
    let (ns, key) = (namespace(), key());
    store
        .put_ceremony_state(&ns, &key, b"server state", LONG)
        .await
        .unwrap();
    assert_eq!(
        store
            .read_ceremony_state(&ns, &key)
            .await
            .unwrap()
            .as_deref(),
        Some(&b"server state"[..])
    );
    assert!(
        store
            .read_ceremony_state(&namespace(), &key)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .take_ceremony_state(&ns, &key)
            .await
            .unwrap()
            .as_deref(),
        Some(&b"server state"[..])
    );
    assert!(
        store
            .take_ceremony_state(&ns, &key)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .read_ceremony_state(&ns, &key)
            .await
            .unwrap()
            .is_none()
    );
}

/// Of many concurrent takers of one state exactly one gets it: a challenge
/// finishes one ceremony, however many replicas race for it.
pub async fn concurrent_takers_get_it_once(store: &dyn CeremonyStateStore) {
    let (ns, key) = (namespace(), key());
    store
        .put_ceremony_state(&ns, &key, b"challenge", LONG)
        .await
        .unwrap();
    let takes =
        futures::future::join_all((0..16).map(|_| store.take_ceremony_state(&ns, &key))).await;
    let won = takes
        .into_iter()
        .map(|t| t.unwrap())
        .filter(Option::is_some)
        .count();
    assert_eq!(won, 1);
}

/// Expired state is refused at use, before any cleanup removed it, and a
/// purge then drops it.
pub async fn expired_state_is_refused_at_use(store: &dyn CeremonyStateStore) {
    let (ns, key) = (namespace(), key());
    store
        .put_ceremony_state(&ns, &key, b"stale", SHORT)
        .await
        .unwrap();
    tokio::time::sleep(SHORT + Duration::from_millis(500)).await;
    assert!(
        store
            .read_ceremony_state(&ns, &key)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        !store
            .replace_ceremony_state(&ns, &key, b"stale", b"revived", LONG)
            .await
            .unwrap()
    );
    assert!(
        store
            .take_ceremony_state(&ns, &key)
            .await
            .unwrap()
            .is_none()
    );
    store.purge_expired_ceremony_state().await.unwrap();
}

/// Storing again replaces the value and its lifetime.
pub async fn put_replaces(store: &dyn CeremonyStateStore) {
    let (ns, key) = (namespace(), key());
    store
        .put_ceremony_state(&ns, &key, b"first", SHORT)
        .await
        .unwrap();
    store
        .put_ceremony_state(&ns, &key, b"second", LONG)
        .await
        .unwrap();
    tokio::time::sleep(SHORT + Duration::from_millis(500)).await;
    assert_eq!(
        store
            .take_ceremony_state(&ns, &key)
            .await
            .unwrap()
            .as_deref(),
        Some(&b"second"[..])
    );
}

/// A replacement applies only to exactly what was read: a writer that read
/// an older value, or one another writer removed, changes nothing.
pub async fn replace_applies_only_to_what_was_read(store: &dyn CeremonyStateStore) {
    let (ns, key) = (namespace(), key());
    store
        .put_ceremony_state(&ns, &key, b"step 1", LONG)
        .await
        .unwrap();
    assert!(
        store
            .replace_ceremony_state(&ns, &key, b"step 1", b"step 2", LONG)
            .await
            .unwrap()
    );
    assert!(
        !store
            .replace_ceremony_state(&ns, &key, b"step 1", b"step 2 again", LONG)
            .await
            .unwrap()
    );
    assert_eq!(
        store
            .read_ceremony_state(&ns, &key)
            .await
            .unwrap()
            .as_deref(),
        Some(&b"step 2"[..])
    );
    store.take_ceremony_state(&ns, &key).await.unwrap();
    assert!(
        !store
            .replace_ceremony_state(&ns, &key, b"step 2", b"resurrected", LONG)
            .await
            .unwrap()
    );
    assert!(
        store
            .read_ceremony_state(&ns, &key)
            .await
            .unwrap()
            .is_none()
    );
}

/// Of many concurrent replacements from one read exactly one applies.
pub async fn concurrent_replacements_apply_once(store: &dyn CeremonyStateStore) {
    let (ns, key) = (namespace(), key());
    store
        .put_ceremony_state(&ns, &key, b"read", LONG)
        .await
        .unwrap();
    let values: Vec<Vec<u8>> = (0..16u8).map(|i| vec![i]).collect();
    let applied = futures::future::join_all(
        values
            .iter()
            .map(|v| store.replace_ceremony_state(&ns, &key, b"read", v, LONG)),
    )
    .await
    .into_iter()
    .map(|r| r.unwrap())
    .filter(|applied| *applied)
    .count();
    assert_eq!(applied, 1);
}

/// A key is admitted once while its admission lives, in its namespace only;
/// once expired it is admitted again.
pub async fn key_is_admitted_once(store: &dyn CeremonyStateStore) {
    let (ns, key) = (namespace(), key());
    assert!(store.admit_once(&ns, &key, SHORT).await.unwrap());
    assert!(!store.admit_once(&ns, &key, SHORT).await.unwrap());
    assert!(store.admit_once(&namespace(), &key, SHORT).await.unwrap());
    tokio::time::sleep(SHORT + Duration::from_millis(500)).await;
    assert!(store.admit_once(&ns, &key, LONG).await.unwrap());
    assert!(!store.admit_once(&ns, &key, LONG).await.unwrap());
}

/// A key admitted for a holder is confirmed to that holder and refused to
/// any other while it lives; a confirmation does not extend it, once it
/// expires another holder takes it, and only its own holder ends it early.
pub async fn admission_is_confirmed_only_to_its_holder(store: &dyn CeremonyStateStore) {
    let (ns, key) = (namespace(), key());
    assert!(
        store
            .admit_for(&ns, &key, b"request-1", SHORT)
            .await
            .unwrap()
    );
    assert!(
        store
            .admit_for(&ns, &key, b"request-1", LONG)
            .await
            .unwrap()
    );
    assert!(
        !store
            .admit_for(&ns, &key, b"request-2", LONG)
            .await
            .unwrap()
    );
    assert!(
        store
            .admit_for(&namespace(), &key, b"request-2", LONG)
            .await
            .unwrap()
    );
    // The confirmation asked for LONG, yet the first deadline stands.
    tokio::time::sleep(SHORT + Duration::from_millis(500)).await;
    assert!(
        store
            .admit_for(&ns, &key, b"request-2", LONG)
            .await
            .unwrap()
    );
    assert!(
        !store
            .admit_for(&ns, &key, b"request-1", LONG)
            .await
            .unwrap()
    );
    // A holder ends its admission at once by replacing it for no time; one
    // whose admission lapsed ends nothing of the next holder's.
    let end = async |holder| {
        store
            .replace_ceremony_state(&ns, &key, holder, b"", Duration::ZERO)
            .await
    };
    assert!(!end(b"request-1").await.unwrap());
    assert!(
        !store
            .admit_for(&ns, &key, b"request-3", LONG)
            .await
            .unwrap()
    );
    assert!(end(b"request-2").await.unwrap());
    assert!(
        store
            .admit_for(&ns, &key, b"request-3", LONG)
            .await
            .unwrap()
    );
}

/// Of many concurrent holders admitting one key exactly one holds it, and it
/// is confirmed to that one alone.
pub async fn concurrent_holders_admit_once(store: &dyn CeremonyStateStore) {
    let (ns, key) = (namespace(), key());
    let holders: Vec<Vec<u8>> = (0..16u8).map(|i| vec![i]).collect();
    let held: Vec<bool> = futures::future::join_all(
        holders
            .iter()
            .map(|holder| store.admit_for(&ns, &key, holder, LONG)),
    )
    .await
    .into_iter()
    .map(|r| r.unwrap())
    .collect();
    assert_eq!(held.iter().filter(|held| **held).count(), 1);
    let winner = &holders[held.iter().position(|held| *held).unwrap()];
    assert!(store.admit_for(&ns, &key, winner, LONG).await.unwrap());
}

/// Events in one window add up, per key and namespace; the first event after
/// the window ends starts a new count at 1.
pub async fn events_count_within_their_window(store: &dyn CeremonyStateStore) {
    let (ns, key) = (namespace(), key());
    assert_eq!(store.count_in_window(&ns, &key, SHORT).await.unwrap(), 1);
    assert_eq!(store.count_in_window(&ns, &key, SHORT).await.unwrap(), 2);
    assert_eq!(store.count_in_window(&ns, &key, SHORT).await.unwrap(), 3);
    assert_eq!(
        store
            .count_in_window(&namespace(), &key, SHORT)
            .await
            .unwrap(),
        1
    );
    tokio::time::sleep(SHORT + Duration::from_millis(500)).await;
    assert_eq!(store.count_in_window(&ns, &key, LONG).await.unwrap(), 1);
}

/// A count reads as it stands in its window without counting, as 0 once
/// the window ended; a cleared count starts again at 1.
pub async fn counts_are_read_and_cleared(store: &dyn CeremonyStateStore) {
    let (ns, key) = (namespace(), key());
    assert_eq!(store.read_count(&ns, &key).await.unwrap(), 0);
    store.count_in_window(&ns, &key, SHORT).await.unwrap();
    store.count_in_window(&ns, &key, SHORT).await.unwrap();
    assert_eq!(store.read_count(&ns, &key).await.unwrap(), 2);
    assert_eq!(
        store.read_count(&ns, &key).await.unwrap(),
        2,
        "reading counts nothing"
    );
    tokio::time::sleep(SHORT + Duration::from_millis(500)).await;
    assert_eq!(
        store.read_count(&ns, &key).await.unwrap(),
        0,
        "the window ended"
    );

    let other = self::key();
    store.count_in_window(&ns, &other, LONG).await.unwrap();
    store.count_in_window(&ns, &other, LONG).await.unwrap();
    store.clear_count(&ns, &other).await.unwrap();
    assert_eq!(store.read_count(&ns, &other).await.unwrap(), 0);
    assert_eq!(store.count_in_window(&ns, &other, LONG).await.unwrap(), 1);
    store.clear_count(&ns, &self::key()).await.unwrap();
}

/// An event is taken back out of its own window alone: the others stay, a
/// later window loses nothing, and an empty one stays at zero.
/// Bug prevented: one caller's success erasing the attempts of others.
pub async fn a_counted_event_is_taken_back_from_its_window(store: &dyn CeremonyStateStore) {
    let ns = namespace();
    for key in kinds() {
        let first = store.count_event(&ns, &key, LONG).await.unwrap();
        let second = store.count_event(&ns, &key, LONG).await.unwrap();
        assert_eq!((first.count, second.count), (1, 2));
        assert_eq!(first.window_ends, second.window_ends);
        store.uncount_event(&ns, &key, &first).await.unwrap();
        assert_eq!(store.read_count(&ns, &key).await.unwrap(), 1);
        assert_eq!(store.count_in_window(&ns, &key, LONG).await.unwrap(), 2);
    }

    // A later window under the same key keeps its own events.
    let key = key();
    let ended = store.count_event(&ns, &key, SHORT).await.unwrap();
    tokio::time::sleep(SHORT + Duration::from_millis(500)).await;
    store.uncount_event(&ns, &key, &ended).await.unwrap();
    assert_eq!(store.read_count(&ns, &key).await.unwrap(), 0);
    let later = store.count_event(&ns, &key, LONG).await.unwrap();
    assert_eq!(later.count, 1);
    store.uncount_event(&ns, &key, &ended).await.unwrap();
    assert_eq!(store.read_count(&ns, &key).await.unwrap(), 1);

    // The second return finds the window empty and leaves it at zero.
    for _ in 0..2 {
        store.uncount_event(&ns, &key, &later).await.unwrap();
        assert_eq!(store.read_count(&ns, &key).await.unwrap(), 0);
    }
}

/// A window moved by a transfer is the same window: its own event comes back
/// out of it, an event of an ended one does not.
pub async fn a_moved_count_gives_back_its_own_event(store: &dyn CeremonyStateStore) {
    let (ns, moved_ns, key) = (namespace(), namespace(), key());
    let ended = store.count_event(&ns, &key, SHORT).await.unwrap();
    tokio::time::sleep(SHORT + Duration::from_millis(500)).await;
    let counted = store.count_event(&ns, &key, LONG).await.unwrap();

    let mut counts = store.export_ceremony_state().await.unwrap().counts;
    counts.retain(|c| c.namespace == ns && c.key == key);
    assert_eq!(counts.len(), 1);
    counts[0].namespace.clone_from(&moved_ns);
    let moved = crate::CeremonyRecords {
        states: Vec::new(),
        counts,
    };
    assert_eq!(store.import_ceremony_state(&moved).await.unwrap(), 1);
    for (event, left) in [(&ended, 1), (&counted, 0)] {
        store.uncount_event(&moved_ns, &key, event).await.unwrap();
        assert_eq!(store.read_count(&moved_ns, &key).await.unwrap(), left);
    }
    assert_eq!(store.read_count(&ns, &key).await.unwrap(), 1);
}

/// Events counted and taken back concurrently leave exactly the others.
pub async fn concurrent_events_are_taken_back_once(store: &dyn CeremonyStateStore) {
    let (ns, key) = (namespace(), key());
    let (ns, key) = (&ns, &key);
    futures::future::join_all((0..16).map(|n| async move {
        let event = store.count_event(ns, key, LONG).await.unwrap();
        if n % 2 == 0 {
            store.uncount_event(ns, key, &event).await.unwrap();
        }
    }))
    .await;
    assert_eq!(store.read_count(ns, key).await.unwrap(), 8);
}

/// Concurrent events are each counted once: the counts handed out are
/// exactly 1..=n, so a limit of n admits n events across every replica.
pub async fn concurrent_events_are_counted_once(store: &dyn CeremonyStateStore) {
    let (ns, key) = (namespace(), key());
    let mut counts: Vec<u64> =
        futures::future::join_all((0..16).map(|_| store.count_in_window(&ns, &key, LONG)))
            .await
            .into_iter()
            .map(|c| c.unwrap())
            .collect();
    counts.sort_unstable();
    assert_eq!(counts, (1..=16).collect::<Vec<u64>>());
}

/// Of many concurrent admissions of one key exactly one succeeds: a replayed
/// token is refused on every replica but one.
pub async fn concurrent_admissions_succeed_once(store: &dyn CeremonyStateStore) {
    let (ns, key) = (namespace(), key());
    let admitted = futures::future::join_all((0..16).map(|_| store.admit_once(&ns, &key, LONG)))
        .await
        .into_iter()
        .map(|r| r.unwrap())
        .filter(|admitted| *admitted)
        .count();
    assert_eq!(admitted, 1);
}

/// Live state, admissions and counts are exported with their deadlines and
/// move as stored: importing what a store holds stores nothing, another
/// live value under a held key is a conflict that writes nothing, and a new
/// record holds in the store as it held in its source.
pub async fn records_move_with_their_deadlines(store: &dyn CeremonyStateStore) {
    let (ns, state, admitted, counted) = (namespace(), key(), key(), key());
    store
        .put_ceremony_state(&ns, &state, b"challenge", LONG)
        .await
        .unwrap();
    assert!(store.admit_once(&ns, &admitted, LONG).await.unwrap());
    store.count_in_window(&ns, &counted, LONG).await.unwrap();
    store.count_in_window(&ns, &counted, LONG).await.unwrap();
    let exported = store.export_ceremony_state().await.unwrap();
    let ours = crate::CeremonyRecords {
        states: exported
            .states
            .into_iter()
            .filter(|s| s.namespace == ns)
            .collect(),
        counts: exported
            .counts
            .into_iter()
            .filter(|c| c.namespace == ns)
            .collect(),
    };
    assert_eq!(ours.states.len(), 2);
    assert!(
        ours.states
            .iter()
            .any(|s| s.key == state && s.value == b"challenge")
    );
    assert!(
        ours.states
            .iter()
            .any(|s| s.key == admitted && s.value.is_empty())
    );
    assert_eq!(ours.counts.len(), 1);
    assert_eq!(ours.counts[0].count, 2);
    // Deadlines move at the precision every store keeps, milliseconds, so a
    // record moved between engines compares equal on both sides.
    let whole_ms = |t: &jiff::Timestamp| t.subsec_nanosecond() % 1_000_000 == 0;
    assert!(
        ours.states.iter().all(|s| whole_ms(&s.expires_at)),
        "{ours:?}"
    );
    assert!(
        ours.counts.iter().all(|c| whole_ms(&c.window_ends)),
        "{ours:?}"
    );
    assert_eq!(store.import_ceremony_state(&ours).await.unwrap(), 0);

    let mut differing = ours.clone();
    differing.states.retain(|s| s.key == state);
    differing.states[0].value = b"another".to_vec();
    differing.counts.clear();
    assert!(matches!(
        store.import_ceremony_state(&differing).await,
        Err(sid_core::Error::Conflict(_))
    ));
    assert_eq!(
        store.read_ceremony_state(&ns, &state).await.unwrap(),
        Some(b"challenge".to_vec())
    );

    let moved_ns = namespace();
    let mut moved = ours.clone();
    for s in &mut moved.states {
        s.namespace.clone_from(&moved_ns);
    }
    for c in &mut moved.counts {
        c.namespace.clone_from(&moved_ns);
    }
    assert_eq!(store.import_ceremony_state(&moved).await.unwrap(), 3);
    assert_eq!(
        store.read_ceremony_state(&moved_ns, &state).await.unwrap(),
        Some(b"challenge".to_vec())
    );
    assert!(!store.admit_once(&moved_ns, &admitted, LONG).await.unwrap());
    assert_eq!(store.read_count(&moved_ns, &counted).await.unwrap(), 2);
}
