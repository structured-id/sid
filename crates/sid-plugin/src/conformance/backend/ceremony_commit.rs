// SPDX-License-Identifier: AGPL-3.0-only
//! A mutation that completes a ceremony consumes its state in the same
//! transaction: exactly once, only while it is live and exactly as read, and
//! never when the mutation itself does not commit. A ceremony state that owes
//! durable work commits with it, or neither is stored.

use std::time::Duration;

use sid_core::Error;
use sid_core::models::{
    CeremonyConsumption, CeremonyKey, NewWork, OperationCompletion, OperationKey, Project, WorkKind,
};
use sid_plugin::storage::StorageBackend;
use uuid::Uuid;

use super::test_audit;

const NAMESPACE: &str = "test-ceremony-commit";
const TTL: Duration = Duration::from_secs(300);

/// A pending ceremony with `stored` as its state, and its consumption.
async fn pending(backend: &dyn StorageBackend, stored: &[u8]) -> CeremonyConsumption {
    let key = CeremonyKey::from(Uuid::now_v7());
    backend
        .put_ceremony_state(NAMESPACE, &key, stored, TTL)
        .await
        .unwrap();
    CeremonyConsumption {
        namespace: NAMESPACE,
        key,
        stored: stored.to_vec(),
    }
}

fn project() -> Project {
    Project::new(format!("ceremony_{}", Uuid::now_v7().simple()), None)
}

/// The mutation commits with its ceremony consumed.
pub async fn test_a_mutation_consumes_its_ceremony(backend: &dyn StorageBackend) {
    let ceremony = pending(backend, b"state").await;
    let project = project();

    backend
        .create_project(&project, test_audit().consuming(ceremony.clone()))
        .await
        .unwrap();

    assert!(backend.get_project(project.id).await.unwrap().is_some());
    assert!(
        backend
            .read_ceremony_state(NAMESPACE, &ceremony.key)
            .await
            .unwrap()
            .is_none(),
        "the ceremony is still pending after its completion committed"
    );
}

/// A ceremony changed since it was read, or never stored, completes
/// nothing: the mutation is refused and writes nothing.
pub async fn test_a_changed_or_absent_ceremony_completes_nothing(backend: &dyn StorageBackend) {
    let mut changed = pending(backend, b"state").await;
    changed.stored = b"another state".to_vec();
    let project = project();
    let refused = backend
        .create_project(&project, test_audit().consuming(changed.clone()))
        .await
        .expect_err("a ceremony changed since it was read");
    assert!(matches!(refused, Error::Expired(_)), "{refused:?}");
    assert!(backend.get_project(project.id).await.unwrap().is_none());
    assert!(
        backend
            .read_ceremony_state(NAMESPACE, &changed.key)
            .await
            .unwrap()
            .is_some(),
        "a refused mutation consumed the ceremony"
    );

    let absent = CeremonyConsumption {
        namespace: NAMESPACE,
        key: CeremonyKey::from(Uuid::now_v7()),
        stored: b"state".to_vec(),
    };
    let project = self::project();
    let refused = backend
        .create_project(&project, test_audit().consuming(absent))
        .await
        .expect_err("a ceremony never stored");
    assert!(matches!(refused, Error::Expired(_)), "{refused:?}");
    assert!(backend.get_project(project.id).await.unwrap().is_none());
}

/// An expired ceremony completes nothing, though its row may remain.
pub async fn test_an_expired_ceremony_completes_nothing(backend: &dyn StorageBackend) {
    let key = CeremonyKey::from(Uuid::now_v7());
    backend
        .put_ceremony_state(NAMESPACE, &key, b"state", Duration::from_millis(1))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let project = project();

    let refused = backend
        .create_project(
            &project,
            test_audit().consuming(CeremonyConsumption {
                namespace: NAMESPACE,
                key,
                stored: b"state".to_vec(),
            }),
        )
        .await
        .expect_err("an expired ceremony");

    assert!(matches!(refused, Error::Expired(_)), "{refused:?}");
    assert!(backend.get_project(project.id).await.unwrap().is_none());
}

/// Of two concurrent completions of one ceremony exactly one commits.
pub async fn test_concurrent_completions_commit_once(backend: &dyn StorageBackend) {
    let ceremony = pending(backend, b"state").await;
    let (first, second) = (project(), project());

    let (a, b) = tokio::join!(
        backend.create_project(&first, test_audit().consuming(ceremony.clone())),
        backend.create_project(&second, test_audit().consuming(ceremony.clone())),
    );

    let committed = [a.is_ok(), b.is_ok()].iter().filter(|ok| **ok).count();
    assert_eq!(committed, 1, "first: {a:?}, second: {b:?}");
    let stored = [
        backend.get_project(first.id).await.unwrap().is_some(),
        backend.get_project(second.id).await.unwrap().is_some(),
    ];
    assert_eq!(stored.iter().filter(|s| **s).count(), 1);
    for refused in [a, b].into_iter().filter_map(Result::err) {
        assert!(matches!(refused, Error::Expired(_)), "{refused:?}");
    }
}

/// A work kind no other scenario owes.
fn own_kind() -> WorkKind {
    WorkKind::new(&format!("test.ceremony_owing.{}", Uuid::now_v7().simple())).unwrap()
}

/// A ceremony state stored with the work it owes commits both.
pub async fn test_a_ceremony_state_commits_with_its_owed_work(backend: &dyn StorageBackend) {
    let key = CeremonyKey::from(Uuid::now_v7());
    let work = NewWork::new(own_kind(), b"mail".to_vec());

    backend
        .put_ceremony_state_owing(NAMESPACE, &key, b"state", TTL, &work)
        .await
        .unwrap();

    assert_eq!(
        backend.read_ceremony_state(NAMESPACE, &key).await.unwrap(),
        Some(b"state".to_vec())
    );
    assert!(backend.get_work(work.id).await.unwrap().is_some());
}

/// A replacement commits with its owed work; one from a state no longer
/// held stores neither.
pub async fn test_a_replacement_commits_with_its_owed_work(backend: &dyn StorageBackend) {
    let key = CeremonyKey::from(Uuid::now_v7());
    backend
        .put_ceremony_state(NAMESPACE, &key, b"first", TTL)
        .await
        .unwrap();
    let (kind, stale) = (own_kind(), NewWork::new(own_kind(), vec![]));
    let work = NewWork::new(kind, b"mail".to_vec());

    assert!(
        !backend
            .replace_ceremony_state_owing(NAMESPACE, &key, b"other", b"second", TTL, &stale)
            .await
            .unwrap()
    );
    assert!(backend.get_work(stale.id).await.unwrap().is_none());
    assert!(
        backend
            .replace_ceremony_state_owing(NAMESPACE, &key, b"first", b"second", TTL, &work)
            .await
            .unwrap()
    );
    assert_eq!(
        backend.read_ceremony_state(NAMESPACE, &key).await.unwrap(),
        Some(b"second".to_vec())
    );
    assert!(backend.get_work(work.id).await.unwrap().is_some());
}

/// Of two concurrent replacements of one state exactly one commits, with
/// its own work: the other owes nothing.
pub async fn test_concurrent_replacements_owe_once(backend: &dyn StorageBackend) {
    let key = CeremonyKey::from(Uuid::now_v7());
    backend
        .put_ceremony_state(NAMESPACE, &key, b"first", TTL)
        .await
        .unwrap();
    let kind = own_kind();
    let (a, b) = (
        NewWork::new(kind.clone(), b"a".to_vec()),
        NewWork::new(kind, b"b".to_vec()),
    );

    let (ra, rb) = tokio::join!(
        backend.replace_ceremony_state_owing(NAMESPACE, &key, b"first", b"a", TTL, &a),
        backend.replace_ceremony_state_owing(NAMESPACE, &key, b"first", b"b", TTL, &b),
    );

    let (ra, rb) = (ra.unwrap(), rb.unwrap());
    assert!(ra ^ rb, "first: {ra}, second: {rb}");
    let winner = if ra { &a } else { &b };
    let loser = if ra { &b } else { &a };
    assert_eq!(
        backend.read_ceremony_state(NAMESPACE, &key).await.unwrap(),
        Some(winner.payload.clone())
    );
    assert!(backend.get_work(winner.id).await.unwrap().is_some());
    assert!(backend.get_work(loser.id).await.unwrap().is_none());
}

/// A limit no other scenario counts against.
fn own_limit<'a>(key: &'a CeremonyKey<'a>, max: u64) -> sid_plugin::WindowLimit<'a> {
    sid_plugin::WindowLimit {
        namespace: "test-ceremony-limit",
        key,
        window: TTL,
        max,
    }
}

/// A keyed command's completion recorded with a creation.
fn completion(namespace: &str, key: &OperationKey) -> OperationCompletion {
    OperationCompletion::new(
        namespace,
        key.clone(),
        "sid.v1.test/Create",
        b"inputs",
        b"result".to_vec(),
    )
}

/// A state created with its work and audit commits them only while no live
/// state holds its key, counted once: a live one is never replaced, and the
/// late creation owes and counts nothing; an expired one is no state and is
/// replaced. Past the limit nothing is created, owed or counted.
pub async fn test_a_creation_never_replaces_a_live_state(backend: &dyn StorageBackend) {
    use sid_plugin::Creation;
    let key = CeremonyKey::from(Uuid::now_v7());
    let counted = CeremonyKey::from(Uuid::now_v7());
    let kind = own_kind();
    let first = NewWork::new(kind.clone(), b"first".to_vec());
    let late = NewWork::new(kind.clone(), b"late".to_vec());
    let limit = own_limit(&counted, 2);
    let create = |value: &'static [u8], work: &NewWork, key: &CeremonyKey<'static>| {
        let ctx = test_audit().with_work(work.clone());
        let key = key.clone();
        async move {
            backend
                .create_ceremony_state(NAMESPACE, &key, value, TTL, &limit, ctx)
                .await
                .unwrap()
        }
    };
    assert_eq!(create(b"first", &first, &key).await, Creation::Created);
    assert_eq!(create(b"late", &late, &key).await, Creation::Held);
    assert_eq!(
        backend.read_ceremony_state(NAMESPACE, &key).await.unwrap(),
        Some(b"first".to_vec())
    );
    assert!(backend.get_work(first.id).await.unwrap().is_some());
    assert!(backend.get_work(late.id).await.unwrap().is_none());
    assert_eq!(
        backend
            .read_count("test-ceremony-limit", &counted)
            .await
            .unwrap(),
        1
    );

    let expired = CeremonyKey::from(Uuid::now_v7());
    backend
        .put_ceremony_state(NAMESPACE, &expired, b"old", Duration::from_millis(1))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let fresh = NewWork::new(kind.clone(), b"fresh".to_vec());
    assert_eq!(create(b"fresh", &fresh, &expired).await, Creation::Created);
    assert_eq!(
        backend
            .read_ceremony_state(NAMESPACE, &expired)
            .await
            .unwrap(),
        Some(b"fresh".to_vec())
    );
    assert!(backend.get_work(fresh.id).await.unwrap().is_some());

    // The limit of two is spent: a third creation writes and counts nothing.
    let over = NewWork::new(kind, b"over".to_vec());
    let third = CeremonyKey::from(Uuid::now_v7());
    assert_eq!(create(b"over", &over, &third).await, Creation::Limited);
    assert!(
        backend
            .read_ceremony_state(NAMESPACE, &third)
            .await
            .unwrap()
            .is_none()
    );
    assert!(backend.get_work(over.id).await.unwrap().is_none());
    assert_eq!(
        backend
            .read_count("test-ceremony-limit", &counted)
            .await
            .unwrap(),
        2
    );
}

/// A creation whose keyed completion is already recorded commits nothing,
/// even once its state expired: a command whose session outlived its state
/// is answered by its record, never by a second state, count or work.
pub async fn test_a_recorded_creation_is_not_made_again_after_its_state_expired(
    backend: &dyn StorageBackend,
) {
    let key = CeremonyKey::from(Uuid::now_v7());
    let counted = CeremonyKey::from(Uuid::now_v7());
    let namespace = format!("profile:{}", Uuid::now_v7().simple());
    let operation = OperationKey::parse(&Uuid::new_v4().to_string()).unwrap();
    let limit = own_limit(&counted, 5);
    let kind = own_kind();
    let first = NewWork::new(kind.clone(), b"first".to_vec());
    assert_eq!(
        backend
            .create_ceremony_state(
                NAMESPACE,
                &key,
                b"first",
                Duration::from_millis(1),
                &limit,
                test_audit()
                    .with_work(first.clone())
                    .with_operation(completion(&namespace, &operation)),
            )
            .await
            .unwrap(),
        sid_plugin::Creation::Created
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
    let again = NewWork::new(kind, b"again".to_vec());
    let refused = backend
        .create_ceremony_state(
            NAMESPACE,
            &key,
            b"again",
            TTL,
            &limit,
            test_audit()
                .with_work(again.clone())
                .with_operation(completion(&namespace, &operation)),
        )
        .await
        .expect_err("a recorded command creates nothing again");
    assert!(
        matches!(refused, Error::OperationCompleted(_)),
        "{refused:?}"
    );
    assert!(backend.get_work(again.id).await.unwrap().is_none());
    assert!(
        backend
            .read_ceremony_state(NAMESPACE, &key)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        backend
            .read_count("test-ceremony-limit", &counted)
            .await
            .unwrap(),
        1
    );
}

/// Of two concurrent creations of one key exactly one commits, with its own
/// work and count: the other owes and counts nothing.
pub async fn test_concurrent_creations_owe_once(backend: &dyn StorageBackend) {
    use sid_plugin::Creation;
    let key = CeremonyKey::from(Uuid::now_v7());
    let counted = CeremonyKey::from(Uuid::now_v7());
    let limit = own_limit(&counted, 5);
    let kind = own_kind();
    let (a, b) = (
        NewWork::new(kind.clone(), b"a".to_vec()),
        NewWork::new(kind, b"b".to_vec()),
    );
    let (ra, rb) = tokio::join!(
        backend.create_ceremony_state(
            NAMESPACE,
            &key,
            b"a",
            TTL,
            &limit,
            test_audit().with_work(a.clone())
        ),
        backend.create_ceremony_state(
            NAMESPACE,
            &key,
            b"b",
            TTL,
            &limit,
            test_audit().with_work(b.clone())
        ),
    );
    let (ra, rb) = (ra.unwrap(), rb.unwrap());
    assert!(
        (ra == Creation::Created) ^ (rb == Creation::Created),
        "first: {ra:?}, second: {rb:?}"
    );
    let (winner, loser) = if ra == Creation::Created {
        (&a, &b)
    } else {
        (&b, &a)
    };
    assert_eq!(
        backend.read_ceremony_state(NAMESPACE, &key).await.unwrap(),
        Some(winner.payload.clone())
    );
    assert!(backend.get_work(winner.id).await.unwrap().is_some());
    assert!(backend.get_work(loser.id).await.unwrap().is_none());
    assert_eq!(
        backend
            .read_count("test-ceremony-limit", &counted)
            .await
            .unwrap(),
        1
    );
}

/// A retry of a keyed command whose completion already committed is
/// answered as completed, although its ceremony is gone: a lost response is
/// resolved by the recorded outcome, never by another use of the ceremony.
pub async fn test_a_completed_command_is_answered_before_its_ceremony(
    backend: &dyn StorageBackend,
) {
    let ceremony = pending(backend, b"state").await;
    let namespace = format!("profile:{}", Uuid::now_v7().simple());
    let key = OperationKey::parse(&Uuid::new_v4().to_string()).unwrap();
    let keyed = || {
        test_audit()
            .with_operation(OperationCompletion::new(
                &namespace,
                key.clone(),
                "sid.v1.test/Complete",
                b"inputs",
                b"result".to_vec(),
            ))
            .consuming(ceremony.clone())
    };
    backend.create_project(&project(), keyed()).await.unwrap();

    let retry = backend
        .create_project(&project(), keyed())
        .await
        .expect_err("a retry of a committed command");

    assert!(matches!(retry, Error::OperationCompleted(_)), "{retry:?}");
}
