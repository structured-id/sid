use super::*;
use crate::test_support::{administrator, member, operation, storage, stored_profile};
use sid_core::models::{IssuerId, NewWork, WorkFailure, WorkState};
use sid_plugin::{AuditLog, WorkStore};
use sid_storage::sqlite::SqliteBackend;

const LEASE: std::time::Duration = std::time::Duration::from_secs(60);

/// The deliveries of a fresh store and an administrator of it.
async fn deliveries() -> (Deliveries, Caller, Arc<SqliteBackend>) {
    let storage = storage().await;
    let admin = administrator(stored_profile(storage.as_ref(), "delivery_admin").await);
    (Deliveries::new(storage.clone()), admin, storage)
}

/// A logout owed to `client_id`, as ending a session stores it.
async fn owed_logout(storage: &SqliteBackend, client_id: &str) -> WorkId {
    let delivery = LogoutDelivery {
        client_id: client_id.into(),
        issuer_id: IssuerId::generate(),
        sub: uuid::Uuid::now_v7(),
        session_id: uuid::Uuid::now_v7().to_string(),
    };
    let mut work = delivery.work(sid_core::models::LogoutRetries::try_from(0).unwrap());
    // Every attempt here is ended by the test, never left to a schedule.
    work.max_attempts = 1;
    assert!(storage.enqueue_work(&work).await.unwrap());
    work.id
}

/// Run the one due attempt of logout `id` and end it failed with `error`.
async fn fail_attempt(storage: &SqliteBackend, id: WorkId, error: String, ambiguous: bool) {
    let claimed = storage
        .claim_work(&[logout_kind()], "w", 100, LEASE)
        .await
        .unwrap();
    let claim = claimed
        .iter()
        .find(|c| c.id == id)
        .expect("the logout was not due");
    let failure = WorkFailure {
        error,
        ambiguous,
        retry_at: None,
        on_dead: None,
        cancelled: false,
        progress: None,
    };
    assert!(
        storage
            .fail_work(id, claim.generation, &failure)
            .await
            .unwrap()
    );
}

fn list(page_size: i32, page_token: &str) -> pb::ListDlqRequest {
    pb::ListDlqRequest {
        kind: pb::DeliveryKind::BackchannelLogout as i32,
        page_size,
        page_token: page_token.into(),
    }
}

fn replay(id: WorkId) -> pb::ReplayDlqRequest {
    pb::ReplayDlqRequest {
        delivery_id: id.0.as_bytes().to_vec(),
    }
}

/// A dead logout is listed with what an administrator needs and nothing
/// more: its reference, kind, attempts, the reason and the recipient's
/// status without the transport's words, whether the outcome is unknown,
/// and the relying party. The stored delivery's subject and session never
/// appear.
/// Bug prevented: the listing showed the recorded error, which holds the
/// relying party's endpoint with its query.
#[tokio::test]
async fn test_a_dead_logout_is_listed_without_its_payload_or_the_transports_words() {
    let (deliveries, admin, storage) = deliveries().await;
    let refused = owed_logout(&storage, "rp-refused").await;
    fail_attempt(
        &storage,
        refused,
        LogoutFailure::Refused { status: 400 }.recorded(None),
        false,
    )
    .await;
    let silent = owed_logout(&storage, "rp-silent").await;
    let said = "error sending request for url (https://rp.sid.example.com/out?key=s3cret)";
    fail_attempt(
        &storage,
        silent,
        LogoutFailure::TimedOut.recorded(Some(&said)),
        true,
    )
    .await;

    let listed = deliveries.list(&admin, list(0, "")).await.unwrap();
    assert_eq!(listed.messages.len(), 2);
    assert!(listed.next_page_token.is_empty());
    // From the most recently failed.
    let (latest, earlier) = (&listed.messages[0], &listed.messages[1]);
    assert_eq!(latest.delivery_id, silent.0.as_bytes());
    assert_eq!(latest.client_id, "rp-silent");
    assert_eq!(
        latest.reason,
        pb::DeliveryFailureReason::RecipientTimeout as i32
    );
    assert!(latest.ambiguous);
    assert_eq!(latest.http_status, 0);
    assert_eq!(earlier.delivery_id, refused.0.as_bytes());
    assert_eq!(earlier.client_id, "rp-refused");
    assert_eq!(
        earlier.reason,
        pb::DeliveryFailureReason::RecipientRefused as i32
    );
    assert_eq!(earlier.http_status, 400);
    assert!(!earlier.ambiguous);
    for message in &listed.messages {
        assert_eq!(message.kind, pb::DeliveryKind::BackchannelLogout as i32);
        assert_eq!(message.attempts, 1);
        assert!(message.failed_at.is_some());
    }
    let shown = format!("{listed:?}");
    assert!(!shown.contains("s3cret") && !shown.contains("rp.sid.example.com"));
}

/// A relying party that was never reached and one whose answer was lost
/// after the logout went out are told apart for the administrator: the
/// first as a clean failure, the second as an unknown outcome.
/// Bug prevented: both were listed as an unreachable recipient, which says
/// no connection was made when the logout may have been applied.
#[tokio::test]
async fn test_a_lost_answer_is_listed_apart_from_an_unreachable_relying_party() {
    let (deliveries, admin, storage) = deliveries().await;
    let said = "error sending request for url (https://rp.sid.example.com/out)";
    let unreached = owed_logout(&storage, "rp-down").await;
    fail_attempt(
        &storage,
        unreached,
        LogoutFailure::Unreachable.recorded(Some(&said)),
        false,
    )
    .await;
    let cut = owed_logout(&storage, "rp-cut").await;
    fail_attempt(
        &storage,
        cut,
        LogoutFailure::AnswerLost.recorded(Some(&said)),
        true,
    )
    .await;

    let listed = deliveries.list(&admin, list(0, "")).await.unwrap();
    let of = |client: &str| {
        listed
            .messages
            .iter()
            .find(|m| m.client_id == client)
            .unwrap()
    };
    assert_eq!(
        of("rp-down").reason,
        pb::DeliveryFailureReason::RecipientUnreachable as i32
    );
    assert!(!of("rp-down").ambiguous);
    assert_eq!(
        of("rp-cut").reason,
        pb::DeliveryFailureReason::RecipientAnswerLost as i32
    );
    assert!(of("rp-cut").ambiguous);
}

/// The listing is read in pages that neither repeat nor skip a delivery;
/// a token this service did not issue and a missing kind are refused.
#[tokio::test]
async fn test_dead_logouts_are_listed_in_pages() {
    let (deliveries, admin, storage) = deliveries().await;
    let mut dead = Vec::new();
    for n in 0..5 {
        let id = owed_logout(&storage, &format!("rp-{n}")).await;
        fail_attempt(
            &storage,
            id,
            LogoutFailure::NotConfirmed { status: 503 }.recorded(None),
            false,
        )
        .await;
        dead.push(id.0.as_bytes().to_vec());
    }
    let mut seen = Vec::new();
    let mut token = String::new();
    loop {
        let page = deliveries.list(&admin, list(2, &token)).await.unwrap();
        assert!(page.messages.len() <= 2);
        seen.extend(page.messages.into_iter().map(|m| m.delivery_id));
        if page.next_page_token.is_empty() {
            break;
        }
        token = page.next_page_token;
    }
    dead.reverse();
    assert_eq!(seen, dead);

    assert!(matches!(
        deliveries.list(&admin, list(2, "not-a-token")).await,
        Err(DeliveryError::InvalidField {
            field: "page_token",
            ..
        })
    ));
    assert!(matches!(
        deliveries.list(&admin, pb::ListDlqRequest::default()).await,
        Err(DeliveryError::MissingField("kind"))
    ));
}

/// Neither operation serves a caller who is not an administrator, and such
/// a caller's replay changes nothing.
#[tokio::test]
async fn test_only_an_administrator_lists_and_replays() {
    let (deliveries, _, storage) = deliveries().await;
    let user = member(stored_profile(storage.as_ref(), "delivery_member").await);
    let id = owed_logout(&storage, "rp").await;
    fail_attempt(
        &storage,
        id,
        LogoutFailure::Refused { status: 400 }.recorded(None),
        false,
    )
    .await;

    assert!(matches!(
        deliveries.list(&user, list(0, "")).await,
        Err(DeliveryError::Caller(CallerError::Denied))
    ));
    assert!(matches!(
        deliveries
            .replay(
                &user,
                operation(storage.as_ref(), "op-member").await,
                replay(id)
            )
            .await,
        Err(DeliveryError::Caller(CallerError::Denied))
    ));
    assert_eq!(
        storage.get_work(id).await.unwrap().unwrap().state,
        WorkState::Failed
    );
}

/// A replay schedules one attempt of the same delivery and is audited once.
/// The reply is lost, the scheduled attempt fails, and the same command
/// comes again: it answers as the first call did, schedules nothing more
/// and writes no second audit record. A new command for the new failure is
/// another replay.
/// Bug prevented: a retried command found the delivery failed again and
/// scheduled an attempt nobody asked for.
#[tokio::test]
async fn test_a_replay_retried_after_its_attempt_failed_schedules_nothing_more() {
    let (deliveries, admin, storage) = deliveries().await;
    let id = owed_logout(&storage, "rp").await;
    let refused = || LogoutFailure::Refused { status: 400 }.recorded(None);
    fail_attempt(&storage, id, refused(), false).await;

    deliveries
        .replay(
            &admin,
            operation(storage.as_ref(), "op-first").await,
            replay(id),
        )
        .await
        .unwrap();
    let record = storage.get_work(id).await.unwrap().unwrap();
    assert_eq!(
        (record.state, record.attempts, record.max_attempts),
        (WorkState::Pending, 1, 2)
    );
    assert!(
        deliveries
            .list(&admin, list(0, ""))
            .await
            .unwrap()
            .messages
            .is_empty()
    );

    // The scheduled attempt runs and fails before the command is retried.
    fail_attempt(&storage, id, refused(), false).await;
    deliveries
        .replay(
            &admin,
            operation(storage.as_ref(), "op-first").await,
            replay(id),
        )
        .await
        .unwrap();
    let record = storage.get_work(id).await.unwrap().unwrap();
    assert_eq!(
        (record.state, record.attempts, record.max_attempts),
        (WorkState::Failed, 2, 2),
        "the retried command scheduled another attempt"
    );
    let audit = sid_storage::sqlite::SqliteAuditLog::new(storage.pool().clone());
    let audited = audit
        .query(&format!("delivery:{id}"), None, None)
        .await
        .unwrap();
    assert_eq!(audited.len(), 1, "the retried command was audited again");

    // A deliberate new replay of the new failure.
    deliveries
        .replay(
            &admin,
            operation(storage.as_ref(), "op-second").await,
            replay(id),
        )
        .await
        .unwrap();
    let record = storage.get_work(id).await.unwrap().unwrap();
    assert_eq!(
        (record.state, record.attempts, record.max_attempts),
        (WorkState::Pending, 2, 3)
    );
    let audited = audit
        .query(&format!("delivery:{id}"), None, None)
        .await
        .unwrap();
    assert_eq!(audited.len(), 2);
}

/// A delivery that is not failed cannot be replayed, and the id of other
/// work of the installation names no delivery: neither changes anything.
/// Bug prevented: a work id from anywhere in the installation could be
/// handed to the replay and re-run.
#[tokio::test]
async fn test_only_a_failed_delivery_of_an_administered_kind_is_replayed() {
    let (deliveries, admin, storage) = deliveries().await;
    let due = owed_logout(&storage, "rp").await;
    assert!(matches!(
        deliveries
            .replay(
                &admin,
                operation(storage.as_ref(), "op-due").await,
                replay(due)
            )
            .await,
        Err(DeliveryError::NotReplayable)
    ));
    let record = storage.get_work(due).await.unwrap().unwrap();
    assert_eq!((record.state, record.max_attempts), (WorkState::Pending, 1));

    // Dead work of a kind this service does not administer.
    let kind = WorkKind::new("test.internal").unwrap();
    let mut other = NewWork::new(kind.clone(), b"internal".to_vec());
    other.max_attempts = 1;
    storage.enqueue_work(&other).await.unwrap();
    let claim = storage
        .claim_work(&[kind], "w", 1, LEASE)
        .await
        .unwrap()
        .remove(0);
    let dead = WorkFailure {
        error: "gone".into(),
        ambiguous: false,
        retry_at: None,
        on_dead: None,
        cancelled: false,
        progress: None,
    };
    assert!(
        storage
            .fail_work(other.id, claim.generation, &dead)
            .await
            .unwrap()
    );
    for (key, id) in [("op-internal", other.id), ("op-unknown", WorkId::new())] {
        assert!(matches!(
            deliveries
                .replay(&admin, operation(storage.as_ref(), key).await, replay(id))
                .await,
            Err(DeliveryError::NotFound)
        ));
    }
    assert_eq!(
        storage.get_work(other.id).await.unwrap().unwrap().state,
        WorkState::Failed
    );
    assert!(matches!(
        deliveries
            .replay(
                &admin,
                operation(storage.as_ref(), "op-short").await,
                pb::ReplayDlqRequest {
                    delivery_id: vec![1, 2, 3]
                }
            )
            .await,
        Err(DeliveryError::InvalidField {
            field: "delivery_id",
            ..
        })
    ));
}
