// SPDX-License-Identifier: AGPL-3.0-only
//! Work the full backend's mutations owe, committed with them. The work store
//! contract itself is the work store conformance. Each scenario uses its own
//! work kind, so scenarios sharing one database never see each other's work.

use jiff::{SignedDuration as Duration, Timestamp};
use sid_core::Error;
use sid_core::models::{
    Event, LogoutDelivery, LogoutRetries, NewWork, RevocationReason, Session, SessionEnd, WorkKind,
    WorkState,
};
use sid_plugin::storage::StorageBackend;
use uuid::Uuid;

const LEASE: std::time::Duration = std::time::Duration::from_secs(60);

fn unique_kind(scenario: &str) -> WorkKind {
    WorkKind::new(&format!("test.{scenario}.{}", Uuid::now_v7().simple())).unwrap()
}

fn work(kind: &WorkKind) -> NewWork {
    NewWork::new(kind.clone(), b"payload".to_vec())
}

/// A magic link is consumed at most once: the first consumption returns it,
/// every later one (and one of an expired link) returns nothing, and of
/// concurrent consumptions exactly one wins.
pub async fn test_magic_link_consumed_once(backend: &dyn StorageBackend) {
    use sid_core::models::MagicLinkSession;

    let mut link = MagicLinkSession::new(
        "once@sid.example.com",
        "once@sid.example.com",
        sid_core::models::BoundPage::own("https://sid.example.com/account/verify".parse().unwrap()),
        "hash-once".into(),
    );
    link.sealed_token = vec![7, 7, 7];
    backend
        .create_magic_link_session(&link, super::test_audit())
        .await
        .unwrap();
    assert!(
        backend
            .export_magic_link_sessions()
            .await
            .unwrap()
            .iter()
            .any(|l| l.id == link.id && l.token_hash == link.token_hash),
        "the export lists the link"
    );
    let first = backend
        .try_consume_magic_link_session(link.id, super::test_audit())
        .await
        .unwrap()
        .expect("the first consumption gets the link");
    assert_eq!(first.id, link.id);
    // Consuming drops the token its email kept: nothing is left to send.
    assert!(
        first.sealed_token.is_empty(),
        "a consumed link kept its token"
    );
    assert!(
        backend
            .try_consume_magic_link_session(link.id, super::test_audit())
            .await
            .unwrap()
            .is_none(),
        "a consumed magic link was consumed again"
    );

    let mut expired = MagicLinkSession::new(
        "late@sid.example.com",
        "late@sid.example.com",
        sid_core::models::BoundPage::own("https://sid.example.com/account/verify".parse().unwrap()),
        "hash-late".into(),
    );
    expired.expires_at = Timestamp::now() - Duration::from_mins(1);
    backend
        .create_magic_link_session(&expired, super::test_audit())
        .await
        .unwrap();
    assert!(
        backend
            .try_consume_magic_link_session(expired.id, super::test_audit())
            .await
            .unwrap()
            .is_none(),
        "an expired magic link was consumed"
    );

    let raced = MagicLinkSession::new(
        "race@sid.example.com",
        "race@sid.example.com",
        sid_core::models::BoundPage::own("https://sid.example.com/account/verify".parse().unwrap()),
        "hash-race".into(),
    );
    backend
        .create_magic_link_session(&raced, super::test_audit())
        .await
        .unwrap();
    let take = || backend.try_consume_magic_link_session(raced.id, super::test_audit());
    let (a, b, c, d) = tokio::join!(take(), take(), take(), take());
    let winners = [a, b, c, d]
        .into_iter()
        .filter(|r| r.as_ref().unwrap().is_some())
        .count();
    assert_eq!(winners, 1, "concurrent consumptions of one link");
}

/// An administrator's replay of a dead delivery commits its attempt with the
/// command's recorded result, once per command: the same command again
/// commits nothing, also after the attempt it scheduled has failed, and a
/// replay that changes nothing records nothing.
/// Bug prevented: a command repeated after a lost reply found the delivery
/// failed again and scheduled a second attempt nobody asked for.
pub async fn test_dead_delivery_replay_commits_once_per_command(backend: &dyn StorageBackend) {
    use sid_core::models::{OperationCompletion, OperationKey, WorkFailure, WorkReplay};
    const METHOD: &str = "sid.v1.admin.DeliveryManagementService/ReplayDlqMessage";
    let kind = unique_kind("dead_replay");
    let item = work(&kind);
    backend.enqueue_work(&item).await.unwrap();
    let dead = WorkFailure {
        error: "refused".into(),
        ambiguous: false,
        retry_at: None,
        on_dead: None,
        cancelled: false,
        progress: None,
    };
    let end = || async {
        let claim = backend
            .claim_work(std::slice::from_ref(&kind), "w", 1, LEASE)
            .await
            .unwrap()
            .remove(0);
        assert!(
            backend
                .fail_work(item.id, claim.generation, &dead)
                .await
                .unwrap()
        );
    };
    let namespace = format!("profile:{}", Uuid::now_v7());
    let command = |key: &OperationKey| {
        super::test_audit().with_operation(OperationCompletion::new(
            &namespace,
            key.clone(),
            METHOD,
            item.id.0.as_bytes(),
            Vec::new(),
        ))
    };
    let key = || OperationKey::parse(&Uuid::new_v4().to_string()).unwrap();

    // Not failed yet: nothing changes and nothing is recorded.
    let early = key();
    assert_eq!(
        backend
            .replay_dead_delivery(item.id, &kind, command(&early))
            .await
            .unwrap(),
        WorkReplay::NotFailed
    );
    assert!(
        backend
            .get_operation_result(&namespace, &early)
            .await
            .unwrap()
            .is_none(),
        "a replay that changed nothing recorded a result"
    );

    end().await;
    let first = key();
    assert_eq!(
        backend
            .replay_dead_delivery(item.id, &kind, command(&first))
            .await
            .unwrap(),
        WorkReplay::Owed
    );
    assert!(
        backend
            .get_operation_result(&namespace, &first)
            .await
            .unwrap()
            .is_some(),
        "the replay committed without its command's result"
    );

    // The scheduled attempt fails; the same command comes again.
    end().await;
    let err = backend
        .replay_dead_delivery(item.id, &kind, command(&first))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::OperationCompleted(_)), "{err:?}");
    let record = backend.get_work(item.id).await.unwrap().unwrap();
    assert_eq!(
        (record.state, record.attempts, record.max_attempts),
        (WorkState::Failed, 2, 2),
        "a repeated command scheduled another attempt"
    );

    // A new command for the new failure is its own replay.
    assert_eq!(
        backend
            .replay_dead_delivery(item.id, &kind, command(&key()))
            .await
            .unwrap(),
        WorkReplay::Owed
    );
    let record = backend.get_work(item.id).await.unwrap().unwrap();
    assert_eq!(
        (record.state, record.attempts, record.max_attempts),
        (WorkState::Pending, 2, 3)
    );
}

/// A session the limit evicts ends like any other: its client is owed a
/// logout, committed with the eviction and tried as often as the client is
/// set to. Which session is evicted is the grant store's conformance.
pub async fn test_session_limit_evicts_oldest(backend: &dyn StorageBackend) {
    let mut client =
        super::create_test_oauth2_client(&format!("limit_{}", Uuid::now_v7().simple()));
    client.backchannel_logout_retries = LogoutRetries::try_from(4).unwrap();
    super::application::store_client(backend, &client, super::test_audit())
        .await
        .unwrap();
    let profile = super::create_test_profile("session_limit");
    backend
        .create_profile(&profile, super::test_audit())
        .await
        .unwrap();

    let mut oldest = super::create_relying_party_session(backend, profile.id, &client).await;
    oldest.created_at = Timestamp::now() - Duration::from_mins(2);
    backend
        .create_session_atomic(&oldest, 0, None, super::test_audit())
        .await
        .unwrap();

    let newest = super::create_test_session(profile.id);
    let evicted = backend
        .create_session_atomic(&newest, 1, None, super::test_audit())
        .await
        .unwrap();
    assert_eq!(evicted, vec![oldest.id]);
    let owed = LogoutDelivery::for_ended_session(&oldest)
        .unwrap()
        .work_id();
    let record = backend
        .get_work(owed)
        .await
        .unwrap()
        .expect("the evicted session's client was not owed a logout");
    assert_eq!(record.state, WorkState::Pending);
    assert_eq!(record.max_attempts, 5);
}

/// Every ended session owes what `SessionEnd` names, stored with the
/// deletion: its relying party's back-channel logout, naming the issuer and
/// subject its tokens carried as the session recorded them (a first-party
/// session, and a client session that issued no such tokens, owe none), and
/// the `sid.session.revoked.v1` event with the reason and actor.
/// The logout is owed as many attempts as its client's retries give it when
/// the session ends, whichever way it ends; a later change of the setting
/// leaves a logout already owed as it was.
/// Ending the same session again owes nothing new; work the caller owes
/// commits with the deletion too, and deleting a missing session owes nothing.
/// Bug prevented: every logout owed six attempts whatever its client was set
/// to.
pub async fn test_session_end_owes_client_logout(backend: &dyn StorageBackend) {
    let mut client =
        super::create_test_oauth2_client(&format!("logout_{}", Uuid::now_v7().simple()));
    client.backchannel_logout_retries = LogoutRetries::try_from(2).unwrap();
    super::application::store_client(backend, &client, super::test_audit())
        .await
        .unwrap();
    let profile = super::create_test_profile("logout_owed");
    backend
        .create_profile(&profile, super::test_audit())
        .await
        .unwrap();
    let end = SessionEnd::new(RevocationReason::Admin, "admin-actor");
    let logout = |s: &Session| LogoutDelivery::for_ended_session(s).map(|l| l.work_id());
    let revoked = |s: &Session| end.revoked_event(s.id, s.profile_id).relay().id;

    let single = super::create_relying_party_session(backend, profile.id, &client).await;
    backend
        .create_session(&single, super::test_audit())
        .await
        .unwrap();
    // The store keeps who the session's tokens named the user as.
    let stored = backend.get_session(single.id).await.unwrap().unwrap();
    assert_eq!(stored.issued, single.issued);
    assert!(single.issued.is_some());

    // A client session whose tokens named no subject (a machine client's)
    // owes the event and no logout.
    let mut machine = super::create_test_session(profile.id);
    machine.client_id = Some(client.client_id.clone());
    backend
        .create_session(&machine, super::test_audit())
        .await
        .unwrap();
    assert_eq!(
        backend
            .get_session(machine.id)
            .await
            .unwrap()
            .unwrap()
            .issued,
        None
    );
    backend
        .delete_session(machine.id, &end, super::test_audit())
        .await
        .unwrap();
    assert!(logout(&machine).is_none());
    assert!(backend.get_work(revoked(&machine)).await.unwrap().is_some());

    let caller_owed = work(&unique_kind("session_end"));
    backend
        .delete_session(
            single.id,
            &end,
            super::test_audit().with_work(caller_owed.clone()),
        )
        .await
        .unwrap();
    for id in [logout(&single).unwrap(), revoked(&single), caller_owed.id] {
        let record = backend.get_work(id).await.unwrap();
        assert_eq!(
            record.map(|r| r.state),
            Some(WorkState::Pending),
            "work owed by the session's end was not stored with it"
        );
    }
    // Two retries after the first attempt, as the client was set to.
    let attempts = |id| async move { backend.get_work(id).await.unwrap().unwrap().max_attempts };
    assert_eq!(attempts(logout(&single).unwrap()).await, 3);

    // The setting changes: logouts owed from now on follow it, the one
    // already owed keeps what it was owed with.
    let mut stored_client = backend
        .get_oauth2_client(&client.client_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_client.backchannel_logout_retries.get(), 2);
    stored_client.backchannel_logout_retries = LogoutRetries::try_from(0).unwrap();
    assert!(
        backend
            .update_oauth2_client(&stored_client, super::test_audit())
            .await
            .unwrap()
    );
    let owed_event = backend
        .export_work()
        .await
        .unwrap()
        .into_iter()
        .find(|w| w.record.id == revoked(&single))
        .expect("the revoked event is exported with its payload");
    let event: Event = serde_json::from_slice(&owed_event.payload).unwrap();
    assert_eq!(event.data["reason"], "admin");
    assert_eq!(event.data["by"], "admin-actor");
    // The logout carries the recorded issuer and subject, not a lookup made
    // when the session ended.
    let owed_logout = backend
        .export_work()
        .await
        .unwrap()
        .into_iter()
        .find(|w| Some(w.record.id) == logout(&single))
        .expect("the logout is exported with its payload");
    let delivery: LogoutDelivery = serde_json::from_slice(&owed_logout.payload).unwrap();
    assert_eq!(
        Some(delivery),
        LogoutDelivery::for_ended_session(&single),
        "the owed logout does not name the session's issued subject"
    );

    // A session that is already gone ends nothing and owes nothing.
    let missing = super::create_test_session(profile.id);
    backend
        .delete_session(missing.id, &end, super::test_audit())
        .await
        .unwrap();
    assert!(backend.get_work(revoked(&missing)).await.unwrap().is_none());

    let bulk = super::create_relying_party_session(backend, profile.id, &client).await;
    let first_party = super::create_test_session(profile.id);
    for s in [&bulk, &first_party] {
        backend
            .create_session(s, super::test_audit())
            .await
            .unwrap();
    }
    let ended = backend
        .delete_sessions_by_profile(profile.id, &end, super::test_audit())
        .await
        .unwrap();
    assert_eq!(ended.len(), 2);
    let record = backend
        .get_work(logout(&bulk).unwrap())
        .await
        .unwrap()
        .expect("the client's logout was not stored with the deletion");
    assert_eq!(record.state, WorkState::Pending);
    // No retries now: the first attempt alone. The earlier logout is as it
    // was owed.
    assert_eq!(record.max_attempts, 1);
    assert_eq!(attempts(logout(&single).unwrap()).await, 3);
    assert!(logout(&first_party).is_none());
    for s in [&bulk, &first_party] {
        assert!(
            backend.get_work(revoked(s)).await.unwrap().is_some(),
            "an ended session's revoked event was not stored with the deletion"
        );
    }

    // The session is ended again (a retried revocation): nothing new is owed.
    backend
        .create_session(&bulk, super::test_audit())
        .await
        .unwrap();
    backend
        .delete_sessions_by_profile(profile.id, &end, super::test_audit())
        .await
        .unwrap();
    for id in [logout(&bulk).unwrap(), revoked(&bulk)] {
        assert_eq!(
            backend.get_work(id).await.unwrap().map(|r| r.attempts),
            Some(0)
        );
    }
}

/// Removing expired role assignments returns them and stores, with the
/// deletion, the `role_expired` event each owes; active and permanent
/// assignments stay. A second run finds them gone and owes nothing new.
/// (Other scenarios may share the database, so only this one's assignments
/// are looked at.)
pub async fn test_expired_role_assignments_owe_event(backend: &dyn StorageBackend) {
    use sid_core::models::{ProjectId, Role, RoleAssignment, RoleAssignmentPrincipal};

    let profile = super::create_test_profile("role_expiry");
    backend
        .create_profile(&profile, super::test_audit())
        .await
        .unwrap();
    let key = format!("temp_{}", Uuid::now_v7().simple());
    let role = Role::new(ProjectId::SYSTEM, &key, &key);
    backend
        .create_role(&role, super::test_audit())
        .await
        .unwrap();
    let principal = RoleAssignmentPrincipal::Profile(profile.id);
    let expired = RoleAssignment::new(principal.clone(), role.id)
        .with_expiry(Timestamp::now() - Duration::from_hours(1));
    let active = RoleAssignment::new(principal.clone(), role.id)
        .with_expiry(Timestamp::now() + Duration::from_hours(24));
    let permanent = RoleAssignment::new(principal, role.id);
    for a in [&expired, &active, &permanent] {
        backend
            .create_role_assignment(a, super::test_audit())
            .await
            .unwrap();
    }

    let removed = backend
        .cleanup_expired_role_assignments(super::test_audit())
        .await
        .unwrap();
    let mine: Vec<_> = removed
        .iter()
        .filter(|a| [expired.id, active.id, permanent.id].contains(&a.id))
        .map(|a| a.id)
        .collect();
    assert_eq!(mine, [expired.id], "only the expired assignment is removed");
    let owed = expired.expired_event().relay().id;
    assert_eq!(
        backend.get_work(owed).await.unwrap().map(|r| r.state),
        Some(WorkState::Pending),
        "the expired event was not stored with the deletion"
    );
    for kept in [&active, &permanent] {
        assert!(
            backend
                .get_work(kept.expired_event().relay().id)
                .await
                .unwrap()
                .is_none()
        );
    }
    let left: Vec<_> = backend
        .list_role_assignments_for_profile(profile.id)
        .await
        .unwrap()
        .into_iter()
        .map(|a| a.id)
        .collect();
    assert!(left.contains(&active.id) && left.contains(&permanent.id));
    assert!(!left.contains(&expired.id));

    let again = backend
        .cleanup_expired_role_assignments(super::test_audit())
        .await
        .unwrap();
    assert!(again.iter().all(|a| a.id != expired.id));
}

/// Work a mutation owes is stored in the mutation's own transaction: it
/// exists once the mutation returns, and a mutation that is refused (here a
/// client id that already exists) leaves no work behind.
pub async fn test_mutation_commits_owed_work(backend: &dyn StorageBackend) {
    let kind = unique_kind("owed");
    let profile = super::create_test_profile("owed_work");
    let owed_by_profile = work(&kind);
    backend
        .create_profile(
            &profile,
            super::test_audit().with_work(owed_by_profile.clone()),
        )
        .await
        .unwrap();
    let session = super::create_test_session(profile.id);
    let owed_by_session = work(&kind);
    backend
        .create_session(
            &session,
            super::test_audit().with_work(owed_by_session.clone()),
        )
        .await
        .unwrap();
    for owed in [&owed_by_profile, &owed_by_session] {
        let record = backend
            .get_work(owed.id)
            .await
            .unwrap()
            .expect("owed work was not stored with its mutation");
        assert_eq!(record.state, WorkState::Pending);
    }

    let client = super::create_test_oauth2_client(&format!("owed_{}", Uuid::now_v7().simple()));
    super::application::store_client(backend, &client, super::test_audit())
        .await
        .unwrap();
    let orphan = work(&kind);
    let refused = super::application::store_client(
        backend,
        &client,
        super::test_audit().with_work(orphan.clone()),
    )
    .await;
    assert!(matches!(refused, Err(Error::Conflict(_))), "{refused:?}");
    assert!(
        backend.get_work(orphan.id).await.unwrap().is_none(),
        "a refused mutation stored the work it owed"
    );
}
