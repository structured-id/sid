// SPDX-License-Identifier: AGPL-3.0-only
//! The browsers a profile's notifications reach: one holder per endpoint,
//! kept past the session's expiry and dropped by its sign-out.

use std::time::Duration;

use jiff::Timestamp;
use sid_core::models::{
    MAX_PUSH_SUBSCRIPTIONS, Profile, PushEndpointDigest, PushSubscription, RevocationReason,
    Session, SessionEnd,
};
use sid_plugin::storage::StorageBackend;

use super::{create_test_profile, create_test_session, test_audit};

async fn profile(backend: &dyn StorageBackend) -> Profile {
    let profile = create_test_profile("push");
    backend
        .create_profile(&profile, test_audit())
        .await
        .unwrap();
    profile
}

async fn signed_in(backend: &dyn StorageBackend, profile: &Profile) -> Session {
    let session = create_test_session(profile.id);
    backend
        .create_session(&session, test_audit())
        .await
        .unwrap();
    session
}

/// A subscription of a browser of its own, set by `session`. The stores keep
/// microseconds.
fn subscription(session: &Session) -> PushSubscription {
    let endpoint = format!("https://push.sid.example.com/{}", uuid::Uuid::now_v7());
    PushSubscription {
        endpoint: PushEndpointDigest::of(&endpoint),
        profile_id: session.profile_id,
        session_id: Some(session.id),
        sealed: endpoint.into_bytes(),
        set_at: Timestamp::from_microsecond(Timestamp::now().as_microsecond()).unwrap(),
    }
}

/// A subscription reads back, a second set of it replaces it, and only its
/// holder removes it.
pub async fn test_push_subscription_round_trip(backend: &dyn StorageBackend) {
    let holder = profile(backend).await;
    let other = profile(backend).await;
    let session = signed_in(backend, &holder).await;
    let mut set = subscription(&session);
    assert!(
        backend
            .set_push_subscription(&set, test_audit())
            .await
            .unwrap()
    );
    set.sealed = b"renewed keys".to_vec();
    assert!(
        backend
            .set_push_subscription(&set, test_audit())
            .await
            .unwrap()
    );
    assert_eq!(
        backend.list_push_subscriptions(holder.id).await.unwrap(),
        vec![set.clone()]
    );

    assert!(
        !backend
            .remove_push_subscription(other.id, set.endpoint, test_audit())
            .await
            .unwrap(),
        "another profile removed the subscription"
    );
    assert!(
        backend
            .remove_push_subscription(holder.id, set.endpoint, test_audit())
            .await
            .unwrap()
    );
    assert!(
        !backend
            .remove_push_subscription(holder.id, set.endpoint, test_audit())
            .await
            .unwrap()
    );
    assert!(
        backend
            .list_push_subscriptions(holder.id)
            .await
            .unwrap()
            .is_empty()
    );
}

/// A browser another user signs in to and subscribes stops receiving the
/// former holder's notifications.
pub async fn test_push_endpoint_has_one_holder(backend: &dyn StorageBackend) {
    let former = profile(backend).await;
    let next = profile(backend).await;
    let set = subscription(&signed_in(backend, &former).await);
    let session = signed_in(backend, &next).await;
    let taken = PushSubscription {
        profile_id: next.id,
        session_id: Some(session.id),
        ..set.clone()
    };
    for s in [&set, &taken] {
        assert!(
            backend
                .set_push_subscription(s, test_audit())
                .await
                .unwrap()
        );
    }
    assert!(
        backend
            .list_push_subscriptions(former.id)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        backend.list_push_subscriptions(next.id).await.unwrap(),
        vec![taken]
    );
}

/// A session that ran out, or gave its place to a newer one, leaves its
/// browser subscribed; one signed out or revoked takes only its own away.
pub async fn test_push_subscription_follows_the_sign_out(backend: &dyn StorageBackend) {
    for (reason, kept) in [
        (RevocationReason::Expired, true),
        (RevocationReason::SessionLimit, true),
        (RevocationReason::UserRequested, false),
        (RevocationReason::Admin, false),
    ] {
        let holder = profile(backend).await;
        let ending = signed_in(backend, &holder).await;
        let staying = signed_in(backend, &holder).await;
        let (of_ending, of_staying) = (subscription(&ending), subscription(&staying));
        for s in [&of_ending, &of_staying] {
            assert!(
                backend
                    .set_push_subscription(s, test_audit())
                    .await
                    .unwrap()
            );
        }
        backend
            .delete_session(ending.id, &SessionEnd::new(reason, "user"), test_audit())
            .await
            .unwrap();
        let left: Vec<_> = backend
            .list_push_subscriptions(holder.id)
            .await
            .unwrap()
            .into_iter()
            .map(|s| s.endpoint)
            .collect();
        assert_eq!(left.contains(&of_ending.endpoint), kept, "{reason:?}");
        assert!(left.contains(&of_staying.endpoint), "{reason:?}");
    }
}

/// Signing out everywhere also drops the browser whose session ran out
/// before.
pub async fn test_signing_out_everywhere_drops_every_push_subscription(
    backend: &dyn StorageBackend,
) {
    let holder = profile(backend).await;
    let session = signed_in(backend, &holder).await;
    backend
        .set_push_subscription(&subscription(&session), test_audit())
        .await
        .unwrap();
    backend
        .delete_session(
            session.id,
            &SessionEnd::new(RevocationReason::Expired, "system"),
            test_audit(),
        )
        .await
        .unwrap();
    backend
        .delete_sessions_by_profile(
            holder.id,
            &SessionEnd::new(RevocationReason::UserRequested, "user"),
            test_audit(),
        )
        .await
        .unwrap();
    assert!(
        backend
            .list_push_subscriptions(holder.id)
            .await
            .unwrap()
            .is_empty()
    );
}

/// A session already ended, or another profile's, subscribes nothing.
pub async fn test_push_subscription_needs_its_live_session(backend: &dyn StorageBackend) {
    let holder = profile(backend).await;
    let other = profile(backend).await;
    let session = signed_in(backend, &holder).await;
    let set = subscription(&session);
    let foreign = PushSubscription {
        profile_id: other.id,
        ..set.clone()
    };
    assert!(
        !backend
            .set_push_subscription(&foreign, test_audit())
            .await
            .unwrap()
    );
    backend
        .delete_session(
            session.id,
            &SessionEnd::new(RevocationReason::UserRequested, "user"),
            test_audit(),
        )
        .await
        .unwrap();
    assert!(
        !backend
            .set_push_subscription(&set, test_audit())
            .await
            .unwrap()
    );
    for id in [holder.id, other.id] {
        assert!(
            backend
                .list_push_subscriptions(id)
                .await
                .unwrap()
                .is_empty()
        );
    }
}

/// A subscription racing its session's sign-out never outlives it.
pub async fn test_push_subscription_races_the_sign_out(backend: &dyn StorageBackend) {
    for _ in 0..8 {
        let holder = profile(backend).await;
        let session = signed_in(backend, &holder).await;
        let set = subscription(&session);
        let end = SessionEnd::new(RevocationReason::UserRequested, "user");
        let (stored, ended) = tokio::join!(
            backend.set_push_subscription(&set, test_audit()),
            backend.delete_session(session.id, &end, test_audit()),
        );
        stored.unwrap();
        ended.unwrap();
        assert!(
            backend
                .list_push_subscriptions(holder.id)
                .await
                .unwrap()
                .is_empty(),
            "a signed-out browser stayed subscribed"
        );
    }
}

/// Beyond the limit the browser set longest ago goes, and the newest come
/// first.
pub async fn test_push_subscriptions_are_bounded(backend: &dyn StorageBackend) {
    let holder = profile(backend).await;
    let session = signed_in(backend, &holder).await;
    let start = subscription(&session).set_at;
    let mut set = Vec::new();
    for n in 0..=MAX_PUSH_SUBSCRIPTIONS {
        let one = PushSubscription {
            set_at: start + Duration::from_secs(n as u64),
            ..subscription(&session)
        };
        backend
            .set_push_subscription(&one, test_audit())
            .await
            .unwrap();
        set.push(one);
    }
    set.remove(0);
    set.reverse();
    assert_eq!(
        backend.list_push_subscriptions(holder.id).await.unwrap(),
        set
    );
}

/// A deleted profile's subscriptions go with it: its browser can be set for
/// another one, and nothing is listed for the former.
pub async fn test_deleting_a_profile_drops_its_push_subscriptions(backend: &dyn StorageBackend) {
    let holder = profile(backend).await;
    let session = signed_in(backend, &holder).await;
    backend
        .set_push_subscription(&subscription(&session), test_audit())
        .await
        .unwrap();
    backend
        .delete_profile(holder.id, test_audit())
        .await
        .unwrap();
    assert!(
        backend
            .list_push_subscriptions(holder.id)
            .await
            .unwrap()
            .is_empty()
    );
}
