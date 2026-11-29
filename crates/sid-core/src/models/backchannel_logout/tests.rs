// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use crate::models::{IssuedSubject, ProfileId, Session};
use jiff::{SignedDuration, Timestamp};

fn session(client_id: Option<&str>) -> Session {
    let mut session = Session::new(
        ProfileId::generate(),
        None,
        Timestamp::now() + SignedDuration::from_hours(1),
    );
    session.client_id = client_id.map(str::to_string);
    session
}

/// A session of a relying party: its tokens named the user `sub` at `issuer`.
fn relying_party_session(client_id: &str) -> Session {
    let mut session = session(Some(client_id));
    session.issued = Some(IssuedSubject {
        issuer_id: IssuerId::generate(),
        sub: Uuid::now_v7(),
    });
    session
}

/// A session whose tokens went to a relying party owes it a logout naming
/// the session and the issuer and subject those tokens carried; a
/// first-party session, and a client session that issued no such tokens (a
/// machine client), owe none.
/// Bug prevented: the logout named the subject today's registration gives,
/// not the one the relying party was told.
#[test]
fn test_only_relying_party_sessions_owe_a_logout() {
    let ended = relying_party_session("rp");
    let issued = ended.issued.unwrap();
    let owed = LogoutDelivery::for_ended_session(&ended).unwrap();
    assert_eq!(owed.client_id, "rp");
    assert_eq!(owed.issuer_id, issued.issuer_id);
    assert_eq!(owed.sub, issued.sub);
    assert_eq!(owed.session_id, ended.id.to_string());
    assert!(LogoutDelivery::for_ended_session(&session(None)).is_none());
    assert!(LogoutDelivery::for_ended_session(&session(Some("machine"))).is_none());
}

/// Ending the same session again owes the same work (same id), so a retried
/// revocation stores nothing new; another session or client owes other work.
#[test]
fn test_work_id_follows_session_and_client() {
    let ended = relying_party_session("rp");
    let owed = LogoutDelivery::for_ended_session(&ended).unwrap();
    assert_eq!(owed.work().id, owed.work().id);

    let mut other_client = owed.clone();
    other_client.client_id = "rp-2".into();
    assert_ne!(owed.work().id, other_client.work().id);
    let other_session = LogoutDelivery::for_ended_session(&relying_party_session("rp")).unwrap();
    assert_ne!(owed.work().id, other_session.work().id);
}

/// The work carries the delivery and its attempt budget.
#[test]
fn test_work_carries_delivery_and_attempts() {
    let owed = LogoutDelivery::for_ended_session(&relying_party_session("rp")).unwrap();
    let work = owed.work();
    assert_eq!(work.kind.as_str(), LOGOUT_DELIVERY_KIND);
    assert_eq!(work.max_attempts, LOGOUT_DELIVERY_ATTEMPTS);
    let back: LogoutDelivery = serde_json::from_slice(&work.payload).unwrap();
    assert_eq!(back, owed);
}
