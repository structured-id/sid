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
    // The same work whatever the client's retries are when it becomes owed.
    assert_eq!(owed.work(LogoutRetries::DEFAULT).id, owed.work_id());
    assert_eq!(
        owed.work(LogoutRetries::try_from(0).unwrap()).id,
        owed.work_id()
    );

    let mut other_client = owed.clone();
    other_client.client_id = "rp-2".into();
    assert_ne!(owed.work_id(), other_client.work_id());
    let other_session = LogoutDelivery::for_ended_session(&relying_party_session("rp")).unwrap();
    assert_ne!(owed.work_id(), other_session.work_id());
}

/// The work carries the delivery and the attempts its client's retries give
/// it: the first attempt and each retry. No retries leave the first attempt.
/// Bug prevented: every logout tried six times whatever its client was set
/// to.
#[test]
fn test_work_carries_delivery_and_the_clients_attempts() {
    let owed = LogoutDelivery::for_ended_session(&relying_party_session("rp")).unwrap();
    for (retries, attempts) in [
        (5, 6),
        (0, 1),
        (12, 13),
        (LogoutRetries::MAX, 2_147_483_647),
    ] {
        let work = owed.work(LogoutRetries::try_from(retries).unwrap());
        assert_eq!(work.kind.as_str(), LOGOUT_DELIVERY_KIND);
        assert_eq!(work.max_attempts, attempts);
        let back: LogoutDelivery = serde_json::from_slice(&work.payload).unwrap();
        assert_eq!(back, owed);
    }
}

/// The dead-letter fact is one per death of the work: recorded again for the
/// same ending attempt it is the same fact, and work replayed and failed on
/// a later attempt owes another.
/// Bug prevented: a fact identified by the work alone was stored once, so a
/// delivery that died again after a replay raised no alert.
#[test]
fn test_each_death_of_a_logout_owes_its_own_dead_letter_fact() {
    let owed = LogoutDelivery::for_ended_session(&relying_party_session("rp")).unwrap();
    let fact = |attempts| LogoutDelivery::dead_letter(Some(&owed), owed.work_id(), attempts, "503");
    assert_eq!(fact(6).id, fact(6).id);
    assert_ne!(fact(6).id, fact(7).id);
    let other = LogoutDelivery::for_ended_session(&relying_party_session("rp")).unwrap();
    assert_ne!(
        fact(6).id,
        LogoutDelivery::dead_letter(Some(&other), other.work_id(), 6, "503").id
    );
}

/// A recorded error reads back as the failure that wrote it, whatever the
/// transport added after it, and the dead-letter fact carries the reason
/// without those words.
/// Bug prevented: the transport's text, which names the relying party's
/// endpoint with its query, was published in the fact and would be shown to
/// an administrator.
#[test]
fn test_a_recorded_logout_error_reads_back_without_the_transports_words() {
    let said = "error sending request for url (https://rp.sid.example.com/out?key=s3cret)";
    for (failure, detail) in [
        (LogoutFailure::Refused { status: 400 }, None),
        (LogoutFailure::NotConfirmed { status: 503 }, None),
        (LogoutFailure::NotConfirmed { status: 202 }, None),
        (LogoutFailure::TimedOut, Some(said)),
        (LogoutFailure::Unreachable, Some(said)),
        (LogoutFailure::AnswerLost, Some(said)),
        (LogoutFailure::Abandoned, None),
    ] {
        let recorded = failure.recorded(detail.as_ref().map(|d| d as &dyn std::fmt::Display));
        assert_eq!(LogoutFailure::of(&recorded), failure, "{recorded}");
    }
    for ours in [
        "client lookup: pool timed out",
        "issuer signing key: gone",
        "",
    ] {
        assert_eq!(LogoutFailure::of(ours), LogoutFailure::NotPrepared);
    }

    let owed = LogoutDelivery::for_ended_session(&relying_party_session("rp")).unwrap();
    let recorded = LogoutFailure::Unreachable.recorded(Some(&said));
    let fact = LogoutDelivery::dead_letter(Some(&owed), owed.work_id(), 6, &recorded);
    let published = serde_json::to_string(&fact).unwrap();
    assert!(!published.contains("s3cret"), "{published}");
    assert!(!published.contains("rp.sid.example.com"), "{published}");
    assert!(published.contains("RP unreachable"), "{published}");
}

/// A client registered without a setting has five retries; more than a
/// signed 32-bit attempt count holds with the first attempt is refused.
#[test]
fn test_logout_retries_have_a_default_and_a_bound() {
    assert_eq!(LogoutRetries::default().get(), 5);
    assert_eq!(LogoutRetries::default().attempts(), 6);
    assert_eq!(LogoutRetries::MAX, 2_147_483_646);
    assert!(LogoutRetries::try_from(LogoutRetries::MAX).is_ok());
    assert_eq!(
        LogoutRetries::try_from(LogoutRetries::MAX + 1),
        Err(TooManyLogoutRetries)
    );
    // Stored and carried as the plain number.
    assert_eq!(serde_json::to_string(&LogoutRetries::DEFAULT).unwrap(), "5");
    assert!(serde_json::from_str::<LogoutRetries>("4294967295").is_err());
}
