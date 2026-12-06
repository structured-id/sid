use jiff::{SignedDuration, Timestamp};

use super::*;

const CLIENT: &str = "site";

fn at(seconds: i64) -> Timestamp {
    Timestamp::UNIX_EPOCH + SignedDuration::from_secs(1_800_000_000 + seconds)
}

fn report(state: ReportedState, observed: i64) -> ApplicationSessionReport {
    ApplicationSessionReport {
        session_id: SessionId::generate(),
        client_id: CLIENT.into(),
        application_session: "local-1".into(),
        state,
        observed_at: at(observed),
        received_at: at(observed + 1),
    }
}

fn stored(state: ReportedState, observed: i64) -> Option<StoredReport> {
    Some(StoredReport {
        state,
        observed_at: at(observed),
    })
}

const LIVE: IssuedSessionState<'static> = IssuedSessionState::Live {
    client_id: Some(CLIENT),
};
const EXPIRED: IssuedSessionState<'static> = IssuedSessionState::Expired {
    client_id: Some(CLIENT),
};
use ReportedState::{SignedIn, SignedOut};

// Only the client a session was given to reports it, live or expired; a
// gone session is this client's only through what it stored before. Bug
// prevented: one site changing another site's association, or knowledge of
// a `sid` alone counting as ownership.
#[test]
fn only_the_sessions_own_client_reports_it() {
    for issued in [
        IssuedSessionState::Live {
            client_id: Some("other"),
        },
        IssuedSessionState::Expired {
            client_id: Some("other"),
        },
        IssuedSessionState::Live { client_id: None },
    ] {
        for state in [SignedIn, SignedOut] {
            assert_eq!(
                report(state, 0).decide(issued, None),
                ReportWrite::Nothing(ReportOutcome::NotFound),
                "{issued:?} {state:?}"
            );
        }
    }
    for state in [SignedIn, SignedOut] {
        assert_eq!(
            report(state, 0).decide(IssuedSessionState::Gone, None),
            ReportWrite::Nothing(ReportOutcome::NotFound)
        );
    }
}

// The first report of a local session under a live session is stored, in
// either state.
#[test]
fn a_first_report_of_a_live_session_is_stored() {
    assert_eq!(report(SignedIn, 0).decide(LIVE, None), ReportWrite::Insert);
    assert_eq!(report(SignedOut, 0).decide(LIVE, None), ReportWrite::Insert);
}

// A sign-out is final for its local session: a later sign-in, a sign-in
// observed later, an equal time, a repeated sign-out, live or ended. Bug
// prevented: a late or reordered sign-in reviving a session the site ended.
#[test]
fn a_sign_out_is_final_whatever_arrives_later() {
    for issued in [LIVE, EXPIRED, IssuedSessionState::Gone] {
        for (state, observed) in [
            (SignedIn, 10),
            (SignedIn, 0),
            (SignedIn, -10),
            (SignedOut, 10),
        ] {
            assert_eq!(
                report(state, observed).decide(issued, stored(SignedOut, 0)),
                ReportWrite::Nothing(ReportOutcome::Unchanged),
                "{issued:?} {state:?} {observed}"
            );
        }
    }
}

// A sign-out replaces a stored sign-in whenever it arrives, even observed
// earlier by the site's clock and after the issued session ended.
#[test]
fn a_sign_out_replaces_a_sign_in_in_any_order() {
    for issued in [LIVE, EXPIRED, IssuedSessionState::Gone] {
        for observed in [-10, 0, 10] {
            assert_eq!(
                report(SignedOut, observed).decide(issued, stored(SignedIn, 0)),
                ReportWrite::Update,
                "{issued:?} {observed}"
            );
        }
    }
}

// A repeated sign-in is a new observation only when observed later; a
// replayed old message is not. Bug prevented: an old report shown as fresh
// evidence of activity.
#[test]
fn a_repeated_sign_in_counts_only_when_observed_later() {
    assert_eq!(
        report(SignedIn, 10).decide(LIVE, stored(SignedIn, 0)),
        ReportWrite::Update
    );
    for observed in [0, -10] {
        assert_eq!(
            report(SignedIn, observed).decide(LIVE, stored(SignedIn, 0)),
            ReportWrite::Nothing(ReportOutcome::Unchanged)
        );
    }
}

// A replayed sign-in whose observation carries more precision than the
// store keeps (stored back truncated: microseconds in SQL, milliseconds in
// documents) is no newer than what was stored. Bug prevented: every replay
// of a nanosecond observation read as a fresh one and refreshed the
// report's receipt time.
#[test]
fn a_replay_finer_than_the_stored_precision_is_not_newer() {
    let mut replay = report(SignedIn, 0);
    replay.observed_at = at(0) + SignedDuration::from_nanos(123_456_789);
    for kept in [jiff::Unit::Microsecond, jiff::Unit::Millisecond] {
        let stored_at = replay
            .observed_at
            .round(
                jiff::TimestampRound::new()
                    .smallest(kept)
                    .mode(jiff::RoundMode::Trunc),
            )
            .unwrap();
        let stored = Some(StoredReport {
            state: SignedIn,
            observed_at: stored_at,
        });
        assert_eq!(
            replay.decide(LIVE, stored),
            ReportWrite::Nothing(ReportOutcome::Unchanged),
            "{kept:?}"
        );
    }
}

// A sign-in never revives an ended issued session, stored before or not.
#[test]
fn a_sign_in_for_an_ended_session_is_refused() {
    assert_eq!(
        report(SignedIn, 10).decide(EXPIRED, None),
        ReportWrite::Nothing(ReportOutcome::SessionEnded)
    );
    for issued in [EXPIRED, IssuedSessionState::Gone] {
        assert_eq!(
            report(SignedIn, 10).decide(issued, stored(SignedIn, 0)),
            ReportWrite::Nothing(ReportOutcome::SessionEnded)
        );
    }
}

// An expired session of this client accepts the site's sign-out of a local
// session it never reported: final, and harmless.
#[test]
fn an_expired_session_takes_a_first_sign_out() {
    assert_eq!(
        report(SignedOut, 0).decide(EXPIRED, None),
        ReportWrite::Insert
    );
}

// Termination at the site: nothing while the issued session is live;
// after its end, pending while its logout is owed or retried, confirmed
// only on completed delivery, otherwise unknown. Bug prevented: a revoked
// session shown as ended at the site before the site confirmed it.
#[test]
fn termination_follows_the_logout_delivery() {
    use crate::models::WorkState::*;
    for delivery in [None, Some(Pending), Some(Completed), Some(Failed)] {
        assert_eq!(
            ApplicationTermination::of(true, delivery),
            ApplicationTermination::None
        );
    }
    for (delivery, expected) in [
        (Some(Pending), ApplicationTermination::Pending),
        (Some(Claimed), ApplicationTermination::Pending),
        (Some(Completed), ApplicationTermination::Confirmed),
        (Some(Failed), ApplicationTermination::Unconfirmed),
        (Some(Expired), ApplicationTermination::Unconfirmed),
        (Some(Cancelled), ApplicationTermination::Unconfirmed),
        (None, ApplicationTermination::Unconfirmed),
    ] {
        assert_eq!(
            ApplicationTermination::of(false, delivery),
            expected,
            "{delivery:?}"
        );
    }
}
