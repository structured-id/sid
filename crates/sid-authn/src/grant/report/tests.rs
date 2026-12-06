// SPDX-License-Identifier: AGPL-3.0-only
//! The field checks every issuer applies to a site's report, on a real store.

use super::*;
use sid_core::models::{Profile, Session};
use sid_plugin::StorageBackend as _;
use sid_storage::sqlite::SqliteBackend;

const SITE: &str = "site-client";

/// A store holding one live session issued to `SITE`.
async fn issued() -> (SqliteBackend, Session) {
    let store = SqliteBackend::new_in_memory().await.unwrap();
    let profile = Profile::new(Some("reporter"));
    store
        .create_profile(&profile, AuditEntry::system("test", "profile").into())
        .await
        .unwrap();
    let mut session = Session::new(
        profile.id,
        None,
        Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    session.client_id = Some(SITE.into());
    store
        .create_session_atomic(
            &session,
            0,
            None,
            AuditEntry::system("test", "session").into(),
        )
        .await
        .unwrap();
    (store, session)
}

fn site_report<'a>(sid: &'a str, local: &'a str) -> SiteReport<'a> {
    SiteReport {
        client_id: SITE,
        sid,
        application_session: local,
        state: Some(ReportedState::SignedIn),
        observed_at: Some(Timestamp::now()),
    }
}

/// A valid report of a live session is recorded and listed with the
/// observation the site sent.
#[tokio::test]
async fn a_valid_report_is_recorded() {
    let (store, session) = issued().await;
    let sid = session.id.to_string();
    let report = site_report(&sid, "local-1");
    assert_eq!(
        record(&store, report).await.unwrap(),
        ReportOutcome::Recorded
    );
    let listed = store
        .list_application_sessions(&session.profile_id)
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].application_session, "local-1");
    assert_eq!(listed[0].client_id, SITE);
}

/// An empty or oversized local reference is refused before the store, so a
/// report carries nothing larger than a cookie-sized reference.
#[tokio::test]
async fn the_local_reference_is_bounded() {
    let (store, session) = issued().await;
    let sid = session.id.to_string();
    let long = "x".repeat(MAX_REFERENCE + 1);
    for local in ["", long.as_str()] {
        assert!(matches!(
            record(&store, site_report(&sid, local)).await,
            Err(ReportFailure::Missing("application_session"))
        ));
    }
    let longest = "x".repeat(MAX_REFERENCE);
    assert_eq!(
        record(&store, site_report(&sid, &longest)).await.unwrap(),
        ReportOutcome::Recorded
    );
}

/// A report without a state or an observation time names the missing field.
#[tokio::test]
async fn state_and_observation_are_required() {
    let (store, session) = issued().await;
    let sid = session.id.to_string();
    let no_state = SiteReport {
        state: None,
        ..site_report(&sid, "local")
    };
    assert!(matches!(
        record(&store, no_state).await,
        Err(ReportFailure::Missing("state"))
    ));
    let no_time = SiteReport {
        observed_at: None,
        ..site_report(&sid, "local")
    };
    assert!(matches!(
        record(&store, no_time).await,
        Err(ReportFailure::Missing("observed_at"))
    ));
}

/// A `sid` that is no session identifier names no session the client was
/// given: not found, never a malformed-request refusal that tells the two
/// apart.
#[tokio::test]
async fn a_sid_that_is_no_session_id_is_not_found() {
    let (store, _) = issued().await;
    assert_eq!(
        record(&store, site_report("not-a-session", "local"))
            .await
            .unwrap(),
        ReportOutcome::NotFound
    );
}

/// Another client cannot report the session: the store finds no session of
/// that client.
#[tokio::test]
async fn another_clients_report_is_not_found() {
    let (store, session) = issued().await;
    let sid = session.id.to_string();
    let other = SiteReport {
        client_id: "other-client",
        ..site_report(&sid, "local")
    };
    assert_eq!(
        record(&store, other).await.unwrap(),
        ReportOutcome::NotFound
    );
}
