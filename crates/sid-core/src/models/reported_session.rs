// SPDX-License-Identifier: AGPL-3.0-only
//! What a recipient site reports to its issuer about one of its own local
//! application sessions. The site's record stays authoritative; the issuer
//! keeps only this projection, and a local session never reported is unknown
//! to it.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use super::SessionId;

/// How long a report stays readable after its issued session's expiry: the
/// session's logout delivery and its retries end well within it, so its
/// termination outcome can still be shown.
pub const REPORT_KEPT_AFTER_EXPIRY: jiff::SignedDuration = jiff::SignedDuration::from_hours(24);

/// What the site observed of its local application session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReportedState {
    /// The site signed the user in to this local session.
    SignedIn,
    /// The site ended this local session; final for its reference.
    SignedOut,
}

/// One report, as the authenticated site made it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationSessionReport {
    /// The session the issuer gave the site, the `sid` it saw.
    pub session_id: SessionId,
    /// The site's authenticated client.
    pub client_id: String,
    /// The site's opaque reference to its local session.
    pub application_session: String,
    pub state: ReportedState,
    /// When the site observed the state, by its own clock.
    pub observed_at: Timestamp,
    /// When the issuer received the report.
    pub received_at: Timestamp,
}

/// What a report did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportOutcome {
    /// The stored state or observation changed.
    Recorded,
    /// Nothing changed: the local session is already signed out, or the
    /// report repeats an observation no newer than the stored one.
    Unchanged,
    /// The issuer gave this client no such session, or the site never
    /// reported this local session of an ended one.
    NotFound,
    /// A sign-in reported for an issued session that has ended.
    SessionEnded,
}

/// The issued session a report names, as its store read it inside the
/// report's transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuedSessionState<'a> {
    /// Stored and not yet expired; given to `client_id`.
    Live { client_id: Option<&'a str> },
    /// Stored but past its expiry; given to `client_id`.
    Expired { client_id: Option<&'a str> },
    /// Not stored any more: ended or never issued.
    Gone,
}

/// The local session already stored under the same issued session, client
/// and reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredReport {
    pub state: ReportedState,
    pub observed_at: Timestamp,
}

/// What the store does with a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportWrite {
    /// Store the local session as reported (first report of it).
    Insert,
    /// Overwrite the stored state, observation and receipt time.
    Update,
    /// Write nothing; answer with this outcome.
    Nothing(ReportOutcome),
}

impl ApplicationSessionReport {
    /// The one rule every store applies to a report: only the session's own
    /// client reports it, a sign-out is final for its local session whatever
    /// order or timing reports arrive in, a sign-in never revives an ended
    /// issued session, and a repeated sign-in counts as a new observation
    /// only when observed later than the stored one.
    pub fn decide(
        &self,
        issued: IssuedSessionState<'_>,
        stored: Option<StoredReport>,
    ) -> ReportWrite {
        // Whether the session is live, once it is known to be this client's:
        // a stored session must name it, a gone one is proved this client's
        // only by what the client already stored under it.
        let live = match issued {
            IssuedSessionState::Live { client_id } | IssuedSessionState::Expired { client_id }
                if client_id != Some(self.client_id.as_str()) =>
            {
                return ReportWrite::Nothing(ReportOutcome::NotFound);
            }
            IssuedSessionState::Live { .. } => true,
            IssuedSessionState::Expired { .. } => false,
            IssuedSessionState::Gone if stored.is_none() => {
                return ReportWrite::Nothing(ReportOutcome::NotFound);
            }
            IssuedSessionState::Gone => false,
        };
        match (stored, self.state) {
            (Some(s), _) if s.state == ReportedState::SignedOut => {
                ReportWrite::Nothing(ReportOutcome::Unchanged)
            }
            (_, ReportedState::SignedIn) if !live => {
                ReportWrite::Nothing(ReportOutcome::SessionEnded)
            }
            (Some(_), ReportedState::SignedOut) => ReportWrite::Update,
            (Some(s), ReportedState::SignedIn) => {
                // At the millisecond every store keeps: a stored time comes
                // back truncated, so a replay of a finer observation would
                // otherwise read as later than itself.
                let observed = self
                    .observed_at
                    .round(
                        jiff::TimestampRound::new()
                            .smallest(jiff::Unit::Millisecond)
                            .mode(jiff::RoundMode::Trunc),
                    )
                    .unwrap_or(self.observed_at);
                if observed > s.observed_at {
                    ReportWrite::Update
                } else {
                    ReportWrite::Nothing(ReportOutcome::Unchanged)
                }
            }
            (None, _) => ReportWrite::Insert,
        }
    }
}

/// Whether the site has applied the issuer's end of the issued session a
/// reported local session belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplicationTermination {
    /// The issued session is live: nothing to apply.
    None,
    /// Ended at the issuer; the site has not confirmed applying it yet.
    Pending,
    /// The site answered the addressed logout as applied.
    Confirmed,
    /// Delivery ended without the site's confirmation, or none was owed (no
    /// logout endpoint): termination at the site is unknown.
    Unconfirmed,
}

impl ApplicationTermination {
    /// The outcome for a reported local session: `live` whether its issued
    /// session still stands, `delivery` the state of the logout its end
    /// owes the reporting client, if any was committed.
    pub fn of(live: bool, delivery: Option<super::WorkState>) -> Self {
        use super::WorkState;
        if live {
            return Self::None;
        }
        match delivery {
            Some(WorkState::Pending | WorkState::Claimed) => Self::Pending,
            // A logout is completed only on the site's protocol success
            // (Back-Channel Logout 1.0 §2.8): 200 after invalidating.
            Some(WorkState::Completed) => Self::Confirmed,
            Some(WorkState::Failed | WorkState::Expired | WorkState::Cancelled) | None => {
                Self::Unconfirmed
            }
        }
    }
}

/// A stored report, as the issuer shows it to the session's owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportedApplicationSession<O> {
    pub session_id: SessionId,
    /// The owner of the issued session, kept so the report stays readable
    /// after the session ends.
    pub owner: O,
    pub client_id: String,
    pub application_session: String,
    pub state: ReportedState,
    pub observed_at: Timestamp,
    pub received_at: Timestamp,
    /// The issued session's expiry: the report is kept no longer than the
    /// session could have lasted plus the delivery of its logout.
    pub session_expires_at: Timestamp,
}

#[cfg(test)]
mod tests;
