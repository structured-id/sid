// SPDX-License-Identifier: AGPL-3.0-only
//! A site's report of one of its local application sessions under a session
//! the issuer gave its client: the checks every issuer applies to the
//! report's fields before the store's rule decides it, for whichever account
//! type the store holds. The host authenticates the client first.

use jiff::Timestamp;
use sid_core::models::{
    ApplicationSessionReport, AuditEntry, MutationContext, MutationPurpose, ReportOutcome,
    ReportedState, SessionId,
};
use sid_plugin::GrantStore;

/// Longest local reference a report may carry: it names one site session,
/// and a cookie-sized bound keeps a report from carrying anything larger.
pub const MAX_REFERENCE: usize = 256;

/// A report as the site sent it, from the client it authenticated as.
#[derive(Debug, Clone, Copy)]
pub struct SiteReport<'a> {
    /// The authenticated client: only its own issued sessions are reported.
    pub client_id: &'a str,
    /// The issued session's external identifier, the ID token's `sid`.
    pub sid: &'a str,
    /// The site's opaque reference to its local session.
    pub application_session: &'a str,
    /// The reported state; `None` when the request named none or an unknown
    /// one.
    pub state: Option<ReportedState>,
    /// When the site observed that state; `None` when absent or invalid.
    pub observed_at: Option<Timestamp>,
}

impl<'a> SiteReport<'a> {
    /// The report `req` carries, from `client_id`, the client it
    /// authenticated as: an unknown state or an invalid observation time is
    /// left absent for [`record`] to name.
    #[cfg(feature = "keyed")]
    pub fn from_request(
        req: &'a sid_proto::sid::v1::authn::ReportApplicationSessionRequest,
        client_id: &'a str,
    ) -> Self {
        use sid_proto::sid::v1::authn::ApplicationSessionState;
        Self {
            client_id,
            sid: &req.sid,
            application_session: &req.application_session,
            state: match ApplicationSessionState::try_from(req.state) {
                Ok(ApplicationSessionState::SignedIn) => Some(ReportedState::SignedIn),
                Ok(ApplicationSessionState::SignedOut) => Some(ReportedState::SignedOut),
                _ => None,
            },
            observed_at: req
                .observed_at
                .as_ref()
                .and_then(|t| Timestamp::new(t.seconds, t.nanos).ok()),
        }
    }
}

/// Why a report was not decided.
#[derive(Debug, thiserror::Error)]
pub enum ReportFailure {
    /// A required field is absent or malformed.
    #[error("{0} is missing or invalid")]
    Missing(&'static str),
    /// The store could not decide it.
    #[error(transparent)]
    Storage(#[from] sid_core::Error),
}

/// Check `report` and let `store` decide it, received now. A `sid` that is
/// no session identifier names no session this client was given.
pub async fn record<S>(store: &S, report: SiteReport<'_>) -> Result<ReportOutcome, ReportFailure>
where
    S: GrantStore + ?Sized,
{
    if report.application_session.is_empty() || report.application_session.len() > MAX_REFERENCE {
        return Err(ReportFailure::Missing("application_session"));
    }
    let state = report.state.ok_or(ReportFailure::Missing("state"))?;
    let observed_at = report
        .observed_at
        .ok_or(ReportFailure::Missing("observed_at"))?;
    let Ok(session_id) = report.sid.parse::<SessionId>() else {
        return Ok(ReportOutcome::NotFound);
    };
    let ctx = MutationContext::from(AuditEntry::system(
        "application_session.report",
        format!("client_id={}", report.client_id),
    ))
    .for_purpose(MutationPurpose::IssuedCredential);
    Ok(store
        .report_application_session(
            &ApplicationSessionReport {
                session_id,
                client_id: report.client_id.to_owned(),
                application_session: report.application_session.to_owned(),
                state,
                observed_at,
                received_at: Timestamp::now(),
            },
            ctx,
        )
        .await?)
}

#[cfg(test)]
mod tests;
