// SPDX-License-Identifier: AGPL-3.0-only
//! A site's report of one of its local application sessions under a session
//! the issuer gave its client: the checks every issuer applies to the
//! report's fields before the store's rule decides it, for whichever account
//! type the store holds. The host authenticates the client first. With the
//! `keyed` feature, also the holder's listing of an owner's issued sessions
//! and the reports under them.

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

/// Whether `auth` may report at all: a site reports as the client it
/// authenticates as by its registered method, and a public client only
/// names itself, which proves nothing, so it is refused (`invalid_client`,
/// RFC 6749 §5.2) before any lookup.
pub fn may_report(
    auth: &crate::client_auth::ClientAuthentication,
) -> Result<(), crate::client_auth::ClientRefusal> {
    match auth {
        crate::client_auth::ClientAuthentication::None { .. } => {
            Err(crate::client_auth::ClientRefusal::Refused)
        }
        _ => Ok(()),
    }
}

/// A site's report `req` in the order every issuer decides it: the client
/// authentication the request presents, read by `credentials`; a public
/// client refused ([`may_report`]); the client it authenticates as at the
/// issuer the request addresses, with the issuer's own `admitted` check
/// before the credential is spent; then [`record`] in that issuer's `store`.
#[cfg(feature = "keyed")]
pub async fn report<S, E>(
    (clients, issuers): (
        &dyn sid_plugin::ClientResourceRegistry,
        &crate::issuer::IssuerRegistry,
    ),
    store: &S,
    (oauth2, jti_log): (
        &crate::oauth2::OAuth2Server,
        &crate::client_assertion::AssertionJtiLog,
    ),
    req: &sid_proto::sid::v1::authn::ReportApplicationSessionRequest,
    credentials: impl FnOnce() -> Result<
        crate::client_auth::ClientAuthentication,
        crate::client_auth::ClientRefusal,
    >,
    admitted: &impl crate::client_auth::ClientAdmission<E>,
) -> Result<ReportOutcome, super::GrantFailure<E>>
where
    S: GrantStore + ?Sized,
    E: From<sid_core::Error>,
{
    use super::GrantFailure;
    let auth = credentials().map_err(GrantFailure::Client)?;
    may_report(&auth).map_err(GrantFailure::Client)?;
    let (client, _) = crate::client_auth::authenticated_client(
        clients,
        issuers,
        (&req.issuer_handle, &auth),
        (oauth2, jti_log),
        admitted,
    )
    .await
    .map_err(GrantFailure::Host)?
    .map_err(GrantFailure::Client)?;
    record(store, SiteReport::from_request(req, &client.client_id))
        .await
        .map_err(|failure| match failure {
            ReportFailure::Missing(field) => GrantFailure::MissingParameter(field),
            ReportFailure::Storage(e) => GrantFailure::Storage(e),
        })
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

/// `owner`'s sessions in `grants` and the reports sites made under them, as
/// the holder's session listing shows them at `now`. A report under an
/// ended session carries the site's termination: the client logout that
/// ending owed, read from `work`; a live session owes none.
#[cfg(feature = "keyed")]
pub async fn listing<S, W>(
    grants: &S,
    work: &W,
    owner: &S::Owner,
    now: Timestamp,
) -> sid_core::Result<sid_proto::sid::v1::identity::ListSessionsResponse>
where
    S: GrantStore + ?Sized,
    W: sid_plugin::WorkStore + ?Sized,
{
    use sid_core::models::{ApplicationTermination, logout_work_id};
    let sessions = grants.list_sessions(owner).await?;
    let mut application_sessions = Vec::new();
    for report in grants.list_application_sessions(owner).await? {
        let live = sessions
            .iter()
            .any(|s| s.id == report.session_id && s.expires_at > now);
        let delivery = if live {
            None
        } else {
            let id = logout_work_id(&report.session_id.to_string(), &report.client_id);
            work.get_work(id).await?.map(|work| work.state)
        };
        application_sessions.push(reported_session(
            report,
            ApplicationTermination::of(live, delivery),
        ));
    }
    Ok(sid_proto::sid::v1::identity::ListSessionsResponse {
        application_sessions,
        sessions: sessions
            .into_iter()
            .map(|s| sid_proto::sid::v1::identity::Session {
                id: Some(s.id.into()),
                client_id: s.client_id.unwrap_or_default(),
                // The stored value is the User-Agent fingerprint the new-device
                // rule compares sign-ins by, never a registered Device; a
                // session carries no managed device association, so it names
                // none.
                device_id: None,
                ip_address: s.ip_address.map(|ip| ip.to_string()).unwrap_or_default(),
                user_agent: s.user_agent,
                created_at: Some(sid_proto::time::to_proto(s.created_at)),
                expires_at: Some(sid_proto::time::to_proto(s.expires_at)),
                last_activity_at: None,
                scopes: vec![],
            })
            .collect(),
    })
}

/// A stored report as the holder's session listing shows it.
#[cfg(feature = "keyed")]
fn reported_session<O>(
    report: sid_core::models::ReportedApplicationSession<O>,
    termination: sid_core::models::ApplicationTermination,
) -> sid_proto::sid::v1::authn::ReportedApplicationSession {
    use sid_core::models::ApplicationTermination as T;
    use sid_proto::sid::v1::authn::{ApplicationSessionState, ApplicationTermination};
    sid_proto::sid::v1::authn::ReportedApplicationSession {
        session_id: Some(report.session_id.into()),
        client_id: report.client_id,
        application_session: report.application_session,
        state: match report.state {
            ReportedState::SignedIn => ApplicationSessionState::SignedIn,
            ReportedState::SignedOut => ApplicationSessionState::SignedOut,
        } as i32,
        // Normalized wire form: non-negative nanoseconds, also before 1970.
        observed_at: Some(sid_proto::time::to_proto(report.observed_at)),
        received_at: Some(sid_proto::time::to_proto(report.received_at)),
        termination: match termination {
            T::None => ApplicationTermination::None,
            T::Pending => ApplicationTermination::Pending,
            T::Confirmed => ApplicationTermination::Confirmed,
            T::Unconfirmed => ApplicationTermination::Unconfirmed,
        } as i32,
    }
}

#[cfg(test)]
mod tests;
