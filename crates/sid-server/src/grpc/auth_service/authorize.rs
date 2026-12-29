// SPDX-License-Identifier: AGPL-3.0-only
//! The authorization endpoint's answers: the engine's authorization
//! ([`sid::oauth::authorization`]) for the typed RPC and the browser
//! endpoint, its refusals as statuses.

use sid::oauth::authorization::AuthorizationError;
use sid_core::models::OAuth2Client;
use tonic::metadata::MetadataMap;

pub(crate) use sid::oauth::authorization::{
    BrowserAuthorization, PendingAuthorization, REQUEST_URI_PREFIX,
};

use super::*;
use crate::grpc::federated_entry_service::{Continuation, console_page, continuation_at};

/// ABORTED: the login policy changed while the grant was being committed; the
/// authorization is asked again and judged under the current one.
pub(super) fn policy_changed() -> Status {
    Status::from(ApiError::new(
        ErrorReason::ConcurrentModification,
        "the login policy changed; authorize again",
    ))
}

/// The answer to a refused or failed authorization request. An unknown
/// client and an unregistered redirect URI are marked with their field, so
/// the front channel shows them instead of redirecting (RFC 6749 §4.1.2.1).
/// A consent interaction refusal, with the reasons the AuthFlowService
/// contract names.
pub(crate) fn consent_refusal(e: sid::oauth::consent::ConsentError) -> Status {
    use sid::oauth::consent::ConsentError as E;
    match e {
        E::NotFound => ApiError::new(
            ErrorReason::ConsentNotFound,
            "no authorization operation this session may read",
        )
        .into(),
        E::Csrf => ApiError::new(
            ErrorReason::CsrfTokenInvalid,
            "the CSRF value is not this review's",
        )
        .into(),
        E::Stale => ApiError::new(
            ErrorReason::ConcurrentModification,
            "the authorization operation changed since it was reviewed",
        )
        .into(),
        E::Choice(claim) => sid_infra::grpc_error::refuse::invalid_field(
            "choices",
            format!("claim {claim}: not a choice the review offered"),
        ),
        E::Presentation(what) => sid_infra::grpc_error::refuse::invalid_field("presented", what),
        E::NotThisStep => Status::failed_precondition(
            "the authorization operation does not await what was submitted",
        ),
        E::Store(e) => storage_failure(e),
    }
}

pub(super) fn authorization_refusal(e: AuthorizationError) -> Status {
    use AuthorizationError as E;
    match e {
        E::UnknownClient => Status::from(
            ApiError::new(ErrorReason::ApplicationNotFound, "unknown client")
                .with_metadata("field", "client_id"),
        ),
        E::Request(e) => authorize_refusal(e),
        E::StepUp(unmet) => super::step_up_required(&unmet).into(),
        // The request is valid; the user's recorded decision is what is
        // missing (authz/consent-flow.md, typed OAuth2Authorize).
        E::ConsentRequired => Status::from(ApiError::new(
            ErrorReason::ConsentRequired,
            "the user's consent to this request is required",
        )),
        E::PolicyChanged => policy_changed(),
        // A fresh entry brings what the application requires: sign in again.
        E::SessionEnded | E::EntryLacksClaim(_) => session_ended(),
        E::NotWaiting => sid_infra::grpc_error::refuse::invalid_field(
            "authorization_request",
            "not an authorization request this issuer is waiting to complete",
        ),
        E::Caller(e) => e.into_status(),
        E::OAuth(e) => oauth_refusal(e),
        E::Ceremony(e) => e.into_status(),
        E::RandomUnavailable => Status::internal("operating system random source unavailable"),
        E::Store(e) => storage_failure(e),
        E::Internal => ApiError::internal().into(),
    }
}

impl AuthServiceImpl {
    /// The active client `request` names and the issuer serving it (see
    /// [`sid::oauth::OAuth::authorize_client`]).
    pub(crate) async fn authorize_client(
        &self,
        request: &OAuth2AuthorizeRequest,
        addressed: Option<&sid_authn::issuer::AddressedIssuer>,
    ) -> Result<(OAuth2Client, OidcIssuer), Status> {
        self.oauth
            .authorize_client(request, addressed)
            .await
            .map_err(authorization_refusal)
    }

    /// `issuer`'s browser endpoint's answer to `pending`, the browser's IdP
    /// session there read from the `cookie` headers of `metadata` (see
    /// [`sid::oauth::authorization::Authorizations::browser`]).
    pub(crate) async fn browser_authorize(
        &self,
        metadata: &MetadataMap,
        issuer: &OidcIssuer,
        pending: PendingAuthorization,
    ) -> Result<BrowserAuthorization, Status> {
        let session = self.browser_session(metadata, issuer).await?;
        self.authorizations
            .browser(&self.oauth, &self.sign_ins, session, pending)
            .await
            .map_err(authorization_refusal)
    }

    /// Continue the decided operation `id` at `issuer`, the browser's IdP
    /// session read from the `cookie` headers of `metadata` (see
    /// [`sid::oauth::OAuth::continue_operation`]).
    pub(crate) async fn continue_operation(
        &self,
        metadata: &MetadataMap,
        issuer: &OidcIssuer,
        id: sid_core::models::AuthorizationOperationId,
    ) -> Result<sid::oauth::authorization::Continuation, Status> {
        let session = self.browser_session(metadata, issuer).await?;
        self.oauth
            .continue_operation(&self.sign_ins, issuer, session, id)
            .await
            .map_err(authorization_refusal)
    }

    /// The browser IdP session of a consent interaction call: from this
    /// authority's sign-in page, by its exact Origin (a missing, `null` or
    /// foreign Origin is refused), then by the addressed issuer's session
    /// cookie (authz/consent-flow.md, narrow interaction API authority). Alongside,
    /// the issuer the call was addressed to: the one its route named, or the
    /// root-addressed base issuer.
    pub(crate) async fn consent_caller(
        &self,
        metadata: &MetadataMap,
        addressed: Option<&sid_authn::issuer::AddressedIssuer>,
    ) -> Result<(Option<sid_core::models::Session>, OidcIssuer), Status> {
        if !matches!(
            self.ceremony_client(metadata)?,
            sid_authn::sign_in_delivery::CeremonyClient::Browser
        ) {
            return Err(ApiError::new(
                ErrorReason::InsufficientPermissions,
                "the consent interaction is called by this authority's sign-in page",
            )
            .into());
        }
        let issuer = match addressed {
            Some(addressed) => addressed.0.clone(),
            None => self
                .oauth
                .routed_issuer("")
                .await
                .map_err(|e| authorization_refusal(e.into()))?
                .ok_or_else(|| consent_refusal(sid::oauth::consent::ConsentError::NotFound))?,
        };
        Ok((self.browser_session(metadata, &issuer).await?, issuer))
    }

    /// The review of `operation` (see [`sid::oauth::OAuth::review_consent`]).
    pub(crate) async fn review_consent(
        &self,
        metadata: &MetadataMap,
        addressed: Option<&sid_authn::issuer::AddressedIssuer>,
        operation: sid_core::models::AuthorizationOperationId,
    ) -> Result<sid::oauth::consent::ConsentReview, Status> {
        let (session, issuer) = self.consent_caller(metadata, addressed).await?;
        self.oauth
            .review_consent(
                &self.sign_ins,
                &issuer,
                session.as_ref(),
                sid::oauth::consent::Interaction::Browser,
                operation,
            )
            .await
            .map_err(consent_refusal)
    }

    /// Record `submission` (see [`sid::oauth::OAuth::submit_consent`]).
    pub(crate) async fn submit_consent(
        &self,
        metadata: &MetadataMap,
        addressed: Option<&sid_authn::issuer::AddressedIssuer>,
        submission: sid::oauth::consent::Submission,
    ) -> Result<sid::oauth::consent::FlowView, Status> {
        let (session, issuer) = self.consent_caller(metadata, addressed).await?;
        self.oauth
            .submit_consent(
                &self.sign_ins,
                &issuer,
                session.as_ref(),
                sid::oauth::consent::Interaction::Browser,
                submission,
            )
            .await
            .map_err(consent_refusal)
    }

    /// The state of `operation` (see [`sid::oauth::OAuth::flow_state`]).
    pub(crate) async fn flow_state(
        &self,
        metadata: &MetadataMap,
        addressed: Option<&sid_authn::issuer::AddressedIssuer>,
        operation: sid_core::models::AuthorizationOperationId,
    ) -> Result<sid::oauth::consent::FlowView, Status> {
        let (session, issuer) = self.consent_caller(metadata, addressed).await?;
        self.oauth
            .flow_state(&self.sign_ins, &issuer, session.as_ref(), operation)
            .await
            .map_err(consent_refusal)
    }

    /// Keep `pending` under a fresh random reference.
    pub(crate) async fn keep_authorization(
        &self,
        pending: &PendingAuthorization,
    ) -> Result<String, Status> {
        self.authorizations
            .keep(pending)
            .await
            .map_err(authorization_refusal)
    }

    /// The context of a sign-in page's `continuation`. An authorization
    /// request is checked as
    /// [`sid::oauth::authorization::Authorizations::sign_in_context`] checks
    /// it, its refusal final; with `session`, the page's live browser session
    /// at this authority, the context may offer its step-up. Anything else is
    /// read only as a page a sign-in at this issuer returns to
    /// ([`Self::continuation_of`]): the context then names the issuer alone.
    /// The branches it names are the ones the issuer admits for the
    /// page that sent `metadata`.
    pub(crate) async fn sign_in_context(
        &self,
        metadata: &MetadataMap,
        continuation: &str,
        addressed: Option<&sid_authn::issuer::AddressedIssuer>,
        session: Option<sid_core::models::Session>,
    ) -> Result<SignInContext, Status> {
        let not_waiting = || {
            sid_infra::grpc_error::refuse::invalid_field(
                "continuation",
                "not a sign-in this issuer is waiting to complete",
            )
        };
        let sid::oauth::authorization::ReadContext {
            mut context,
            issuer,
            federation_button,
        } = if sid::oauth::authorization::is_authorization_request(continuation) {
            let browser = session.map(|session| sid::oauth::authorization::BrowserProbe {
                sign_in: &self.sign_ins,
                factors: &self.second_factors,
                session,
            });
            self.authorizations
                .sign_in_context(&self.oauth, continuation, addressed, browser)
                .await
                .map_err(|e| match e {
                    AuthorizationError::NotWaiting => not_waiting(),
                    e => authorization_refusal(e),
                })?
        } else {
            let issuer = self
                .addressed_issuer(addressed)
                .await?
                .ok_or_else(not_waiting)?;
            let returns = self
                .continuation_of(&issuer.canonical_url, continuation)
                .await
                .map_err(|e| {
                    sid_infra::grpc_error::refuse::dependency_unavailable(
                        "the console's placement",
                        e,
                    )
                })?;
            let Some(Continuation::Host(_)) = returns else {
                return Err(not_waiting());
            };
            sid::oauth::authorization::ReadContext {
                context: SignInContext {
                    issuer: issuer.canonical_url.clone(),
                    ..SignInContext::default()
                },
                issuer,
                // The site's ordinary entry, as the console starts it: no
                // configuration of how its ways in are presented exists
                // here, so the context reports every admitted way in.
                federation_button: None,
            }
        };
        context.admitted_branches = self
            .admitted_branches(metadata, &issuer, federation_button)
            .await?
            .into_iter()
            .map(|branch| branch as i32)
            .collect();
        Ok(context)
    }

    /// Where `rd` returns a sign-in at `issuer_url`: an authorization request
    /// or a registered host page of that issuer ([`continuation_at`]), or a
    /// page of the console where the settings place it now, which the
    /// organization's login requirements decide as a host page. `None`: a
    /// sign-in returns nowhere else. The one decision for the federated entry
    /// and for the page that completes a factor it still owes.
    pub(crate) async fn continuation_of(
        &self,
        issuer_url: &str,
        rd: &str,
    ) -> Result<Option<Continuation>, sid::web_settings::WebSettingsError> {
        if let Some(continuation) = continuation_at(issuer_url, rd, &self.host_pages) {
            return Ok(Some(continuation));
        }
        let (Some(web), Ok(rd)) = (&self.console, url::Url::parse(rd)) else {
            return Ok(None);
        };
        let placed = web.recent().await?;
        Ok(console_page(&placed.console_url, &rd).then_some(Continuation::Host(rd)))
    }

    /// The issuer a ceremony is addressed to: the one its route named, or the
    /// root-addressed base issuer.
    pub(crate) async fn ceremony_issuer(
        &self,
        addressed: Option<&sid_authn::issuer::AddressedIssuer>,
    ) -> Result<OidcIssuer, Status> {
        self.addressed_issuer(addressed)
            .await?
            .ok_or_else(|| authorization_refusal(AuthorizationError::NotWaiting))
    }

    /// The issuer a call's route named, or the root-addressed base issuer;
    /// none when the installation has no issuer at its root.
    async fn addressed_issuer(
        &self,
        addressed: Option<&sid_authn::issuer::AddressedIssuer>,
    ) -> Result<Option<OidcIssuer>, Status> {
        match addressed {
            Some(addressed) => Ok(Some(addressed.0.clone())),
            None => self
                .oauth
                .routed_issuer("")
                .await
                .map_err(|e| authorization_refusal(e.into())),
        }
    }

    /// The sign-in branches `issuer` admits for the page that sent `metadata`:
    /// its local sign-in where [`Self::local_branch_admitted`] says so, and its
    /// federated entry while its provisioned connection is live. Beside the
    /// local sign-in the federated entry is offered only where the entry's
    /// own configuration presents it (`federation_button`), and the
    /// connections are then not even read, so a direct local form never
    /// depends on them; an entry without such a configuration reports every
    /// admitted way in.
    pub(crate) async fn admitted_branches(
        &self,
        metadata: &MetadataMap,
        issuer: &OidcIssuer,
        federation_button: Option<bool>,
    ) -> Result<Vec<sid_proto::sid::v1::authn::SignInBranch>, Status> {
        use sid_proto::sid::v1::authn::SignInBranch;
        let mut branches = Vec::new();
        let local = self.local_branch_admitted(metadata, issuer).await?;
        if local {
            branches.push(SignInBranch::Local);
        }
        if (!local || federation_button != Some(false)) && self.federation_live(issuer).await? {
            branches.push(SignInBranch::Federation);
        }
        Ok(branches)
    }

    /// Whether the page that sent `metadata` may take `issuer`'s local
    /// sign-in now. With a host's admission, it decides for the page's exact
    /// Origin (RFC 6454 §7); a missing, `null` or repeated Origin admits
    /// nothing. Without one, the installation's own sign-in page is the page
    /// that runs its local ceremonies.
    pub(crate) async fn local_branch_admitted(
        &self,
        metadata: &MetadataMap,
        issuer: &OidcIssuer,
    ) -> Result<bool, Status> {
        let Some(admission) = &self.local_admission else {
            return Ok(matches!(
                self.ceremony_client(metadata),
                Ok(sid_authn::sign_in_delivery::CeremonyClient::Browser)
            ));
        };
        let mut origins = metadata.get_all("origin").iter();
        let page = match (origins.next(), origins.next()) {
            (Some(origin), None) => origin
                .to_str()
                .ok()
                .and_then(|origin| url::Url::parse(origin).ok())
                .map(|url| url.origin())
                .filter(url::Origin::is_tuple),
            _ => None,
        };
        let Some(page) = page else {
            return Ok(false);
        };
        admission.admits(issuer, &page).await.map_err(|e| {
            sid_infra::grpc_error::refuse::dependency_unavailable("local sign-in admission", e)
        })
    }

    /// A browser ceremony sent with `metadata`, addressed as `addressed`
    /// names, taking the issuer's local branch: refused, before anything is
    /// spent, where the branch is not admitted for its page now. A native
    /// client (no Origin) keeps its own transport contract.
    pub(crate) async fn admit_local_branch(
        &self,
        metadata: &MetadataMap,
        addressed: Option<&sid_authn::issuer::AddressedIssuer>,
    ) -> Result<(), Status> {
        if self.local_admission.is_none() || metadata.get("origin").is_none() {
            return Ok(());
        }
        let issuer = self.ceremony_issuer(addressed).await?;
        if self.local_branch_admitted(metadata, &issuer).await? {
            return Ok(());
        }
        Err(ApiError::new(
            ErrorReason::SignInRefused,
            "this issuer admits no local sign-in on this page",
        )
        .into())
    }

    /// Whether `issuer` has a federated entry a browser can take now: an
    /// enabled connection of its own, named or its provisioned authority
    /// ([`sid::entry_connections::EntryConnections::offers_entry`]).
    async fn federation_live(&self, issuer: &OidcIssuer) -> Result<bool, Status> {
        let Some(connections) = &self.entry_connections else {
            return Ok(false);
        };
        connections.offers_entry(issuer).await.map_err(|e| {
            sid_infra::grpc_error::refuse::dependency_unavailable("the issuer's entries", e)
        })
    }

    /// The authorization response telling the client of the kept request
    /// `authorization_request` continues that the user declined to sign in
    /// for it: `access_denied` at its registered redirect URI, with the
    /// request's `state` and the issuer (RFC 6749 §4.1.2.1, RFC 9207 §2). A
    /// repeat is refused.
    pub async fn declined_sign_in(&self, authorization_request: &str) -> Result<url::Url, Status> {
        let declined = self
            .authorizations
            .decline(&self.oauth, authorization_request)
            .await
            .map_err(authorization_refusal)?;
        sid_infra::oauth_http::authorization_response_url(
            &declined.redirect_uri,
            &declined.issuer,
            &[("error", "access_denied")],
            declined.state.as_deref(),
        )
        .ok_or_else(|| authorization_refusal(AuthorizationError::NotWaiting))
    }

    /// What the kept request `authorization_request` continues asks of the
    /// sign-in now (its level and freshness), read without taking it.
    pub async fn sign_in_requirements(
        &self,
        authorization_request: &str,
    ) -> Result<sid::oauth::authorization::SignInRequirements, Status> {
        self.authorizations
            .sign_in_requirements(&self.oauth, authorization_request)
            .await
            .map_err(authorization_refusal)
    }

    /// The session `session_id` of `profile` while it stands and satisfies
    /// the installation's current sign-in policy for that Profile (see
    /// [`sid::oauth::OAuth::standing_session`]): what a composition of this
    /// installation reads to rely on a user's own sign-in for an operation.
    pub async fn standing_session(
        &self,
        profile: sid_core::models::ProfileId,
        session_id: sid_core::models::SessionId,
    ) -> Result<Option<sid_core::models::Session>, Status> {
        self.oauth
            .standing_session(profile, session_id)
            .await
            .map_err(authorization_refusal)
    }

    /// The request kept under `reference`, taken: a reference continues once.
    pub(crate) async fn continue_authorization(
        &self,
        reference: &str,
    ) -> Result<Option<PendingAuthorization>, Status> {
        self.authorizations
            .take(reference)
            .await
            .map_err(authorization_refusal)
    }
}
