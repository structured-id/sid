// SPDX-License-Identifier: AGPL-3.0-only
//! gRPC FederatedEntryService: one sign-in through a registered entry
//! connection.
//!
//! In plain words: the sign-in page sends a browser without a session to
//! the entry's start, naming a connection; the connection's issuer
//! authenticates the holder and returns a code to the installation issuer's
//! one callback; the return
//! is exchanged, the identity it signs in is resolved and admitted
//! ([`sid::federated_admission`]) under this installation's sign-in policy,
//! and the browser continues the authorization it came from with this
//! installation's session cookie.
//!
//! The browser names an installation issuer and a registered connection. It
//! supplies no issuer to trust, no endpoint and no credential: those are the
//! connection's, read from the store on every step, so a connection disabled
//! or removed meanwhile starts and completes nothing.

use std::sync::Arc;

use sid::entry_connections::EntryConnections;
use sid::federated_admission::resolve;
use sid_authn::federated_entry::{EntryError, EntryRequest, FederatedEntry, TrustedIssuer};
use sid_core::models::{ClientRegistration, EntryConnection, EntryHandle, OidcIssuer};
use sid_fed::recipient::PresentedIdentities;
use sid_infra::authn::ceremony::Deliver as _;
use sid_infra::oauth_http;
use sid_plugin::StorageBackend;
use sid_proto::google::api::HttpBody;
use sid_proto::sid::v1::federated_entry_service_server::FederatedEntryService;
use sid_proto::sid::v1::{CompleteFederatedEntryRequest, StartFederatedEntryRequest};
use tonic::{Request, Response, Status};
use tracing::warn;

use super::auth_service::{AdmittedCompletion, AuthServiceImpl};

/// Builds the federated entry through a connection's issuer to one of the
/// installation's own, with the installation's HTTP client and pending-entry
/// store and the browser-session cookie of that own issuer.
pub type Entries =
    Arc<dyn Fn(TrustedIssuer, &sid_core::models::OidcIssuer) -> FederatedEntry + Send + Sync>;

/// The federated entry of this installation's issuers.
pub struct FederatedEntryServiceImpl {
    entries: Entries,
    connections: Arc<EntryConnections>,
    storage: Arc<dyn StorageBackend>,
    auth: Arc<AuthServiceImpl>,
    /// Accepts the presentation of an identity the organization did not
    /// issue.
    identities: Arc<dyn PresentedIdentities>,
    /// Pages of the host composition an entry may also return to.
    hosts: Vec<HostContinuation>,
    /// Where this installation's console is placed now, when an entry may
    /// return to its pages.
    console: Option<Arc<sid::web_settings::WebSettingsAdmin>>,
    /// The issuer's sign-in page, where a return owing the account's own
    /// factor completes it.
    sign_in_page: Option<Arc<dyn super::oidc_provider_service::SignInPage>>,
    /// The installation's federation site: once enrolled, it signs what each
    /// entry through a registered connection requires of the identity.
    site: Option<Arc<sid::federation_site::FederationSite>>,
}

/// The console's placement could not be read: whether a return is one of
/// its pages is undecided, which is not a refusal.
struct ConsoleUnread;

/// A page of the host composition, at each installation issuer, that an
/// entry may return the browser to: `<issuer>{path}?{parameter}=<value>`, one
/// parameter and nothing else. The page continues something the host keeps
/// and checks itself; the sign-in it waits for continues no application, so
/// the organization's login requirements decide it.
#[derive(Clone, Copy, Debug)]
pub struct HostContinuation {
    /// Path below the issuer's canonical URL, starting with `/`.
    pub path: &'static str,
    /// The one query parameter the page is addressed by.
    pub parameter: &'static str,
}

/// Where an entry returns the browser once it has signed in.
enum Continuation {
    /// A kept authorization request at the issuer's own authorization
    /// endpoint: the login requirements of its application, `client_id`,
    /// decide the sign-in.
    Authorization { url: url::Url, client_id: String },
    /// A registered page of the host composition at the issuer: the
    /// organization's login requirements decide the sign-in.
    Host(url::Url),
}

impl Continuation {
    fn url(&self) -> &url::Url {
        match self {
            Continuation::Authorization { url, .. } | Continuation::Host(url) => url,
        }
    }

    fn client_id(&self) -> Option<&str> {
        match self {
            Continuation::Authorization { client_id, .. } => Some(client_id),
            Continuation::Host(_) => None,
        }
    }
}

/// One step of an entry: the installation issuer and the connection the
/// browser named, with the entry through the connection's issuer.
struct Step {
    issuer: OidcIssuer,
    connection: EntryConnection,
    entry: FederatedEntry,
}

/// Why a step names nothing to run.
enum NoStep {
    /// The path names no issuer of this installation.
    UnknownIssuer,
    /// The path names no enabled connection of that issuer.
    NoConnection,
    /// The store or the key manager could not answer.
    Unavailable,
}

impl FederatedEntryServiceImpl {
    /// The entry built from `entries`, through the connections in
    /// `connections`, resolving who a return signs in over `storage` and
    /// `identities`, signed in by `auth`.
    pub fn new(
        entries: Entries,
        connections: Arc<EntryConnections>,
        storage: Arc<dyn StorageBackend>,
        auth: Arc<AuthServiceImpl>,
        identities: Arc<dyn PresentedIdentities>,
    ) -> Self {
        Self {
            entries,
            connections,
            storage,
            auth,
            identities,
            hosts: Vec::new(),
            console: None,
            sign_in_page: None,
            site: None,
        }
    }

    /// The entry signing, through the installation's federation site `site`
    /// once it is enrolled, what each entry through a registered connection
    /// requires of the identity it brings back.
    #[must_use]
    pub fn with_site(mut self, site: Arc<sid::federation_site::FederationSite>) -> Self {
        self.site = Some(site);
        self
    }

    /// The entry sending a return owing the account's own factor to the
    /// sign-in page `page` names, which completes it.
    #[must_use]
    pub fn with_sign_in_page(
        mut self,
        page: Arc<dyn super::oidc_provider_service::SignInPage>,
    ) -> Self {
        self.sign_in_page = Some(page);
        self
    }

    /// The entry also returning to the host's pages `hosts`.
    #[must_use]
    pub fn with_host_continuations(mut self, hosts: Vec<HostContinuation>) -> Self {
        self.hosts = hosts;
        self
    }

    /// The entry also returning to the pages of the console where `web`
    /// places it, read on every step: a console moved meanwhile is returned
    /// to only at its new address.
    #[must_use]
    pub fn with_console(mut self, web: Arc<sid::web_settings::WebSettingsAdmin>) -> Self {
        self.console = Some(web);
        self
    }

    /// `rd` as a continuation at `issuer_url` (see [`continuation_at`]), or
    /// a page of this installation's console, which the organization's login
    /// requirements decide as a host page.
    async fn continuation_of(
        &self,
        issuer_url: &str,
        rd: &str,
    ) -> Result<Option<Continuation>, ConsoleUnread> {
        if let Some(continuation) = continuation_at(issuer_url, rd, &self.hosts) {
            return Ok(Some(continuation));
        }
        let (Some(web), Ok(rd)) = (&self.console, url::Url::parse(rd)) else {
            return Ok(None);
        };
        let placed = web.recent().await.map_err(|e| {
            warn!(error = %e, "console placement unreadable");
            ConsoleUnread
        })?;
        Ok(console_page(&placed.console_url, &rd).then_some(Continuation::Host(rd)))
    }

    /// The step at the installation issuer `issuer_handle` names, through
    /// the connection `connection` names. No name is the installation's
    /// authority for that issuer ([`EntryConnections::unnamed_entry`]), never
    /// the first connection of some list.
    async fn step(&self, issuer_handle: &str, connection: &str) -> Result<Step, NoStep> {
        let unavailable = |e: &dyn std::fmt::Display, what: &'static str| {
            warn!(error = %e, "{what}");
            NoStep::Unavailable
        };
        // The issuer whose entry route the browser reached: its own path, or
        // the root for the root-addressed base issuer.
        let issuer = self
            .auth
            .oauth()
            .routed_issuer(issuer_handle)
            .await
            .map_err(|e| unavailable(&e, "installation issuer lookup"))?
            .ok_or(NoStep::UnknownIssuer)?;
        let handle = if connection.is_empty() {
            self.connections
                .unnamed_entry(&issuer)
                .await
                .map_err(|e| unavailable(&e, "the installation's authority"))?
                .ok_or(NoStep::NoConnection)?
        } else {
            EntryHandle::parse(connection).map_err(|_| NoStep::NoConnection)?
        };
        let (connection, trusted) = self
            .connections
            .for_entry(&issuer, handle)
            .await
            .map_err(|e| unavailable(&e, "entry connection"))?
            .ok_or(NoStep::NoConnection)?;
        Ok(Step {
            // Every connection of the issuer returns to one callback: the
            // state of an entry names the connection it was started through.
            entry: (self.entries)(trusted, &issuer).routed_by(connection.handle.to_string()),
            issuer,
            connection,
        })
    }

    /// The admitted return: the Profile the connection's issuer signed in,
    /// signed in here on the evidence it returned. A repeat of the return in
    /// the same browser resumes the entry and gets the same session (the
    /// recoverable federation callback completion contract). A refusal is
    /// logged and answered with a page; nothing is created for it.
    async fn admit(
        &self,
        step: &Step,
        request: &Request<CompleteFederatedEntryRequest>,
    ) -> Result<Response<HttpBody>, Refusal> {
        let message = request.get_ref();
        let cookies = request
            .metadata()
            .get_all("cookie")
            .iter()
            .filter_map(|v| v.to_str().ok());
        let returned = match step
            .entry
            .complete(
                &message.state,
                cookies,
                &message.code,
                &step.connection.callback,
            )
            .await
        {
            Ok(returned) => returned,
            // The code may be spent without a kept answer: never redeemed
            // again, sign-in starts anew where the entry would have gone,
            // reusing the issuer's sign-in when it is still sufficient. The
            // new entry asks for exactly what the lost one asked, under its
            // own context and the site's new signature.
            Err(EntryError::Ambiguous {
                continuation,
                request,
            }) => {
                return match url::Url::parse(&continuation) {
                    Ok(continuation) => Ok(self
                        .begin(step, &continuation, &request)
                        .await
                        .unwrap_or_else(unavailable)),
                    Err(_) => Err(Refusal::over("Sign-in was not completed")),
                };
            }
            // Another return of the same entry is exchanging its code now:
            // this one keeps the entry and is retried, completing the same
            // sign-in without another exchange.
            Err(e @ (EntryError::Issuer(_) | EntryError::Store(_) | EntryError::InProgress)) => {
                warn!(error = %e, "federated entry not completed, retryable");
                return Err(Refusal::retry());
            }
            Err(e) => {
                warn!(error = %e, "federated entry not completed");
                return Err(Refusal::over("Sign-in was not completed"));
            }
        };
        // A resumed admission keeps the original authentication time and
        // evidence bounds: the evidence is the one kept with the entry.
        let Some(authentication) = returned.evidence.authentication(jiff::Timestamp::now()) else {
            warn!("federated entry evidence is no longer current");
            return Err(Refusal::over("Sign-in was not completed"));
        };
        // What the entry continues: an application's authorization, whose
        // login requirements decide the sign-in, or a page of the host, under
        // the organization's.
        let continuation = match self
            .continuation_of(&step.issuer.canonical_url, &returned.continuation)
            .await
        {
            Ok(Some(continuation)) => continuation,
            Ok(None) => return Err(Refusal::over("Sign-in was not completed")),
            Err(ConsoleUnread) => return Err(Refusal::retry()),
        };
        // The admission and its session commit hold to one reading of the
        // login settings: a settings write in between moves the commit off,
        // and the admission is decided again under the settings in force.
        let mut attempt = 0;
        let signed_in = loop {
            attempt += 1;
            // The decision a presentation states belongs to the use the
            // entry was started for (the continued client and its target),
            // kept with the entry; a page of the host continues none.
            let resolution = match resolve(
                self.storage.as_ref(),
                self.identities.as_ref(),
                &step.issuer,
                &step.connection,
                &returned,
                returned.requested.use_scope,
                std::time::SystemTime::now(),
            )
            .await
            {
                // The holder's answer referred to the held answer this entry
                // offered, lost or replaced here since: no field is proven.
                // An operation that already committed for the existing
                // account (its response lost, the copy replaced meanwhile)
                // is repeated under the admission in force now; otherwise
                // nothing commits and one further entry asks for the same
                // requirements with a fresh challenge and no held answer.
                Err(sid::federated_admission::Refused::HeldAnswerLost(lost)) => {
                    let committed = match lost {
                        Some(_) => self
                            .auth
                            .admitted_committed(&returned.operation)
                            .await
                            .map_err(|e| {
                                warn!(error = %e, "admitted operation not read");
                                Refusal::retry()
                            })?,
                        None => false,
                    };
                    match lost {
                        Some(lost) if committed => Ok((
                            sid::federated_admission::Resolved {
                                profile: lost.record.profile,
                                assignment: lost.record.assignment,
                                admission: lost.fence,
                                own_profile: false,
                                disclosure: None,
                                declined: Vec::new(),
                                held_from: None,
                            },
                            true,
                        )),
                        _ => {
                            warn!("held answer lost before the sign-in committed");
                            return self
                                .begin(step, continuation.url(), &returned.requested)
                                .await
                                .ok_or_else(Refusal::retry);
                        }
                    }
                }
                other => other.map(|resolved| (resolved, false)),
            };
            let (resolved, repeat_only) = resolution.map_err(|refused| {
                if refused.retryable() {
                    warn!(error = %refused, "returned identity not decided");
                    Refusal::retry()
                } else if matches!(
                    refused,
                    sid::federated_admission::Refused::ConnectionChanged
                ) {
                    // The connection was withdrawn while the code was
                    // exchanged: nothing about the account was decided.
                    warn!(error = %refused, "entry connection changed during the entry");
                    Refusal::over("Sign-in was not completed")
                } else {
                    warn!(error = %refused, "returned identity not admitted");
                    Refusal::over("This account has no access here")
                }
            })?;
            let completion = AdmittedCompletion {
                operation: &returned.operation,
                deadline: returned.deadline,
                continuation: continuation.url().as_str(),
                own_profile: resolved.own_profile,
                // Kept with the session's commit and on every repeat of
                // this return, never on a refusal.
                disclosure: resolved.disclosure.as_ref(),
                repeat_only,
                held_from: resolved.held_from.as_ref(),
            };
            let status = match self
                .auth
                .complete_admitted_sign_in(
                    &step.issuer,
                    request,
                    &resolved.profile,
                    resolved.assignment,
                    resolved.admission,
                    &authentication,
                    continuation.client_id(),
                    Some(completion),
                )
                .await
            {
                Ok(signed_in) => break signed_in,
                Err(status) => status,
            };
            if attempt < ADMISSION_ATTEMPTS && admission_changed(&status) {
                continue;
            }
            // A level or freshness the issuer can be asked for starts one
            // further entry asking for it; anything else, or a return to an
            // entry that already asked, is refused. A further entry that
            // cannot start now keeps this one, so the same return can be
            // retried.
            if let Some(further) = further_request(&status, &returned.requested) {
                return self
                    .begin(step, continuation.url(), &further)
                    .await
                    .ok_or_else(Refusal::retry);
            }
            warn!(error = %status, profile = %resolved.profile.id, "federated sign-in refused");
            return Err(match status.code() {
                tonic::Code::Unavailable | tonic::Code::Internal => Refusal::retry(),
                // Settings that kept moving under every attempt: the same
                // return decides again on the next try.
                _ if admission_changed(&status) => Refusal::retry(),
                _ => Refusal::over("Sign-in was refused"),
            });
        };
        // A session continues the original request; a sign-in that owes the
        // account's own factor goes, with its pending context, to this
        // issuer's sign-in page for that same request (see `return_target`):
        // the issuer whose continuation was checked above.
        let pending = !signed_in.second_factors.is_empty();
        let page = match (&self.sign_in_page, pending) {
            (Some(page), true) => page
                .sign_in_page(
                    &step.issuer,
                    super::oidc_provider_service::SignInChoice::Ordinary,
                )
                .await
                .map_err(|status| {
                    warn!(error = %status, "the sign-in page is not known");
                    Refusal::retry()
                })?,
            _ => None,
        };
        let Some(target) = return_target(continuation.url(), pending, page.as_ref()) else {
            warn!("a pending sign-in has no sign-in page to complete it");
            return Err(Refusal::over("Sign-in was refused"));
        };
        let mut response = oauth_http::redirect(&target);
        signed_in
            .signed_in
            .delivery
            .deliver(response.metadata_mut())
            .map_err(|status| {
                warn!(error = %status, "deliver the session cookie");
                Refusal::retry()
            })?;
        Ok(response)
    }

    /// The answer to an error return: the holder declined at the issuer, or
    /// it refused. The entry ends and the application whose authorization it
    /// continued is told `access_denied` (RFC 6749 §4.1.2.1); a return this
    /// installation is not waiting on reaches no application. Its
    /// correlation cookie is cleared unless the entry could not be read.
    async fn declined(
        &self,
        step: &Step,
        request: &Request<CompleteFederatedEntryRequest>,
    ) -> Response<HttpBody> {
        let message = request.get_ref();
        warn!(error = %message.error, "federated entry returned an error");
        let cookies = request
            .metadata()
            .get_all("cookie")
            .iter()
            .filter_map(|v| v.to_str().ok());
        let mut response = match step
            .entry
            .decline(&message.state, cookies, &step.connection.callback)
            .await
        {
            // A page of the host waits for no application's answer: the
            // sign-in it waited for did not happen, and the host's own
            // operation stays as it was.
            Ok(continuation) => match self
                .continuation_of(&step.issuer.canonical_url, &continuation)
                .await
            {
                Ok(Some(Continuation::Host(_))) => {
                    oauth_http::page(403, "Sign-in was not completed")
                }
                Err(ConsoleUnread) => oauth_http::page(503, Refusal::retry().text),
                Ok(_) => self.declined_authorization(&continuation).await,
            },
            Err(EntryError::Store(e)) => {
                warn!(error = %e, "declined entry not read");
                return oauth_http::page(503, Refusal::retry().text);
            }
            Err(e) => {
                warn!(error = %e, "declined entry not ended");
                oauth_http::page(403, "Sign-in was not completed")
            }
        };
        if !with_cookie(&mut response, &step.entry.clear_cookie(&message.state)) {
            return oauth_http::page(502, "Sign-in is temporarily unavailable");
        }
        response
    }

    /// The answer to the authorization `continuation` an entry ended
    /// without a sign-in: `access_denied` to its application.
    async fn declined_authorization(&self, continuation: &str) -> Response<HttpBody> {
        match self.auth.declined_sign_in(continuation).await {
            Ok(answer) => oauth_http::redirect(&answer),
            Err(status) => {
                warn!(error = %status, "declined authorization not answered");
                match status.code() {
                    tonic::Code::Unavailable | tonic::Code::Internal => {
                        oauth_http::page(503, Refusal::retry().text)
                    }
                    _ => oauth_http::page(403, "Sign-in was not completed"),
                }
            }
        }
    }

    /// Send the browser to the connection's issuer for an entry continuing
    /// at `continuation` that asks for `request`; `None` when the entry
    /// could not be started, which the caller answers as its own failure.
    async fn begin(
        &self,
        step: &Step,
        continuation: &url::Url,
        request: &EntryRequest,
    ) -> Option<Response<HttpBody>> {
        self.begin_offering(step, continuation, request, None).await
    }

    /// [`Self::begin`] offering `held_answer`, the answer this installation
    /// holds for the identity its live session already is, in the signed
    /// request; none for an ordinary delivery.
    async fn begin_offering(
        &self,
        step: &Step,
        continuation: &url::Url,
        request: &EntryRequest,
        held_answer: Option<&sid_fed::held_disclosure::HeldAnswer>,
    ) -> Option<Response<HttpBody>> {
        // The issuer registered the client as a federation site's or as an
        // ordinary one, and serves it only as registered: a site's client
        // carries the enrolled site's signed request on every entry, the
        // empty set included, and an ordinary client carries none. A site's
        // client this installation cannot sign for is not started as an
        // ordinary entry: the issuer would refuse it, or serve it as
        // another client than the one registered. Signing reads the held
        // enrollment once and refuses without one, so nothing is read here.
        let signer: Option<
            &dyn sid_authn::federated_entry::EntrySigner<
                Held = sid_fed::held_disclosure::HeldAnswer,
            >,
        > = match step.connection.client_registration {
            ClientRegistration::Ordinary => None,
            ClientRegistration::FederationSite => match &self.site {
                Some(site) => Some(site.as_ref()),
                None => {
                    warn!("a federation site's connection without a site to sign");
                    return None;
                }
            },
        };
        let started = match step
            .entry
            .start(
                &step.connection.callback,
                continuation.as_str(),
                request,
                signer,
                // Only a site's signed request carries an offer; an entry
                // whose Binding is not known offers none.
                held_answer.filter(|_| signer.is_some()),
            )
            .await
        {
            Ok(started) => started,
            Err(e) => {
                warn!(error = %e, "federated entry not started");
                return None;
            }
        };
        let url = url::Url::parse(&started.authorization_url).ok()?;
        let mut response = oauth_http::redirect(&url);
        with_cookie(&mut response, &started.set_cookie).then_some(response)
    }
}

/// Why a return is answered with a page, and whether its entry stays for a
/// retry of the same return in the same browser.
struct Refusal {
    text: &'static str,
    /// The entry is resumable (a dependency failed, nothing was refused):
    /// its correlation cookie stays.
    keep_entry: bool,
}

impl Refusal {
    /// A refusal that ends the entry.
    fn over(text: &'static str) -> Self {
        Self {
            text,
            keep_entry: false,
        }
    }

    /// A failure the same return may be retried after.
    fn retry() -> Self {
        Self {
            text: "Sign-in is temporarily unavailable",
            keep_entry: true,
        }
    }
}

/// The page of an entry the issuer could not be reached for.
fn unavailable() -> Response<HttpBody> {
    oauth_http::page(502, "Sign-in is temporarily unavailable")
}

/// Add the `Set-Cookie` value `cookie` to `response`, beside any it carries;
/// false when the value cannot be a header, which the caller answers as a
/// failure rather than a response that silently lacks the cookie.
fn with_cookie(response: &mut Response<HttpBody>, cookie: &str) -> bool {
    match cookie.parse() {
        Ok(value) => {
            response.metadata_mut().append("set-cookie", value);
            true
        }
        Err(_) => false,
    }
}

/// How often one return decides its admission before it answers that the
/// sign-in is to be retried: each attempt follows a settings write that
/// landed between the admission and its commit.
const ADMISSION_ATTEMPTS: u32 = 3;

/// Whether `refusal` says that nothing committed because the record the
/// sign-in was decided on changed meanwhile: its admission is decided again.
fn admission_changed(refusal: &Status) -> bool {
    sid_infra::grpc_error::extract_error_info(refusal)
        .is_some_and(|(reason, _, _)| reason == "CONCURRENT_MODIFICATION")
}

/// The further entry that meets the step-up `refusal` names, given what the
/// returned entry already `asked` the issuer for: a higher level
/// (`acr_values`) or a fresher authentication (`max_age`, OpenID Connect
/// Core 1.0 §3.1.2.1), a second factor being asked as the level that attests
/// one. None when the refusal is no step-up, names a particular method (an
/// issuer is asked for no `amr`), or asks for what the entry already asked: a
/// second insufficient return completes nothing, so no entry loops.
fn further_request(refusal: &Status, asked: &EntryRequest) -> Option<EntryRequest> {
    use tonic_types::StatusExt;
    let info = refusal.get_details_error_info()?;
    if info.reason != "STEP_UP_REQUIRED" {
        return None;
    }
    let violations = refusal.get_details_precondition_failure()?.violations;
    if violations.is_empty() {
        return None;
    }
    let mut further = asked.clone();
    for violation in violations {
        match violation.r#type.as_str() {
            "acr" => {
                let level = sid_core::models::AuthLevel::from_acr_value(&violation.subject)?;
                if asked.acr.is_some_and(|a| a >= level) {
                    return None;
                }
                further.acr = Some(level);
            }
            "max_age" => {
                let max_age = std::time::Duration::from_secs(violation.subject.parse().ok()?);
                if asked.max_age.is_some_and(|a| a <= max_age) {
                    return None;
                }
                further.max_age = Some(max_age);
            }
            // A second factor of any kind is what the multi-factor level
            // attests, and the level is what an issuer can be asked for.
            "amr" if violation.subject == "mfa" => {
                let level = sid_core::models::AuthLevel::Standard;
                if asked.acr.is_some_and(|a| a >= level) {
                    return None;
                }
                further.acr = Some(further.acr.map_or(level, |a| a.max(level)));
            }
            _ => return None,
        }
    }
    Some(further)
}

/// Where a signed-in return sends the browser: a session goes on to its
/// `continuation` at once. A sign-in kept `pending` for the account's own
/// factor goes to the issuer's `sign_in_page`, told to return to that same
/// continuation: the page reads the pending sign-in for it, and the
/// continuation, read there and not taken, is still waiting once the factor
/// completes. Sent to the continuation instead, an authorization request
/// would be taken and kept again under another reference the pending
/// sign-in does not hold. `None` when no page can complete it.
fn return_target(
    continuation: &url::Url,
    pending: bool,
    sign_in_page: Option<&url::Url>,
) -> Option<url::Url> {
    if !pending {
        return Some(continuation.clone());
    }
    let mut page = sign_in_page?.clone();
    page.query_pairs_mut()
        .append_pair("rd", continuation.as_str());
    Some(page)
}

/// `rd` as a continuation at `issuer_url`: a kept authorization request at
/// its own authorization endpoint naming one application, or one of the
/// host's pages `hosts` addressed by its one parameter; else `None`: the
/// entry never returns the browser anywhere else.
fn continuation_at(issuer_url: &str, rd: &str, hosts: &[HostContinuation]) -> Option<Continuation> {
    let rd = url::Url::parse(rd).ok()?;
    let at = |path: &str| {
        url::Url::parse(&format!("{issuer_url}{path}")).is_ok_and(|endpoint| {
            rd.origin() == endpoint.origin()
                && rd.path() == endpoint.path()
                && rd.fragment().is_none()
                && rd.username().is_empty()
                && rd.password().is_none()
        })
    };
    if at("/oauth2/authorize") {
        let client_id = client_of(&rd)?;
        return Some(Continuation::Authorization { url: rd, client_id });
    }
    let host = hosts.iter().find(|h| at(h.path))?;
    let mut pairs = rd.query_pairs();
    match (pairs.next(), pairs.next()) {
        (Some((name, value)), None) if name == host.parameter && !value.is_empty() => {}
        _ => return None,
    }
    Some(Continuation::Host(rd))
}

/// Whether `rd` is a page of the console placed at `console` (ending with
/// `/`): its origin, its mount or a path below it, a deep link's query kept,
/// no fragment or credentials. The mount is compared whole, so a console of
/// another site sharing the host, or a path that merely starts like the
/// mount, is no page of it. A parsed URL has no dot segments left
/// (WHATWG URL, path state), so none leads out of the mount.
pub(crate) fn console_page(console: &url::Url, rd: &url::Url) -> bool {
    let mount = console.path();
    rd.origin() == console.origin()
        && (rd.path().starts_with(mount) || format!("{}/", rd.path()) == mount)
        && rd.fragment().is_none()
        && rd.username().is_empty()
        && rd.password().is_none()
}

/// The one `client_id` an authorization request names (RFC 6749 §4.1.1;
/// §3.1: a parameter is not repeated), else `None`.
pub(crate) fn client_of(authorization: &url::Url) -> Option<String> {
    let mut ids = authorization
        .query_pairs()
        .filter(|(name, _)| name == "client_id")
        .map(|(_, value)| value.into_owned());
    match (ids.next(), ids.next()) {
        (Some(id), None) if !id.is_empty() => Some(id),
        _ => None,
    }
}

#[tonic::async_trait]
impl FederatedEntryService for FederatedEntryServiceImpl {
    async fn start_federated_entry(
        &self,
        request: Request<StartFederatedEntryRequest>,
    ) -> Result<Response<HttpBody>, Status> {
        let (metadata, _, message) = request.into_parts();
        let step = match self.step(&message.issuer_handle, &message.connection).await {
            Ok(step) => step,
            Err(NoStep::UnknownIssuer) => return Ok(oauth_http::page(404, "Unknown issuer")),
            // Not registered, another issuer's, or disabled: nothing starts.
            Err(NoStep::NoConnection) => {
                return Ok(oauth_http::page(404, "This sign-in is not available"));
            }
            Err(NoStep::Unavailable) => return Ok(oauth_http::page(503, Refusal::retry().text)),
        };
        let continuation = match self
            .continuation_of(&step.issuer.canonical_url, &message.rd)
            .await
        {
            Ok(Some(continuation)) => continuation,
            Ok(None) => return Ok(oauth_http::page(400, "Sign-in request refused")),
            Err(ConsoleUnread) => return Ok(oauth_http::page(503, Refusal::retry().text)),
        };
        // This installation's policy weighs whatever the issuer returns; the
        // first request asks the issuer for what the kept authorization it
        // continues asks of the sign-in, so a reused authentication that
        // authorization would refuse is not brought back. A page of the host
        // asks for nothing upfront: a return short of the organization's
        // requirements starts one further entry asking for them.
        let request = match &continuation {
            Continuation::Authorization { url, .. } => {
                match self.auth.sign_in_requirements(url.as_str()).await {
                    Ok(required) => EntryRequest {
                        acr: required.acr,
                        max_age: required.max_age,
                        claims: required.claims,
                        use_scope: required.use_scope,
                    },
                    Err(status) => {
                        warn!(error = %status, "the continued authorization is not waiting");
                        return Ok(oauth_http::page(400, "Sign-in request refused"));
                    }
                }
            }
            Continuation::Host(_) => EntryRequest::default(),
        };
        // A live session here of an admitted outside identity whose held
        // answer comes from a source this connection leads to: the entry
        // offers the answer held for this use. Anything less is an ordinary
        // delivery; nothing is looked up by a last sign-in or named in the
        // URL.
        // An entry asking for no claims, continuing no application, or through
        // an ordinary client, whose request carries no offer, has nothing to
        // offer: neither the session nor the snapshot is read.
        let offerable = !request.claims.is_empty()
            && request.use_scope.is_some()
            && step.connection.client_registration == ClientRegistration::FederationSite;
        let session = if offerable {
            self.auth
                .authorizing_browser_session(&metadata, &step.issuer)
                .await
        } else {
            Ok(None)
        };
        let held = match session {
            Ok(session) => sid::federated_admission::held_offer(
                self.storage.as_ref(),
                self.identities.as_ref(),
                &step.connection,
                session.as_ref(),
                request.use_scope,
            )
            .await
            .unwrap_or_else(|e| {
                warn!(error = %e, "held answer not read, ordinary delivery");
                None
            }),
            Err(e) => {
                warn!(error = %e, "browser session not read, ordinary delivery");
                None
            }
        };
        Ok(self
            .begin_offering(&step, continuation.url(), &request, held.as_ref())
            .await
            .unwrap_or_else(unavailable))
    }

    async fn complete_federated_entry(
        &self,
        request: Request<CompleteFederatedEntryRequest>,
    ) -> Result<Response<HttpBody>, Status> {
        let message = request.get_ref();
        // The state names the connection the entry was started through. It
        // only selects: the entry is found by that connection's issuer and
        // client alone, so a state naming another connection completes
        // nothing. A state naming none started no entry here.
        let Some(connection) = sid_authn::federated_entry::route_of(&message.state) else {
            return Ok(oauth_http::page(400, "Sign-in was not completed"));
        };
        let step = match self.step(&message.issuer_handle, connection).await {
            Ok(step) => step,
            Err(NoStep::UnknownIssuer) => return Ok(oauth_http::page(404, "Unknown issuer")),
            // The connection is gone or disabled since the entry started:
            // the return completes nothing.
            Err(NoStep::NoConnection) => {
                return Ok(oauth_http::page(400, "Sign-in was not completed"));
            }
            Err(NoStep::Unavailable) => return Ok(oauth_http::page(503, Refusal::retry().text)),
        };
        // Several issuers return to this one callback, so a return must say
        // which issuer it comes from, and that is the connection's exactly
        // (RFC 9207 §2.4; RFC 9700 §4.4.2.1): an error return too. Refused
        // before anything is exchanged.
        if message.iss != step.entry.issuer() {
            warn!("federated entry returned without its issuer, or by another");
            return Ok(oauth_http::page(400, "Sign-in was not completed"));
        }
        // OpenID Connect Core 1.0 §3.1.2.6: an error return completes nothing.
        if !message.error.is_empty() {
            return Ok(self.declined(&step, &request).await);
        }
        let (mut response, over) = match self.admit(&step, &request).await {
            Ok(response) => (response, true),
            Err(refusal) if refusal.keep_entry => (oauth_http::page(503, refusal.text), false),
            Err(refusal) => (oauth_http::page(403, refusal.text), true),
        };
        // A return that completed or was refused ends its entry: its
        // correlation cookie, and only its own, is cleared. One that failed
        // on a dependency keeps it, so the same browser can retry. The
        // response delivering the session clears it in the same breath: a
        // browser that never received it still holds both for its retry.
        if over && !with_cookie(&mut response, &step.entry.clear_cookie(&message.state)) {
            return Ok(oauth_http::page(502, "Sign-in is temporarily unavailable"));
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests;
