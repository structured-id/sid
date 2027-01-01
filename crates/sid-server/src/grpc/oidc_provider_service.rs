// SPDX-License-Identifier: AGPL-3.0-only
//! An issuer's public endpoints for its relying parties: OIDC Discovery 1.0
//! and RFC 8414 metadata, the JWK Set (RFC 7517) of the keys that sign its
//! tokens, UserInfo (OIDC Core 1.0 §5.3), and the HTTP form of its OAuth
//! endpoints (token, introspection, revocation, device authorization) over
//! the same logic as AuthService. Every answer belongs to the issuer whose
//! route was reached: `/i/{handle}` for a scoped issuer, the root for the
//! installation's root-addressed base issuer; no fallback to another issuer.

use std::sync::Arc;

use serde_json::{Map, Value, json};
use sid::oauth::provider::ProviderError;
use sid_authn::provider::Presented;
use sid_core::models::OidcIssuer;
use sid_infra::authn::provider::names_addressed_issuer;
use sid_infra::authn::resource as presented_request;
use sid_infra::grpc_error::{ApiError, ErrorReason};
use sid_proto::google::api::HttpBody;
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_proto::sid::v1::o_auth2_authorize_response::Result as AuthorizeResult;
use sid_proto::sid::v1::oidc_provider_service_server::OidcProviderService;
use sid_proto::sid::v1::project_service_server::ProjectService;
use sid_proto::sid::v1::{
    DeviceAuthorizationRequest, EndSessionRequest, IssuerHandleRequest, JsonWebKeySet,
    OAuth2AuthorizeRequest, OAuth2IntrospectRequest, ProtocolRequest, ProviderMetadata, UserInfo,
};
use tonic::metadata::MetadataMap;
use tonic::{Request, Response, Status};

use super::auth_service::{
    AuthServiceImpl, BrowserAuthorization, EndSession, LogoutRequest, PendingAuthorization,
    REQUEST_URI_PREFIX,
};
use super::project_service::ProjectServiceImpl;
pub use sid::oauth::authorization::SignInChoice;
use sid::oauth::authorization::{OPERATION_URI_PREFIX, operation_continuation};
use sid_infra::oauth_http::{self, Form, client_metadata};

/// A handle naming no issuer: not a handle's form, so no lookup resolves it.
const NO_ISSUER: &str = "-";

/// The UserInfo RPCs, as a native gRPC client calls them.
const GET_USER_INFO_RPC: &str = "/sid.v1.authn.OidcProviderService/GetUserInfo";
const POST_USER_INFO_RPC: &str = "/sid.v1.authn.OidcProviderService/PostUserInfo";
const TOKEN_RPC: &str = "/sid.v1.authn.OidcProviderService/Token";

/// Where the authorization endpoint sends a user who must sign in or review
/// a request, asked each time one must: a host's interactive branch can open
/// after the server started. It is asked only for a request whose client and
/// redirect URI the issuer established, with the issuer the request was made
/// to: the page completes that issuer's pending sign-in, so a host addresses
/// it to that issuer.
#[tonic::async_trait]
pub trait SignInPage: Send + Sync {
    /// Where a request to `issuer` whose user chose `sign_in` signs in now.
    /// `None` sends the client `login_required`; an error refuses the request
    /// instead of answering that for a page that may exist.
    async fn sign_in_page(
        &self,
        issuer: &OidcIssuer,
        sign_in: SignInChoice,
    ) -> Result<Option<url::Url>, Status>;

    /// The consent page for a request to `issuer` now, on the issuer's own UI
    /// wherever its sign-in starts. `None` sends the client
    /// `interaction_required`.
    async fn consent_page(&self, issuer: &OidcIssuer) -> Result<Option<url::Url>, Status>;
}

/// A deployment's fixed page, or none: every request signs in there, whatever
/// its issuer, and the consent page is beside it.
#[tonic::async_trait]
impl SignInPage for Option<url::Url> {
    async fn sign_in_page(
        &self,
        _issuer: &OidcIssuer,
        _sign_in: SignInChoice,
    ) -> Result<Option<url::Url>, Status> {
        Ok(self.clone())
    }

    async fn consent_page(&self, _issuer: &OidcIssuer) -> Result<Option<url::Url>, Status> {
        Ok(self.as_ref().and_then(oauth_http::consent_page))
    }
}

pub struct OidcProviderServiceImpl {
    auth: Arc<AuthServiceImpl>,
    project: Arc<ProjectServiceImpl>,
    sign_in_page: Arc<dyn SignInPage>,
}

impl OidcProviderServiceImpl {
    /// The issuer endpoints over the engine's OAuth of `auth`: discovery,
    /// keys, UserInfo and the OAuth endpoints; the registration endpoints
    /// run the logic of `project`; a user who must sign in is sent to the
    /// page `sign_in_page` names then, or, without one, the client gets
    /// `login_required`.
    pub fn new(
        auth: Arc<AuthServiceImpl>,
        project: Arc<ProjectServiceImpl>,
        sign_in_page: Arc<dyn SignInPage>,
    ) -> Self {
        Self {
            auth,
            project,
            sign_in_page,
        }
    }

    /// The browser authorization endpoint's answer to `request`: a redirect
    /// to the client or to sign-in, or a page when the client or its redirect
    /// URI is not established, or the continued request is not live. A POST
    /// is kept and continued by a top-level GET on this host, where the
    /// browser sends its `SameSite=Lax` IdP session cookie
    /// (RFC 6265bis §5.6.7.1); nothing is decided from the POST itself.
    async fn authorize(
        &self,
        request: Request<OAuth2AuthorizeRequest>,
        method: Method,
    ) -> Result<Response<HttpBody>, Status> {
        use oauth_http::AuthorizeRefusal;

        let issuer = match self.page_issuer(&request.get_ref().issuer_handle).await? {
            Some(issuer) => issuer,
            None => return Ok(oauth_http::page(404, "Unknown issuer")),
        };
        let (metadata, _, mut asked) = request.into_parts();
        // The typed logic resolves the issuer by its handle, which the root
        // route does not carry.
        asked.issuer_handle = issuer.handle.to_string();
        // The browser returning from the consent page continues the decided
        // operation; nothing of the request comes from the URL.
        if let Some(operation) = asked
            .request_uri
            .as_deref()
            .and_then(|uri| uri.strip_prefix(OPERATION_URI_PREFIX))
        {
            return self.continue_operation(&metadata, &issuer, operation).await;
        }
        let pending = match asked.request_uri.as_deref() {
            None => PendingAuthorization::arrived(asked),
            Some(uri) => {
                let kept = match uri.strip_prefix(REQUEST_URI_PREFIX) {
                    Some(reference) => self.auth.continue_authorization(reference).await?,
                    None => None,
                };
                // A reference continues only the request of the client and
                // issuer it was kept for, and only once.
                match kept.filter(|kept| {
                    kept.client_id() == asked.client_id
                        && kept.issuer_handle() == asked.issuer_handle
                }) {
                    Some(kept) => kept,
                    None => {
                        return Ok(oauth_http::page(
                            400,
                            "Authorization request expired or unknown: start again from the application",
                        ));
                    }
                }
            }
        };
        let redirect_uri = pending.redirect_uri().to_string();
        let state = pending.state().map(str::to_string);
        let answer = |params: &[(&str, &str)]| {
            oauth_http::authorization_response(
                &redirect_uri,
                &issuer.canonical_url,
                params,
                state.as_deref(),
            )
        };
        let refused = |status: Status| match oauth_http::classify_authorize_refusal(&status) {
            AuthorizeRefusal::Show(code, error) => {
                tracing::info!(error = %status, "authorization request refused without redirect");
                oauth_http::page(code, &format!("Authorization request refused: {error}"))
            }
            AuthorizeRefusal::SignIn => answer(&[("error", "login_required")]),
            AuthorizeRefusal::Redirect(error) => answer(&[("error", &error)]),
        };

        if method == Method::Post {
            // Only an established client's request is kept. This endpoint's
            // own path named the issuer.
            if let Err(status) = self.auth.authorize_client(&pending.request(), None).await {
                return Ok(refused(status));
            }
            let reference = self.auth.keep_authorization(&pending).await?;
            return Ok(
                match continuation(&issuer.canonical_url, pending.client_id(), &reference) {
                    Some(url) => oauth_http::redirect(&url),
                    None => oauth_http::page(500, "Authorization request refused: server_error"),
                },
            );
        }

        let client_id = pending.client_id().to_string();
        let chosen = pending.sign_in();
        match self
            .auth
            .browser_authorize(&metadata, &issuer, pending)
            .await
        {
            Ok(BrowserAuthorization::Answer(response)) => {
                // An answer means the core established the client and URI.
                let (key, value) = match response.result {
                    Some(AuthorizeResult::AuthorizationCode(code)) => ("code", code),
                    Some(AuthorizeResult::Error(error)) => ("error", error),
                    // Only the code flow is served; a token never goes into a URL.
                    Some(AuthorizeResult::AccessToken(_)) | None => {
                        ("error", "server_error".to_string())
                    }
                };
                Ok(answer(&[(key, &value)]))
            }
            Ok(BrowserAuthorization::NoInteraction(error)) => Ok(answer(&[("error", error)])),
            Ok(BrowserAuthorization::Denied) => Ok(answer(&[("error", "access_denied")])),
            Ok(BrowserAuthorization::Consent { operation }) => Ok(
                match self.consent_page(&issuer, &client_id, operation).await {
                    Ok(Some(page)) => page,
                    Ok(None) => answer(&[("error", "interaction_required")]),
                    Err(status) => refused(status),
                },
            ),
            Ok(BrowserAuthorization::SignIn { reference }) => {
                let login = match self.login_page(&issuer, &client_id, chosen).await {
                    Ok(login) => login,
                    Err(status) => return Ok(refused(status)),
                };
                Ok(
                    match (
                        login,
                        continuation(&issuer.canonical_url, &client_id, &reference),
                    ) {
                        (Some(login), Some(back)) => oauth_http::sign_in(&login, &back),
                        _ => answer(&[("error", "login_required")]),
                    },
                )
            }
            Err(status) => Ok(refused(status)),
        }
    }
}

impl OidcProviderServiceImpl {
    /// Where the user of `client_id`'s request signs in at `issuer`: the page
    /// its application registered, for the issuer's ordinary sign-in, and
    /// the installation's own otherwise. A registered page on another origin
    /// reaches this server's API because the registration itself admits that
    /// origin to CORS (`serve::AdmittedOrigins`). A user who chose the authority the
    /// issuer trusts is sent on by the installation's own entry.
    async fn login_page(
        &self,
        issuer: &OidcIssuer,
        client_id: &str,
        sign_in: SignInChoice,
    ) -> Result<Option<url::Url>, Status> {
        if sign_in == SignInChoice::Ordinary
            && let Some(page) = self
                .auth
                .application_sign_in_page(issuer, client_id)
                .await?
        {
            return Ok(Some(page));
        }
        self.sign_in_page.sign_in_page(issuer, sign_in).await
    }

    /// The browser's return from the consent page to `issuer`, continuing
    /// the operation `reference` names: the client's code, or its
    /// `access_denied`, at the operation's validated redirect URI; a page
    /// when the operation is not one this browser may continue.
    async fn continue_operation(
        &self,
        metadata: &MetadataMap,
        issuer: &OidcIssuer,
        reference: &str,
    ) -> Result<Response<HttpBody>, Status> {
        let expired = || {
            oauth_http::page(
                400,
                "Authorization request expired or unknown: start again from the application",
            )
        };
        let Ok(id) = sid_core::models::AuthorizationOperationId::parse(reference) else {
            return Ok(expired());
        };
        let continued = match self.auth.continue_operation(metadata, issuer, id).await {
            Ok(continued) => continued,
            Err(status) => {
                tracing::info!(error = %status, "authorization operation not continued");
                return Ok(match oauth_http::classify_authorize_refusal(&status) {
                    oauth_http::AuthorizeRefusal::Show(code, error) => {
                        oauth_http::page(code, &format!("Authorization request refused: {error}"))
                    }
                    _ => expired(),
                });
            }
        };
        let answer = |params: &[(&str, &str)]| {
            oauth_http::authorization_response(
                &continued.redirect_uri,
                &issuer.canonical_url,
                params,
                continued.state.as_deref(),
            )
        };
        Ok(match continued.outcome {
            BrowserAuthorization::Answer(response) => match response.result {
                Some(AuthorizeResult::AuthorizationCode(code)) => answer(&[("code", &code)]),
                _ => answer(&[("error", "server_error")]),
            },
            BrowserAuthorization::Denied => answer(&[("error", "access_denied")]),
            // The client is admitted; the page presents what the approved
            // disclosure answers, showing and asking nothing.
            BrowserAuthorization::Consent { operation } => self
                .consent_page(issuer, &continued.client_id, operation)
                .await?
                .unwrap_or_else(|| answer(&[("error", "interaction_required")])),
            BrowserAuthorization::SignIn { .. } | BrowserAuthorization::NoInteraction(_) => {
                expired()
            }
        })
    }

    /// The browser sent to the consent page of `issuer` with `operation` of
    /// `client_id`, which returns it to the issuer's own endpoint; none
    /// where this deployment has no such page.
    async fn consent_page(
        &self,
        issuer: &OidcIssuer,
        client_id: &str,
        operation: sid_core::models::AuthorizationOperationId,
    ) -> Result<Option<Response<HttpBody>>, Status> {
        let page = self.sign_in_page.consent_page(issuer).await?;
        let back = operation_continuation(&issuer.canonical_url, client_id, operation);
        Ok(page
            .zip(back)
            .map(|(page, back)| oauth_http::consent(&page, operation, &back)))
    }

    /// RP-Initiated Logout `request` at the issuer `handle` names: a 303 to
    /// the validated post-logout redirect, or a page (signed out, or a
    /// confirmation form for ending the browser's IdP session). The IdP
    /// session cookie is cleared when single sign-on ended.
    async fn end_session(
        &self,
        metadata: &MetadataMap,
        handle: &str,
        request: LogoutRequest<'_>,
    ) -> Result<Response<HttpBody>, Status> {
        let issuer = match self.page_issuer(handle).await? {
            Some(issuer) => issuer,
            None => return Ok(oauth_http::page(404, "Unknown issuer")),
        };
        const CONFIRM: &str = "Sign out of your account on this device?";
        let ended = self.auth.end_session(metadata, &issuer, request).await;
        let returned = |return_to: Option<url::Url>, text: &str| match return_to {
            Some(target) => oauth_http::redirect(&target),
            None => oauth_http::page(200, text),
        };
        Ok(match ended {
            Ok(EndSession::SignedOut { return_to }) => {
                let mut answer = returned(return_to, "Signed out");
                answer.metadata_mut().insert(
                    "set-cookie",
                    self.auth.cleared_cookie(&issuer).parse().map_err(|e| {
                        sid_infra::grpc_error::refuse::internal("encode session cookie", e)
                    })?,
                );
                answer
            }
            Ok(EndSession::ApplicationSignedOut {
                confirmation: Some(confirmation),
                return_to,
            }) => oauth_http::confirmation_page(
                "You are signed out of the application. Sign out of your account on this device too?",
                &confirmation,
                return_to.as_ref(),
            ),
            Ok(EndSession::ApplicationSignedOut {
                confirmation: None,
                return_to,
            }) => returned(return_to, "Signed out of the application"),
            Ok(EndSession::Confirm { confirmation }) => {
                oauth_http::confirmation_page(CONFIRM, &confirmation, None)
            }
            Ok(EndSession::NothingToEnd { return_to }) => returned(return_to, "Signed out"),
            Err(status) => {
                tracing::warn!(error = %status, "end-session failed");
                let code = if status.code() == tonic::Code::Unavailable {
                    503
                } else {
                    500
                };
                oauth_http::page(code, "Logout failed, try again")
            }
        })
    }
}

/// How the browser endpoint was reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Get,
    Post,
}

/// The GET of this issuer's authorization endpoint that continues the request
/// kept under `reference` for `client_id`: what a cross-site POST redirects
/// to, and what the sign-in page returns to. It carries no parameter of the
/// request itself.
fn continuation(issuer_url: &str, client_id: &str, reference: &str) -> Option<url::Url> {
    let mut url = url::Url::parse(&format!("{issuer_url}/oauth2/authorize")).ok()?;
    url.query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("request_uri", &format!("{REQUEST_URI_PREFIX}{reference}"));
    Some(url)
}

impl OidcProviderServiceImpl {
    /// The issuer whose endpoint the route with `handle` reached (the root
    /// route has none; see [`sid::oauth::OAuth::routed_issuer`]); `None` for
    /// no issuer.
    async fn page_issuer(&self, handle: &str) -> Result<Option<OidcIssuer>, Status> {
        self.auth
            .oauth()
            .routed_issuer(handle)
            .await
            .map_err(internal)
    }

    /// The handle of the issuer the route with `handle` reached, which the
    /// typed logic resolves; [`NO_ISSUER`] when it reached none, so the typed
    /// logic answers as for an unknown handle. Never the empty handle, which
    /// names the root-addressed base issuer.
    async fn routed_handle(&self, handle: &str) -> Result<String, Status> {
        Ok(self
            .page_issuer(handle)
            .await?
            .map_or_else(|| NO_ISSUER.to_owned(), |issuer| issuer.handle.to_string()))
    }

    /// `request` with its route's handle replaced by [`Self::routed_handle`].
    async fn routed(
        &self,
        mut request: Request<ProtocolRequest>,
    ) -> Result<Request<ProtocolRequest>, Status> {
        let asked = std::mem::take(&mut request.get_mut().issuer_handle);
        request.get_mut().issuer_handle = self.routed_handle(&asked).await?;
        Ok(request)
    }

    /// The handle of the issuer the route with `handle` reached, or the
    /// refusal of an unknown issuer naming the handle asked for.
    async fn provider_handle(&self, handle: &str) -> Result<String, Status> {
        match self.page_issuer(handle).await? {
            Some(issuer) => Ok(issuer.handle.to_string()),
            None => Err(provider_refusal(ProviderError::IssuerNotFound(
                handle.to_string(),
            ))),
        }
    }

    /// UserInfo for a request to the RPC at `rpc` (OIDC Core 1.0 §5.3; see
    /// [`sid::oauth::OAuth::user_info`]), its proof naming the request as
    /// received, over REST or gRPC.
    async fn user_info(
        &self,
        request: Request<IssuerHandleRequest>,
        rpc: &str,
    ) -> Result<Response<UserInfo>, Status> {
        let target = presented_request::request_target(&request, self.auth.public_origin(), rpc);
        let proofs = presented_request::proofs(&request);
        let presented = presented_request::presented(&request).map(|(scheme, token)| Presented {
            scheme,
            token,
            proofs: &proofs,
            method: &target.method,
            uri: &target.uri,
        });
        let handle = self
            .provider_handle(&request.get_ref().issuer_handle)
            .await?;
        self.auth
            .oauth()
            .user_info(&handle, presented)
            .await
            .map(Response::new)
            .map_err(provider_refusal)
    }
}

/// The answer to a refused or failed issuer endpoint: the RFC 6750 / RFC 9449
/// challenges go out as `www-authenticate`.
fn provider_refusal(e: ProviderError) -> Status {
    match e {
        ProviderError::IssuerNotFound(handle) => ApiError::new(
            ErrorReason::OidcIssuerNotFound,
            "no OIDC issuer has this handle",
        )
        .with_resource("OidcIssuer", handle)
        .into(),
        // The engine takes DPoP proofs, so a request without a token is
        // offered both schemes.
        ProviderError::UserInfo(refusal) => {
            sid_infra::authn::provider::user_info_refusal(refusal, true)
        }
        // The host's cryptographic selection signs no RS256: ordinary OIDC
        // discovery is not offered here, which no retry changes.
        ProviderError::NoRs256 => sid_infra::grpc_error::refuse::not_configured("oidc_discovery"),
        ProviderError::Store(e) => internal(e),
    }
}

/// The typed request `build` makes of `request`'s form, carrying its
/// metadata (HTTP Basic, DPoP, forwarded client address) and extensions, and
/// whether the client used HTTP Basic; or the `invalid_request` answer to a
/// body that is not the form.
fn form_request<T>(
    request: Request<ProtocolRequest>,
    build: impl FnOnce(&mut Form, String) -> T,
) -> Result<(Request<T>, bool), Response<HttpBody>> {
    let (metadata, extensions, protocol) = request.into_parts();
    let mut form = Form::parse(protocol.body.as_ref()).map_err(oauth_http::invalid_request)?;
    let basic = oauth_http::uses_basic(&metadata);
    let typed = build(&mut form, protocol.issuer_handle);
    Ok((Request::from_parts(metadata, extensions, typed), basic))
}

/// The typed request `build` makes of a token, revocation or introspection
/// form through the shared [`oauth_http::endpoint_form`] (its required
/// parameter given to `build`), carrying the request's metadata and
/// extensions, and whether the client used HTTP Basic; or the
/// `invalid_request` answer every issuer gives.
fn endpoint_request<T>(
    request: Request<ProtocolRequest>,
    required: &'static str,
    build: impl FnOnce(&mut Form, String, String) -> T,
) -> Result<(Request<T>, bool), Response<HttpBody>> {
    let (metadata, extensions, protocol) = request.into_parts();
    let mut parsed = oauth_http::endpoint_form(&metadata, protocol.body.as_ref(), required)
        .map_err(|malformed| malformed.answer())?;
    let typed = build(&mut parsed.form, protocol.issuer_handle, parsed.required);
    Ok((
        Request::from_parts(metadata, extensions, typed),
        parsed.basic,
    ))
}

/// `value` under `name` in `body` when it is set.
fn put(body: &mut Map<String, Value>, name: &str, value: Option<impl Into<Value>>) {
    if let Some(value) = value {
        body.insert(name.to_string(), value.into());
    }
}

fn internal(e: sid_core::Error) -> Status {
    tracing::error!(error = %e, "reading an OIDC issuer");
    Status::from(ApiError::internal())
}

#[tonic::async_trait]
impl OidcProviderService for OidcProviderServiceImpl {
    /// Public data every relying party fetches, so the caller is not
    /// authenticated.
    async fn get_provider_metadata(
        &self,
        request: Request<IssuerHandleRequest>,
    ) -> Result<Response<ProviderMetadata>, Status> {
        names_addressed_issuer(request.extensions(), &request.get_ref().issuer_handle)?;
        let handle = self
            .provider_handle(&request.into_inner().issuer_handle)
            .await?;
        self.auth
            .oauth()
            .provider_metadata(&handle)
            .await
            .map(Response::new)
            .map_err(provider_refusal)
    }

    /// Public keys only, so the caller is not authenticated.
    async fn get_jwks(
        &self,
        request: Request<IssuerHandleRequest>,
    ) -> Result<Response<JsonWebKeySet>, Status> {
        names_addressed_issuer(request.extensions(), &request.get_ref().issuer_handle)?;
        let handle = self
            .provider_handle(&request.into_inner().issuer_handle)
            .await?;
        let keys = self
            .auth
            .oauth()
            .jwks(&handle)
            .await
            .map_err(provider_refusal)?;
        Ok(sid_infra::authn::provider::jwks_response(keys))
    }

    async fn get_user_info(
        &self,
        request: Request<IssuerHandleRequest>,
    ) -> Result<Response<UserInfo>, Status> {
        self.user_info(request, GET_USER_INFO_RPC).await
    }

    async fn post_user_info(
        &self,
        request: Request<IssuerHandleRequest>,
    ) -> Result<Response<UserInfo>, Status> {
        self.user_info(request, POST_USER_INFO_RPC).await
    }

    async fn get_authorize(
        &self,
        request: Request<OAuth2AuthorizeRequest>,
    ) -> Result<Response<HttpBody>, Status> {
        self.authorize(request, Method::Get).await
    }

    /// A form that is not one, repeats a parameter (RFC 6749 §3.1) or has a
    /// malformed `max_age` is shown: nothing about its client is established
    /// yet.
    async fn post_authorize(
        &self,
        request: Request<ProtocolRequest>,
    ) -> Result<Response<HttpBody>, Status> {
        let refused = || oauth_http::page(400, "Authorization request refused: invalid_request");
        match form_request(request, oauth_http::authorize_request) {
            Ok((typed, _)) => {
                let (metadata, extensions, parsed) = typed.into_parts();
                match parsed {
                    Ok(parsed) => {
                        self.authorize(
                            Request::from_parts(metadata, extensions, parsed),
                            Method::Post,
                        )
                        .await
                    }
                    Err(oauth_http::MalformedMaxAge) => Ok(refused()),
                }
            }
            Err(_) => Ok(refused()),
        }
    }

    async fn get_end_session(
        &self,
        request: Request<EndSessionRequest>,
    ) -> Result<Response<HttpBody>, Status> {
        let (metadata, _, asked) = request.into_parts();
        self.end_session(
            &metadata,
            &asked.issuer_handle,
            LogoutRequest {
                id_token_hint: asked.id_token_hint.as_deref(),
                client_id: asked.client_id.as_deref(),
                post_logout_redirect_uri: asked.post_logout_redirect_uri.as_deref(),
                state: asked.state.as_deref(),
                confirmation: None,
            },
        )
        .await
    }

    /// A form that is not one, or repeats a parameter (RFC 6749 §3.1), ends
    /// nothing.
    async fn post_end_session(
        &self,
        request: Request<ProtocolRequest>,
    ) -> Result<Response<HttpBody>, Status> {
        let parsed = form_request(request, |form, issuer_handle| {
            (
                issuer_handle,
                [
                    form.take("id_token_hint"),
                    form.take("client_id"),
                    form.take("post_logout_redirect_uri"),
                    form.take("state"),
                    form.take("confirmation"),
                ],
            )
        });
        match parsed {
            Ok((typed, _)) => {
                let (metadata, _, (handle, [hint, client_id, uri, state, confirmation])) =
                    typed.into_parts();
                self.end_session(
                    &metadata,
                    &handle,
                    LogoutRequest {
                        id_token_hint: hint.as_deref(),
                        client_id: client_id.as_deref(),
                        post_logout_redirect_uri: uri.as_deref(),
                        state: state.as_deref(),
                        confirmation: confirmation.as_deref(),
                    },
                )
                .await
            }
            Err(_) => Ok(oauth_http::page(
                400,
                "Logout request refused: invalid_request",
            )),
        }
    }

    /// Every grant of the token endpoint. The DPoP proof comes from the
    /// `dpop` metadata only (RFC 9449 §4.1), never from the form.
    async fn token(&self, request: Request<ProtocolRequest>) -> Result<Response<HttpBody>, Status> {
        let request = self.routed(request).await?;
        // The request a DPoP proof must name, as this entry received it: the
        // transcoded HTTP request, or this RPC called natively.
        let proof_target =
            presented_request::request_target(&request, self.auth.public_origin(), TOKEN_RPC);
        let (metadata, extensions, protocol) = request.into_parts();
        let realm = protocol.issuer_handle.clone();
        let (typed, basic) = match oauth_http::token_request(
            &metadata,
            protocol.body.as_ref(),
            protocol.issuer_handle,
        ) {
            Ok(parsed) => parsed,
            Err(malformed) => return Ok(malformed.answer()),
        };
        let issued = self
            .auth
            .token_received_as(
                Request::from_parts(metadata, extensions, typed),
                proof_target,
            )
            .await
            .map(Response::into_inner);
        Ok(oauth_http::token_answer(issued, basic, &realm))
    }

    /// Token introspection. A token this issuer does not vouch for is only
    /// `{"active": false}` (RFC 7662 §2.2).
    async fn introspect(
        &self,
        request: Request<ProtocolRequest>,
    ) -> Result<Response<HttpBody>, Status> {
        let request = self.routed(request).await?;
        let parsed = endpoint_request(request, "token", |form, issuer_handle, token| {
            OAuth2IntrospectRequest {
                token,
                issuer_handle,
                client_id: form.take("client_id"),
                client_secret: form.take("client_secret"),
                client_assertion: form.take("client_assertion"),
                client_assertion_type: form.take("client_assertion_type"),
            }
        });
        let (typed, basic) = match parsed {
            Ok(parsed) => parsed,
            Err(answer) => return Ok(answer),
        };
        let realm = typed.get_ref().issuer_handle.clone();
        match self.auth.o_auth2_introspect(typed).await {
            Ok(response) => {
                let info = response.into_inner();
                if !info.active {
                    return Ok(oauth_http::json(200, &json!({ "active": false })));
                }
                let mut body = Map::new();
                body.insert("active".into(), true.into());
                put(&mut body, "scope", info.scope);
                put(&mut body, "client_id", info.client_id);
                put(&mut body, "username", info.username);
                // RFC 7662 §2.2: `exp` and `iat` are JSON numbers.
                put(&mut body, "exp", info.exp);
                put(&mut body, "iat", info.iat);
                put(&mut body, "sub", info.sub);
                Ok(oauth_http::json(200, &Value::Object(body)))
            }
            Err(status) => Ok(oauth_http::refusal(&status, basic, &realm)),
        }
    }

    /// Token revocation: 200 with no content, also for a token that is
    /// unknown or already revoked (RFC 7009 §2.2).
    async fn revoke(
        &self,
        request: Request<ProtocolRequest>,
    ) -> Result<Response<HttpBody>, Status> {
        let request = self.routed(request).await?;
        let (metadata, extensions, protocol) = request.into_parts();
        let realm = protocol.issuer_handle.clone();
        let (typed, basic) = match oauth_http::revoke_request(
            &metadata,
            protocol.body.as_ref(),
            protocol.issuer_handle,
        ) {
            Ok(parsed) => parsed,
            Err(malformed) => return Ok(malformed.answer()),
        };
        let revoked = self
            .auth
            .o_auth2_revoke(Request::from_parts(metadata, extensions, typed))
            .await
            .map(|_| ());
        Ok(oauth_http::revoke_answer(revoked, basic, &realm))
    }

    /// Device authorization (RFC 8628 §3.1, §3.2).
    async fn device_authorization(
        &self,
        request: Request<ProtocolRequest>,
    ) -> Result<Response<HttpBody>, Status> {
        let request = self.routed(request).await?;
        let parsed = form_request(request, |form, issuer_handle| DeviceAuthorizationRequest {
            client_id: form.take("client_id"),
            scope: form.take("scope"),
            issuer_handle,
            client_secret: form.take("client_secret"),
            resource: form.take_all("resource"),
            client_assertion: form.take("client_assertion"),
            client_assertion_type: form.take("client_assertion_type"),
        });
        let (typed, basic) = match parsed {
            Ok(parsed) => parsed,
            Err(answer) => return Ok(answer),
        };
        let realm = typed.get_ref().issuer_handle.clone();
        match self.auth.start_device_authorization(typed).await {
            Ok(response) => {
                let started = response.into_inner();
                // RFC 8628 §3.2: `expires_in` and `interval` are JSON numbers.
                Ok(oauth_http::json(
                    200,
                    &json!({
                        "device_code": started.device_code,
                        "user_code": started.user_code,
                        "verification_uri": started.verification_uri,
                        "verification_uri_complete": started.verification_uri_complete,
                        "expires_in": started.expires_in,
                        "interval": started.interval,
                    }),
                ))
            }
            Err(status) => Ok(oauth_http::refusal(&status, basic, &realm)),
        }
    }

    /// Client registration (RFC 7591 §3): 201 with the client information
    /// and its credentials.
    async fn register(
        &self,
        request: Request<ProtocolRequest>,
    ) -> Result<Response<HttpBody>, Status> {
        let request = self.routed(request).await?;
        let (metadata, extensions, protocol) = request.into_parts();
        let presented = bearer_presented(&metadata);
        let typed = match client_metadata::Metadata::parse(protocol.body.as_ref()) {
            Ok(parsed) => parsed.into_registration(protocol.issuer_handle),
            Err(invalid) => return Ok(invalid_metadata(&invalid)),
        };
        match self
            .project
            .register_client(Request::from_parts(metadata, extensions, typed))
            .await
        {
            Ok(response) => {
                let registered = response.into_inner();
                let client = registered
                    .client
                    .ok_or_else(|| Status::from(ApiError::internal()))?;
                let credentials = client_metadata::Credentials {
                    client_secret: registered.client_secret.as_deref(),
                    registration_access_token: &registered.registration_access_token,
                };
                Ok(oauth_http::json(
                    201,
                    &client_metadata::client_information(&client, Some(credentials)),
                ))
            }
            Err(status) => Ok(oauth_http::registration_refusal(&status, presented)),
        }
    }

    /// Read a registration (RFC 7592 §2.1).
    async fn read_registration(
        &self,
        request: Request<sid_proto::sid::v1::RegistrationRequest>,
    ) -> Result<Response<HttpBody>, Status> {
        let (metadata, extensions, managed) = request.into_parts();
        let presented = bearer_presented(&metadata);
        let typed = sid_proto::sid::v1::GetRegisteredClientRequest {
            client_id: managed.client_id,
            issuer_handle: self.routed_handle(&managed.issuer_handle).await?,
        };
        match self
            .project
            .get_registered_client(Request::from_parts(metadata, extensions, typed))
            .await
        {
            Ok(application) => Ok(oauth_http::json(
                200,
                &client_metadata::client_information(&application.into_inner(), None),
            )),
            Err(status) => Ok(oauth_http::registration_refusal(&status, presented)),
        }
    }

    /// Update a registration (RFC 7592 §2.2): the body replaces the metadata.
    async fn update_registration(
        &self,
        request: Request<sid_proto::sid::v1::RegistrationRequest>,
    ) -> Result<Response<HttpBody>, Status> {
        let (metadata, extensions, managed) = request.into_parts();
        let presented = bearer_presented(&metadata);
        let handle = self.routed_handle(&managed.issuer_handle).await?;
        let parsed = match client_metadata::Metadata::parse(managed.body.as_ref()) {
            Ok(parsed) => parsed,
            Err(invalid) => return Ok(invalid_metadata(&invalid)),
        };
        // The metadata's own client_id as the metadata has it: the shared
        // update entry decides it after access, never filled in from the
        // address.
        let metadata_client_id = parsed.client_id.clone();
        let typed = parsed.into_update(managed.client_id, handle);
        match self
            .project
            .update_registration(
                Request::from_parts(metadata, extensions, typed),
                sid_authn::registered_client::UpdateClientId::SeparateMetadataId(
                    metadata_client_id.as_deref(),
                ),
            )
            .await
        {
            Ok(application) => Ok(oauth_http::json(
                200,
                &client_metadata::client_information(&application.into_inner(), None),
            )),
            Err(status) => Ok(oauth_http::registration_refusal(&status, presented)),
        }
    }

    /// Delete a registration (RFC 7592 §2.3): 204 with no body.
    async fn delete_registration(
        &self,
        request: Request<sid_proto::sid::v1::RegistrationRequest>,
    ) -> Result<Response<HttpBody>, Status> {
        let (metadata, extensions, managed) = request.into_parts();
        let presented = bearer_presented(&metadata);
        let typed = sid_proto::sid::v1::DeleteRegisteredClientRequest {
            client_id: managed.client_id,
            issuer_handle: self.routed_handle(&managed.issuer_handle).await?,
        };
        match self
            .project
            .delete_registered_client(Request::from_parts(metadata, extensions, typed))
            .await
        {
            Ok(_) => Ok(oauth_http::raw(204, "", Vec::new())),
            Err(status) => Ok(oauth_http::registration_refusal(&status, presented)),
        }
    }
}

/// Whether the request presents a bearer token, read by the shared rule
/// ([`sid_infra::authn::caller::presented_bearer`]).
fn bearer_presented(metadata: &MetadataMap) -> bool {
    sid_infra::authn::caller::presented_bearer(metadata).is_some()
}

/// The 400 answer to a body that is not readable client metadata
/// (RFC 7591 §3.2.2 `invalid_client_metadata`).
fn invalid_metadata(invalid: &client_metadata::Invalid) -> Response<HttpBody> {
    oauth_http::error_json(400, "invalid_client_metadata", invalid.description)
}

#[cfg(test)]
mod tests;
