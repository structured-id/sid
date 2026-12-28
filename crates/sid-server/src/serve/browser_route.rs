// SPDX-License-Identifier: AGPL-3.0-only
//! Calls on the HTTP port mounted under the public API path: a browser's, and
//! another installation's to one issuer.
//!
//! A browser speaks gRPC-Web, and reaches the services only under `/api/`:
//! `/api/{package.Service}/{Method}` on this single-authority surface, or
//! `/i/{handle}/api/{package.Service}/{Method}` addressed to one issuer on a
//! shared origin. Several issuers share the host there, and the sign-in RPCs
//! carry no issuer of their own, so the path names it. The handle must name an
//! issuer of this installation; the sign-in surface and the methods admitting
//! the browser's own session or a client's own token are published under it.
//! Either way the call reaches the service at its gRPC path, carrying the
//! path it was received on (and the issuer it addressed).
//!
//! Native gRPC keeps its own paths, and reaches one issuer of a shared host
//! below that issuer's path as a browser does: another installation asks it
//! there for its metadata, keys, tokens and what its identities still state.

use std::sync::Arc;
use std::task::{Context, Poll};

use sid_authn::issuer::{AddressedIssuer, IssuerRegistry};
use sid_infra::authn::resource::TranscodedRequest;
use sid_infra::grpc_error::{ApiError, ErrorReason, refuse};
use sid_infra::route::{BrowserSurface, PEER_METHODS, admits_client_token, api_method};
use tonic::Status;
use tonic::body::Body;
use tonic::codegen::{BoxFuture, Service, http};

/// The gRPC paths of the sign-in surface: every step of a ceremony a sign-in
/// page runs before it holds an account session (entry points included),
/// their factors and the installation's registration state. The signed-in
/// user's own account goes through the account API, never through an issuer
/// path; the pages acting in the browser's own session reach their methods
/// there by [`published`].
pub const BROWSER_METHODS: &[&str] = &[
    "/sid.v1.authn.AuthService/ResolvePrincipal",
    "/sid.v1.authn.AuthService/GetZkppPolicy",
    "/sid.v1.authn.AuthService/OpaqueLoginStart",
    "/sid.v1.authn.AuthService/OpaqueLoginFinish",
    "/sid.v1.authn.AuthService/OpaqueZkppRegistrationStart",
    "/sid.v1.authn.AuthService/OpaqueZkppRegistrationFinish",
    "/sid.v1.authn.AuthService/StartEmailRegistration",
    "/sid.v1.authn.AuthService/ResendEmailRegistration",
    "/sid.v1.authn.AuthService/VerifyEmailRegistration",
    "/sid.v1.authn.AuthService/PasskeyRegistrationStart",
    "/sid.v1.authn.AuthService/PasskeyRegistrationFinish",
    "/sid.v1.authn.AuthService/LegacyMigrateStart",
    "/sid.v1.authn.AuthService/LegacyMigrateFinish",
    "/sid.v1.authn.AuthService/WebAuthnAuthenticationStart",
    "/sid.v1.authn.AuthService/WebAuthnAuthenticationFinish",
    "/sid.v1.authn.AuthService/VerifyTotp",
    "/sid.v1.authn.AuthService/StartTotpEnrollment",
    "/sid.v1.authn.AuthService/FinishTotpEnrollment",
    "/sid.v1.authn.AuthService/VerifySmsMfa",
    "/sid.v1.authn.AuthService/ResendSmsMfa",
    "/sid.v1.authn.AuthService/VerifyRecoveryCode",
    "/sid.v1.authn.AuthService/RequestOtp",
    "/sid.v1.authn.AuthService/VerifyOtp",
    "/sid.v1.authn.AuthService/ResendOtp",
    "/sid.v1.authn.AuthService/ResendEmailVerification",
    "/sid.v1.authn.AuthService/VerifyPhone",
    "/sid.v1.authn.AuthService/ResendPhoneVerification",
    "/sid.v1.authn.AuthService/SubmitDeviceUserCode",
    "/sid.v1.authn.AuthService/OAuth2Authorize",
    "/sid.v1.authn.AuthService/GetSignInContext",
    "/sid.v1.authn.AuthService/RequestMagicLink",
    "/sid.v1.authn.AuthService/VerifyMagicLink",
    "/sid.v1.authn.AuthService/ConfirmIdpLink",
    "/sid.v1.authn.AuthService/ListUserOrganizations",
    "/sid.v1.authn.AuthService/SelectOrganization",
    "/sid.v1.authn.AuthService/GetTerms",
    "/sid.v1.authn.AuthService/AcceptTerms",
    "/sid.v1.authn.AuthService/ApproveCiba",
    "/sid.v1.authn.AuthService/DenyCiba",
    "/sid.v1.authn.AuthService/VerifyCaptcha",
    "/sid.v1.authn.AuthService/GetDynamicPrompt",
    "/sid.v1.authn.AuthService/SubmitDynamicPrompt",
    "/sid.v1.authn.AuthService/RequestStepUp",
    "/sid.v1.authn.AuthService/CompleteStepUp",
    "/sid.v1.authn.AuthService/ConfirmAccountDeletion",
    "/sid.v1.authn.AuthService/RequestPasswordReset",
    "/sid.v1.authn.AuthService/VerifyPasswordReset",
    "/sid.v1.authn.AuthService/ExecutePasswordReset",
    "/sid.v1.authn.AuthService/CompletePasswordReset",
    "/sid.v1.authn.PasswordHistoryEvaluatorService/EvaluatePasswordHistory",
    // The consent review of an operation this issuer keeps: the page calls
    // it under the issuer the authorization is for.
    "/sid.v1.authn.AuthFlowService/GetConsent",
    "/sid.v1.authn.AuthFlowService/SubmitConsent",
    "/sid.v1.authn.AuthFlowService/GetFlowState",
    "/sid.v1.admin.EnrollmentService/GetInstanceStatus",
    "/sid.v1.admin.EnrollmentService/GetEnrollmentPolicy",
    // What the page shows before anyone signs in: the choices of the issuer
    // its request is addressed to, not of whoever serves the page.
    "/sid.v1.ui.PublicUiSettingsService/GetPublicUiSettings",
    // The period every keyed command names, issued by the store that owns
    // the operation: the addressed installation's for its pages. Open to
    // every caller, so the own-session rule does not publish it.
    "/sid.v1.common.OperationService/GetOperationPeriod",
];

/// Whether `method` (a gRPC path) is served under an issuer path of an
/// installation whose browser surface is `surface`: the sign-in surface, what
/// other installations call the issuer for ([`PEER_METHODS`]), and every
/// method admitting the browser's own session on that surface, which an
/// installation reached only through its issuer path (a hosted site) answers
/// there to its own pages. It answers its organization's own services there
/// too: the methods of the public API admitting a client's own token
/// ([`admits_client_token`]). A host's own service is on the surface only where
/// the host enabled it, so the others served beside SID's stay off the issuer
/// path. The access guard still admits each call by its rule, the
/// installation's session and the page's origin.
pub(crate) fn published(method: &str, surface: &BrowserSurface) -> bool {
    BROWSER_METHODS.contains(&method)
        || PEER_METHODS.contains(&method)
        || surface.admits_own_session(method)
        || admits_client_token(method)
}

/// The handle and the gRPC path of a call to `/i/{handle}/api/...`; `None`
/// for any other path.
pub(crate) fn addressed(path: &str) -> Option<(&str, &str)> {
    let addressed = path.strip_prefix("/i/")?;
    let (handle, _) = addressed.split_once('/')?;
    // What follows the handle, its leading `/` included.
    Some((handle, api_method(&addressed[handle.len()..])?))
}

/// Marks a call that arrived as gRPC-Web, before its translation to gRPC.
#[derive(Clone, Copy)]
struct BrowserCall;

/// `request`, marked as a browser's when it is gRPC-Web (gRPC-Web protocol:
/// `application/grpc-web[-text][+proto]`, the forms the translation reads).
pub fn mark_browser_call<B>(mut request: http::Request<B>) -> http::Request<B> {
    let grpc_web = request
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media| {
            matches!(
                media.trim(),
                "application/grpc-web"
                    | "application/grpc-web+proto"
                    | "application/grpc-web-text"
                    | "application/grpc-web-text+proto"
            )
        });
    if grpc_web {
        request.extensions_mut().insert(BrowserCall);
    }
    request
}

/// `request` routed to `method`, carrying the path it was received on.
fn route_to(request: &mut http::Request<Body>, method: &str) -> Result<(), Status> {
    let received = TranscodedRequest::new(request.method().as_str(), request.uri().path());
    let mut uri = request.uri().clone().into_parts();
    uri.path_and_query = Some(
        http::uri::PathAndQuery::try_from(method)
            .map_err(|e| refuse::internal("route the mounted call", e))?,
    );
    let uri =
        http::Uri::from_parts(uri).map_err(|e| refuse::internal("route the mounted call", e))?;
    *request.uri_mut() = uri;
    request.extensions_mut().insert(received);
    Ok(())
}

/// Serves browser calls under the API mount and issuer-addressed calls
/// through `inner`. Native gRPC outside `/i/` goes to it unchanged; a
/// browser call outside the mount is refused. Behind the gRPC-Web
/// translation, with [`mark_browser_call`] in front of it.
#[derive(Clone)]
pub struct BrowserRoute<S> {
    inner: S,
    issuers: Arc<IssuerRegistry>,
    /// The installation's browser surface: what its issuer path publishes.
    surface: Arc<BrowserSurface>,
}

impl<S> BrowserRoute<S> {
    pub fn new(inner: S, issuers: Arc<IssuerRegistry>, surface: Arc<BrowserSurface>) -> Self {
        Self {
            inner,
            issuers,
            surface,
        }
    }
}

impl<S> Service<http::Request<Body>> for BrowserRoute<S>
where
    S: Service<http::Request<Body>, Response = http::Response<Body>> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = http::Response<Body>;
    type Error = S::Error;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: http::Request<Body>) -> Self::Future {
        // The service polled ready serves this call; its clone the next one.
        let ready = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, ready);
        if !request.uri().path().starts_with("/i/") {
            if request.extensions().get::<BrowserCall>().is_none() {
                return Box::pin(inner.call(request));
            }
            let routed = match api_method(request.uri().path()).map(str::to_owned) {
                Some(method) => route_to(&mut request, &method),
                None => Err(Status::unimplemented(
                    "a browser call is served under /api only",
                )),
            };
            return match routed {
                Ok(()) => Box::pin(inner.call(request)),
                Err(refused) => Box::pin(async move { Ok(refused.into_http()) }),
            };
        }
        let issuers = self.issuers.clone();
        let surface = self.surface.clone();
        Box::pin(async move {
            let received = request.uri().path().to_owned();
            // The method is checked first: an unpublished path costs no
            // registry read.
            let Some((handle, method)) =
                addressed(&received).filter(|(_, method)| published(method, &surface))
            else {
                return Ok(Status::unimplemented("no such method under an issuer path").into_http());
            };
            let issuer = match issuers.by_handle(handle).await {
                Ok(Some(issuer)) => issuer,
                Ok(None) => {
                    let refused: Status = ApiError::new(
                        ErrorReason::OidcIssuerNotFound,
                        "no OIDC issuer has this handle",
                    )
                    .with_resource("OidcIssuer", handle)
                    .into();
                    return Ok(refused.into_http());
                }
                Err(e) => {
                    return Ok(refuse::internal("resolve the addressed issuer", e).into_http());
                }
            };
            if let Err(refused) = route_to(&mut request, method) {
                return Ok(refused.into_http());
            }
            request.extensions_mut().insert(AddressedIssuer(issuer));
            inner.call(request).await
        })
    }
}

#[cfg(test)]
mod tests;
