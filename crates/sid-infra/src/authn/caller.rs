// SPDX-License-Identifier: AGPL-3.0-only
//! The gRPC entry to caller authentication: the request's bearer token, and
//! the canonical status of each refusal.

use sid_authn::caller::{
    Caller, CallerError, CurrentToken, FactorToken, Verified, authenticate_factor_token,
    authenticate_token,
};
use sid_authn::jwt::TokenVerifier;
use tonic::{Request, Status};

use crate::grpc_error::refuse::dependency_unavailable;
use crate::grpc_error::{ApiError, ErrorReason, IntoStatus, OrStatus};

impl IntoStatus for CallerError {
    fn into_status(self) -> Status {
        match self {
            CallerError::Unauthenticated => {
                ApiError::new(ErrorReason::TokenInvalid, "authentication required").into()
            }
            CallerError::Denied => ApiError::new(
                ErrorReason::InsufficientPermissions,
                "the caller may not perform this operation",
            )
            .into(),
            CallerError::Unavailable { what, detail } => dependency_unavailable(what, detail),
        }
    }
}

/// The bearer access token of `request`.
///
/// A `DPoP` authorization scheme is refused: these services do not verify
/// DPoP proofs, and accepting the token without its proof would drop the
/// sender constraint (RFC 9449 §7.1).
#[allow(clippy::result_large_err)]
pub fn bearer_token<T>(request: &Request<T>) -> Result<&str, Status> {
    presented_bearer(request.metadata()).ok_or_else(|| CallerError::Unauthenticated.into_status())
}

/// The bearer token `metadata` presents (RFC 6750 §2.1), read as every
/// endpoint reads it: the scheme case-insensitive (RFC 7235 §2.1), the
/// token without surrounding whitespace and not empty; any other value
/// presents none.
pub fn presented_bearer(metadata: &tonic::metadata::MetadataMap) -> Option<&str> {
    let (scheme, token) = metadata
        .get("authorization")?
        .to_str()
        .ok()?
        .split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("Bearer") && !token.is_empty()).then_some(token)
}

/// The client's User-Agent `metadata` carries: the one a proxy forwarded in
/// `x-user-agent` first, else the standard `user-agent`; empty is none.
pub fn user_agent(metadata: &tonic::metadata::MetadataMap) -> Option<&str> {
    ["x-user-agent", "user-agent"]
        .into_iter()
        .find_map(|name| metadata.get(name)?.to_str().ok().filter(|v| !v.is_empty()))
}

/// The CAPTCHA pass a sign-in retry carries in `captcha-pass` metadata.
pub fn captcha_pass(metadata: &tonic::metadata::MetadataMap) -> Option<&str> {
    metadata
        .get("captcha-pass")?
        .to_str()
        .ok()
        .filter(|v| !v.is_empty())
}

/// Verify the bearer access token of `request` (see [`authenticate_token`]);
/// a token the access guard already verified for this request is taken as
/// it verified it.
#[allow(clippy::result_large_err)]
pub async fn verify_request<T>(
    request: &Request<T>,
    verifier: &TokenVerifier,
    current: &(impl CurrentToken + ?Sized),
) -> Result<Verified, Status> {
    if let Some(verified) = super::access::verified(request.extensions()) {
        return Ok(verified.clone());
    }
    authenticate_token(bearer_token(request)?, verifier, current)
        .await
        .or_status()
}

/// Verify the bearer token of a second-factor verification (see
/// [`authenticate_factor_token`]).
#[allow(clippy::result_large_err)]
pub async fn verify_factor_request<T>(
    request: &Request<T>,
    verifier: &TokenVerifier,
    current: &(impl CurrentToken + ?Sized),
) -> Result<FactorToken, Status> {
    authenticate_factor_token(bearer_token(request)?, verifier, current)
        .await
        .or_status()
}

/// Authenticate the caller of `request`: the installation's browser session
/// the access guard admitted, else its bearer access token (see
/// [`verify_request`]). A handler that needs the token's claims verifies the
/// request instead, and a browser session is not such a token.
#[allow(clippy::result_large_err)]
pub async fn authenticate<T>(
    request: &Request<T>,
    verifier: &TokenVerifier,
    current: &(impl CurrentToken + ?Sized),
) -> Result<Caller, Status> {
    if let Some(browser) = super::access::browser_caller(request.extensions()) {
        return Ok(browser.caller.clone());
    }
    Ok(verify_request(request, verifier, current).await?.caller)
}

#[cfg(test)]
mod tests;
