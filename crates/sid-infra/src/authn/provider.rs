// SPDX-License-Identifier: AGPL-3.0-only
//! The answers of an issuer's public endpoints for every service serving
//! one: its JWKS and its UserInfo refusals, and the check that a request
//! names the issuer it was addressed to.

use sid_authn::issuer::{AddressedIssuer, JwksCachePolicy};
use sid_authn::provider::UserInfoRefusal;
use sid_authn::resource::Scheme;
use sid_proto::sid::v1::JsonWebKeySet;
use tonic::metadata::MetadataValue;
use tonic::{Response, Status};

use crate::grpc_error::{ApiError, ErrorReason};

/// Refuses a request naming another issuer than the one its path addressed
/// ([`AddressedIssuer`]): the issuer it names is not served there. A call
/// that no path addressed names its issuer by the message alone.
pub fn names_addressed_issuer(
    extensions: &tonic::Extensions,
    issuer_handle: &str,
) -> Result<(), Status> {
    match extensions.get::<AddressedIssuer>() {
        Some(AddressedIssuer(addressed)) if addressed.handle.as_str() != issuer_handle => {
            Err(ApiError::new(
                ErrorReason::OidcIssuerNotFound,
                "the addressed issuer does not have this handle",
            )
            .with_resource("OidcIssuer", issuer_handle)
            .into())
        }
        _ => Ok(()),
    }
}

/// `keys` as the JWKS endpoint answers them: with the `Cache-Control` of the
/// policy that also decides when a Standby key may sign, so no client
/// holding a served copy meets an unknown `kid`.
pub fn jwks_response(keys: JsonWebKeySet) -> Response<JsonWebKeySet> {
    let mut response = Response::new(keys);
    let header = MetadataValue::try_from(JwksCachePolicy::DEFAULT.header())
        .expect("the cache policy's header is ASCII");
    response.metadata_mut().insert("cache-control", header);
    response
}

/// A refusal carrying `challenges` as `www-authenticate` response metadata
/// (RFC 6750 §3, RFC 9449 §7.1).
fn refused(reason: ErrorReason, message: &'static str, challenges: &[String]) -> Status {
    let mut status: Status = ApiError::new(reason, message).into();
    for challenge in challenges {
        match challenge.parse() {
            Ok(value) => {
                status.metadata_mut().append("www-authenticate", value);
            }
            Err(e) => tracing::error!(error = %e, "challenge is not a header value"),
        }
    }
    status
}

/// The name of `scheme` in a challenge.
fn scheme_name(scheme: Scheme) -> &'static str {
    match scheme {
        Scheme::Bearer => "Bearer",
        Scheme::DPoP => "DPoP",
    }
}

/// The answer to a refused or failed UserInfo request: no token offers the
/// schemes the issuer serves without an error code (`dpop` when it takes
/// DPoP proofs), an invalid token is `invalid_token` under its scheme, a
/// valid token without `openid` is `insufficient_scope` naming it (403 over
/// HTTP), as RFC 6750 §3 and RFC 9449 §7.1 describe.
pub fn user_info_refusal(refusal: UserInfoRefusal, dpop: bool) -> Status {
    match refusal {
        UserInfoRefusal::NoToken => {
            let mut challenges = vec!["Bearer".to_owned()];
            if dpop {
                let algs = sid_core::models::dpop::DPopProof::SIGNING_ALGORITHMS.join(" ");
                challenges.push(format!(r#"DPoP algs="{algs}""#));
            }
            refused(
                ErrorReason::TokenInvalid,
                "an access token is required",
                &challenges,
            )
        }
        UserInfoRefusal::InvalidToken(scheme) => refused(
            ErrorReason::TokenInvalid,
            "the access token is not valid",
            &[format!(r#"{} error="invalid_token""#, scheme_name(scheme))],
        ),
        UserInfoRefusal::Proof { challenge } => refused(
            ErrorReason::TokenInvalid,
            "the proof of possession is not valid",
            &[challenge],
        ),
        UserInfoRefusal::InsufficientScope(scheme) => refused(
            ErrorReason::ScopeNotGranted,
            "the access token lacks the openid scope",
            &[format!(
                r#"{} error="insufficient_scope", scope="openid""#,
                scheme_name(scheme)
            )],
        ),
        UserInfoRefusal::Unavailable { what, cause } => {
            crate::grpc_error::refuse::dependency_unavailable(what, cause)
        }
        UserInfoRefusal::Store(e) => crate::grpc_error::refuse::storage_failure(e),
    }
}

#[cfg(test)]
mod tests;
