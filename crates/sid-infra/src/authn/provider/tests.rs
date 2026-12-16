// SPDX-License-Identifier: AGPL-3.0-only

use super::*;

/// The JWKS answer carries the cache lifetime the key activation window is
/// computed from. Bug prevented: a service answering with its own copy of
/// the header, so its clients cache longer than a Standby key waits.
#[test]
fn the_jwks_answer_carries_the_cache_policy() {
    let response = jwks_response(JsonWebKeySet::default());
    assert_eq!(
        response
            .metadata()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some(JwksCachePolicy::DEFAULT.header().as_str())
    );
    assert_eq!(
        JwksCachePolicy::DEFAULT.header(),
        "public, max-age=3600, stale-while-revalidate=600"
    );
}

fn challenges(status: &Status) -> Vec<String> {
    status
        .metadata()
        .get_all("www-authenticate")
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect()
}

/// A valid Bearer token without `openid` is PermissionDenied with
/// `ScopeNotGranted` and the `insufficient_scope` challenge naming `openid`
/// (RFC 6750 §3.1), distinct from an invalid token. Bug prevented: an issuer
/// answering it as an invalid token.
#[test]
fn a_token_without_openid_is_insufficient_scope() {
    let scope = user_info_refusal(UserInfoRefusal::InsufficientScope(Scheme::Bearer), false);
    assert_eq!(scope.code(), tonic::Code::PermissionDenied);
    assert_eq!(
        challenges(&scope),
        [r#"Bearer error="insufficient_scope", scope="openid""#]
    );
    let invalid = user_info_refusal(UserInfoRefusal::InvalidToken(Scheme::Bearer), false);
    assert_eq!(invalid.code(), tonic::Code::Unauthenticated);
    assert_eq!(challenges(&invalid), [r#"Bearer error="invalid_token""#]);
}

/// Without a token the challenges name only the schemes the issuer serves.
#[test]
fn no_token_offers_the_served_schemes() {
    assert_eq!(
        challenges(&user_info_refusal(UserInfoRefusal::NoToken, false)),
        ["Bearer"]
    );
    let both = challenges(&user_info_refusal(UserInfoRefusal::NoToken, true));
    assert_eq!(both[0], "Bearer");
    assert!(both[1].starts_with("DPoP algs="), "{both:?}");
}
