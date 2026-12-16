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
