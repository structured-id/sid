// SPDX-License-Identifier: AGPL-3.0-only
//! The answer of an issuer's JWKS endpoint, for every service serving one.

use sid_authn::issuer::JwksCachePolicy;
use sid_proto::sid::v1::JsonWebKeySet;
use tonic::Response;
use tonic::metadata::MetadataValue;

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

#[cfg(test)]
mod tests;
