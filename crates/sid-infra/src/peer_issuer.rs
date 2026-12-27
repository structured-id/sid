// SPDX-License-Identifier: AGPL-3.0-only
//! The issuers of other installations as a relying party calls them: their
//! metadata, signing keys and code redemption, over the generated clients.

use secrecy::SecretString;
use sid_authn::federated_entry::{
    EntryCode, EntryIssuers, IssuerMetadata, Redemption, TrustedIssuer,
};
use sid_proto::sid::v1::auth_service_client::AuthServiceClient;
use sid_proto::sid::v1::oidc_provider_service_client::OidcProviderServiceClient;
use sid_proto::sid::v1::{IssuerHandleRequest, JsonWebKeySet, OAuth2TokenRequest};

use crate::client_credential::basic_authorization;
use crate::deadline::IssuerChannel;
use crate::peer::{CallFailure, MAX_ANSWER, Peer, Peers, failure};

fn provider(peer: &Peer) -> OidcProviderServiceClient<IssuerChannel> {
    OidcProviderServiceClient::with_origin(peer.channel(), peer.origin())
        .max_decoding_message_size(MAX_ANSWER)
}

#[async_trait::async_trait]
impl EntryIssuers for Peers {
    async fn metadata(&self, issuer: &str) -> Result<IssuerMetadata, String> {
        let peer = self.at(issuer).map_err(|e| e.to_string())?;
        let metadata = provider(&peer)
            .get_provider_metadata(IssuerHandleRequest {
                issuer_handle: peer.issuer_handle(),
            })
            .await
            .map_err(|status| format!("metadata: {}", failure(&status)))?
            .into_inner();
        Ok(IssuerMetadata {
            issuer: metadata.issuer,
            authorization_endpoint: metadata.authorization_endpoint,
            id_token_algorithms: metadata.id_token_signing_alg_values_supported,
        })
    }

    async fn keys(&self, issuer: &str) -> Result<jsonwebtoken::jwk::JwkSet, String> {
        let peer = self.at(issuer).map_err(|e| e.to_string())?;
        let published = provider(&peer)
            .get_jwks(IssuerHandleRequest {
                issuer_handle: peer.issuer_handle(),
            })
            .await
            .map_err(|status| format!("signing keys: {}", failure(&status)))?
            .into_inner();
        key_set(published)
    }

    async fn redeem(&self, client: &TrustedIssuer, code: &EntryCode<'_>) -> Redemption {
        // Nothing before the call reaches the issuer.
        let peer = match self.at(&client.issuer) {
            Ok(peer) => peer,
            Err(e) => return Redemption::NotSent(e.to_string()),
        };
        let authorization = match basic_authorization(&client.client_id, &client.client_secret) {
            Ok(authorization) => authorization,
            Err(e) => return Redemption::NotSent(e.to_string()),
        };
        let mut request = tonic::Request::new(OAuth2TokenRequest {
            grant_type: "authorization_code".into(),
            code: Some(code.code.to_owned()),
            redirect_uri: Some(code.redirect_uri.to_owned()),
            code_verifier: Some(code.code_verifier.to_owned()),
            issuer_handle: peer.issuer_handle(),
            ..Default::default()
        });
        request
            .metadata_mut()
            .insert("authorization", authorization);
        let answered = AuthServiceClient::with_origin(peer.channel(), peer.origin())
            .max_decoding_message_size(MAX_ANSWER)
            .o_auth2_token(request)
            .await;
        let status = match answered {
            Ok(tokens) => {
                return match tokens.into_inner().id_token {
                    Some(id_token) => Redemption::Answered(SecretString::from(id_token)),
                    None => Redemption::NoIdToken,
                };
            }
            Err(status) => status,
        };
        match failure(&status) {
            CallFailure::NotSent(reason) => Redemption::NotSent(reason),
            CallFailure::Refused { reason } => Redemption::Refused(reason),
            CallFailure::Uncertain(reason) => Redemption::Unknown(reason),
        }
    }
}

/// `published` as the key set tokens are verified under: the message's
/// members are those of a JWK Set (RFC 7517 §5), absent ones left out.
fn key_set(published: JsonWebKeySet) -> Result<jsonwebtoken::jwk::JwkSet, String> {
    let keys: Vec<serde_json::Value> = published
        .keys
        .into_iter()
        .map(|key| {
            let mut jwk = serde_json::Map::new();
            for (member, value) in [
                ("kty", Some(key.kty)),
                ("use", Some(key.r#use)),
                ("alg", Some(key.alg)),
                ("kid", Some(key.kid)),
                ("crv", key.crv),
                ("x", key.x),
                ("n", key.n),
                ("e", key.e),
            ] {
                if let Some(value) = value {
                    jwk.insert(member.to_owned(), value.into());
                }
            }
            jwk.into()
        })
        .collect();
    serde_json::from_value(serde_json::json!({ "keys": keys }))
        .map_err(|e| format!("the published signing keys: {e}"))
}

#[cfg(test)]
mod tests;
