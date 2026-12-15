// SPDX-License-Identifier: AGPL-3.0-only
//! A browser adapter's calls as the confidential web client its installation
//! registered, over gRPC: learning its connection from the account API by
//! proving its key, and the token endpoint calls it makes as that client
//! (`private_key_jwt`, RFC 7523 §2.2). The connection itself is
//! [`sid_authn::relying_party::Connection`].

use std::path::Path;

use sid_authn::application_session::{ApplicationClient, GrantFailure, IssuedTokens};
use sid_authn::client_assertion::JWT_BEARER_ASSERTION_TYPE;
use sid_authn::client_connection::ClientConnection;
use sid_authn::client_key::{ClientKey, ClientKeyError};
use sid_authn::relying_party::{Connection, ConnectionError};
use sid_proto::sid::v1::auth_service_client::AuthServiceClient;
use sid_proto::sid::v1::system_integration_service_client::SystemIntegrationServiceClient;
use sid_proto::sid::v1::{
    AccountConnection, GetAccountConnectionRequest, OAuth2RevokeRequest, OAuth2TokenRequest,
    OAuth2TokenResponse,
};
use tokio::sync::OnceCell;

use crate::deadline::{IssuerChannel, IssuerService};

/// Why the adapter cannot act as its client right now.
#[derive(Debug, thiserror::Error)]
pub enum RpClientError {
    /// The issuer refused or could not answer the call.
    #[error("the issuer refused the call: {0}")]
    Rpc(#[from] tonic::Status),
    /// The connection details are not ones this adapter can use.
    #[error(transparent)]
    Connection(#[from] ConnectionError),
    /// The client is not configured to act as one.
    #[error("unusable client: {0}")]
    Invalid(String),
    /// The client key could not sign.
    #[error("signing with the client key: {0}")]
    Key(#[from] ClientKeyError),
}

/// The connection the deployment delivered in the file at `path`, for the
/// adapter's key `kid`.
pub fn load_connection(path: &Path, kid: &str) -> Result<Connection, RpClientError> {
    let json = std::fs::read_to_string(path)
        .map_err(|e| ConnectionError(format!("connection {path:?} cannot be read: {e}")))?;
    Ok(Connection::parse(&json, kid)?)
}

/// The account API's answer as the one connection representation. The
/// issuer answers only a proof signed by `kid` that verifies against the
/// client's registered keys, so that key is the one registered key the
/// answer names.
fn answered(answer: AccountConnection, kid: &str) -> Result<ClientConnection, ConnectionError> {
    use sid_core::models::SigningAlgorithm;
    use sid_proto::sid::v1::IdTokenSigningAlgorithm as Wire;
    // A registered client always has its agreement; none named is no
    // connection this adapter can verify ID tokens under.
    let id_token_signed_response_alg = match answer.id_token_signed_response_alg() {
        Wire::Rs256 => SigningAlgorithm::Rs256,
        Wire::Eddsa => SigningAlgorithm::EdDSA,
        Wire::Unspecified => {
            return Err(ConnectionError(
                "the connection names no ID token algorithm".into(),
            ));
        }
    };
    Ok(ClientConnection {
        issuer: answer.issuer,
        client_id: answer.client_id,
        resource: answer.resource,
        scopes: answer.scopes,
        redirect_uri: answer.redirect_uri,
        token_endpoint_auth_method: answer.token_endpoint_auth_method,
        key_ids: vec![kid.to_owned()],
        id_token_signed_response_alg,
    })
}

/// The adapter as its web client: its key, the issuer's services it calls
/// (`C`: a channel to them, or the services themselves in the issuer's own
/// process), and the connection details, delivered or learned once per
/// process.
pub struct RpClient<C = IssuerChannel> {
    key: ClientKey,
    /// The key's id: what the client registered and what its connection
    /// proofs are issued by.
    kid: String,
    installation_url: String,
    channel: C,
    connection: OnceCell<Connection>,
}

impl<C> std::fmt::Debug for RpClient<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RpClient")
            .field("kid", &self.kid)
            .field("installation_url", &self.installation_url)
            .field("connection", &self.connection.get())
            .finish_non_exhaustive()
    }
}

impl<C: IssuerService> RpClient<C> {
    /// A client that learns its connection from the account API. The key
    /// must name itself: the registration lists it by `kid`.
    pub fn new(
        key: ClientKey,
        installation_url: String,
        channel: C,
    ) -> Result<Self, RpClientError> {
        Self::with(key, installation_url, channel, OnceCell::new())
    }

    /// A client whose connection the deployment delivered: it is never asked
    /// of the issuer.
    pub fn delivered(
        key: ClientKey,
        installation_url: String,
        channel: C,
        connection: Connection,
    ) -> Result<Self, RpClientError> {
        Self::with(
            key,
            installation_url,
            channel,
            OnceCell::new_with(Some(connection)),
        )
    }

    fn with(
        key: ClientKey,
        installation_url: String,
        channel: C,
        connection: OnceCell<Connection>,
    ) -> Result<Self, RpClientError> {
        let kid = key
            .kid()
            .ok_or_else(|| RpClientError::Invalid("the client key names no key id".into()))?
            .to_owned();
        Ok(Self {
            key,
            kid,
            installation_url,
            channel,
            connection,
        })
    }

    /// The id of the client's key.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The connection details: the delivered ones, or else asked of the
    /// account API on first use and kept. The issuer never replaces the
    /// issuer or client of a registration, so they hold for the life of the
    /// process. A failed ask is not kept, so the adapter becomes ready as
    /// soon as the integration is provisioned.
    pub async fn connection(&self) -> Result<&Connection, RpClientError> {
        self.connection
            .get_or_try_init(|| async {
                let audience = format!(
                    "{}/account/connection",
                    self.installation_url.trim_end_matches('/')
                );
                let proof = self.key.sign(&self.kid, &audience)?;
                let answer = SystemIntegrationServiceClient::new(self.channel.clone())
                    .get_account_connection(GetAccountConnectionRequest { proof })
                    .await?
                    .into_inner();
                Ok(Connection::accept(answered(answer, &self.kid)?)?)
            })
            .await
    }

    /// Redeem an authorization code (RFC 6749 §4.1.3) with the client's
    /// assertion and the sign-in's PKCE verifier.
    pub async fn redeem(
        &self,
        connection: &Connection,
        code: String,
        code_verifier: String,
    ) -> Result<OAuth2TokenResponse, RpClientError> {
        self.token(
            connection,
            OAuth2TokenRequest {
                grant_type: "authorization_code".into(),
                code: Some(code),
                redirect_uri: Some(connection.redirect_uri.clone()),
                code_verifier: Some(code_verifier),
                ..Default::default()
            },
        )
        .await
    }

    /// Refresh (RFC 6749 §6). The grant keeps its resource; the issuer
    /// rotates the refresh token, so the caller must replace the one it holds.
    pub async fn refresh(
        &self,
        connection: &Connection,
        refresh_token: String,
    ) -> Result<OAuth2TokenResponse, RpClientError> {
        self.token(
            connection,
            OAuth2TokenRequest {
                grant_type: "refresh_token".into(),
                refresh_token: Some(refresh_token),
                ..Default::default()
            },
        )
        .await
    }

    /// Revoke a refresh token and the grant it belongs to (RFC 7009 §2.1).
    pub async fn revoke(
        &self,
        connection: &Connection,
        token: String,
    ) -> Result<(), RpClientError> {
        let assertion = self
            .key
            .sign(&connection.client_id, &connection.token_endpoint())?;
        AuthServiceClient::new(self.channel.clone())
            .o_auth2_revoke(OAuth2RevokeRequest {
                token,
                token_type_hint: Some("refresh_token".into()),
                issuer_handle: connection.issuer_handle.clone(),
                client_id: Some(connection.client_id.clone()),
                client_assertion: Some(assertion),
                client_assertion_type: Some(JWT_BEARER_ASSERTION_TYPE.into()),
                ..Default::default()
            })
            .await?;
        Ok(())
    }

    /// A token endpoint call as the client.
    async fn token(
        &self,
        connection: &Connection,
        mut request: OAuth2TokenRequest,
    ) -> Result<OAuth2TokenResponse, RpClientError> {
        request.client_id = Some(connection.client_id.clone());
        request.client_assertion = Some(
            self.key
                .sign(&connection.client_id, &connection.token_endpoint())?,
        );
        request.client_assertion_type = Some(JWT_BEARER_ASSERTION_TYPE.into());
        request.issuer_handle = connection.issuer_handle.clone();
        Ok(AuthServiceClient::new(self.channel.clone())
            .o_auth2_token(request)
            .await?
            .into_inner())
    }
}

/// What a failed call at the issuer did, by its gRPC status (RFC 6749 §5.2
/// refusals arrive as answered codes): a lost or broken answer may have
/// taken effect, an exhausted issuer did nothing, any other answer refused
/// the call. A call that never left was not sent.
impl From<RpClientError> for GrantFailure {
    fn from(failure: RpClientError) -> Self {
        use tonic::Code;
        match failure {
            RpClientError::Rpc(status) => {
                let why = status.message().to_owned();
                match status.code() {
                    Code::Unavailable
                    | Code::Cancelled
                    | Code::DeadlineExceeded
                    | Code::Unknown
                    | Code::Internal
                    | Code::Aborted
                    | Code::DataLoss => GrantFailure::Uncertain(why),
                    Code::ResourceExhausted => GrantFailure::Declined(why),
                    _ => GrantFailure::Refused(why),
                }
            }
            other => GrantFailure::NotSent(other.to_string()),
        }
    }
}

/// The token endpoint's answer in the form the browser sessions keep.
fn issued(answer: OAuth2TokenResponse) -> IssuedTokens {
    IssuedTokens {
        access_token: answer.access_token,
        refresh_token: answer.refresh_token,
        id_token: answer.id_token,
    }
}

#[async_trait::async_trait]
impl<C: IssuerService> ApplicationClient for RpClient<C> {
    async fn connection(&self) -> Result<&Connection, GrantFailure> {
        Ok(RpClient::connection(self).await?)
    }

    async fn redeem(
        &self,
        connection: &Connection,
        code: String,
        code_verifier: String,
    ) -> Result<IssuedTokens, GrantFailure> {
        Ok(issued(
            RpClient::redeem(self, connection, code, code_verifier).await?,
        ))
    }

    async fn refresh(
        &self,
        connection: &Connection,
        refresh_token: String,
    ) -> Result<IssuedTokens, GrantFailure> {
        Ok(issued(
            RpClient::refresh(self, connection, refresh_token).await?,
        ))
    }

    async fn revoke(
        &self,
        connection: &Connection,
        refresh_token: String,
    ) -> Result<(), GrantFailure> {
        Ok(RpClient::revoke(self, connection, refresh_token).await?)
    }
}

#[cfg(test)]
mod tests;
