// SPDX-License-Identifier: AGPL-3.0-only
//! gRPC KeyService: the token-signing keys of the installation's issuers,
//! answered through [`sid::signing_keys`]. Admin role required. The key
//! provider RPCs and GetPublicKey are not served by this build.

use std::sync::Arc;

use sid::signing_keys::{SigningKeyError, SigningKeys};
use sid_authn::caller::Caller;
use sid_authn::issuer::{IssuerRegistry, JwksCachePolicy};
use sid_authn::jwt::JwtService;
use sid_authn::revocation_cache::RevocationCache;
use sid_infra::authn::caller::authenticate;
use sid_infra::authn::operation::context;
use sid_infra::grpc_error::refuse::{missing_field, not_found, storage_failure};
use sid_infra::grpc_error::{ApiError, ErrorReason, IntoStatus};
use sid_plugin::storage::StorageBackend;
use sid_proto::sid::v1::admin::key_service_server::KeyService;
use sid_proto::sid::v1::admin::{self as pb};
use tonic::{Request, Response, Status};
use tracing::instrument;

/// The status a signing-key refusal answers with.
fn refusal(e: SigningKeyError) -> Status {
    match e {
        SigningKeyError::Caller(e) => e.into_status(),
        SigningKeyError::Operation(e) => e.into_status(),
        SigningKeyError::Store(e) => storage_failure(e),
        SigningKeyError::MissingField(field) => missing_field(field),
        // The handle and key ID are the caller's own input; not repeated.
        SigningKeyError::IssuerNotFound => {
            not_found(ErrorReason::OidcIssuerNotFound, "OidcIssuer", "")
        }
        SigningKeyError::KeyNotFound => {
            not_found(ErrorReason::SigningKeyNotFound, "SigningKey", "")
        }
        SigningKeyError::StandbyExists => ApiError::new(
            ErrorReason::InvalidState,
            "the issuer already has a Standby key; activate it first",
        )
        .into(),
        SigningKeyError::NotStandby => {
            ApiError::new(ErrorReason::InvalidState, "the key is not Standby").into()
        }
        SigningKeyError::TooEarly { not_before } => ApiError::new(
            ErrorReason::SigningKeyNotYetPublished,
            "the key has not been published long enough to sign",
        )
        .with_metadata("not_before", not_before.to_string())
        .into(),
    }
}

pub struct KeyServiceImpl {
    jwt: Arc<JwtService>,
    revocation: Arc<RevocationCache>,
    keys: SigningKeys,
}

impl KeyServiceImpl {
    pub fn new(
        storage: Arc<dyn StorageBackend>,
        issuers: Arc<IssuerRegistry>,
        jwt: Arc<JwtService>,
        revocation: Arc<RevocationCache>,
    ) -> Self {
        Self {
            jwt,
            revocation,
            keys: SigningKeys::new(storage, issuers, JwksCachePolicy::DEFAULT),
        }
    }

    async fn caller<T>(&self, req: &Request<T>) -> Result<Caller, Status> {
        authenticate(req, self.jwt.verifier(), &self.revocation).await
    }
}

/// An RPC of the service this build does not serve.
fn not_served(what: &str) -> Status {
    ApiError::new(
        ErrorReason::FeatureNotAvailable,
        format!("{what} is not part of this server build"),
    )
    .into()
}

#[tonic::async_trait]
impl KeyService for KeyServiceImpl {
    #[instrument(skip(self, req))]
    async fn list_keys(
        &self,
        req: Request<pb::ListKeysRequest>,
    ) -> Result<Response<pb::ListKeysResponse>, Status> {
        let caller = self.caller(&req).await?;
        self.keys
            .list(&caller, req.into_inner())
            .await
            .map(Response::new)
            .map_err(refusal)
    }

    #[instrument(skip(self, req))]
    async fn create_key(
        &self,
        req: Request<pb::CreateKeyRequest>,
    ) -> Result<Response<pb::SigningKey>, Status> {
        let caller = self.caller(&req).await?;
        let operation = context(&req)?;
        self.keys
            .create(&caller, operation, req.into_inner())
            .await
            .map(Response::new)
            .map_err(refusal)
    }

    #[instrument(skip(self, req))]
    async fn activate_key(
        &self,
        req: Request<pb::ActivateKeyRequest>,
    ) -> Result<Response<pb::SigningKey>, Status> {
        let caller = self.caller(&req).await?;
        let operation = context(&req)?;
        self.keys
            .activate(&caller, operation, req.into_inner(), jiff::Timestamp::now())
            .await
            .map(Response::new)
            .map_err(refusal)
    }

    async fn get_public_key(
        &self,
        _: Request<pb::GetPublicKeyRequest>,
    ) -> Result<Response<pb::PublicKeyResponse>, Status> {
        Err(not_served("GetPublicKey"))
    }

    async fn list_key_providers(
        &self,
        _: Request<()>,
    ) -> Result<Response<pb::ListKeyProvidersResponse>, Status> {
        Err(not_served("key providers"))
    }

    async fn add_key_provider(
        &self,
        _: Request<pb::AddKeyProviderRequest>,
    ) -> Result<Response<pb::KeyProvider>, Status> {
        Err(not_served("key providers"))
    }

    async fn update_key_provider(
        &self,
        _: Request<pb::UpdateKeyProviderRequest>,
    ) -> Result<Response<pb::KeyProvider>, Status> {
        Err(not_served("key providers"))
    }

    async fn delete_key_provider(
        &self,
        _: Request<pb::DeleteKeyProviderRequest>,
    ) -> Result<Response<()>, Status> {
        Err(not_served("key providers"))
    }
}
