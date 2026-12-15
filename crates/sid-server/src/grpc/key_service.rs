// SPDX-License-Identifier: AGPL-3.0-only
//! gRPC KeyService: the token-signing keys of the installation's issuers,
//! answered through [`sid::signing_keys`]. Administered by the installation's
//! administrator, or by a managing service with its own token for an issuer's
//! signing-key API holding the RPC's action there. The key provider RPCs are
//! not served by this build.

use std::sync::Arc;

use sid::signing_keys::{KeyAdministrator, SigningKeyError, SigningKeys};
use sid_authn::issuer::{IssuerRegistry, JwksCachePolicy};
use sid_authn::jwt::TokenVerifier;
use sid_authn::resource_token::ResourceTokenVerifier;
use sid_authn::revocation_cache::RevocationCache;
use sid_authn::service_auth::{AuthenticatedService, ServiceCaller};
use sid_authz::{AuthzCheckRequest, CeAuthzEngine};
use sid_core::models::{IssuerId, ResourceId, SIGNING_KEY_CHANGE, SIGNING_KEY_READ};
use sid_infra::authn::caller::authenticate;
use sid_infra::authn::operation::context;
use sid_infra::authn::own_token::authenticate_service;
use sid_infra::grpc_error::refuse::{
    dependency_unavailable, invalid_field, missing_field, not_found, storage_failure,
};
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
        SigningKeyError::UnsupportedAlgorithm => {
            invalid_field("algorithm", "supported values: EdDSA, RS256")
        }
        // The handle and key ID are the caller's own input; not repeated.
        SigningKeyError::IssuerNotFound => {
            not_found(ErrorReason::OidcIssuerNotFound, "OidcIssuer", "")
        }
        SigningKeyError::KeyNotFound => {
            not_found(ErrorReason::SigningKeyNotFound, "SigningKey", "")
        }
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

/// Services that may administer one issuer's signing keys: a machine user
/// with its own token for that issuer's signing-key API, holding the RPC's
/// action on that resource.
pub struct KeyServices {
    pub engine: Arc<CeAuthzEngine<dyn StorageBackend>>,
    pub tokens: Arc<ResourceTokenVerifier>,
    /// The signing-key API resource the actions are held on.
    pub resource: ResourceId,
    /// The issuer whose keys the resource administers.
    pub issuer: IssuerId,
}

fn denied() -> Status {
    ApiError::new(
        ErrorReason::InsufficientPermissions,
        "the caller may not perform this operation",
    )
    .into()
}

pub struct KeyServiceImpl {
    storage: Arc<dyn StorageBackend>,
    tokens: Arc<TokenVerifier>,
    revocation: Arc<RevocationCache>,
    keys: SigningKeys,
    /// Services admitted besides the administrator; none: administrators
    /// only.
    services: Option<KeyServices>,
}

impl KeyServiceImpl {
    pub fn new(
        storage: Arc<dyn StorageBackend>,
        issuers: Arc<IssuerRegistry>,
        tokens: Arc<TokenVerifier>,
        revocation: Arc<RevocationCache>,
    ) -> Self {
        Self {
            keys: SigningKeys::new(storage.clone(), issuers, JwksCachePolicy::DEFAULT),
            storage,
            tokens,
            revocation,
            services: None,
        }
    }

    /// Also admit the services `services` describes.
    #[must_use]
    pub fn with_key_services(mut self, services: KeyServices) -> Self {
        self.services = Some(services);
        self
    }

    /// The verifier of admitted services' own tokens: the access guard
    /// verifies them with it.
    pub fn service_tokens(&self) -> Option<Arc<ResourceTokenVerifier>> {
        self.services.as_ref().map(|s| s.tokens.clone())
    }

    /// Who may perform `action` on `request`: a service with its own token
    /// for the signing-key API holding `action` there, or else the
    /// installation's administrator. A service token is valid only for that
    /// API and a user's sign-in token never is, so each credential has one
    /// path.
    async fn administrator<T>(
        &self,
        request: &Request<T>,
        action: &str,
    ) -> Result<KeyAdministrator, Status> {
        if let Some(services) = &self.services {
            match authenticate_service(
                request,
                self.storage.as_ref(),
                &services.tokens,
                &self.revocation,
            )
            .await
            {
                // The action must be both within the token's scopes and
                // granted by the service's current role assignments.
                Ok(service) if !service.may(action) => {
                    return Err(ApiError::new(
                        ErrorReason::ScopeNotGranted,
                        "the access token does not grant this operation",
                    )
                    .into());
                }
                Ok(AuthenticatedService {
                    caller: ServiceCaller::Machine { machine, .. },
                    ..
                }) => {
                    let decision = services
                        .engine
                        .check(&AuthzCheckRequest {
                            subject: format!("machine:{machine}"),
                            action: action.to_owned(),
                            resource: format!("oauth_resource:{}", services.resource),
                            context: Default::default(),
                        })
                        .await
                        .map_err(|e| dependency_unavailable("signing key authorization", e))?;
                    return if decision.is_allowed() {
                        Ok(KeyAdministrator::Machine {
                            machine,
                            issuer: services.issuer,
                        })
                    } else {
                        Err(denied())
                    };
                }
                // A change is recorded with its actor; an OAuth client acting
                // for itself is no managing service.
                Ok(AuthenticatedService {
                    caller: ServiceCaller::Client { .. },
                    ..
                }) => return Err(denied()),
                Err(status) if status.code() == tonic::Code::Unauthenticated => {}
                Err(status) => return Err(status),
            }
        }
        let caller = authenticate(request, &self.tokens, &self.revocation).await?;
        KeyAdministrator::administrator(&caller).map_err(refusal)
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
        let by = self.administrator(&req, SIGNING_KEY_READ).await?;
        self.keys
            .list(by, req.into_inner())
            .await
            .map(Response::new)
            .map_err(refusal)
    }

    #[instrument(skip(self, req))]
    async fn create_key(
        &self,
        req: Request<pb::CreateKeyRequest>,
    ) -> Result<Response<pb::SigningKey>, Status> {
        let by = self.administrator(&req, SIGNING_KEY_CHANGE).await?;
        let operation = context(&req)?;
        self.keys
            .create(by, operation, req.into_inner())
            .await
            .map(Response::new)
            .map_err(refusal)
    }

    #[instrument(skip(self, req))]
    async fn activate_key(
        &self,
        req: Request<pb::ActivateKeyRequest>,
    ) -> Result<Response<pb::SigningKey>, Status> {
        let by = self.administrator(&req, SIGNING_KEY_CHANGE).await?;
        let operation = context(&req)?;
        self.keys
            .activate(by, operation, req.into_inner(), jiff::Timestamp::now())
            .await
            .map(Response::new)
            .map_err(refusal)
    }

    #[instrument(skip(self, req))]
    async fn get_public_key(
        &self,
        req: Request<pb::GetPublicKeyRequest>,
    ) -> Result<Response<pb::PublicKeyResponse>, Status> {
        let by = self.administrator(&req, SIGNING_KEY_READ).await?;
        self.keys
            .public_key(by, req.into_inner())
            .await
            .map(Response::new)
            .map_err(refusal)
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
