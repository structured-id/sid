// SPDX-License-Identifier: AGPL-3.0-only
//! The SID server's issuer registry over gRPC, as the source of an
//! [`IssuerDirectory`](sid_authn::issuer_directory::IssuerDirectory).

use sid_authn::issuer_directory::{
    IssuerRecord, IssuerSource, RegistryUnavailable, ResourceRecord,
};
use sid_core::models::IssuerPublicKey;
use sid_proto::sid::v1::oidc_issuer_service_client::OidcIssuerServiceClient;
use sid_proto::sid::v1::{GetOidcIssuerRequest, GetProtectedResourceRequest, issuer_public_key};

use crate::deadline::{IssuerChannel, IssuerService};

/// The registry of the SID server, over its gRPC services (`C`: a channel
/// to them, or the services themselves in the server's own process).
pub struct GrpcIssuerSource<C = IssuerChannel> {
    channel: C,
}

impl<C: IssuerService> GrpcIssuerSource<C> {
    pub fn new(channel: C) -> Self {
        Self { channel }
    }
}

#[async_trait::async_trait]
impl<C: IssuerService> IssuerSource for GrpcIssuerSource<C> {
    async fn issuer(&self, handle: &str) -> Result<Option<IssuerRecord>, RegistryUnavailable> {
        let answer = match OidcIssuerServiceClient::new(self.channel.clone())
            .get_oidc_issuer(GetOidcIssuerRequest {
                handle: handle.to_owned(),
            })
            .await
        {
            Ok(answer) => answer.into_inner(),
            Err(status) if status.code() == tonic::Code::NotFound => return Ok(None),
            Err(status) => return Err(RegistryUnavailable(status.message().to_owned())),
        };
        let keys = answer
            .keys
            .into_iter()
            .map(|key| {
                let malformed =
                    |why: &str| RegistryUnavailable(format!("the registry answered {why}"));
                let public_key = match key.key {
                    Some(issuer_public_key::Key::Ed25519(bytes)) => IssuerPublicKey::Ed25519(
                        bytes
                            .as_slice()
                            .try_into()
                            .map_err(|_| malformed("an Ed25519 key that is not 32 bytes"))?,
                    ),
                    Some(issuer_public_key::Key::Rsa(rsa)) => IssuerPublicKey::Rsa {
                        modulus: rsa.modulus,
                        exponent: rsa.exponent,
                    },
                    None => return Err(malformed("a key without its public half")),
                };
                Ok((key.key_id, public_key))
            })
            .collect::<Result<_, RegistryUnavailable>>()?;
        Ok(Some(IssuerRecord {
            issuer: answer.issuer,
            keys,
        }))
    }

    async fn resource(
        &self,
        handle: &str,
        resource: &str,
    ) -> Result<Option<ResourceRecord>, RegistryUnavailable> {
        match OidcIssuerServiceClient::new(self.channel.clone())
            .get_protected_resource(GetProtectedResourceRequest {
                issuer_handle: handle.to_owned(),
                resource: resource.to_owned(),
            })
            .await
        {
            Ok(answer) => {
                let answer = answer.into_inner();
                // A registry answer names its resource; one that does not is
                // no answer.
                let id = answer
                    .id
                    .as_ref()
                    .and_then(|id| sid_core::models::ResourceId::try_from(id).ok())
                    .ok_or_else(|| {
                        RegistryUnavailable("the registry answer names no resource".into())
                    })?;
                Ok(Some(ResourceRecord {
                    issuer: answer.issuer,
                    resource: answer.resource,
                    active: answer.active,
                    id,
                }))
            }
            Err(status) if status.code() == tonic::Code::NotFound => Ok(None),
            Err(status) => Err(RegistryUnavailable(status.message().to_owned())),
        }
    }
}
