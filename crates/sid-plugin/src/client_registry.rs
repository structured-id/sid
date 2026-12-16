// SPDX-License-Identifier: AGPL-3.0-only
//! Client and resource registry capability: what issuance and target
//! selection read about OAuth clients, protected resources and the access
//! between them. A host that keeps only authorization-server state provides
//! this without the rest of [`crate::StorageBackend`].

use async_trait::async_trait;
use sid_core::Result;
use sid_core::models::{
    Application, ApplicationId, IssuerId, MutationContext, OAuth2Client, ProtectedResource,
    ResourceAccess, ResourceId, ResourceIndicator,
};

#[async_trait]
pub trait ClientResourceRegistry: Send + Sync {
    /// Get an OAuth2 client by client_id.
    async fn get_oauth2_client(&self, client_id: &str) -> Result<Option<OAuth2Client>>;

    /// A protected resource by id, retired ones included.
    async fn get_protected_resource(&self, id: ResourceId) -> Result<Option<ProtectedResource>>;

    /// The resource `indicator` names under `issuer`, retired ones included.
    async fn protected_resource_by_indicator(
        &self,
        issuer: IssuerId,
        indicator: &ResourceIndicator,
    ) -> Result<Option<ProtectedResource>>;

    /// The access `client_id` has to `resource`, if any.
    async fn resource_access(
        &self,
        client_id: &str,
        resource: ResourceId,
    ) -> Result<Option<ResourceAccess>>;

    /// An application by id: the registration a client or resource role
    /// belongs to, telling whether it is one of the installation's own
    /// integrations.
    async fn get_application(&self, id: ApplicationId) -> Result<Option<Application>>;

    /// Store `resource`'s scopes and state over the stored resource while
    /// that is still at `resource.revision` and not retired, moving the
    /// revision on. Application, issuer, indicator and creation time never
    /// change and a resource is retired only with its application. False
    /// when it did not apply.
    async fn update_protected_resource(
        &self,
        resource: &ProtectedResource,
        ctx: MutationContext,
    ) -> Result<bool>;
}
