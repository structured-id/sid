// SPDX-License-Identifier: AGPL-3.0-only
//! Issuer store capability: the OIDC issuers a token service signs as and
//! their signing keys. A host that keeps only authorization-server state
//! provides this without the rest of [`crate::StorageBackend`].

use async_trait::async_trait;
use sid_core::Result;
use sid_core::models::{
    IssuerAuthority, IssuerHandle, IssuerId, IssuerSigningKey, KeyActivationRefusal,
    MutationContext, OidcIssuer, OrgId,
};

#[async_trait]
pub trait IssuerStore: Send + Sync {
    /// The issuer of `authority` for `recipient_org`, once provisioned.
    async fn oidc_issuer_for(
        &self,
        authority: IssuerAuthority,
        recipient_org: OrgId,
    ) -> Result<Option<OidcIssuer>>;

    /// The issuer named by `handle`.
    async fn oidc_issuer_by_handle(&self, handle: &IssuerHandle) -> Result<Option<OidcIssuer>>;

    /// Store `issuer` with its first signing keys, one active key of each
    /// algorithm as generations 1, 2, …, in one transaction. Returns `false`,
    /// writing nothing, when its authority and organization already have an
    /// issuer: concurrent provisioners agree on the first. Keys that are not
    /// such a history of this issuer are a validation error.
    async fn insert_oidc_issuer(
        &self,
        issuer: &OidcIssuer,
        first_keys: &[IssuerSigningKey],
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Every signing key of `issuer`, ascending by generation.
    async fn oidc_issuer_signing_keys(&self, issuer: IssuerId) -> Result<Vec<IssuerSigningKey>>;

    /// Store `key`, a Standby key (not activated, publication not recorded)
    /// of an existing issuer, as the generation right after its highest one,
    /// with `ctx` in the same transaction. `Conflict`, writing nothing, when
    /// that generation exists already (a concurrent creation took it); a key
    /// that is activated, carries a publication or is of an unknown issuer is
    /// a validation or not-found error.
    async fn add_oidc_issuer_signing_key(
        &self,
        key: &IssuerSigningKey,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Record that `issuer`'s key `key_id` was in the issuer's JWKS at `at`,
    /// with `ctx`, when no publication is recorded for it yet: called only
    /// after the transaction storing it committed. The recorded time, this
    /// one or an earlier one; `None` when the issuer has no such key.
    async fn record_oidc_issuer_signing_key_published(
        &self,
        issuer: IssuerId,
        key_id: &str,
        at: jiff::Timestamp,
        ctx: MutationContext,
    ) -> Result<Option<jiff::Timestamp>>;

    /// Activate `issuer`'s Standby key `key_id` at `now`, with `ctx` in the
    /// same transaction, when its recorded publication is no later than
    /// `published_by`: it signs from then on and the former Active key is
    /// Retiring; other Standby keys stay Standby. Serialized per issuer, and
    /// stamped by [`IssuerSigningKey::activation_time`], so concurrent
    /// activations agree on one Active key. A refusal writes nothing.
    async fn activate_oidc_issuer_signing_key(
        &self,
        issuer: IssuerId,
        key_id: &str,
        published_by: jiff::Timestamp,
        now: jiff::Timestamp,
        ctx: MutationContext,
    ) -> Result<std::result::Result<IssuerSigningKey, KeyActivationRefusal>>;

    /// Every issuer of the store, ascending by creation.
    async fn list_oidc_issuers(&self) -> Result<Vec<OidcIssuer>>;

    /// Restore `issuer` with its signing keys `keys` (every generation, as
    /// sealed at the source) in one transaction. Returns `false`, writing
    /// nothing, when exactly this issuer and these keys are already stored; an
    /// issuer of the same id, handle, URL or authority and organization that
    /// differs in any of them is a `Conflict`, as are keys of another issuer
    /// or a generation sequence that does not start at 1 without gaps.
    async fn import_oidc_issuer(
        &self,
        issuer: &OidcIssuer,
        keys: &[IssuerSigningKey],
        ctx: MutationContext,
    ) -> Result<bool>;
}
