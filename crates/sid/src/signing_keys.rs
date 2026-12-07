// SPDX-License-Identifier: AGPL-3.0-only
//! The token-signing keys of one issuer: listing them, creating a Standby key
//! and activating it (auth/oidc-issuer-model.md, signing-key activation).
//! Every operation is instance administration over an issuer of this
//! installation, addressed by its handle. A creation or activation commits
//! its key change, audit and completion together and answers a retry with
//! what the first call recorded, also after a later rotation.

use std::sync::Arc;

use prost::Message;
use sid_authn::caller::{Caller, CallerError};
use sid_authn::issuer::{IssuerRegistry, JwksCachePolicy};
use sid_authn::operation::{CommandError, Effect, KeyedCommand, OperationError};
use sid_core::Error as SidError;
use sid_core::models::{
    AuditEntry, IssuerSigningKey, KeyActivationRefusal, KeyState, MutationContext, OidcIssuer,
    OperationContext,
};
use sid_plugin::storage::StorageBackend;
use sid_proto::keyed::admin::key_service;
use sid_proto::sid::v1::admin as pb;

use crate::wire::to_timestamp;

/// Why a signing-key operation was refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum SigningKeyError {
    /// The caller is not admitted.
    #[error(transparent)]
    Caller(#[from] CallerError),
    /// The keyed command conflicts, is refused its period or its outcome is
    /// unknown.
    #[error(transparent)]
    Operation(#[from] OperationError),
    /// The store failed.
    #[error("store: {0}")]
    Store(SidError),
    /// A required field is absent.
    #[error("{0} is required")]
    MissingField(&'static str),
    /// No issuer of this installation has the handle.
    #[error("issuer not found")]
    IssuerNotFound,
    /// The issuer has no key with this ID.
    #[error("key not found")]
    KeyNotFound,
    /// The issuer already has a Standby key; activate it first.
    #[error("the issuer already has a Standby key")]
    StandbyExists,
    /// The key is the Active one or a former one, not Standby.
    #[error("the key is not Standby")]
    NotStandby,
    /// The key has been published for less than the issuer's JWKS may be
    /// cached; it may be activated from `not_before`.
    #[error("the key may be activated from {not_before}")]
    TooEarly { not_before: jiff::Timestamp },
}

impl From<SidError> for SigningKeyError {
    fn from(e: SidError) -> Self {
        Self::Store(e)
    }
}

impl From<SigningKeyError> for Effect<SigningKeyError> {
    fn from(e: SigningKeyError) -> Self {
        Self::Refused(e)
    }
}

impl From<CommandError<SigningKeyError>> for SigningKeyError {
    fn from(e: CommandError<SigningKeyError>) -> Self {
        e.refusal()
    }
}

/// A key as its listing shows it: its public facts and its state among the
/// issuer's `keys`, never its sealed private half.
fn signing_key(key: &IssuerSigningKey, keys: &[IssuerSigningKey]) -> pb::SigningKey {
    let status = match key.state(keys) {
        KeyState::Active => pb::KeyStatus::Active,
        // The former Active key still verifies: the published value whose
        // meaning that is.
        KeyState::Retiring => pb::KeyStatus::Passive,
        KeyState::Standby => pb::KeyStatus::Standby,
    };
    pb::SigningKey {
        kid: key.key_id.clone(),
        algorithm: "EdDSA".into(),
        key_type: "OKP".into(),
        status: status.into(),
        r#use: pb::KeyUse::Sig.into(),
        provider_id: "generated".into(),
        key_size: 256,
        created_at: Some(to_timestamp(key.created_at)),
    }
}

/// The token-signing keys of an installation's issuers.
pub struct SigningKeys {
    storage: Arc<dyn StorageBackend>,
    issuers: Arc<IssuerRegistry>,
    policy: JwksCachePolicy,
}

impl SigningKeys {
    /// Over `issuers`, whose JWKS endpoints serve under `policy`.
    pub fn new(
        storage: Arc<dyn StorageBackend>,
        issuers: Arc<IssuerRegistry>,
        policy: JwksCachePolicy,
    ) -> Self {
        Self {
            storage,
            issuers,
            policy,
        }
    }

    /// The issuer `handle` names in this installation.
    async fn issuer(&self, handle: &str) -> Result<OidcIssuer, SigningKeyError> {
        self.issuers
            .by_handle(handle)
            .await?
            .ok_or(SigningKeyError::IssuerNotFound)
    }

    /// Every key of the addressed issuer, oldest first, with its status.
    pub async fn list(
        &self,
        caller: &Caller,
        req: pb::ListKeysRequest,
    ) -> Result<pb::ListKeysResponse, SigningKeyError> {
        caller.require_admin()?;
        let issuer = self.issuer(&req.issuer_handle).await?;
        let keys = self.issuers.keys(&issuer).await?;
        Ok(pb::ListKeysResponse {
            keys: keys.iter().map(|key| signing_key(key, &keys)).collect(),
        })
    }

    /// Create a Standby key for the addressed issuer: published from now on,
    /// signing nothing until activated.
    pub async fn create(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: pb::CreateKeyRequest,
    ) -> Result<pb::SigningKey, SigningKeyError> {
        caller.require_admin()?;
        let issuer = self.issuer(&req.issuer_handle).await?;
        let command =
            KeyedCommand::by_profile::<key_service::CreateKey>(caller.profile_id, operation, &req);
        command
            .execute(&*self.storage, || async {
                let keys = self.issuers.keys(&issuer).await?;
                if keys.iter().any(|k| k.state(&keys) == KeyState::Standby) {
                    return Err(SigningKeyError::StandbyExists.into());
                }
                // The response is the key as it will stand once committed.
                let mut response = None;
                let key = self
                    .issuers
                    .create_key_with(&issuer, |created| {
                        let mut after = keys.clone();
                        after.push(created.clone());
                        let answer = signing_key(created, &after);
                        let ctx = MutationContext::from(AuditEntry::admin(
                            caller.profile_id.to_string(),
                            "signing_key.create",
                            format!("{}:{}", issuer.id, created.key_id),
                        ))
                        .with_operation(command.completion(answer.encode_to_vec()));
                        response = Some(answer);
                        ctx
                    })
                    .await;
                match key {
                    Ok(_) => Ok(response.expect("the context was built")),
                    // A concurrent creation took the generation or added the
                    // Standby key first.
                    Err(SidError::Conflict(_)) => Err(SigningKeyError::StandbyExists.into()),
                    Err(e) => Err(Effect::Store(e)),
                }
            })
            .await
            .map_err(CommandError::<SigningKeyError>::refusal)
    }

    /// Activate the addressed issuer's Standby key at `now`, once published
    /// for the issuer's JWKS cache lifetime; the former Active key keeps
    /// verifying. Refused otherwise, and the Active key keeps signing.
    pub async fn activate(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: pb::ActivateKeyRequest,
        now: jiff::Timestamp,
    ) -> Result<pb::SigningKey, SigningKeyError> {
        caller.require_admin()?;
        if req.kid.is_empty() {
            return Err(SigningKeyError::MissingField("kid"));
        }
        let issuer = self.issuer(&req.issuer_handle).await?;
        let command = KeyedCommand::by_profile::<key_service::ActivateKey>(
            caller.profile_id,
            operation,
            &req,
        );
        command
            .execute(&*self.storage, || async {
                let keys = self.issuers.keys(&issuer).await?;
                let target = keys
                    .iter()
                    .find(|key| key.key_id == req.kid)
                    .ok_or(SigningKeyError::KeyNotFound)?;
                // The answer as the key stands once this activation commits:
                // its predecessor's later state is not part of it.
                let mut after = keys.clone();
                if let Some(key) = after.iter_mut().find(|key| key.key_id == req.kid) {
                    key.activated_at = Some(now);
                }
                let answer = signing_key(target, &after);
                let ctx = MutationContext::from(AuditEntry::admin(
                    caller.profile_id.to_string(),
                    "signing_key.activate",
                    format!("{}:{}", issuer.id, req.kid),
                ))
                .with_operation(command.completion(answer.encode_to_vec()));
                match self
                    .issuers
                    .activate_key(&issuer, &req.kid, now, self.policy, ctx)
                    .await
                {
                    Ok(Ok(_)) => Ok(answer),
                    Ok(Err(KeyActivationRefusal::Unknown)) => {
                        Err(SigningKeyError::KeyNotFound.into())
                    }
                    Ok(Err(KeyActivationRefusal::NotStandby)) => {
                        Err(SigningKeyError::NotStandby.into())
                    }
                    Ok(Err(KeyActivationRefusal::TooEarly { published_at })) => {
                        Err(SigningKeyError::TooEarly {
                            // A stored time plus about an hour stays far
                            // inside the timestamp range.
                            not_before: published_at
                                .checked_add(self.policy.publication_window())
                                .expect("publication end in range"),
                        }
                        .into())
                    }
                    Err(e) => Err(Effect::Store(e)),
                }
            })
            .await
            .map_err(CommandError::<SigningKeyError>::refusal)
    }
}

#[cfg(test)]
mod tests;
