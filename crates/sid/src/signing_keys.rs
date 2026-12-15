// SPDX-License-Identifier: AGPL-3.0-only
//! The token-signing keys of one issuer: listing them, creating a Standby key
//! and activating it once published for the issuer's JWKS cache lifetime.
//! Every operation is instance administration over an issuer of this
//! installation, addressed by its handle: by the installation's
//! administrator, or by a managing service the host admitted on that
//! issuer's signing-key API. A creation or activation commits its key change,
//! audit and completion together and answers a retry with what the first
//! call recorded, also after a later rotation.

use std::sync::Arc;

use prost::Message;
use sid_authn::caller::{Caller, CallerError};
use sid_authn::issuer::{IssuerRegistry, JwksCachePolicy};
use sid_authn::operation::{CommandError, Effect, KeyedCommand, OperationError};
use sid_core::Error as SidError;
use sid_core::models::{
    AuditEntry, IssuerId, IssuerPublicKey, IssuerSigningKey, KeyActivationRefusal, KeyState,
    MachineUserId, MutationContext, OidcIssuer, OperationContext, ProfileId, SigningAlgorithm,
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
    /// A key may not be created for this algorithm.
    #[error("the algorithm is not supported: EdDSA or RS256")]
    UnsupportedAlgorithm,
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

/// Who administers an issuer's signing keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAdministrator {
    /// The installation's administrator, in their own session.
    Profile(ProfileId),
    /// A machine user the host admitted by the action on `issuer`'s
    /// signing-key API: it reaches that issuer's keys and no other's. The
    /// operator it acts for is recorded by its own service.
    Machine {
        machine: MachineUserId,
        issuer: IssuerId,
    },
}

impl KeyAdministrator {
    /// `caller` as an administrator: only the installation's administrator.
    pub fn administrator(caller: &Caller) -> Result<Self, SigningKeyError> {
        caller.require_admin()?;
        Ok(Self::Profile(caller.profile_id))
    }

    /// Whether this administrator may reach `issuer`'s keys.
    fn reaches(self, issuer: &OidcIssuer) -> bool {
        match self {
            Self::Profile(_) => true,
            Self::Machine { issuer: own, .. } => own == issuer.id,
        }
    }

    /// The audit entry of `action` on `resource` by this administrator.
    fn audit(self, action: &str, resource: String) -> AuditEntry {
        match self {
            Self::Profile(id) => AuditEntry::admin(id.to_string(), action, resource),
            Self::Machine { machine, .. } => {
                AuditEntry::machine(machine.to_string(), action, resource)
            }
        }
    }

    /// This administrator's command `M` of `req` under `context`: in its
    /// Profile's namespace, or a machine user's in its own.
    fn command<M: sid_proto::KeyedMethod>(
        self,
        context: OperationContext,
        req: &M::Request,
    ) -> KeyedCommand {
        match self {
            Self::Profile(id) => KeyedCommand::by_profile::<M>(id, context, req),
            Self::Machine { machine, .. } => {
                KeyedCommand::of::<M>(format!("machine:{machine}"), context, req)
            }
        }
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
    let (key_type, key_size) = match &key.public_key {
        IssuerPublicKey::Ed25519(_) => ("OKP", 256),
        // A generated modulus is at most a few thousand bits.
        IssuerPublicKey::Rsa { modulus, .. } => ("RSA", (modulus.len() * 8) as i32),
    };
    pb::SigningKey {
        kid: key.key_id.clone(),
        algorithm: key.algorithm().as_str().into(),
        key_type: key_type.into(),
        status: status.into(),
        r#use: pb::KeyUse::Sig.into(),
        provider_id: "generated".into(),
        key_size,
        created_at: Some(to_timestamp(key.created_at)),
    }
}

/// The algorithm a creation asks for, by its JWS name; any other is refused.
fn requested_algorithm(name: &str) -> Result<SigningAlgorithm, SigningKeyError> {
    match name {
        "" => Err(SigningKeyError::MissingField("algorithm")),
        "EdDSA" => Ok(SigningAlgorithm::EdDSA),
        "RS256" => Ok(SigningAlgorithm::Rs256),
        _ => Err(SigningKeyError::UnsupportedAlgorithm),
    }
}

/// Creations retried after a concurrent one took the generation.
const CREATE_ATTEMPTS: u32 = 8;

/// The SubjectPublicKeyInfo DER of an Ed25519 key before its 32 bytes: the
/// `id-Ed25519` algorithm without parameters and the bit string header
/// (RFC 8410 §4).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The PEM `PUBLIC KEY` of an issuer public key (RFC 7468 §13), its
/// SubjectPublicKeyInfo: Ed25519 per RFC 8410 §4, RSA per RFC 8017 A.1.1.
fn public_key_pem(public_key: &IssuerPublicKey) -> Result<String, SigningKeyError> {
    use base64::Engine as _;
    let der = match public_key {
        IssuerPublicKey::Ed25519(key) => {
            let mut der = Vec::with_capacity(44);
            der.extend_from_slice(&ED25519_SPKI_PREFIX);
            der.extend_from_slice(key);
            der
        }
        IssuerPublicKey::Rsa { modulus, exponent } => {
            sid_crypto::rsa_key::rsa_public_key_spki(modulus, exponent)
                .map_err(|e| SigningKeyError::Store(SidError::Internal(e.to_string())))?
        }
    };
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    // RFC 7468 §2: base64 lines of 64 characters.
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).expect("base64 is ASCII"))
        .collect();
    Ok(format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        lines.join("\n")
    ))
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

    /// The issuer `handle` names in this installation, as `by` may reach it:
    /// another issuer than a machine's own is not found for it, as an unknown
    /// one.
    async fn issuer(
        &self,
        by: KeyAdministrator,
        handle: &str,
    ) -> Result<OidcIssuer, SigningKeyError> {
        self.issuers
            .by_handle(handle)
            .await?
            .filter(|issuer| by.reaches(issuer))
            .ok_or(SigningKeyError::IssuerNotFound)
    }

    /// Every key of the addressed issuer, oldest first, with its status.
    pub async fn list(
        &self,
        by: KeyAdministrator,
        req: pb::ListKeysRequest,
    ) -> Result<pb::ListKeysResponse, SigningKeyError> {
        let issuer = self.issuer(by, &req.issuer_handle).await?;
        let keys = self.issuers.keys(&issuer).await?;
        Ok(pb::ListKeysResponse {
            keys: keys.iter().map(|key| signing_key(key, &keys)).collect(),
        })
    }

    /// The public half of one key of the addressed issuer; a key ID it does
    /// not hold, another issuer's included, is not found.
    pub async fn public_key(
        &self,
        by: KeyAdministrator,
        req: pb::GetPublicKeyRequest,
    ) -> Result<pb::PublicKeyResponse, SigningKeyError> {
        if req.kid.is_empty() {
            return Err(SigningKeyError::MissingField("kid"));
        }
        let issuer = self.issuer(by, &req.issuer_handle).await?;
        let keys = self.issuers.keys(&issuer).await?;
        let key = keys
            .iter()
            .find(|key| key.key_id == req.kid)
            .ok_or(SigningKeyError::KeyNotFound)?;
        Ok(pb::PublicKeyResponse {
            kid: key.key_id.clone(),
            algorithm: key.algorithm().as_str().into(),
            public_key_pem: public_key_pem(&key.public_key)?,
            // A generated key has no certificate.
            certificate_pem: String::new(),
        })
    }

    /// Create a Standby key for the addressed issuer: published from now on,
    /// signing nothing until activated.
    pub async fn create(
        &self,
        by: KeyAdministrator,
        operation: OperationContext,
        req: pb::CreateKeyRequest,
    ) -> Result<pb::SigningKey, SigningKeyError> {
        let algorithm = requested_algorithm(&req.algorithm)?;
        let issuer = self.issuer(by, &req.issuer_handle).await?;
        let command = by.command::<key_service::CreateKey>(operation, &req);
        command
            .execute(&*self.storage, || async {
                let mut attempt = 0;
                loop {
                    attempt += 1;
                    let keys = self.issuers.keys(&issuer).await?;
                    // The response is the key as it will stand once committed.
                    let mut response = None;
                    let key = self
                        .issuers
                        .create_key_with(&issuer, algorithm, |created: &IssuerSigningKey| {
                            let mut after = keys.clone();
                            after.push(created.clone());
                            let answer = signing_key(created, &after);
                            let ctx = MutationContext::from(by.audit(
                                "signing_key.create",
                                format!("{}:{}", issuer.id, created.key_id),
                            ))
                            .with_operation(command.completion(answer.encode_to_vec()));
                            response = Some(answer);
                            ctx
                        })
                        .await;
                    match key {
                        Ok(_) => return Ok(response.expect("the context was built")),
                        // A concurrent creation committed this generation
                        // first: each conflict is another key's progress, so
                        // the next one is taken, a bounded number of times.
                        Err(SidError::Conflict(_)) if attempt < CREATE_ATTEMPTS => continue,
                        Err(e) => return Err(Effect::Store(e)),
                    }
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
        by: KeyAdministrator,
        operation: OperationContext,
        req: pb::ActivateKeyRequest,
        now: jiff::Timestamp,
    ) -> Result<pb::SigningKey, SigningKeyError> {
        if req.kid.is_empty() {
            return Err(SigningKeyError::MissingField("kid"));
        }
        let issuer = self.issuer(by, &req.issuer_handle).await?;
        let command = by.command::<key_service::ActivateKey>(operation, &req);
        command
            .execute(&*self.storage, || async {
                let keys = self.issuers.keys(&issuer).await?;
                // The answer as the key stands once this activation commits,
                // stamped as the store stamps it: its later state is not part
                // of it.
                let at = IssuerSigningKey::activation_time(&keys, now);
                let mut after = keys;
                let target = after
                    .iter_mut()
                    .find(|key| key.key_id == req.kid)
                    .ok_or(SigningKeyError::KeyNotFound)?;
                target.activated_at = Some(at);
                let target = target.clone();
                let answer = signing_key(&target, &after);
                let ctx = MutationContext::from(
                    by.audit("signing_key.activate", format!("{}:{}", issuer.id, req.kid)),
                )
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
                    // The registry records the publication of an unrecorded
                    // key and answers `TooEarly`; this is not reached.
                    Ok(Err(KeyActivationRefusal::Unpublished)) => Err(Effect::Store(
                        SidError::Internal("activation of an unrecorded key".into()),
                    )),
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
