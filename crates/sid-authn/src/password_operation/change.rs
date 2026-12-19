// SPDX-License-Identifier: AGPL-3.0-only
//! A signed-in owner's change of its own password, one sequence for every
//! credential authority (`arch/auth/password-history.md` §change-bound
//! current-password confirmation):
//!
//! - **challenge** fixes the new password's registration request and, when
//!   the client proves the current password, starts its sign-in under the
//!   change's context, charging the KE2 against the change's own guess
//!   budget, apart from the account's sign-in budget;
//! - **execute** verifies that sign-in's KE3 and only then releases the new
//!   password's OPAQUE response to the request the challenge fixed;
//! - **finish** checks the final record and proof and prepares the
//!   replacement credential; a repeat of a committed finish prepares nothing.
//!
//! The authority keeps what is its own: whether its caller may change the
//! password now and must prove the current one, which credential is the
//! caller's, the purpose it records, how a wrong guess is otherwise recorded
//! and the commit with its effects on sessions and keys.

use std::fmt::Display;
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use serde::Serialize;
use serde::de::DeserializeOwned;
use sid_core::models::{AuditEntry, Credential, MutationContext};
use sid_plugin::{CredentialStore, OperationResultStore, StoredCredential, WorkStore};
use sid_proto::sid::v1::authn::{
    PasswordChangeChallengeRequest, PasswordChangeChallengeResponse, PasswordChangeExecuteRequest,
    PasswordChangeExecuteResponse, PasswordChangeFinishRequest,
};
use tracing::warn;

use super::{
    CurrentPasswordCheck, Finish, FinishedOperation, OperationOwner, OperationPurpose,
    PasswordOperationError, PasswordOperations, PendingOperation, StepError, change_context,
    operation_id,
};
use crate::anomaly::AnomalyDetector;
use crate::credential_enrollment::EnrollmentRefusal;
use crate::opaque::OpaqueRouter;
use crate::opaque_zkpp::ZkppOpaqueServer;
use crate::password_sign_in::PasswordSignInError;
use crate::sign_in_security::SignInRefusal;

/// The durable-result method of a change's finish, the same for every
/// authority's change purpose.
pub const CHANGE_METHOD: &str = "change";

/// What an authority supplies to its owners' password changes.
#[async_trait]
pub trait PasswordChangeHost: Send + Sync {
    /// The credential owner the authority authenticates.
    type Owner: Copy
        + Display
        + Into<uuid::Uuid>
        + std::fmt::Debug
        + Serialize
        + DeserializeOwned
        + Send
        + Sync
        + 'static;
    /// The purposes of the authority's password operations.
    type Purpose: OperationPurpose;
    /// The store of the authority's credentials and operations.
    type Store: ?Sized + CredentialStore<Owner = Self::Owner> + WorkStore + OperationResultStore;
    /// A refusal or failure, in the authority's own vocabulary.
    type Error: Send
        + From<PasswordOperationError>
        + From<EnrollmentRefusal>
        + From<SignInRefusal>
        + From<PasswordSignInError>;

    /// The audit action of a committed change.
    const CHANGED: &'static str;

    fn operations(&self) -> &PasswordOperations<Self::Store, Self::Purpose>;
    fn opaque(&self) -> &OpaqueRouter;
    /// The lockouts and attempt counters the sign-ins of the authority keep.
    fn anomaly(&self) -> &AnomalyDetector;

    /// The OPAQUE record of `credential`, opened from its sealed form.
    async fn stored_password(
        &self,
        credential: &Credential<Self::Owner>,
    ) -> Result<StoredCredential, Self::Error>;

    /// `record` of `owner` sealed as the authority stores it
    /// ([`crate::sealed_secret::seal_password`] under its keys).
    async fn seal_password(
        &self,
        owner: Self::Owner,
        record: &StoredCredential,
    ) -> Result<Vec<u8>, Self::Error>;

    /// The OPAQUE credential identifier sign-ins of `credential` evaluate
    /// under (RFC 9807 §5): it names that version of the password.
    fn opaque_credential_identifier(&self, credential: &Credential<Self::Owner>) -> [u8; 16];

    /// The purpose recording `owner`'s change of `credential`, begun on the
    /// version of the password `password` names.
    fn change_purpose(
        &self,
        owner: Self::Owner,
        credential: &Credential<Self::Owner>,
        password: [u8; 16],
    ) -> Self::Purpose;

    /// Accept `purpose` as `owner`'s change of `credential` as it stands
    /// now. Any other operation reads as not pending, so a caller learns
    /// nothing about others'; one begun on a password since replaced is
    /// refused, its authority being over the replaced one.
    fn own_change(
        &self,
        purpose: &Self::Purpose,
        owner: Self::Owner,
        credential: &Credential<Self::Owner>,
    ) -> Result<(), Self::Error>;

    /// Who the change's history evaluations are charged to.
    fn actor(&self, owner: Self::Owner) -> String;

    /// Record a wrong current password from `client_ip` in the authority's
    /// own advisory records (an address's reputation), beside the counters
    /// the sequence keeps. Best effort: such a record limits nothing.
    async fn record_failed_proof_from(&self, _client_ip: Option<IpAddr>) {}
}

/// One change of `owner`'s own password `credential`, as the authority
/// admitted it for this step.
pub struct OwnChange<'a, O> {
    pub owner: O,
    /// The owner's active password credential the request names.
    pub credential: &'a Credential<O>,
    /// Whether the change must prove the current password: the authority's
    /// decision for the caller's session now.
    pub current_password_required: bool,
}

/// The attempt counter of the current-password sign-ins `owner`'s changes
/// begin, apart from its sign-in counter.
fn current_password_guesses(owner: impl Display) -> String {
    format!("current-password:{owner}")
}

/// Refuse while failed attempts against `identity` hold a lockout.
async fn refuse_if_locked<E: From<SignInRefusal>>(
    anomaly: &AnomalyDetector,
    identity: &str,
) -> Result<(), E> {
    let locked = anomaly
        .lockout_active(identity)
        .await
        .map_err(|e| SignInRefusal::Unavailable(e.to_string()))?;
    if locked {
        return Err(SignInRefusal::TooManyAttempts(anomaly.lockout_duration()).into());
    }
    Ok(())
}

/// Prepare `change`: the operation with the owner's history domains, fixed
/// to the new password's request, and, when the request proves the current
/// password, the KE2 of that sign-in under the change's context, counted
/// against the change's own budget just before it is issued.
pub async fn challenge<H: PasswordChangeHost>(
    host: &H,
    zkpp: &ZkppOpaqueServer,
    change: OwnChange<'_, H::Owner>,
    request: PasswordChangeChallengeRequest,
) -> Result<PasswordChangeChallengeResponse, H::Error> {
    let OwnChange {
        owner,
        credential,
        current_password_required,
    } = change;
    // The challenge fixes the new password's request: the current password
    // is confirmed for it, and execute starts no other.
    if request.registration_request.is_empty() {
        return Err(PasswordOperationError::Required {
            field: "registration_request",
            message: "registration_request is required",
        }
        .into());
    }
    let proves = !request.credential_request.is_empty();
    if current_password_required && !proves {
        return Err(EnrollmentRefusal::CurrentPasswordRequired.into());
    }
    let anomaly = host.anomaly();
    let guesses = current_password_guesses(owner);
    if proves {
        // As at sign-in: during a lockout the current password is not tried.
        refuse_if_locked::<H::Error>(anomaly, &owner.to_string()).await?;
        refuse_if_locked::<H::Error>(anomaly, &guesses).await?;
    }
    // The current password's sign-in starts first, under the operation it
    // confirms: a malformed one is refused before any history is prepared
    // for it, and charges nothing.
    let id = sid_ids::PasswordOperationId::generate();
    let password = host.opaque_credential_identifier(credential);
    let started = if proves {
        let stored = host.stored_password(credential).await?;
        Some(
            host.opaque()
                .login_start(
                    &stored,
                    &request.credential_request,
                    &password,
                    &change_context(&id, &request.registration_request),
                )
                .map_err(|e| {
                    warn!("current-password sign-in start failed: {e}");
                    PasswordOperationError::InvalidField {
                        field: "credential_request",
                        reason: "not an OPAQUE credential request",
                    }
                })?,
        )
    } else {
        None
    };
    let operations = host.operations();
    let prepared = operations
        .prepare_as(
            id,
            zkpp,
            host.change_purpose(owner, credential, password),
            OperationOwner::Existing(owner),
            host.actor(owner),
            // Fixed now; its response is withheld until execute confirms.
            Some(request.registration_request),
        )
        .await?;
    let credential_response = match started {
        Some((response, state)) => {
            // A wrong guess fails on the client at KE2 and need never reach
            // execute, so each KE2 is counted just before it is issued,
            // against the change's own budget: a stolen session cannot guess
            // the password through changes, and the account's sign-in budget
            // is untouched. A challenge refused earlier taught nothing.
            if !anomaly
                .count_attempt(&guesses)
                .await
                .map_err(|e| SignInRefusal::Unavailable(e.to_string()))?
            {
                return Err(SignInRefusal::TooManyAttempts(anomaly.lockout_duration()).into());
            }
            operations
                .begin_current_password(&id, state, |op| {
                    host.own_change(&op.purpose, owner, credential)
                })
                .await
                .map_err(StepError::refusal)?;
            response
        }
        None => Vec::new(),
    };
    Ok(PasswordChangeChallengeResponse {
        history: Some(prepared.context),
        credential_response,
    })
}

/// Verify `change`'s current-password KE3 under its context, once proven
/// when it must be, then release the new password's OPAQUE response to the
/// request the challenge fixed. A wrong current password stays charged to
/// the change's budget and is counted against `client_ip`; the right one
/// clears that budget.
pub async fn execute<H: PasswordChangeHost>(
    host: &H,
    zkpp: &ZkppOpaqueServer,
    change: OwnChange<'_, H::Owner>,
    client_ip: Option<IpAddr>,
    request: PasswordChangeExecuteRequest,
) -> Result<PasswordChangeExecuteResponse, H::Error> {
    let OwnChange {
        owner,
        credential,
        current_password_required,
    } = change;
    let id = operation_id(request.operation_id.as_ref())?;
    let anomaly = host.anomaly();
    if !request.credential_finalization.is_empty() {
        // As at sign-in: during a lockout a right and a wrong password get the
        // same answer. The change's own budget is not checked here: it is
        // charged when the challenge issues the KE2, and the attempt that
        // reaches the limit is issued while it sets the lockout; refusing its
        // execute would refuse the right password the budget let in.
        refuse_if_locked::<H::Error>(anomaly, &owner.to_string()).await?;
    }
    let opaque = host.opaque();
    let operations = host.operations();
    let check = operations
        .prove_current_password(
            &id,
            &request.credential_finalization,
            |op| host.own_change(&op.purpose, owner, credential),
            |state, finalization, context| {
                opaque
                    .login_finish(state, finalization, context)
                    .inspect_err(|e| warn!("current-password sign-in failed: {e}"))
                    .is_ok()
            },
        )
        .await
        .map_err(StepError::refusal)?;
    match check {
        CurrentPasswordCheck::Failed => {
            // The guess was charged to the change's budget when its KE2 was
            // issued; the source address is counted as at sign-in.
            if let Some(ip) = client_ip {
                anomaly
                    .record_ip_attempt(ip)
                    .await
                    .map_err(|e| SignInRefusal::Unavailable(e.to_string()))?;
            }
            host.record_failed_proof_from(client_ip).await;
            return Err(PasswordSignInError::AuthenticationFailed.into());
        }
        CurrentPasswordCheck::NotBegun if current_password_required => {
            return Err(EnrollmentRefusal::CurrentPasswordRequired.into());
        }
        CurrentPasswordCheck::NotBegun => {}
        CurrentPasswordCheck::Proven => {
            // The budget limits guesses, not the owner: the right password
            // clears it, while abandoned and wrong guesses stay charged until
            // one is proven.
            anomaly
                .clear_lockout(&current_password_guesses(owner))
                .await
                .map_err(|e| SignInRefusal::Unavailable(e.to_string()))?;
        }
        // The budget was cleared when this operation was proven; clearing it
        // again would forget wrong guesses other changes made since.
        CurrentPasswordCheck::AlreadyProven => {}
    }
    let registration_response = operations
        .fixed_opaque_start(zkpp, &id, |op| {
            host.own_change(&op.purpose, owner, credential)
        })
        .await
        .map_err(StepError::refusal)?;
    Ok(PasswordChangeExecuteResponse {
        registration_response,
    })
}

/// A change whose final record and proof passed: what the authority's commit
/// writes, over the password the change began on.
pub struct ReadyChange<O, P> {
    /// The new password, sealed, under the replaced credential's id, label
    /// and creation time, with the evidence its proof gave it.
    pub credential: Credential<O>,
    /// The audit of the change, completing the operation's durable result.
    pub ctx: MutationContext,
    /// The finished operation: its accepted history and its purpose's state.
    pub finished: FinishedOperation<O, P>,
}

/// Check `change`'s final record and proof and prepare its replacement
/// credential; `None` when an earlier finish of the operation already
/// committed with this record, so the commit and its effects are not owed
/// again. `ready` is the authority's own condition on the pending operation
/// (a staged key wrapper); refused by it, the operation stays pending.
pub async fn finish<H: PasswordChangeHost>(
    host: &H,
    zkpp: Arc<ZkppOpaqueServer>,
    change: OwnChange<'_, H::Owner>,
    request: PasswordChangeFinishRequest,
    ready: impl FnOnce(&PendingOperation<H::Owner, H::Purpose>) -> Result<(), H::Error>,
) -> Result<Option<ReadyChange<H::Owner, H::Purpose>>, H::Error> {
    let OwnChange {
        owner,
        credential,
        current_password_required,
    } = change;
    let id = operation_id(request.operation_id.as_ref())?;
    let finished = match host
        .operations()
        .finish(
            zkpp,
            &id,
            CHANGE_METHOD,
            &request.registration_record,
            request.proof,
            |op| {
                host.own_change(&op.purpose, owner, credential)?;
                if current_password_required && !op.current_password_proven() {
                    return Err(EnrollmentRefusal::CurrentPasswordRequired.into());
                }
                ready(op)
            },
        )
        .await
        .map_err(StepError::refusal)?
    {
        Finish::Completed(_) => return Ok(None),
        Finish::Ready(finished) => *finished,
    };
    // The new password, the evidence its proof gave it, its OPRF key and the
    // history entry are one write: none is ever the old password's.
    let sealed = host.seal_password(owner, &finished.record).await?;
    let mut new = finished.credential(owner, sealed);
    new.id = credential.id;
    new.label = credential.label.clone();
    new.created_at = credential.created_at;
    let ctx = MutationContext::from(AuditEntry::user(
        owner.to_string(),
        H::CHANGED,
        credential.id.0.to_string(),
    ))
    // The change answers with nothing; its retry finds the same.
    .with_operation(finished.completion(Vec::new()));
    Ok(Some(ReadyChange {
        credential: new,
        ctx,
        finished,
    }))
}

#[cfg(test)]
mod tests;
