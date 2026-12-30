// SPDX-License-Identifier: AGPL-3.0-only
//! Password sign-in (OPAQUE, RFC 9807 §6) for any authenticated account type.
//! The host resolves the principal, opens the stored password and reads the
//! account; this module keeps the two-step ceremony, its attempt budget, its
//! answers for accounts that cannot sign in and the credential checks.

use std::fmt::Display;
use std::net::IpAddr;

use async_trait::async_trait;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sid_core::models::{
    AuditEntry, Credential, CredentialData, CredentialFence, CredentialId, CredentialType,
};
use sid_ids::OpaqueLoginId;
use sid_plugin::{CredentialStore, LoginState, StoredCredential};
use tracing::warn;

use crate::anomaly::{AnomalyDetector, OpenAttempt};
use crate::challenge_store::{ChallengeStore, ChallengeStoreError};
use crate::opaque::OpaqueRouter;
use crate::sign_in_security::SignInRefusal;

/// Server state between sign-in start and finish.
#[derive(Serialize, Deserialize)]
#[serde(bound = "O: Serialize + DeserializeOwned")]
pub enum PendingSignIn<O> {
    /// A sign-in against the account's password. Its tag is new so that a
    /// build which does not fence the session cannot read it and finish it
    /// unfenced: such a finish fails instead.
    #[serde(rename = "PasswordFenced")]
    Password {
        state: LoginState,
        // The stored name of the field states in flight already carry.
        #[serde(rename = "profile_id")]
        owner: O,
        credential_id: CredentialId,
        /// The stored password as the start read it: the session must still
        /// find it so (a reset replaces it in place).
        credential_data: CredentialData,
        /// The attempt as the start counted it.
        attempt: OpenAttempt,
    },
    /// A sign-in that cannot succeed: no account holds the principal, or its
    /// account has no password. Stored and consumed like a real state and
    /// refused like a wrong password, so neither the timing of either step nor
    /// the answer tells whether the account exists. `owner` is the account
    /// without a password when one holds the principal. Its tag moves with the
    /// password state's, so across builds the two still answer alike.
    #[serde(rename = "DecoyFenced")]
    Decoy {
        owner: Option<O>,
        attempt: OpenAttempt,
    },
}

/// Why a sign-in step gave no result.
#[derive(Debug, thiserror::Error)]
pub enum PasswordSignInError {
    /// Wrong password, unknown account or no usable password: one answer for
    /// all of them.
    #[error("authentication failed")]
    AuthenticationFailed,
    /// The account has only a password hash imported from another system; it
    /// signs in through the migration ceremony.
    #[error("the password must be migrated before signing in")]
    MigrationRequired,
    /// The started sign-in is unknown or expired.
    #[error("the sign-in expired")]
    Expired,
    #[error("credential storage failed: {0}")]
    Storage(sid_core::Error),
    #[error(transparent)]
    State(#[from] ChallengeStoreError),
}

/// What a password sign-in host supplies. One value serves one request: it
/// knows the request's client.
#[async_trait]
pub trait PasswordSignInHost: Send + Sync {
    /// The account a password belongs to.
    type Owner: Clone + Display + Serialize + DeserializeOwned + Send + Sync + 'static;
    /// The account the host reads for a verified owner.
    type Account: Send;
    /// A refusal or failure of the host, returned as is.
    type Error: Send + From<PasswordSignInError> + From<SignInRefusal>;

    fn credentials(&self) -> &dyn CredentialStore<Owner = Self::Owner>;
    fn opaque(&self) -> &OpaqueRouter;
    fn pending(&self) -> &ChallengeStore<PendingSignIn<Self::Owner>>;

    /// The account `principal` signs in to now; `None` when none may.
    async fn resolve(&self, principal: &str) -> Result<Option<Self::Owner>, Self::Error>;

    /// The attempt budgets every sign-in of these accounts shares.
    fn anomaly(&self) -> &AnomalyDetector;

    /// The address the request came from.
    fn client_address(&self) -> Option<IpAddr>;

    /// Record a wrong password in the host's own history; `owner` is the
    /// account it was given for, `None` when no account holds the principal.
    /// The attempt itself is counted already.
    async fn record_wrong_password(&self, owner: Option<&Self::Owner>) -> Result<(), Self::Error>;

    /// The OPAQUE record of `credential`, opened from its sealed form, and
    /// the form the store holds for it now (opening may write it back
    /// resealed).
    async fn stored_password(
        &self,
        credential: &Credential<Self::Owner>,
    ) -> Result<OpenedPassword, Self::Error>;

    /// The OPAQUE credential identifier sign-ins of `credential` evaluate
    /// under (RFC 9807 §5).
    fn opaque_credential_identifier(&self, credential: &Credential<Self::Owner>) -> [u8; 16];

    /// The account `owner` names; `None` when it can no longer sign in.
    async fn account(&self, owner: &Self::Owner) -> Result<Option<Self::Account>, Self::Error>;
}

/// A stored password opened for a sign-in.
pub struct OpenedPassword {
    /// The OPAQUE record the sign-in runs against.
    pub record: StoredCredential,
    /// The credential's data as the store holds it now: the session the
    /// sign-in creates is fenced on it.
    pub stored: CredentialData,
}

/// The answer to a sign-in start.
pub struct Started {
    pub credential_response: Vec<u8>,
    /// The login the finish names its kept state by.
    pub login_id: OpaqueLoginId,
}

/// Hand out `credential_response` as a new login: the response lets its
/// client test a password without ever finishing, so the attempt is counted
/// against `identity` and the client's address first. The state `pending`
/// makes of the counted attempt is kept for the finish.
async fn answer<H: PasswordSignInHost>(
    host: &H,
    identity: &str,
    credential_response: Vec<u8>,
    pending: impl FnOnce(OpenAttempt) -> PendingSignIn<H::Owner> + Send,
) -> Result<Started, H::Error> {
    let login_id = OpaqueLoginId::generate();
    let attempt = host
        .anomaly()
        .open_attempt(identity, host.client_address(), login_id.into_uuid())
        .await
        .map_err(unavailable::<H::Error>)?
        .ok_or_else(|| too_many_attempts(host))?;
    host.pending()
        .insert(&login_id.into_uuid().into(), &pending(attempt))
        .await
        .map_err(PasswordSignInError::from)?;
    Ok(Started {
        credential_response,
        login_id,
    })
}

fn too_many_attempts<H: PasswordSignInHost>(host: &H) -> H::Error {
    SignInRefusal::TooManyAttempts(host.anomaly().lockout_duration()).into()
}

/// Attempt state that cannot be read or written refuses the sign-in: an
/// uncounted attempt would never reach the lockout.
fn unavailable<E: From<SignInRefusal>>(e: sid_core::Error) -> E {
    SignInRefusal::Unavailable(e.to_string()).into()
}

/// An account whose password the sign-in verified.
pub struct Verified<A> {
    pub account: A,
    /// The password the sign-in proved, for the session it creates
    /// (`GrantStore::create_session_atomic`): a reset committed meanwhile
    /// refuses that session.
    pub proved_by: CredentialFence,
}

/// The identifier a decoy answers under: stable per principal, so a repeated
/// start for an unknown principal looks like one for a known one.
fn decoy_credential_id(principal: &str) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"sid-fake-credential-id:");
    hasher.update(principal.as_bytes());
    hasher.finalize().to_vec()
}

/// Answer a start that cannot succeed exactly like a real one: a decoy
/// OPAQUE response and a stored state that finish refuses like a wrong
/// password (RFC 9807 §10.9).
async fn decoy_start<H: PasswordSignInHost>(
    host: &H,
    principal: &str,
    credential_request: &[u8],
    identity: String,
    owner: Option<H::Owner>,
) -> Result<Started, H::Error> {
    let credential_response = host
        .opaque()
        .fake_login_start(credential_request, &decoy_credential_id(principal))
        .map_err(|e| {
            // A malformed request fails here as it would on a real account:
            // the same answer either way.
            warn!("OPAQUE fake login start failed: {}", e);
            PasswordSignInError::AuthenticationFailed
        })?;
    answer(host, &identity, credential_response, |attempt| {
        PendingSignIn::Decoy { owner, attempt }
    })
    .await
}

/// Start a sign-in of `principal`. A start that cannot succeed is answered
/// like a real one (a decoy), never refused early. Each answer is one attempt
/// against the account when one holds the principal, else the principal; a
/// finish that proves the password takes it back.
pub async fn start<H: PasswordSignInHost>(
    host: &H,
    principal: &str,
    credential_request: &[u8],
) -> Result<Started, H::Error> {
    let owner = host.resolve(principal).await?;
    let identity = owner
        .as_ref()
        .map_or_else(|| principal.to_string(), ToString::to_string);
    if host
        .anomaly()
        .lockout_active(&identity)
        .await
        .map_err(unavailable::<H::Error>)?
    {
        return Err(too_many_attempts(host));
    }

    let Some(owner) = owner else {
        return decoy_start(host, principal, credential_request, identity, None).await;
    };

    let passwords = host
        .credentials()
        .get_credentials_by_profile(owner.clone(), Some(CredentialType::Opaque))
        .await
        .map_err(PasswordSignInError::Storage)?;
    // The store keeps at most one active password per account; revoked rows
    // stay for history and never authenticate.
    let Some(password) = passwords.iter().find(|c| c.status.is_active()) else {
        let imported = host
            .credentials()
            .get_credentials_by_profile(owner.clone(), Some(CredentialType::LegacyHash))
            .await
            .map_err(PasswordSignInError::Storage)?;
        if !imported.is_empty() {
            return Err(PasswordSignInError::MigrationRequired.into());
        }
        // An account without a password (passkey-only, provisioned) is
        // answered like an unknown principal.
        return decoy_start(host, principal, credential_request, identity, Some(owner)).await;
    };

    let credential_id = host.opaque_credential_identifier(password);
    let opened = host.stored_password(password).await?;
    let (credential_response, state) = host
        .opaque()
        // An ordinary sign-in has the empty context.
        .login_start(&opened.record, credential_request, &credential_id, &[])
        .map_err(|e| {
            warn!("OPAQUE login start failed for {}: {}", principal, e);
            PasswordSignInError::AuthenticationFailed
        })?;

    let credential_id = password.id;
    answer(host, &identity, credential_response, |attempt| {
        PendingSignIn::Password {
            state,
            owner,
            credential_id,
            credential_data: opened.stored,
            attempt,
        }
    })
    .await
}

/// Refuse the finish of `attempt` during a lockout it did not start itself:
/// the attempt that reached the limit is still one the limit admits.
async fn refuse_if_locked_out<H: PasswordSignInHost>(
    host: &H,
    attempt: &OpenAttempt,
) -> Result<(), H::Error> {
    if host
        .anomaly()
        .attempt_locked_out(attempt)
        .await
        .map_err(unavailable::<H::Error>)?
    {
        return Err(too_many_attempts(host));
    }
    Ok(())
}

/// Finish the sign-in `login` names: the account whose password
/// `finalization` proves, after its password is marked used. A lockout is
/// checked before the password, so during one a right and a wrong password
/// get the same answer. The start counted the attempt: a wrong password
/// leaves it counted, a right one takes it back.
pub async fn finish<H: PasswordSignInHost>(
    host: &H,
    login: &OpaqueLoginId,
    finalization: &[u8],
) -> Result<Verified<H::Account>, H::Error> {
    let pending = match host.pending().take(&login.into_uuid().into()).await {
        Ok(pending) => pending.ok_or(PasswordSignInError::Expired)?,
        // A state this build cannot read (an earlier build's, without the
        // password's stored form to fence on) is spent: the client starts
        // again, as after an expiry.
        Err(ChallengeStoreError::Encoding(_)) => return Err(PasswordSignInError::Expired.into()),
        Err(e) => return Err(PasswordSignInError::from(e).into()),
    };
    let (state, owner, credential_id, credential_data, attempt) = match pending {
        PendingSignIn::Password {
            state,
            owner,
            credential_id,
            credential_data,
            attempt,
        } => (state, owner, credential_id, credential_data, attempt),
        PendingSignIn::Decoy { owner, attempt } => {
            // A lockout reached while this attempt was in flight answers the
            // same here as for a real account.
            refuse_if_locked_out(host, &attempt).await?;
            host.record_wrong_password(owner.as_ref()).await?;
            return Err(PasswordSignInError::AuthenticationFailed.into());
        }
    };
    refuse_if_locked_out(host, &attempt).await?;

    if let Err(e) = host.opaque().login_finish(&state, finalization, &[]) {
        warn!("OPAQUE login finish failed: {}", e);
        host.record_wrong_password(Some(&owner)).await?;
        return Err(PasswordSignInError::AuthenticationFailed.into());
    }
    // Before the sign-in rules run: they judge the attempts of others, not
    // this one. The state was taken above, so no other finish repeats it.
    host.anomaly()
        .attempt_succeeded(&attempt)
        .await
        .map_err(unavailable::<H::Error>)?;

    // An account removed while the sign-in was in flight signs nobody in.
    let account = host
        .account(&owner)
        .await?
        .ok_or(PasswordSignInError::AuthenticationFailed)?;

    // The password this sign-in used must still be active: one revoked while
    // the sign-in was in flight neither signs in nor comes back to active.
    let still_active = host
        .credentials()
        .mark_credential_used(
            credential_id,
            sid_core::models::MutationContext::from(AuditEntry::user(
                owner.to_string(),
                "credential.used",
                credential_id.0.to_string(),
            ))
            .for_purpose(sid_core::models::MutationPurpose::SignIn),
        )
        .await
        .map_err(PasswordSignInError::Storage)?;
    if !still_active {
        return Err(PasswordSignInError::AuthenticationFailed.into());
    }
    let data = current_form(host, credential_id, credential_data).await?;
    Ok(Verified {
        account,
        proved_by: CredentialFence {
            id: credential_id,
            data,
        },
    })
}

/// The stored form to fence on: the store's current one when it holds the
/// same record as `read` (another reader resealed it after the start), else
/// `read`, which a changed password no longer matches.
async fn current_form<H: PasswordSignInHost>(
    host: &H,
    id: CredentialId,
    read: CredentialData,
) -> Result<CredentialData, H::Error> {
    use subtle::ConstantTimeEq;
    let Some(current) = host
        .credentials()
        .get_credential(id)
        .await
        .map_err(PasswordSignInError::Storage)?
    else {
        return Ok(read);
    };
    if current.data == read {
        return Ok(read);
    }
    let mut as_read = current.clone();
    as_read.data = read.clone();
    let then = host.stored_password(&as_read).await?;
    let now = host.stored_password(&current).await?;
    if bool::from(then.record.data.ct_eq(&now.record.data)) {
        Ok(now.stored)
    } else {
        Ok(read)
    }
}

#[cfg(test)]
mod tests;
