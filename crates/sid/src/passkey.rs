// SPDX-License-Identifier: AGPL-3.0-only
//! Passkeys (WebAuthn): binding one to the caller's own account under its
//! session's authority, and signing in with one, by an identifier or by the
//! authenticator's discoverable credential, as a first factor under the
//! login requirements.

use std::sync::Arc;

use sid_authn::caller::Caller;
use sid_authn::challenge_store::ChallengeStore;
use sid_authn::credential_enrollment::EnrollmentError;
use sid_authn::login_policy::LoginPolicySource;
use sid_authn::second_factor::pending::{RegistrationCompletion, RegistrationStart};
use sid_authn::sign_in_delivery::{CeremonyClient, SignedIn};
use sid_authn::sign_in_security::SignInRefusal;
use sid_authn::webauthn::{
    ChallengeKey, DiscoverableAssertionResponse, RegisteredPasskey, RegistrationResponse,
    VerifiedAssertion, WebAuthnServer,
};
use sid_core::Error as SidError;
use sid_core::models::{
    ActorFence, AuditEntry, CeremonyKey, Credential, CredentialFence, CredentialType,
    MutationContext, MutationPurpose, Profile, ProfileId, Session, SessionId, WebAuthnUserHandle,
};
use sid_plugin::storage::StorageBackend;
use sid_proto::sid::v1::{
    PasskeyRegistrationStartResponse, WebAuthnAuthenticationStartRequest,
    WebAuthnAuthenticationStartResponse, WebAuthnRegistrationFinishRequest,
    WebAuthnRegistrationFinishResponse, WebAuthnRegistrationStartResponse,
};
use tracing::{info, warn};

use crate::sign_in::{AttemptContext, FirstFactorSignedIn, LoginMethod, SignIn, SignInError};

/// Why a passkey ceremony is refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum PasskeyError {
    #[error("{field}: {reason}")]
    InvalidField {
        field: &'static str,
        reason: &'static str,
    },
    /// The caller's profile is gone.
    #[error("profile not found")]
    ProfileNotFound(ProfileId),
    /// The `ceremony` (`passkey registration`, `passkey sign-in`) is
    /// unknown, expired or another profile's; it starts again.
    #[error("the {0} expired")]
    Expired(&'static str),
    /// The assertion does not sign anyone in; one answer whatever the
    /// reason, so it tells nothing about the account.
    #[error("authentication failed")]
    AuthenticationFailed,
    /// The caller's session may not bind a passkey now.
    #[error(transparent)]
    Enrollment(#[from] EnrollmentError),
    /// The pending sign-in does not owe a passkey registration now: it owes
    /// another factor first, or nothing more.
    #[error("the sign-in does not owe a passkey registration now")]
    RegistrationNotOwed,
    /// The sign-in rules, its counters or its kept state refused.
    #[error(transparent)]
    SignIn(#[from] SignInError),
    #[error("store: {0}")]
    Store(#[from] SidError),
    /// A failure of this installation; its cause is in the log.
    #[error("internal error")]
    Internal,
}

fn internal(operation: &'static str, cause: impl std::fmt::Display) -> PasskeyError {
    tracing::error!(operation, error = %cause, "internal failure");
    PasskeyError::Internal
}

/// The registration response `credential` carries, or the refusal naming it.
fn registration_response(credential: &[u8]) -> Result<RegistrationResponse, PasskeyError> {
    RegistrationResponse::parse(credential).map_err(|_| PasskeyError::InvalidField {
        field: "credential",
        reason: "not a WebAuthn registration response",
    })
}

/// The profile's passkeys that may still sign in (revoked ones never do).
pub async fn active(
    storage: &dyn StorageBackend,
    profile_id: ProfileId,
) -> sid_core::Result<Vec<Credential>> {
    Ok(storage
        .get_credentials_by_profile(profile_id, Some(CredentialType::WebAuthn))
        .await?
        .into_iter()
        .filter(|c| c.status.is_active())
        .collect())
}

/// Record a successful assertion on the passkey that made it (see
/// [`sid_authn::webauthn::record_passkey_use`]): a lost race or a revoked
/// passkey fails the sign-in. Returns the RFC 8176 method of the key and the
/// fence that proved this sign-in's first factor.
pub async fn record_use(
    storage: &dyn StorageBackend,
    passkeys: &[Credential],
    verified: &VerifiedAssertion,
) -> Result<(&'static str, CredentialFence), PasskeyError> {
    sid_authn::webauthn::record_passkey_use(storage, passkeys, verified)
        .await?
        .map(|fence| (verified.key_amr, fence))
        .ok_or(PasskeyError::AuthenticationFailed)
}

/// A passkey sign-in's assertion, parsed: a discoverable credential naming
/// its account by user handle. Which login it must belong to, if any, is
/// bound to its ceremony at start.
pub struct Assertion(DiscoverableAssertionResponse);

impl Assertion {
    /// The assertion `credential` carries.
    pub fn parse(credential: &[u8]) -> Result<Self, PasskeyError> {
        DiscoverableAssertionResponse::parse(credential)
            .map(Self)
            .map_err(|_| PasskeyError::InvalidField {
                field: "credential",
                reason: "not a WebAuthn assertion",
            })
    }

    /// The ceremony the assertion answers: its start's `challenge`, taken
    /// from the assertion's own challenge.
    pub fn ceremony(&self) -> Result<ChallengeKey, PasskeyError> {
        self.0
            .state_key()
            .map_err(|_| PasskeyError::Expired("passkey sign-in"))
    }
}

/// Passkey ceremonies at one relying party, with the ceremonies started and
/// not yet finished.
pub struct Passkeys {
    /// None on an installation without a relying party (one reached only at
    /// an IP address, which is no RP ID: WebAuthn Level 3 §4): every
    /// ceremony is then refused before it reads or writes anything.
    webauthn: Option<Arc<WebAuthnServer>>,
    /// The profile each started ceremony binds a passkey to or signs in:
    /// only that profile may finish it.
    ceremonies: ChallengeStore<ProfileId>,
    /// The registration context each started first-passkey ceremony
    /// belongs to: only that registration may finish it.
    first_passkeys: ChallengeStore<CeremonyKey<'static>>,
    /// The login each started sign-in was given, or none: a named sign-in
    /// finishes only for the account that login resolves to.
    sign_ins: ChallengeStore<Option<String>>,
    /// The account and the pending sign-in each started registration of an
    /// owed passkey belongs to: only that pending context may finish it,
    /// for that account.
    pending_bindings: ChallengeStore<(ProfileId, SessionId)>,
}

/// How long a started ceremony may be finished.
const CEREMONY_TTL: std::time::Duration = std::time::Duration::from_secs(300);

impl Passkeys {
    /// Ceremonies of `webauthn`, kept in `ceremonies` sealed by `keys`.
    pub fn new(
        webauthn: Option<Arc<WebAuthnServer>>,
        ceremonies: Arc<dyn sid_plugin::CeremonyStateStore>,
        keys: Arc<dyn sid_keys::KeyManager>,
    ) -> Self {
        Self {
            webauthn,
            first_passkeys: ChallengeStore::new(
                ceremonies.clone(),
                keys.clone(),
                "webauthn-first-passkey",
                CEREMONY_TTL,
            ),
            sign_ins: ChallengeStore::new(
                ceremonies.clone(),
                keys.clone(),
                "webauthn-sign-in",
                CEREMONY_TTL,
            ),
            pending_bindings: ChallengeStore::new(
                ceremonies.clone(),
                keys.clone(),
                "webauthn-pending-binding",
                CEREMONY_TTL,
            ),
            ceremonies: ChallengeStore::new(ceremonies, keys, "webauthn-binding", CEREMONY_TTL),
        }
    }

    /// The relying party every user handle and passkey is scoped to, or the
    /// refusal of an installation that has none.
    pub fn relying_party(&self) -> Result<&WebAuthnServer, SignInError> {
        self.webauthn
            .as_deref()
            .ok_or(SignInError::PasskeysNotConfigured)
    }

    /// The refusal of an operation that ends in a ceremony at `page`, the
    /// origin of the browser page that asks for it, where none may run: made
    /// before anything is asked of the user. `None` is a caller that is no
    /// browser page, whose ceremony runs wherever it takes it.
    pub fn admit_page(&self, page: Option<&str>) -> Result<(), SignInError> {
        let relying_party = self.relying_party()?;
        if page.is_none_or(|origin| relying_party.admits_origin(origin)) {
            return Ok(());
        }
        Err(SignInError::PasskeysNotConfigured)
    }

    /// Start the first passkey of the registration whose context is
    /// `context`, for the account it will commit under `user_handle`, shown
    /// to the registrant as `name`. The account has no passkeys yet.
    pub async fn first_passkey_start(
        &self,
        context: &CeremonyKey<'static>,
        user_handle: WebAuthnUserHandle,
        name: &str,
    ) -> Result<PasskeyRegistrationStartResponse, PasskeyError> {
        let result = self
            .relying_party()?
            .registration_start::<ProfileId>(user_handle, name, &[])
            .await
            .map_err(|e| internal("start a first passkey", e))?;
        self.first_passkeys
            .insert(&result.state_key.key(), context)
            .await
            .map_err(SignInError::from)?;
        Ok(PasskeyRegistrationStartResponse {
            challenge: result.state_key.as_bytes().to_vec(),
            options: result.options,
        })
    }

    /// Verify the first passkey `credential` registers for the registration
    /// whose context is `context` and account handle `user_handle`: the
    /// ceremony must be that registration's own and the passkey must carry
    /// that handle (WebAuthn Level 3 §7.1). The record is the caller's to
    /// commit with the account.
    pub async fn first_passkey_finish(
        &self,
        context: &CeremonyKey<'_>,
        user_handle: WebAuthnUserHandle,
        credential: &[u8],
    ) -> Result<RegisteredPasskey, PasskeyError> {
        let relying_party = self.relying_party()?;
        let credential =
            RegistrationResponse::parse(credential).map_err(|_| PasskeyError::InvalidField {
                field: "credential",
                reason: "not a WebAuthn registration response",
            })?;
        // Another registration's ceremony reads as expired.
        let expired = || PasskeyError::Expired("passkey registration");
        let state_key = credential.state_key().map_err(|_| expired())?;
        let started_by = self
            .first_passkeys
            .take(&state_key.key())
            .await
            .map_err(SignInError::from)?
            .ok_or_else(expired)?;
        if started_by != *context {
            return Err(expired());
        }
        let passkey = relying_party
            .registration_finish(&credential)
            .await
            .map_err(|e| match e {
                SidError::AuthenticationFailed(_) => {
                    warn!("first passkey registration failed: {}", e);
                    PasskeyError::InvalidField {
                        field: "credential",
                        reason: "the passkey registration does not verify",
                    }
                }
                other => internal("finish a first passkey", other),
            })?;
        if passkey.user_handle != user_handle {
            return Err(PasskeyError::InvalidField {
                field: "credential",
                reason: "the passkey was created for another account",
            });
        }
        Ok(passkey)
    }

    /// Refuse unless `caller`'s own interactive session may bind a passkey
    /// now, against the stored session and the account's credentials, with
    /// a passkey counted as a second factor as the policy `login_policy`
    /// states it.
    async fn binding_authority(
        &self,
        sign_in: &SignIn,
        login_policy: &dyn LoginPolicySource,
        caller: &Caller,
    ) -> Result<(), PasskeyError> {
        let passkey_satisfies_mfa = crate::sign_in::organization_requirements(login_policy)
            .await?
            .passkey_satisfies_mfa;
        Ok(sid_authn::credential_enrollment::authorize(
            sign_in.storage().as_ref(),
            caller,
            CredentialType::WebAuthn,
            passkey_satisfies_mfa,
        )
        .await?)
    }

    /// Start binding a passkey to `caller`'s own account: the account's
    /// passkeys are excluded, so one authenticator does not register twice.
    pub async fn registration_start(
        &self,
        sign_in: &SignIn,
        login_policy: &dyn LoginPolicySource,
        caller: &Caller,
    ) -> Result<WebAuthnRegistrationStartResponse, PasskeyError> {
        self.relying_party()?;
        self.binding_authority(sign_in, login_policy, caller)
            .await?;
        let result = self
            .creation_options(sign_in, caller.profile_id, MutationPurpose::Change)
            .await?;
        // Only the profile that started the ceremony may finish it.
        self.ceremonies
            .insert(&result.state_key.key(), &caller.profile_id)
            .await
            .map_err(SignInError::from)?;
        Ok(WebAuthnRegistrationStartResponse {
            challenge: result.state_key.as_bytes().to_vec(),
            options: result.options,
        })
    }

    /// Start registering the passkey the pending sign-in `pending` owes:
    /// only while its authentication so far meets everything but that
    /// registration, under the requirements `login_policy` states. The
    /// ceremony is bound to that pending context and its account. Once that
    /// registration stored its passkey, the step still owed is the answer.
    pub async fn pending_registration_start(
        &self,
        sign_in: &SignIn,
        login_policy: &dyn LoginPolicySource,
        pending: &Session,
    ) -> Result<WebAuthnRegistrationStartResponse, PasskeyError> {
        self.relying_party()?;
        let step = sign_in.registration_start(login_policy, pending).await?;
        // A password replaced since the first factor, or a factor kept for
        // the context and revoked since, binds nothing, and is refused as
        // such whatever the step.
        sign_in.proofs_hold(pending).await?;
        match step {
            RegistrationStart::Register => {}
            // Named as a repeated Finish names it.
            RegistrationStart::StepUpOwed(unmet) => {
                return Err(SignInError::Rules(SignInRefusal::StepUp(unmet)).into());
            }
            RegistrationStart::NotOwed => return Err(PasskeyError::RegistrationNotOwed),
        }
        let result = self
            .creation_options(sign_in, pending.profile_id, MutationPurpose::SignIn)
            .await?;
        self.pending_bindings
            .insert(&result.state_key.key(), &(pending.profile_id, pending.id))
            .await
            .map_err(SignInError::from)?;
        Ok(WebAuthnRegistrationStartResponse {
            challenge: result.state_key.as_bytes().to_vec(),
            options: result.options,
        })
    }

    /// Finish registering the passkey the pending sign-in `pending` owes,
    /// then complete that sign-in under the requirements in force, delivered
    /// to `client` (the refresh generation bound to `native_key` when a
    /// native client proved one). The ceremony must be this context's own.
    /// A sign-in whose passkey an earlier Finish of it already stored (its
    /// answer lost) registers nothing more: it completes when its evidence
    /// suffices, and otherwise is answered with the step it still owes. A
    /// sign-in that registered none and owes none (a factor owed first, or
    /// the second factor an anomaly asks) is refused: not owing a
    /// registration never lets a pending sign-in complete.
    pub async fn pending_registration_finish(
        &self,
        sign_in: &SignIn,
        login_policy: &dyn LoginPolicySource,
        pending: Session,
        client: CeremonyClient,
        native_key: Option<&str>,
        request: WebAuthnRegistrationFinishRequest,
    ) -> Result<(WebAuthnRegistrationFinishResponse, SignedIn), PasskeyError> {
        self.relying_party()?;
        if !sign_in.may_register_passkey(login_policy, &pending).await? {
            // Only the passkey this sign-in's own registration named and
            // bound lets it go on here: one another context registered for
            // the account is no answer of this sign-in.
            if !sign_in
                .registered_own_passkey(login_policy, &pending)
                .await?
            {
                // A proof that no longer holds is refused as such. A sign-in
                // whose own registration committed is delivered again above,
                // although the code that paid for it is spent.
                sign_in.proofs_hold(&pending).await?;
                return Err(PasskeyError::RegistrationNotOwed);
            }
            let signed_in = match sign_in
                .complete_registration(login_policy, pending, client, native_key, None)
                .await?
            {
                RegistrationCompletion::SignedIn(signed_in) => signed_in,
                // Binding nothing, the completion never binds alone.
                RegistrationCompletion::BindAlone { unmet, .. } => {
                    return Err(SignInError::Rules(SignInRefusal::StepUp(unmet)).into());
                }
            };
            return Ok((
                WebAuthnRegistrationFinishResponse {
                    credential_id: None,
                    session_id: Some(signed_in.session_id.into()),
                    expires_in: Some(signed_in.expires_in),
                },
                signed_in,
            ));
        }
        let credential = registration_response(&request.credential)?;
        let expired = || PasskeyError::Expired("passkey registration");
        let state_key = credential.state_key().map_err(|_| expired())?;
        let started_by = self
            .pending_bindings
            .take(&state_key.key())
            .await
            .map_err(SignInError::from)?
            .ok_or_else(expired)?;
        // Another context's or another account's ceremony reads as expired.
        if started_by != (pending.profile_id, pending.id) {
            return Err(expired());
        }
        // A password replaced since the first factor, or a factor kept for
        // the context and revoked since, binds nothing: a passkey it chose
        // would stay a way into the account. The write holds only while the
        // pending sign-in is still live.
        sign_in.proofs_hold(&pending).await?;
        let passkey = self
            .verified_passkey(pending.profile_id, &credential, request.label)
            .await?;
        let stored = passkey.id.0;
        // Named before it is bound, so a repeated Finish of this context
        // finds its own passkey and no other.
        sign_in.registers(&pending, passkey.id).await?;
        // Where what the context proved completes the sign-in with this
        // passkey on the account, the passkey is bound by that completion:
        // one commit holds the first factor and the kept factor (a code's
        // spend included) as they proved, and a proof gone by then leaves no
        // passkey and no session.
        let completed = sign_in
            .complete_registration(
                login_policy,
                pending.clone(),
                client,
                native_key,
                Some(passkey.clone()),
            )
            .await?;
        let signed_in = match completed {
            RegistrationCompletion::SignedIn(signed_in) => signed_in,
            // What the context proved meets everything but the registration
            // and the account with the passkey asks its first assertion next:
            // the passkey is bound alone, under the proof the decision read
            // as a condition of the write, and the step-up is the answer.
            RegistrationCompletion::BindAlone {
                condition,
                assignment,
                unmet,
            } => {
                self.store_passkey(
                    sign_in,
                    &passkey,
                    MutationPurpose::SignIn,
                    Some(ActorFence::Session {
                        session: pending.id,
                        profile: pending.profile_id,
                        fresh_until: None,
                        assignment,
                    }),
                    condition,
                )
                .await
                .map_err(|e| match e {
                    // The proof no longer held at the write: refused as the
                    // checks before it refuse it.
                    PasskeyError::Store(SidError::Fenced(_)) => {
                        PasskeyError::from(SignInError::Fenced)
                    }
                    e => e,
                })?;
                return Err(SignInError::Rules(SignInRefusal::StepUp(unmet)).into());
            }
        };
        Ok((
            WebAuthnRegistrationFinishResponse {
                credential_id: crate::wire::stored_id::<sid_ids::CredentialId, _>(stored)
                    .map_err(|e| internal("stored identifier", e))?,
                session_id: Some(signed_in.session_id.into()),
                expires_in: Some(signed_in.expires_in),
            },
            signed_in,
        ))
    }

    /// Creation options for a new passkey of `profile_id`, excluding its
    /// passkeys so one authenticator does not register twice; the account
    /// handle a first registration creates is written under `purpose`.
    async fn creation_options(
        &self,
        sign_in: &SignIn,
        profile_id: ProfileId,
        purpose: MutationPurpose,
    ) -> Result<sid_authn::webauthn::CeremonyStart, PasskeyError> {
        let relying_party = self.relying_party()?;
        let storage = sign_in.storage();
        let profile = storage
            .get_profile(profile_id)
            .await?
            .ok_or(PasskeyError::ProfileNotFound(profile_id))?;
        let existing = active(storage.as_ref(), profile.id).await?;

        // The profile's account handle at this RP: created by its first
        // authorized enrollment and kept for every later passkey.
        let user_handle = storage
            .ensure_webauthn_user_handle(
                profile.id,
                relying_party.rp_id(),
                WebAuthnUserHandle(rand::random()),
                MutationContext::from(AuditEntry::user(
                    profile.id.to_string(),
                    "webauthn.user_handle",
                    profile.id.to_string(),
                ))
                .for_purpose(purpose),
            )
            .await?;
        relying_party
            .registration_start(
                user_handle,
                profile.username.as_deref().unwrap_or(""),
                &existing,
            )
            .await
            .map_err(|e| internal("start passkey registration", e))
    }

    /// Verify the registration `credential` and store its passkey for
    /// `profile_id` with `label`, under `purpose`: a change of the account
    /// in its own session, a step of signing in for a verified pending
    /// sign-in. The stored credential's id.
    async fn bind(
        &self,
        sign_in: &SignIn,
        profile_id: ProfileId,
        credential: &RegistrationResponse,
        label: Option<String>,
        purpose: MutationPurpose,
        fence: Option<ActorFence>,
    ) -> Result<uuid::Uuid, PasskeyError> {
        let passkey = self.verified_passkey(profile_id, credential, label).await?;
        self.store_passkey(sign_in, &passkey, purpose, fence, None)
            .await?;
        Ok(passkey.id.0)
    }

    /// Store the verified `passkey` under `purpose`, while `fence` holds and
    /// the credential `condition` names still holds exactly as read.
    async fn store_passkey(
        &self,
        sign_in: &SignIn,
        passkey: &Credential,
        purpose: MutationPurpose,
        fence: Option<ActorFence>,
        condition: Option<sid_core::models::CredentialSpend>,
    ) -> Result<(), PasskeyError> {
        let ctx = MutationContext::from(AuditEntry::user(
            passkey.profile_id.to_string(),
            "credential.save",
            passkey.id.0.to_string(),
        ))
        .for_purpose(purpose);
        let ctx = match fence {
            Some(fence) => ctx.fenced_by(fence),
            None => ctx,
        };
        let ctx = match condition {
            Some(condition) => ctx.spending(condition),
            None => ctx,
        };
        sign_in.storage().create_credential(passkey, ctx).await?;
        info!(
            "Registered passkey {} for profile {}",
            passkey.id.0, passkey.profile_id
        );
        Ok(())
    }

    /// The passkey the registration `credential` creates for `profile_id`
    /// with `label`, verified and not yet stored.
    async fn verified_passkey(
        &self,
        profile_id: ProfileId,
        credential: &RegistrationResponse,
        label: Option<String>,
    ) -> Result<Credential, PasskeyError> {
        let passkey = self
            .relying_party()?
            .registration_finish(credential)
            .await
            .map_err(|e| match e {
                SidError::AuthenticationFailed(_) => {
                    warn!("WebAuthn registration finish failed: {}", e);
                    PasskeyError::InvalidField {
                        field: "credential",
                        reason: "the passkey registration does not verify",
                    }
                }
                other => internal("finish passkey registration", other),
            })?;
        Ok(Credential::new(
            profile_id,
            CredentialType::WebAuthn,
            passkey.data,
            Some(label.unwrap_or_else(|| "Passkey".to_string())),
        ))
    }

    /// Finish binding the passkey `request` registers to `caller`'s account:
    /// the ceremony must be the caller's own, and the session's authority is
    /// checked again (the account may have changed since the start).
    pub async fn registration_finish(
        &self,
        sign_in: &SignIn,
        login_policy: &dyn LoginPolicySource,
        caller: &Caller,
        request: WebAuthnRegistrationFinishRequest,
    ) -> Result<WebAuthnRegistrationFinishResponse, PasskeyError> {
        self.relying_party()?;
        let profile_id = caller.profile_id;
        let credential = registration_response(&request.credential)?;
        // Another profile's pending ceremony reads as expired.
        let expired = || PasskeyError::Expired("passkey registration");
        let state_key = credential.state_key().map_err(|_| expired())?;
        let started_by = self
            .ceremonies
            .take(&state_key.key())
            .await
            .map_err(SignInError::from)?
            .ok_or_else(expired)?;
        if started_by != profile_id {
            return Err(expired());
        }
        self.binding_authority(sign_in, login_policy, caller)
            .await?;
        let stored = self
            .bind(
                sign_in,
                profile_id,
                &credential,
                request.label,
                MutationPurpose::Change,
                None,
            )
            .await?;
        Ok(WebAuthnRegistrationFinishResponse {
            credential_id: crate::wire::stored_id::<sid_ids::CredentialId, _>(stored)
                .map_err(|e| internal("stored identifier", e))?,
            // A registration in the account's own session changes no session.
            session_id: None,
            expires_in: None,
        })
    }

    /// Start a public passkey sign-in: discoverable request options with a
    /// fresh challenge, the same for any login and for none. No account is
    /// looked up and none of its passkeys is listed, so the answer tells
    /// nothing about the login before a proof (WebAuthn L3 §14.6.2). The
    /// login as entered, or its absence, is bound to the ceremony and
    /// resolved at finish.
    pub async fn authentication_start(
        &self,
        request: WebAuthnAuthenticationStartRequest,
    ) -> Result<WebAuthnAuthenticationStartResponse, PasskeyError> {
        let started = self
            .relying_party()?
            .discoverable_authentication_start()
            .await
            .map_err(|e| internal("start passkey sign-in", e))?;
        self.sign_ins
            .insert(&started.state_key.key(), &request.principal)
            .await
            .map_err(SignInError::from)?;
        Ok(WebAuthnAuthenticationStartResponse {
            challenge: started.state_key.as_bytes().to_vec(),
            options: started.options,
        })
    }

    /// Finish a passkey sign-in with `assertion`: the ceremony it answers is
    /// consumed, the assertion verified against the account's passkeys and
    /// the asserting passkey's use recorded (a refused assertion counts as a
    /// failed sign-in from `client_ip`), then the account signs in to
    /// `client` as a first factor under the requirements `login_policy`
    /// states, pending its second factor when one is owed. A native client
    /// that proved the application key `native_key` for this ceremony gets
    /// its refresh generation.
    #[allow(clippy::too_many_arguments)]
    pub async fn authentication_finish(
        &self,
        sign_in: &SignIn,
        login_policy: &dyn LoginPolicySource,
        assertion: Assertion,
        client: CeremonyClient,
        client_ip: Option<std::net::IpAddr>,
        context: AttemptContext<'_>,
        native_key: Option<&str>,
    ) -> Result<FirstFactorSignedIn, PasskeyError> {
        let relying_party = self.relying_party()?;
        let storage = sign_in.storage();
        let state_key = assertion.ceremony()?;
        // The login the ceremony was started with, or none; consumed here
        // (single use). Nothing the finish request carries replaces it.
        let login = self
            .sign_ins
            .take(&state_key.key())
            .await
            .map_err(SignInError::from)?
            .ok_or(PasskeyError::Expired("passkey sign-in"))?;
        let response = assertion.0;
        // The returned handle names an account only through the stored
        // association at this RP; an unknown one authenticates nobody and
        // creates nothing.
        let user_handle = response.user_handle();
        let asserted = storage
            .get_profile_by_webauthn_user_handle(relying_party.rp_id(), user_handle)
            .await?;
        let profile = match login {
            // A named sign-in finishes only for the account its login
            // resolves to now; a key of another account is refused like an
            // invalid proof for this one.
            Some(login) => {
                let named = resolve(sign_in, &login).await?;
                if asserted != Some(named.id) {
                    sign_in
                        .record_failed_login(&named.id.to_string(), client_ip)
                        .await?;
                    return Err(PasskeyError::AuthenticationFailed);
                }
                named
            }
            None => storage
                .get_profile(asserted.ok_or(PasskeyError::AuthenticationFailed)?)
                .await?
                .ok_or(PasskeyError::AuthenticationFailed)?,
        };
        let passkeys = active(storage.as_ref(), profile.id).await?;
        let finished = relying_party
            .discoverable_authentication_finish(&response, user_handle, &passkeys)
            .await;
        let verified = match finished {
            Ok(verified) => verified,
            Err(SidError::AuthenticationFailed(why)) => {
                warn!("WebAuthn authentication failed: {why}");
                sign_in
                    .record_failed_login(&profile.id.to_string(), client_ip)
                    .await?;
                return Err(PasskeyError::AuthenticationFailed);
            }
            Err(other) => return Err(internal("finish passkey sign-in", other)),
        };
        let (key_amr, proved_by) = record_use(storage.as_ref(), &passkeys, &verified).await?;

        let method = LoginMethod::Passkey {
            user_verified: verified.user_verified,
            key_amr,
        };
        let signed_in = sign_in
            .sign_in_first_factor(
                login_policy,
                &profile,
                method,
                crate::sign_in::completions::Completer {
                    client,
                    client_ip,
                    context,
                },
                native_key,
                // The asserting passkey, as it holds after this use, fences
                // the session's commit (or the pending context's completion).
                crate::sign_in::ProvedFirstFactor::Credential(&proved_by),
            )
            .await?;
        info!("WebAuthn login for profile {}", profile.id);
        Ok(signed_in)
    }
}

/// The active account `identifier` signs in to, or the same refusal as a
/// failed assertion whatever keeps it from resolving.
async fn resolve(sign_in: &SignIn, identifier: &str) -> Result<Profile, PasskeyError> {
    sign_in
        .resolve_profile(identifier)
        .await?
        .ok_or(PasskeyError::AuthenticationFailed)
}

#[cfg(test)]
mod tests;
