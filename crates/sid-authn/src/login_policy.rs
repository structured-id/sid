// SPDX-License-Identifier: AGPL-3.0-only
//! What an authentication must have achieved before a session is admitted or
//! an authorization code issued over it: a minimum assurance, the methods it
//! used (`amr`, RFC 8176) and how long ago it happened. A host reads them
//! from its policy through a [`LoginPolicySource`], a read-only data source;
//! this installation's fixed baseline is one. The evaluation here is the one
//! shared check every sign-in and authorization runs, with the unmet
//! requirements named by kind. A host whose policy changes over time states
//! the fence its requirements were read under, so the session or code commits
//! only while they are still current.

use std::collections::BTreeSet;
use std::time::Duration;

use async_trait::async_trait;
use jiff::Timestamp;
use sid_core::models::ActorFence;
use sid_core::models::oauth2_client::OAuth2Client;
use sid_core::models::security_policy::{EnforcementMode, MfaEnforcement, SecurityPolicy};
use sid_core::models::session::{AuthLevel, Session};
use sid_plugin::CredentialStore;

use crate::anomaly::RuleReaction;

/// The requirements an admitted authentication must meet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginRequirements {
    /// The lowest assurance in force.
    pub min_acr: AuthLevel,
    /// Methods the authentication must have used, every one of them.
    pub required_amr: BTreeSet<String>,
    /// The longest time since the authentication itself; none bounds only
    /// what the session's own validity bounds.
    pub max_authentication_age: Option<Duration>,
    /// How an unmet requirement is enforced.
    pub enforcement: EnforcementMode,
    /// What a new device from a new address asks of a sign-in.
    pub new_device: RuleReaction,
    /// The policy state these were read under: what is decided on them
    /// commits only while it holds. None for a policy that never changes.
    pub fence: Option<ActorFence>,
    /// Whether the policy requires multi-factor authentication: `Required`
    /// needs standard assurance whatever `min_acr` and `required_amr` say.
    pub mfa: MfaEnforcement,
    /// Whether a passkey ceremony with user verification satisfies MFA, so
    /// an account's enabled passkey establishes standard protection.
    pub passkey_satisfies_mfa: bool,
    /// The assurance the credential owner's own enabled protection requires
    /// (see [`Self::for_account`]): standard once a second factor or a
    /// passkey that satisfies MFA is active. Optional MFA makes setup
    /// voluntary, not the enabled protection skippable, and audit
    /// enforcement does not waive it.
    pub account_protection: AuthLevel,
    /// Whether the credential owner must hold an active passkey before a
    /// full session (passkey prompt mode `required`). A requirement on the
    /// account, not on the sign-in: [`Self::for_account`] clears it once the
    /// owner holds one, and no sign-in has to present that key for it.
    pub passkey_enrollment: bool,
}

/// The source could not state the requirements: nothing is admitted under
/// assumed ones.
#[derive(Debug, thiserror::Error)]
#[error("the login policy is unavailable: {0}")]
pub struct LoginPolicyUnavailable(pub String);

/// Where a host's login requirements come from.
#[async_trait]
pub trait LoginPolicySource: Send + Sync {
    /// The requirements of an authentication for the application `client_id`,
    /// or of the organization itself when no application is named yet (a
    /// sign-in admitted before it continues to one).
    async fn requirements(
        &self,
        client_id: Option<&str>,
    ) -> Result<LoginRequirements, LoginPolicyUnavailable>;
}

/// Whether a host admits an issuer's local sign-in from a page at a given
/// origin now. A hosted site's routing owner decides it from the site's
/// activated login domain: a hosted Community signs in locally only on its
/// delegated host, a hosted EE also on its shared-host entry while that
/// delegation is active (login-flows §2.4, §3.6). The same answer decides the
/// branches a sign-in page offers and whether a local ceremony started from
/// that page may start and complete, so a delegation withdrawn after the page
/// was shown refuses the ceremony.
#[async_trait]
pub trait LocalSignInAdmission: Send + Sync {
    /// Whether `issuer`'s local sign-in is admitted from a page at `page`.
    async fn admits(
        &self,
        issuer: &sid_core::models::OidcIssuer,
        page: &url::Origin,
    ) -> Result<bool, LoginPolicyUnavailable>;
}

/// A policy that never changes: the same requirements for every application,
/// with no fence.
#[derive(Debug, Clone)]
pub struct FixedLoginPolicy(LoginRequirements);

impl FixedLoginPolicy {
    /// The authentication requirements of `policy`.
    pub fn of(policy: &SecurityPolicy) -> Self {
        Self(LoginRequirements {
            min_acr: policy.auth.min_acr,
            required_amr: policy.auth.required_amr.iter().cloned().collect(),
            max_authentication_age: None,
            enforcement: policy.enforcement.mode,
            new_device: RuleReaction::StepUp,
            fence: None,
            mfa: policy.auth.mfa_enforcement,
            passkey_satisfies_mfa: policy.auth.passkey_satisfies_mfa,
            account_protection: AuthLevel::Basic,
            passkey_enrollment: policy.passkey_prompt.mode
                == sid_core::models::security_policy::PasskeyPromptMode::Required,
        })
    }
}

#[async_trait]
impl LoginPolicySource for FixedLoginPolicy {
    async fn requirements(
        &self,
        _client_id: Option<&str>,
    ) -> Result<LoginRequirements, LoginPolicyUnavailable> {
        Ok(self.0.clone())
    }
}

/// What an authentication did not meet, by kind.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Unmet {
    /// The assurance it must reach, when below.
    pub acr: Option<AuthLevel>,
    /// Methods it did not use.
    pub amr: Vec<String>,
    /// The authentication age it must not exceed, when it is older.
    pub max_authentication_age: Option<Duration>,
    /// Whether the account must still register a passkey: no further
    /// authentication meets this, only an enrollment.
    pub passkey_enrollment: bool,
}

impl Unmet {
    pub fn is_empty(&self) -> bool {
        self.acr.is_none()
            && self.amr.is_empty()
            && self.max_authentication_age.is_none()
            && !self.passkey_enrollment
    }

    /// Whether only the passkey enrollment is left: the authentication
    /// itself meets every requirement.
    pub fn only_enrollment(&self) -> bool {
        self.passkey_enrollment
            && self.acr.is_none()
            && self.amr.is_empty()
            && self.max_authentication_age.is_none()
    }
}

/// What the requirements decide about an authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginDecision {
    /// Met, or unmet under audit enforcement (`audited` is then not empty).
    Allow { audited: Unmet },
    /// The user authenticates further: each unmet requirement is named.
    StepUp(Unmet),
}

impl LoginRequirements {
    /// These requirements with `client`'s and the authorization request's
    /// (`acr_values`, OpenID Connect Core 1.0 §3.1.2.1): each field takes the
    /// stricter value (a higher level, more methods, a harder enforcement),
    /// never a weaker one.
    pub fn with_client(mut self, client: &OAuth2Client, requested: Option<AuthLevel>) -> Self {
        if let Some(level) = client.required_acr {
            self.min_acr = self.min_acr.max(level);
        }
        if let Some(level) = requested {
            self.min_acr = self.min_acr.max(level);
        }
        self.required_amr
            .extend(client.required_amr.iter().cloned());
        self.enforcement = self.enforcement.max(client.enforcement_mode);
        self
    }

    /// These requirements for an authentication of `owner`, with the
    /// protection its active sign-in factors establish in `store`, the
    /// credential owner: a pending enrollment is no protection, and a lost
    /// factor, still active, does not lower it.
    pub async fn for_account<S: CredentialStore + ?Sized>(
        mut self,
        store: &S,
        owner: S::Owner,
    ) -> sid_core::Result<Self> {
        // A revoked credential, which stores still list, establishes nothing.
        for credential in store.get_credentials_by_profile(owner, None).await? {
            if credential.status.is_active() {
                self = self.with_credential(&credential);
            }
        }
        Ok(self)
    }

    /// These requirements for an authentication of `profile` at this
    /// installation: as [`Self::for_account`], and the record of an identity
    /// another installation vouches for, which keeps no credential here,
    /// owes no passkey. The account decides that, never its way in: an own
    /// Profile that returned through a trusted issuer owes the registration.
    pub async fn for_profile(
        self,
        storage: &dyn sid_plugin::StorageBackend,
        profile: sid_core::models::ProfileId,
    ) -> sid_core::Result<Self> {
        let mut requirements = self.for_account(storage, profile).await?;
        if requirements.passkey_enrollment
            && storage
                .get_profile(profile)
                .await?
                .is_some_and(|account| !account.profile_type.is_local())
        {
            requirements.passkey_enrollment = false;
        }
        Ok(requirements)
    }

    /// These requirements with the active `credential` added to the
    /// account's factors: the protection it establishes, and a passkey meets
    /// the enrollment requirement. How a registration about to commit is
    /// judged as the account will stand with it.
    pub fn with_credential<O>(mut self, credential: &sid_core::models::Credential<O>) -> Self {
        let established = crate::credential_enrollment::established_assurance(
            std::slice::from_ref(credential),
            self.passkey_satisfies_mfa,
        );
        self.account_protection = self.account_protection.max(established);
        if credential.credential_type == sid_core::models::CredentialType::WebAuthn {
            self.passkey_enrollment = false;
        }
        self
    }

    /// The assurance the policy itself requires: its minimum, and standard
    /// when it requires MFA.
    fn policy_assurance(&self) -> AuthLevel {
        match self.mfa {
            MfaEnforcement::Required => self.min_acr.max(AuthLevel::Standard),
            MfaEnforcement::Optional | MfaEnforcement::Adaptive => self.min_acr,
        }
    }

    /// What `session`'s authentication leaves unmet at `now`: the level in
    /// force then (a lapsed step-up no longer counts), the methods it used and
    /// its age from when it happened.
    pub fn unmet<O>(&self, session: &Session<O>, now: Timestamp) -> Unmet {
        let assurance = session.assurance_at(now);
        let required = self.policy_assurance().max(self.account_protection);
        let acr = (assurance < required).then_some(required);
        let amr = self
            .required_amr
            .iter()
            .filter(|m| !session.amr.contains(m))
            .cloned()
            .collect();
        let max_authentication_age = self.max_authentication_age.filter(|max| {
            authentication_age(session.authenticated_at, now).is_none_or(|age| age > *max)
        });
        Unmet {
            acr,
            amr,
            max_authentication_age,
            passkey_enrollment: self.passkey_enrollment,
        }
    }

    /// Whether `session`'s authentication, completed by a further factor
    /// that reaches `level` and uses `method` (RFC 8176), meets the
    /// authentication requirements at `now` by the same decision as
    /// [`Self::decide`]: audit enforcement lets the policy's unmet part pass
    /// once the account's protection is met. An owed passkey enrollment is
    /// not weighed: no factor meets it, so a factor that meets the rest is
    /// still offered and the enrollment follows it.
    pub fn met_with<O: Clone>(
        &self,
        session: &Session<O>,
        level: AuthLevel,
        method: &str,
        now: Timestamp,
    ) -> bool {
        let mut completed = session.clone();
        completed.assurance_level = completed.assurance_level.max(level);
        if !completed.amr.iter().any(|m| m == method) {
            completed.amr.push(method.to_string());
        }
        let authentication = Self {
            passkey_enrollment: false,
            ..self.clone()
        };
        matches!(
            authentication.decide(&completed, now),
            LoginDecision::Allow { .. }
        )
    }

    /// Whether `session`'s authentication itself meets the requirements at
    /// `now`, whatever an owed passkey enrollment: no further factor is
    /// needed, only the enrollment may be.
    pub fn authentication_met<O>(&self, session: &Session<O>, now: Timestamp) -> bool {
        let authentication = Self {
            passkey_enrollment: false,
            ..self.clone()
        };
        matches!(
            authentication.decide(session, now),
            LoginDecision::Allow { .. }
        )
    }

    /// The decision on `session` at `now`: met is allowed; unmet is a step-up
    /// under soft or hard enforcement and is allowed, but reported, under
    /// audit, except the account's own enabled protection, which audit does
    /// not waive.
    pub fn decide<O>(&self, session: &Session<O>, now: Timestamp) -> LoginDecision {
        let unmet = self.unmet(session, now);
        let protection_unmet = session.assurance_at(now) < self.account_protection;
        if unmet.is_empty() || (self.enforcement == EnforcementMode::Audit && !protection_unmet) {
            LoginDecision::Allow { audited: unmet }
        } else {
            LoginDecision::StepUp(unmet)
        }
    }
}

/// The session a local authentication of `owner` completing at `now` would
/// create, as the requirements see it before it exists: authenticated at
/// `now` itself, at `assurance` with `amr`.
pub fn local_authentication<O>(
    owner: O,
    assurance: AuthLevel,
    amr: &[String],
    now: Timestamp,
) -> Session<O> {
    let mut probe = Session::new(owner, None, now + jiff::SignedDuration::from_hours(1));
    probe.assurance_level = assurance;
    probe.amr = amr.to_vec();
    probe.authenticated_at = now;
    probe
}

/// How long ago `at` was at `now`; none when `at` is in the future, which no
/// authentication age can be trusted from.
fn authentication_age(at: Timestamp, now: Timestamp) -> Option<Duration> {
    Duration::try_from(now.duration_since(at)).ok()
}

#[cfg(test)]
mod tests;
