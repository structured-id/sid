// SPDX-License-Identifier: AGPL-3.0-only
//! Sign-ins completed on a verification made elsewhere, or renewed: a
//! password's first factor, an upstream identity provider's sign-in, an
//! explicitly trusted issuer's admitted evidence (with its recoverable
//! repeat) and a native session's renewal. Each completes as every sign-in
//! does, through the same rules, session and delivery.

use std::net::IpAddr;

use jiff::Timestamp;
use sid_authn::dpop::DPopValidator;
use sid_authn::login_policy::{LoginDecision, LoginPolicySource, LoginRequirements};
use sid_authn::native_session::{NativePolicy, RefreshRequest};
use sid_authn::second_factor::pending::registration_comes_next;
use sid_authn::sign_in_delivery::{CeremonyClient, RetainedDelivery, SignedIn};
use sid_authn::sign_in_security::{
    AdmittedKind, AdmittedSession, AttemptAuthentication, Committed, Evaluated, SignInRefusal,
};
use sid_core::models::security_policy::EnforcementMode;
use sid_core::models::session::SessionAuthentication;
use sid_core::models::{
    ActorFence, OperationKey, PrincipalAssignmentFence, Profile, ProfileId, Session, SignInProof,
    UpstreamLinkFence,
};
use sid_ids::OpaqueLoginId;
use sid_proto::sid::v1::authn::StepUpMethod;

use super::{
    ADMITTED_METHOD, ADMITTED_NAMESPACE, AttemptContext, FirstFactorSignedIn, LoginMethod,
    ProvedFirstFactor, RetainedSignIn, SignIn, SignInError, admitted_inputs, internal,
    organization_requirements, requirements_for,
};

/// The host's keyed operation an admitted sign-in completes: a repeat of it
/// is answered with the same session (see [`SignIn::admitted_sign_in`]).
pub struct AdmittedCompletion<'a> {
    /// The operation's stable reference, its key.
    pub operation: &'a str,
    /// When the operation ends; nothing is delivered again after.
    pub deadline: Timestamp,
    /// Where the operation returns the browser once signed in: a sign-in
    /// that owes the account's own factor is kept pending for it.
    pub continuation: &'a str,
    /// The return resolved the organization's own Profile by its confirmed
    /// assignment. Only such a return is kept pending for the account's
    /// factor: an outside identity's admission is decided by settings its
    /// later completion would not hold to, so it keeps the step-up refusal.
    pub own_profile: bool,
    /// What the admitted outside identity's presentation disclosed: kept
    /// with its local reference once the session committed, and again on
    /// every repeat of the operation that delivers that session, so a
    /// response lost after the commit still keeps it. None for identity
    /// alone and for the organization's own Profile.
    pub disclosure: Option<&'a sid_core::models::admitted_disclosure::Presented>,
    /// The return proved the identity but not the fields of the held answer
    /// its entry offered, which this installation no longer holds as
    /// offered: only a repeat of the operation already committed is
    /// delivered (its session, under the admission in force now); nothing
    /// new commits, the host starts a fresh entry instead.
    pub repeat_only: bool,
    /// The kept snapshot the presentation's answer by reference was resolved
    /// against: the session commits only while it is unchanged, so one
    /// replaced or lost before the commit stores no session. None for an
    /// answer carried inline and for the organization's own Profile.
    pub held_from: Option<&'a sid_core::models::admitted_disclosure::AdmittedDisclosure>,
    /// The invite the user's authority confirmed to be theirs in this return:
    /// the session keeps it, so that the application it leads to can have it
    /// accepted. None for the organization's own Profile.
    pub invitation: Option<sid_core::models::InviteId>,
}

impl AdmittedCompletion<'_> {
    fn key(&self) -> Result<OperationKey, SignInError> {
        OperationKey::parse(self.operation)
            .map_err(|e| internal("the admitted sign-in's operation reference", e))
    }

    /// Keep what the operation's presentation disclosed with `profile`, the
    /// local reference whose session `signed_in` delivers: only for a whole
    /// session, never a pending one. The merge keeps nothing new for a
    /// disclosure already kept, so every delivery of the same operation
    /// may keep it.
    async fn keep_disclosure(
        &self,
        storage: &dyn sid_plugin::storage::StorageBackend,
        profile: ProfileId,
        signed_in: FirstFactorSignedIn,
    ) -> Result<FirstFactorSignedIn, SignInError> {
        let Some(presented) = self.disclosure else {
            return Ok(signed_in);
        };
        if signed_in.is_pending() {
            return Ok(signed_in);
        }
        // An answer by reference repeats the kept snapshot the session's
        // commit was fenced on: nothing is kept anew, so nothing is read or
        // written after the commit, and its repeat delivers the same way.
        if self.held_from.is_some() {
            return Ok(signed_in);
        }
        crate::federated_admission::keep_disclosure(storage, profile, presented)
            .await
            .map_err(|e| SignInError::Unavailable {
                what: "the admitted disclosure",
                cause: e.to_string(),
            })?;
        Ok(signed_in)
    }
}

/// The next step of an admitted return: one of the account's enrolled
/// factors, or the registration of the passkey it owes, never both.
#[derive(Debug)]
struct AdmittedSteps {
    factors: Vec<StepUpMethod>,
    enrollable: Vec<StepUpMethod>,
}

impl AdmittedSteps {
    fn is_empty(&self) -> bool {
        self.factors.is_empty() && self.enrollable.is_empty()
    }

    /// The pending sign-in `signed_in` that owes this step.
    fn owed_by(self, signed_in: SignedIn, browser_csrf: Option<String>) -> FirstFactorSignedIn {
        FirstFactorSignedIn {
            signed_in,
            second_factors: self.factors.into_iter().map(i32::from).collect(),
            enrollable_factors: self.enrollable.into_iter().map(i32::from).collect(),
            browser_csrf,
        }
    }
}

/// An admitted return owing the account's own factor: the Profile its
/// confirmed assignment resolved, the authentication its evidence actually
/// attests and the keyed operation it completes (with the continuation it
/// returns to), weighed under `login_policy` for `client_id`, from the
/// browser at `client_ip` on `device_id`.
struct AdmittedReturn<'a> {
    login_policy: &'a dyn LoginPolicySource,
    client_id: Option<&'a str>,
    profile: &'a Profile,
    assignment: PrincipalAssignmentFence,
    completion: &'a AdmittedCompletion<'a>,
}

/// Who completes a sign-in: its client, its address and what the rules
/// weigh beside the authentication.
#[derive(Clone, Copy)]
pub struct Completer<'a> {
    pub client: CeremonyClient,
    pub client_ip: Option<IpAddr>,
    pub context: AttemptContext<'a>,
}

impl SignIn {
    /// Sign `profile` in on its first factor by `method`, proved by
    /// `proved_by`: the rules judge it under the organization's requirements,
    /// then its session, or its pending second-factor context, commits under
    /// them for `completer`'s client (with the refresh generation bound to
    /// `native_key` for a native client that proved one). A commit fenced
    /// because the login policy changed meanwhile is decided once more under
    /// the policy in force, which refuses it with its own reason or admits
    /// it, without recording the attempt twice and counting only a CAPTCHA
    /// its first judgement answered; a credential or upstream link changed
    /// after its check, or a policy changed again, still fences it.
    pub async fn sign_in_first_factor(
        &self,
        login_policy: &dyn LoginPolicySource,
        profile: &Profile,
        method: LoginMethod,
        completer: Completer<'_>,
        native_key: Option<&str>,
        proved_by: ProvedFirstFactor<'_>,
    ) -> Result<FirstFactorSignedIn, SignInError> {
        sid_authn::sign_in_security::decide_and_commit(
            organization_requirements(login_policy).await?,
            move |requirements, judged| async move {
                // The level this proof reaches is the one the policy deciding
                // it gives: a passkey counts as two factors only where that
                // policy says so, also after it changed before the commit.
                let assurance = method.auth_level(requirements.passkey_satisfies_mfa);
                let (decision, admitted) = self
                    .judge_first_factor(
                        profile.id,
                        completer.client_ip,
                        (method, assurance),
                        completer.context,
                        &requirements,
                        judged,
                    )
                    .await?;
                let committed = match self
                    .complete_first_factor(
                        profile,
                        completer.client,
                        native_key,
                        Some(proved_by),
                        decision,
                    )
                    .await
                {
                    Err(SignInError::Fenced) => Committed::Fenced,
                    done => Committed::Done(done?),
                };
                Ok((committed, admitted))
            },
            || organization_requirements(login_policy),
            || SignInError::Fenced,
        )
        .await
    }

    /// Finish the password sign-in `login` with the client's credential
    /// finalization: the password verified, the rules judging its first
    /// factor under the organization's requirements, then the session or its
    /// pending second-factor context delivered to `completer`'s client. A
    /// native client that proved the application key `native_key` gets the
    /// session's refresh generation.
    pub async fn password_sign_in(
        &self,
        login_policy: &dyn LoginPolicySource,
        login: &OpaqueLoginId,
        credential_finalization: &[u8],
        completer: Completer<'_>,
        native_key: Option<&str>,
    ) -> Result<FirstFactorSignedIn, SignInError> {
        let verified = self
            .password_finish(login, credential_finalization, completer.client_ip)
            .await?;
        let profile = verified.account;
        let signed_in = self
            .sign_in_first_factor(
                login_policy,
                &profile,
                LoginMethod::Password,
                completer,
                native_key,
                ProvedFirstFactor::Credential(&verified.proved_by),
            )
            .await?;
        tracing::info!("OPAQUE login for profile {}", profile.id);
        Ok(signed_in)
    }

    /// Sign `profile` in after an upstream identity provider verified the
    /// account linked to it by `link`, as the sign-in read it: the session,
    /// or what its pending context completes into, commits only while that
    /// link holds. As every first factor completes: only an active Profile, after
    /// the sign-in rules under the organization's requirements and the
    /// account's enabled protection, with a session of this authority's
    /// lifetime and limit, or its pending context when a second factor is
    /// owed. The provider, not SID, verified the user: the session names no
    /// `amr` method (RFC 8176 §1) and has basic assurance.
    pub async fn upstream_sign_in(
        &self,
        login_policy: &dyn LoginPolicySource,
        profile: &Profile,
        link: &UpstreamLinkFence,
        completer: Completer<'_>,
    ) -> Result<FirstFactorSignedIn, SignInError> {
        if !profile.status.can_authenticate() {
            return Err(SignInError::AuthenticationFailed);
        }
        self.sign_in_first_factor(
            login_policy,
            profile,
            LoginMethod::Upstream,
            completer,
            None,
            ProvedFirstFactor::UpstreamLink(link),
        )
        .await
    }

    /// Sign `profile` in on the accepted evidence of an explicitly trusted
    /// issuer: a host admitted a federated entry (its exact issuer, client
    /// and subject), resolved its Profile through `assignment` (the current
    /// assignment of that issuer's subject), and `authentication` is what the
    /// evidence attests. The session commits only while `assignment` still
    /// holds, and a repeat is delivered only while it does: a retired
    /// association admits nothing. It completes as every sign-in does: only
    /// an active Profile, after the sign-in rules and this authority's
    /// policy weigh that authentication under the login requirements of
    /// `client_id` (the application the sign-in continues to; none for a
    /// sign-in that continues no application, under the organization's),
    /// with a session of this authority's lifetime and limit recording it. The
    /// browser at `client_ip` gets the IdP session cookie.
    ///
    /// With `completion`, the host's keyed operation (a federated entry's
    /// return), the session commits with that operation's completion and its
    /// delivery sealed for a lost response: a repeat of the operation gets
    /// the same live session again, after the current checks, never a second
    /// one (the recoverable federation callback completion contract). When
    /// the rules ask a step-up that one of the account's enrolled factors
    /// answers, that operation's sign-in is kept pending instead, with the
    /// assignment and the operation's continuation, and the factor completes
    /// it here: the issuer that returned is not asked for a factor of this
    /// account.
    ///
    /// `admission`, the login settings an outside identity was admitted
    /// under, holds the new session to them as the policy fence does: a
    /// settings write since then fences the commit with
    /// [`SignInError::AdmissionChanged`], and the host decides the admission
    /// again under the settings in force.
    #[allow(clippy::too_many_arguments)]
    pub async fn admitted_sign_in(
        &self,
        login_policy: &dyn LoginPolicySource,
        profile: &Profile,
        assignment: PrincipalAssignmentFence,
        admission: Option<ActorFence>,
        authentication: &SessionAuthentication,
        client_id: Option<&str>,
        completion: Option<AdmittedCompletion<'_>>,
        client_ip: Option<IpAddr>,
        context: AttemptContext<'_>,
    ) -> Result<FirstFactorSignedIn, SignInError> {
        if !profile.status.can_authenticate() || assignment.profile != profile.id {
            return Err(SignInError::AuthenticationFailed);
        }
        // An operation past its end admits nothing, neither a repeat nor a
        // new sign-in: its retained delivery is gone with it.
        if completion
            .as_ref()
            .is_some_and(|c| c.deadline <= Timestamp::now())
        {
            return Err(SignInError::AuthenticationFailed);
        }
        // The rules this request meets now (address, lockout, anomalies and
        // requirements), a repeat of a completed operation included: a
        // retained credential is never delivered where the sign-in itself
        // would be refused.
        let attempt = || AttemptAuthentication::Accepted(authentication);
        // A repeat of an operation already committed is judged by the rules
        // of its own request but records no further sign-in; the admission
        // it repeats answers a CAPTCHA from the address it was made from.
        if let Some(completion) = &completion
            && let Some((delivery, session)) = self.admitted_session(completion, assignment).await?
        {
            let requirements = requirements_for(login_policy, client_id).await?;
            match self
                .check(
                    profile.id,
                    client_ip,
                    (attempt(), context),
                    &requirements,
                    session.ip_address,
                )
                .await
            {
                Ok(()) => {}
                // The step-up the kept pending sign-in exists to answer: it
                // is delivered again, owing the same factor.
                Err(SignInError::Rules(
                    SignInRefusal::StepUp(_) | SignInRefusal::StepUpAfterAnomaly(_),
                )) if session.awaits_second_factor() => {}
                Err(refused) => return Err(refused),
            }
            let signed_in = self
                .deliver_admitted(login_policy, delivery, &session, client_id, assignment)
                .await?;
            return completion
                .keep_disclosure(self.shared.storage.as_ref(), profile.id, signed_in)
                .await;
        }
        // A return whose held answer was lost commits no new session: a
        // reference alone proves no fields.
        if completion.as_ref().is_some_and(|c| c.repeat_only) {
            return Err(SignInError::AuthenticationFailed);
        }
        let proved_by = Some(match completion.as_ref().and_then(|c| c.held_from) {
            Some(kept) => SignInProof::Reference { assignment, kept },
            None => SignInProof::Assignment(assignment),
        });
        // The rules for this verified sign-in, recorded once admitted as
        // evidence for later sign-ins. A step-up they ask may be one of the
        // account's own enrolled factors: that factor is completed here, at
        // the account's issuer, not asked of the issuer that returned.
        let requirements = requirements_for(login_policy, client_id).await?;
        // The rules decide the session the trusted issuer's evidence admits:
        // its attested methods, time and step-up, signed in by that issuer.
        let evaluated = self
            .evaluate_or_await(profile.id, client_ip, (attempt(), context), &requirements)
            .await?;
        // One fence holds the commit to both the policy and the admission:
        // both are the login-policy epoch, and two different epochs mean the
        // settings moved between the two reads.
        let held = |admitted: AdmittedSession<ProfileId>| {
            admitted
                .held_to(admission)
                .ok_or(SignInError::AdmissionChanged)
        };
        // A commit fenced under an admission is the admission's to decide
        // again; without one, a fenced commit stays refused as before.
        let fenced = |e: SignInError| match e {
            SignInError::Fenced if admission.is_some() => SignInError::AdmissionChanged,
            e => e,
        };
        let admitted = match evaluated {
            Evaluated::Admitted(_, admitted) => {
                held(admitted)?.invited_by(completion.as_ref().and_then(|c| c.invitation))
            }
            Evaluated::Owed { owed, pending } => {
                let owed = SignInError::Rules(owed);
                // Only a keyed operation names where it returns; without one
                // nothing could continue after the factor. Only the
                // organization's own Profile waits for it: an outside
                // identity's admission is not held to by the later completion.
                let Some(completion) = completion.as_ref().filter(|c| c.own_profile) else {
                    return Err(owed);
                };
                let returning = AdmittedReturn {
                    login_policy,
                    client_id,
                    profile,
                    assignment,
                    completion,
                };
                return self
                    .admitted_awaiting_factor(returning, &requirements, held(pending)?, owed)
                    .await
                    .map_err(fenced);
            }
        };
        let Some(completion) = completion else {
            return self
                .sign_in(
                    profile,
                    admitted,
                    CeremonyClient::Browser,
                    None,
                    proved_by,
                    None,
                )
                .await
                .map(FirstFactorSignedIn::signed_in)
                .map_err(fenced);
        };
        // The delivery lives no longer than the operation; the commit bounds
        // it by the session it stores.
        let retained = RetainedSignIn {
            keys: self.shared.keys.as_ref(),
            namespace: ADMITTED_NAMESPACE,
            method: ADMITTED_METHOD,
            completion_key: completion.key()?,
            context: self.admitted_context(&completion),
            deadline: completion.deadline,
            inputs: admitted_inputs(assignment),
        };
        let signed_in = match self
            .sign_in(
                profile,
                admitted,
                CeremonyClient::Browser,
                None,
                proved_by,
                Some(retained),
            )
            .await
        {
            // A concurrent repeat committed first: its session is this one.
            // Anything else keeps its refusal.
            Err(refused) => {
                return match self
                    .redeliver_admitted(login_policy, &completion, client_id, assignment)
                    .await
                {
                    Ok(Some(signed_in)) => {
                        completion
                            .keep_disclosure(self.shared.storage.as_ref(), profile.id, signed_in)
                            .await
                    }
                    Ok(None) | Err(_) => Err(fenced(refused)),
                };
            }
            Ok(signed_in) => signed_in,
        };
        completion
            .keep_disclosure(
                self.shared.storage.as_ref(),
                profile.id,
                FirstFactorSignedIn::signed_in(signed_in),
            )
            .await
    }

    /// The pending sign-in of an admitted return that owes `owed`, when one
    /// of the account's enrolled factors completes it under `requirements`
    /// (with the account's protection), or the passkey the policy requires
    /// is all it lacks and is registered in it: the context keeps the evidence's
    /// actual authentication, the assignment it resolved and the
    /// continuation it returns to, and commits under `policy` while the
    /// assignment holds. Otherwise the refusal `owed`. It commits with the
    /// return's operation, so a repeat of that operation gets this pending
    /// sign-in again, never a second one.
    async fn admitted_awaiting_factor(
        &self,
        returning: AdmittedReturn<'_>,
        requirements: &sid_authn::login_policy::LoginRequirements,
        pending: AdmittedSession<ProfileId>,
        owed: SignInError,
    ) -> Result<FirstFactorSignedIn, SignInError> {
        let AdmittedReturn {
            login_policy,
            client_id,
            profile,
            assignment,
            completion,
        } = returning;
        let requirements = self.for_account(requirements, profile.id).await?;
        // The step-up the decision owes when an anomaly rule asked it.
        let requires_anomaly_step_up = matches!(
            pending.kind(),
            AdmittedKind::AwaitingSecondFactor {
                requires_anomaly_step_up: true
            }
        );
        // The evidence's actual authentication as the rules decided it, its
        // bounded elevation included: the factors are chosen on what the
        // completion will hold.
        let (pending, policy) = self.decided_session(profile, pending)?;
        // Any step would only lead to the registration this installation
        // cannot run: refused now, as a local first factor is.
        if !self.shared.passkeys
            && requirements.passkey_enrollment
            && requirements.enforcement != EnforcementMode::Audit
        {
            return Err(SignInError::PasskeysNotConfigured);
        }
        let register_next = registration_comes_next(
            &requirements,
            &pending,
            requires_anomaly_step_up,
            Timestamp::now(),
        );
        let steps = self
            .admitted_steps(register_next, &requirements, &pending)
            .await?;
        if steps.is_empty() {
            return Err(match owed {
                SignInError::Rules(refusal) => self.no_factor_completes(refusal, &requirements),
                other => other,
            });
        }
        // Kept for as long as the context lives, with that step-up; a
        // completion that finds none completes nothing.
        if !self
            .shared
            .first_factor_proofs
            .keep_admitted(
                &pending,
                assignment,
                (completion.continuation, client_id),
                requires_anomaly_step_up,
            )
            .await?
        {
            return Err(SignInError::Expired);
        }
        // The delivery lives no longer than the operation, nor than the
        // pending sign-in it delivers.
        let retained = RetainedSignIn {
            keys: self.shared.keys.as_ref(),
            namespace: ADMITTED_NAMESPACE,
            method: ADMITTED_METHOD,
            completion_key: completion.key()?,
            context: self.admitted_context(completion),
            deadline: completion.deadline.min(pending.expires_at),
            inputs: admitted_inputs(assignment),
        };
        let (signed_in, browser_csrf) = match self
            .sign_in_pending(
                profile,
                pending,
                CeremonyClient::Browser,
                Some(SignInProof::Assignment(assignment)),
                policy,
                Some(retained),
            )
            .await
        {
            Ok(delivered) => delivered,
            // A concurrent repeat committed first: its pending sign-in is
            // this one. Anything else keeps its refusal.
            Err(refused) => {
                return match self
                    .redeliver_admitted(login_policy, completion, client_id, assignment)
                    .await
                {
                    Ok(Some(signed_in)) => Ok(signed_in),
                    Ok(None) | Err(_) => Err(refused),
                };
            }
        };
        tracing::info!(profile = %profile.id, ?steps, "Admitted sign-in awaits the account's next step");
        Ok(steps.owed_by(signed_in, browser_csrf))
    }

    /// The next step of the admitted sign-in kept as `pending`, under
    /// `requirements` (with the account's protection).
    async fn kept_admitted_steps(
        &self,
        login_policy: &dyn LoginPolicySource,
        requirements: &LoginRequirements,
        pending: &Session,
    ) -> Result<AdmittedSteps, SignInError> {
        let register_next = self.may_register_passkey(login_policy, pending).await?;
        self.admitted_steps(register_next, requirements, pending)
            .await
    }

    /// What `first`, an admitted return, does next under `requirements`: with
    /// `register_next` the registration of the passkey its account owes,
    /// otherwise one of the account's enrolled factors. An owed registration
    /// that is not next hides none of them: it follows the factor.
    async fn admitted_steps(
        &self,
        register_next: bool,
        requirements: &LoginRequirements,
        first: &Session,
    ) -> Result<AdmittedSteps, SignInError> {
        if register_next && self.shared.passkeys {
            return Ok(AdmittedSteps {
                factors: Vec::new(),
                enrollable: vec![StepUpMethod::Webauthn],
            });
        }
        let factor_first = LoginRequirements {
            passkey_enrollment: false,
            ..requirements.clone()
        };
        Ok(AdmittedSteps {
            factors: self
                .admitted_factors(first.profile_id, &factor_first, first)
                .await?,
            enrollable: Vec::new(),
        })
    }

    /// What the sign-in page reading the context of `continuation` is offered
    /// for `pending`, the pending sign-in its cookie names: the methods the
    /// account's enrolled factors complete it with now, under the login
    /// requirements of `client_id` (none: the organization's), or the
    /// passkey it registers once nothing else is owed, and the context's
    /// CSRF token. `None` when `pending` is no admitted sign-in
    /// returning to exactly `continuation`, or nothing completes it any
    /// more. Reading it changes nothing and starts no challenge.
    pub async fn admitted_offer(
        &self,
        login_policy: &dyn LoginPolicySource,
        pending: &Session,
        continuation: &str,
        client_id: Option<&str>,
    ) -> Result<Option<sid_proto::sid::v1::StepUpOffer>, SignInError> {
        // The same continuation as a URL (WHATWG URL serialization), not as
        // the bytes either side happened to send.
        let same = self
            .admitted_continuation(pending)
            .await?
            .and_then(|kept| url::Url::parse(&kept).ok())
            .is_some_and(|kept| url::Url::parse(continuation).is_ok_and(|read| read == kept));
        if !same {
            return Ok(None);
        }
        let Some(csrf) = pending.browser_csrf.as_ref() else {
            return Ok(None);
        };
        let requirements = self
            .for_account(
                &requirements_for(login_policy, client_id).await?,
                pending.profile_id,
            )
            .await?;
        let steps = self
            .kept_admitted_steps(login_policy, &requirements, pending)
            .await?;
        Ok(
            (!steps.is_empty()).then(|| sid_proto::sid::v1::StepUpOffer {
                allowed_methods: steps.factors.into_iter().map(i32::from).collect(),
                browser_csrf: sid_authn::browser_session::BrowserCsrf::encode(csrf),
                enrollable_factors: steps.enrollable.into_iter().map(i32::from).collect(),
            }),
        )
    }

    /// Whether the pending sign-in `pending` continues by a step-up of its
    /// own (RequestStepUp, CompleteStepUp): an admitted sign-in returning from
    /// another issuer, or a sign-in whose account holds a passkey that meets
    /// the requirements `login_policy` states now, as after it registered the
    /// passkey its policy required. The method offered is the policy's choice
    /// among the account's factors, never a particular credential.
    pub async fn continues_by_step_up(
        &self,
        login_policy: &dyn LoginPolicySource,
        pending: &Session,
    ) -> Result<bool, SignInError> {
        if self.admitted_continuation(pending).await?.is_some() {
            return Ok(true);
        }
        let requirements = self
            .for_account(
                &requirements_for(login_policy, None).await?,
                pending.profile_id,
            )
            .await?;
        Ok(self
            .admitted_factors(pending.profile_id, &requirements, pending)
            .await?
            .contains(&StepUpMethod::Webauthn))
    }

    /// The enrolled factors of `owner` that complete `first` under
    /// `requirements`: a registered passkey whose key method meets them, and
    /// the second factors a local first factor is offered.
    async fn admitted_factors(
        &self,
        owner: ProfileId,
        requirements: &sid_authn::login_policy::LoginRequirements,
        first: &Session,
    ) -> Result<Vec<StepUpMethod>, SignInError> {
        use sid_core::models::CredentialType;
        use sid_plugin::CredentialStore;
        let now = Timestamp::now();
        let credentials: &dyn CredentialStore<Owner = ProfileId> = self.shared.storage.as_ref();
        let mut factors = Vec::new();
        // A passkey completes nothing where no ceremony of it can run.
        let passkeys = if self.shared.passkeys {
            credentials
                .get_credentials_by_profile(owner, Some(CredentialType::WebAuthn))
                .await?
        } else {
            Vec::new()
        };
        for passkey in passkeys.into_iter().filter(|c| c.status.is_active()) {
            let info = sid_authn::webauthn::passkey_info(passkey.data.expose())?;
            // As its completion records it: the step-up's assertion is
            // user-verified.
            let factor = sid_authn::second_factor::pending::CompletingFactor {
                methods: sid_authn::webauthn::passkey_amr(info.key_amr, true),
                level: sid_core::models::session::AuthLevel::Elevated,
            };
            if factor.meets(requirements, first, now) {
                factors.push(StepUpMethod::Webauthn);
                break;
            }
        }
        factors.extend(
            sid_authn::second_factor::offered_factors(credentials, owner, requirements, first, now)
                .await
                .map_err(super::factor_failure)?,
        );
        // The completion judges its proof as a step-up of a context as old as
        // the evidence: a method it refuses at that age is not offered.
        let decay = first.decay_level();
        factors.retain(|method| crate::second_factor::decay_admits(decay, *method));
        Ok(factors)
    }

    /// Renew a native session with one credential of its current generation
    /// and a fresh proof by its application key, recorded by `proofs`, or
    /// deliver again the generation a lost response of the same exchange
    /// carried. An account that can no longer authenticate gets no access
    /// token, however its session renewed.
    pub async fn refresh_native(
        &self,
        proofs: &DPopValidator,
        request: RefreshRequest<'_>,
    ) -> Result<SignedIn, SignInError> {
        // A host without a token signer rotates nothing it could not deliver:
        // a retired generation would read as reuse on the next exchange.
        self.serves(CeremonyClient::Native)?;
        let policy = NativePolicy::from_session_policy(&self.policy.session)
            .map_err(|e| internal("read the native session policy", e))?;
        let refreshed = sid_authn::native_session::refresh(
            self.shared.storage.as_ref(),
            self.shared.keys.as_ref(),
            proofs,
            &self.shared.revocation,
            request,
            policy,
        )
        .await?;
        let profile = self
            .shared
            .storage
            .get_profile(refreshed.session.profile_id)
            .await?
            .filter(|p| p.status.can_authenticate())
            .ok_or(SignInError::SessionEnded)?;
        self.native_access(&profile, &refreshed.session, Some(refreshed.set))
            .await
    }

    /// The sealing context of an admitted sign-in's delivery: its operation
    /// at this issuer.
    fn admitted_context(&self, completion: &AdmittedCompletion<'_>) -> String {
        format!(
            "admitted-sign-in:{}:{}",
            self.shared.issuer, completion.operation
        )
    }

    /// The sign-in `completion` already committed for `assignment`'s
    /// Profile, delivered again (see [`Self::deliver_admitted`]); `None`
    /// when the operation has not committed.
    async fn redeliver_admitted(
        &self,
        login_policy: &dyn LoginPolicySource,
        completion: &AdmittedCompletion<'_>,
        client_id: Option<&str>,
        assignment: PrincipalAssignmentFence,
    ) -> Result<Option<FirstFactorSignedIn>, SignInError> {
        match self.admitted_session(completion, assignment).await? {
            Some((delivery, session)) => self
                .deliver_admitted(login_policy, delivery, &session, client_id, assignment)
                .await
                .map(Some),
            None => Ok(None),
        }
    }

    /// The live session `completion` committed under `assignment` and its
    /// retained delivery: before the operation's deadline, while the session
    /// lives and its Profile can sign in. `None` when the operation has not
    /// committed; a refusal when it has but under another assignment, or may
    /// not be delivered again.
    /// Whether the admitted sign-in of the host's keyed `operation` already
    /// committed its session, which a repeat delivers again. Read before a
    /// return whose held answer was lost is answered: a committed operation
    /// is repeated, any other starts a fresh entry.
    pub async fn admitted_committed(&self, operation: &str) -> Result<bool, SignInError> {
        let key = OperationKey::parse(operation)
            .map_err(|e| internal("the admitted sign-in's operation reference", e))?;
        Ok(self
            .shared
            .storage
            .get_operation_result(ADMITTED_NAMESPACE, &key)
            .await?
            .is_some())
    }

    async fn admitted_session(
        &self,
        completion: &AdmittedCompletion<'_>,
        assignment: PrincipalAssignmentFence,
    ) -> Result<Option<(RetainedDelivery, Session)>, SignInError> {
        let Some(record) = self
            .shared
            .storage
            .get_operation_result(ADMITTED_NAMESPACE, &completion.key()?)
            .await?
        else {
            return Ok(None);
        };
        if !record.matches(
            ADMITTED_METHOD,
            &admitted_inputs(assignment),
            // The sign-in ceremony's own record, under no period.
            None,
        ) {
            return Err(SignInError::AuthenticationFailed);
        }
        let delivery = RetainedDelivery::open(
            self.shared.keys.as_ref(),
            &self.admitted_context(completion),
            &record.completion.result,
        )
        .await
        .map_err(|e| internal("open the retained sign-in delivery", e))?;
        if delivery.deadline <= Timestamp::now() {
            return Err(SignInError::AuthenticationFailed);
        }
        // The commit is the whole sign-in: what it owes (its evictions'
        // revocations) committed with it as owed work, so the same session
        // is delivered again from the moment it committed.
        let session = self
            .shared
            .storage
            .get_session(delivery.session_id)
            .await?
            .filter(|session| !session.is_expired() && session.profile_id == assignment.profile)
            .ok_or(SignInError::AuthenticationFailed)?;
        self.shared
            .storage
            .get_profile(session.profile_id)
            .await?
            .filter(|profile| profile.status.can_authenticate())
            .ok_or(SignInError::AuthenticationFailed)?;
        Ok(Some((delivery, session)))
    }

    /// `session`'s retained `delivery`, while `assignment` still assigns the
    /// session's Profile and its authentication meets `client_id`'s current
    /// requirements: a retired or moved association delivers nothing again.
    /// A pending sign-in the operation kept is delivered again, owing what
    /// the account's enrolled factors complete it with now. One whose
    /// completion already committed is no longer stored and delivers
    /// nothing: its cookie completed it, so the response that carried that
    /// cookie was received and there is no lost response to recover.
    async fn deliver_admitted(
        &self,
        login_policy: &dyn LoginPolicySource,
        delivery: RetainedDelivery,
        session: &Session,
        client_id: Option<&str>,
        assignment: PrincipalAssignmentFence,
    ) -> Result<FirstFactorSignedIn, SignInError> {
        let current = self
            .shared
            .storage
            .get_principal(assignment.principal)
            .await?
            .is_some_and(|p| {
                p.assigned_profile_id == Some(session.profile_id)
                    && p.assignment_revision == assignment.revision
            });
        if !current || assignment.profile != session.profile_id {
            return Err(SignInError::AuthenticationFailed);
        }
        // The requirements the sign-in itself was weighed under, read now;
        // the client's own are applied where the sign-in continues.
        let requirements = self
            .for_account(
                &requirements_for(login_policy, client_id).await?,
                session.profile_id,
            )
            .await?;
        if session.awaits_second_factor() {
            let steps = self
                .kept_admitted_steps(login_policy, &requirements, session)
                .await?;
            if steps.is_empty() {
                return Err(SignInError::AuthenticationFailed);
            }
            let browser_csrf = session
                .browser_csrf
                .as_ref()
                .map(sid_authn::browser_session::BrowserCsrf::encode);
            let signed_in = delivery
                .signed_in(&self.cookie, session)
                .ok_or(SignInError::AuthenticationFailed)?;
            return Ok(steps.owed_by(signed_in, browser_csrf));
        }
        if let LoginDecision::StepUp(unmet) = requirements.decide(session, Timestamp::now()) {
            return Err(SignInRefusal::StepUp(unmet).into());
        }
        delivery
            .signed_in(&self.cookie, session)
            .map(FirstFactorSignedIn::signed_in)
            .ok_or(SignInError::AuthenticationFailed)
    }
}

#[cfg(test)]
mod tests;
