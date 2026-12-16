// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeSet, HashSet};
use std::sync::{Arc, Mutex};

use sid_core::models::{
    ActorFence, AuditEntry, CredentialData, CredentialType, EnforcementMode, MfaEnforcement,
    MutationContext, OperationCompletion, Profile, ProfileId,
};
use sid_plugin::{CeremonyStateStore, InProcessCeremonyState, StorageBackend};
use sid_storage::sqlite::SqliteBackend;

use super::*;
use crate::sign_in_delivery::{BrowserCredential, Delivery};
use crate::test_support::key_manager;

#[derive(Debug)]
struct HostError(PendingError);

impl From<PendingError> for HostError {
    fn from(e: PendingError) -> Self {
        Self(e)
    }
}

/// A host over an in-memory SQLite store with browser delivery only.
struct Host {
    store: SqliteBackend,
    keys: Arc<dyn KeyManager>,
    cookie: BrowserCookie,
    proofs: FirstFactorProofs,
    required_amr: Mutex<BTreeSet<String>>,
    gone: Mutex<HashSet<ProfileId>>,
    completed: Mutex<Vec<ProfileId>>,
    /// Policy writes that land just before the next commits, one each.
    policy_writes: Mutex<u32>,
    /// A method the policy written before a commit requires from then on.
    written_requirement: Mutex<Option<String>>,
    /// Whether the policy requires the account to hold a passkey.
    passkey: Mutex<bool>,
}

impl Host {
    /// A policy write: the login-policy epoch advances.
    async fn write_policy(&self) {
        let mut tx = SqliteBackend::begin_write_on(self.store.pool())
            .await
            .unwrap();
        SqliteBackend::advance_login_policy_epoch(&mut tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
}

#[async_trait]
impl PendingSignInHost for Host {
    type Owner = ProfileId;
    type Error = HostError;

    fn credentials(&self) -> &dyn CredentialStore<Owner = ProfileId> {
        &self.store
    }
    fn grants(&self) -> &dyn GrantStore<Owner = ProfileId> {
        &self.store
    }
    fn operations(&self) -> &dyn OperationResultStore {
        &self.store
    }
    fn keys(&self) -> &dyn KeyManager {
        self.keys.as_ref()
    }
    fn cookie(&self) -> &BrowserCookie {
        &self.cookie
    }
    fn proofs(&self) -> &FirstFactorProofs {
        &self.proofs
    }
    fn issuer(&self) -> &str {
        "https://sid.example.com"
    }
    async fn requirements(&self, owner: ProfileId) -> Result<LoginRequirements, HostError> {
        // The epoch first: a policy written after it fences what is decided.
        let fence = SqliteBackend::login_policy_epoch(self.store.pool())
            .await
            .unwrap()
            .map(|epoch| ActorFence::LoginPolicy { epoch });
        let required_amr = self.required_amr.lock().unwrap().clone();
        let requirements = LoginRequirements {
            min_acr: AuthLevel::Basic,
            required_amr,
            max_authentication_age: None,
            enforcement: EnforcementMode::Hard,
            new_device: crate::anomaly::RuleReaction::StepUp,
            fence,
            mfa: MfaEnforcement::Required,
            passkey_satisfies_mfa: false,
            account_protection: AuthLevel::Basic,
            passkey_enrollment: *self.passkey.lock().unwrap(),
        };
        Ok(requirements
            .for_account(&self.store, owner)
            .await
            .map_err(PendingError::from)?)
    }
    async fn can_sign_in(&self, owner: ProfileId) -> Result<bool, HostError> {
        Ok(!self.gone.lock().unwrap().contains(&owner))
    }
    fn new_session(
        &self,
        owner: ProfileId,
        ip_address: Option<std::net::IpAddr>,
    ) -> Session<ProfileId> {
        Session::new(
            owner,
            ip_address,
            Timestamp::now() + jiff::SignedDuration::from_hours(1),
        )
    }
    async fn commit(
        &self,
        completion: Completion<'_, ProfileId>,
    ) -> Result<SignedIn, CommitError<HostError>> {
        let mut session = completion.session;
        let credential = BrowserCredential::bind(&mut session);
        if let Some(csrf) = completion.pending.browser_csrf {
            session.browser_csrf = Some(csrf);
        }
        let mut ctx: MutationContext = AuditEntry::system("test", "complete").into();
        if let Some(retained) = completion.retained {
            let sealed = credential
                .retain(
                    self.keys.as_ref(),
                    &retained.context,
                    &session,
                    retained.deadline,
                )
                .await
                .unwrap();
            ctx = ctx.with_operation(
                OperationCompletion::new(
                    retained.namespace,
                    retained.completion_key,
                    retained.method,
                    &retained.inputs,
                    sealed,
                )
                .retained_until(retained.deadline),
            );
        }
        if let Some(spend) = completion.spend {
            ctx = spend.into_context(ctx);
        }
        if let Some(fence) = completion.policy {
            ctx = ctx.fenced_by(fence);
        }
        let write = {
            let mut writes = self.policy_writes.lock().unwrap();
            let write = *writes > 0;
            if write {
                *writes -= 1;
            }
            write
        };
        if write {
            self.write_policy().await;
            if let Some(method) = self.written_requirement.lock().unwrap().take() {
                self.required_amr.lock().unwrap().insert(method);
            }
        }
        match self
            .store
            .complete_pending_session(
                completion.pending.id,
                &completion.end,
                &session,
                0,
                completion.proved_by.as_ref().map(FirstFactorFence::proof),
                ctx,
            )
            .await
        {
            Ok(_) => Ok(credential.signed_in(&self.cookie, &session)),
            Err(sid_core::Error::Fenced(_)) => Err(CommitError::Fenced),
            Err(e) => Err(CommitError::Other(PendingError::Store(e).into())),
        }
    }
    async fn bearer_deliverable(
        &self,
        _delivery: &RetainedDelivery,
        _session: &Session<ProfileId>,
    ) -> Result<bool, HostError> {
        Ok(true)
    }
    async fn record_completed(&self, owner: ProfileId, _ip: Option<std::net::IpAddr>) {
        self.completed.lock().unwrap().push(owner);
    }
}

async fn host() -> Host {
    let ceremonies: Arc<dyn CeremonyStateStore> = Arc::new(InProcessCeremonyState::new());
    let keys = key_manager();
    Host {
        store: SqliteBackend::new_in_memory().await.unwrap(),
        proofs: FirstFactorProofs::new(
            ceremonies,
            keys.clone(),
            std::time::Duration::from_secs(300),
        ),
        keys,
        cookie: BrowserCookie::default(),
        required_amr: Mutex::default(),
        gone: Mutex::default(),
        completed: Mutex::default(),
        policy_writes: Mutex::default(),
        written_requirement: Mutex::default(),
        passkey: Mutex::default(),
    }
}

fn ctx() -> MutationContext {
    AuditEntry::system("test", "pending").into()
}

/// A browser sign-in of a new account whose password proved its first
/// factor and now awaits its second: the stored context and its password.
async fn pending(h: &Host) -> (Session<ProfileId>, CredentialFence) {
    pending_kept(h, false).await
}

/// [`pending`], its decision owing an anomaly rule's step-up when
/// `requires_anomaly_step_up`.
async fn pending_kept(
    h: &Host,
    requires_anomaly_step_up: bool,
) -> (Session<ProfileId>, CredentialFence) {
    let profile = Profile::new(Some("alice"));
    h.store.create_profile(&profile, ctx()).await.unwrap();
    let password = Credential::new(
        profile.id,
        CredentialType::Opaque,
        CredentialData::new(vec![1, 2, 3]),
        None,
    );
    h.store.create_credential(&password, ctx()).await.unwrap();
    let fence = CredentialFence {
        id: password.id,
        data: password.data.clone(),
    };
    let mut session = Session::new_awaiting_second_factor(
        profile.id,
        None,
        AuthLevel::Basic,
        vec!["pwd".to_string()],
    );
    BrowserCredential::bind(&mut session);
    assert!(
        h.proofs
            .keep(&session, Some(&fence), requires_anomaly_step_up)
            .await
            .unwrap()
    );
    h.store
        .create_session_atomic(&session, 0, None, ctx())
        .await
        .unwrap();
    (session, fence)
}

fn cookie_secret(signed_in: &SignedIn) -> String {
    match &signed_in.delivery {
        Delivery::Cookie(cookie) => cookie.clone(),
        _ => panic!("a browser delivery"),
    }
}

/// The sign-in an `outcome` completed; these accounts owe no passkey.
fn finished_sign_in(outcome: PendingOutcome) -> SignedIn {
    match outcome {
        PendingOutcome::SignedIn(signed_in) => signed_in,
        PendingOutcome::RegisterPasskey => panic!("no passkey registration is owed"),
    }
}

/// A completion ends the pending context once: the session it commits has
/// the factor's method at standard assurance, and a retry of the same
/// context after a lost reply, or a concurrent completion that lost, gets
/// that same session and credential again rather than a second one.
#[tokio::test]
async fn a_completion_commits_once_and_a_lost_reply_is_answered_again() {
    let h = host().await;
    let (pending, _) = pending(&h).await;
    let signed_in = finished_sign_in(
        complete_second_factor(
            &h,
            pending.clone(),
            "otp",
            CeremonyClient::Browser,
            None,
            None,
        )
        .await
        .unwrap(),
    );
    let session = h
        .store
        .get_session(signed_in.session_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!session.is_provisional);
    assert_eq!(session.assurance_level, AuthLevel::Standard);
    assert_eq!(session.amr, vec!["pwd".to_string(), "otp".to_string()]);
    assert_eq!(*h.completed.lock().unwrap(), vec![pending.profile_id]);

    let completed = live_pending(&h.store, pending.clone(), CeremonyClient::Browser, None)
        .await
        .unwrap()
        .expect_err("the context completed");
    let again = redeliver_second_factor(&h, &completed)
        .await
        .unwrap()
        .expect("the committed completion");
    assert_eq!(again.session_id, signed_in.session_id);
    assert_eq!(cookie_secret(&again), cookie_secret(&signed_in));

    let lost = finished_sign_in(
        complete_second_factor(&h, pending, "otp", CeremonyClient::Browser, None, None)
            .await
            .unwrap(),
    );
    assert_eq!(lost.session_id, signed_in.session_id);
}

/// A completion of the same context presented with another CSRF token is not
/// that client's: nothing is delivered.
#[tokio::test]
async fn a_redelivery_needs_the_same_contexts_token() {
    let h = host().await;
    let (pending, _) = pending(&h).await;
    complete_second_factor(
        &h,
        pending.clone(),
        "otp",
        CeremonyClient::Browser,
        None,
        None,
    )
    .await
    .unwrap();
    let Some(CompletedContext::Browser { secret, .. }) =
        CompletedContext::of(&pending, CeremonyClient::Browser, None)
    else {
        panic!("a browser context");
    };
    let forged = CompletedContext::Browser {
        secret,
        csrf: "another".into(),
    };
    assert!(matches!(
        redeliver_second_factor(&h, &forged).await,
        Err(HostError(PendingError::AuthenticationFailed))
    ));
}

/// A first-factor credential removed since the first factor completes
/// nothing, and the context stays pending.
#[tokio::test]
async fn a_changed_first_factor_fences_the_completion() {
    let h = host().await;
    let (pending, fence) = pending(&h).await;
    h.store.delete_credential(fence.id, ctx()).await.unwrap();
    assert!(matches!(
        complete_second_factor(
            &h,
            pending.clone(),
            "otp",
            CeremonyClient::Browser,
            None,
            None
        )
        .await,
        Err(HostError(PendingError::Fenced))
    ));
    assert!(
        live_pending(&h.store, pending, CeremonyClient::Browser, None)
            .await
            .unwrap()
            .is_ok()
    );
}

/// A factor whose method the requirements do not accept completes nothing:
/// the step-up names what is missing.
#[tokio::test]
async fn an_unaccepted_method_asks_a_step_up() {
    let h = host().await;
    let (pending, _) = pending(&h).await;
    h.required_amr.lock().unwrap().insert("hwk".to_string());
    match complete_second_factor(&h, pending, "otp", CeremonyClient::Browser, None, None).await {
        Err(HostError(PendingError::StepUp(unmet))) => {
            assert_eq!(unmet.amr, vec!["hwk".to_string()])
        }
        other => panic!("expected a step-up, got {:?}", other.err()),
    }
}

/// An account that can no longer sign in completes nothing, and a committed
/// completion is not delivered again to it.
#[tokio::test]
async fn an_account_that_cannot_sign_in_gets_nothing() {
    let h = host().await;
    let (pending, _) = pending(&h).await;
    h.gone.lock().unwrap().insert(pending.profile_id);
    assert!(matches!(
        complete_second_factor(
            &h,
            pending.clone(),
            "otp",
            CeremonyClient::Browser,
            None,
            None
        )
        .await,
        Err(HostError(PendingError::AuthenticationFailed))
    ));

    h.gone.lock().unwrap().clear();
    complete_second_factor(
        &h,
        pending.clone(),
        "otp",
        CeremonyClient::Browser,
        None,
        None,
    )
    .await
    .unwrap();
    h.gone.lock().unwrap().insert(pending.profile_id);
    let completed = CompletedContext::of(&pending, CeremonyClient::Browser, None).unwrap();
    assert!(matches!(
        redeliver_second_factor(&h, &completed).await,
        Err(HostError(PendingError::SessionEnded))
    ));
}

/// The sessions `owner` holds that are not pending contexts.
async fn signed_in_sessions(h: &Host, owner: ProfileId) -> usize {
    h.store
        .list_sessions(&owner)
        .await
        .unwrap()
        .iter()
        .filter(|s| !s.awaits_second_factor())
        .count()
}

/// A login policy written between the completion's decision and its commit
/// fences that commit; when the policy in force then still admits the
/// completion, it commits once under that policy instead of failing.
#[tokio::test]
async fn a_policy_written_before_the_commit_decides_the_completion_again() {
    let h = host().await;
    h.write_policy().await;
    let (pending, _) = pending(&h).await;
    *h.policy_writes.lock().unwrap() = 1;
    let signed_in = finished_sign_in(
        complete_second_factor(
            &h,
            pending.clone(),
            "otp",
            CeremonyClient::Browser,
            None,
            None,
        )
        .await
        .expect("the completion is decided again under the policy written"),
    );
    assert!(
        h.store
            .get_session(signed_in.session_id)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(signed_in_sessions(&h, pending.profile_id).await, 1);
    assert_eq!(*h.completed.lock().unwrap(), vec![pending.profile_id]);
}

/// A policy written before the commit that no longer admits the completion
/// answers with what that policy asks, not with a fenced commit.
#[tokio::test]
async fn a_policy_written_before_the_commit_refuses_with_its_own_reason() {
    let h = host().await;
    h.write_policy().await;
    let (pending, _) = pending(&h).await;
    *h.policy_writes.lock().unwrap() = 1;
    *h.written_requirement.lock().unwrap() = Some("hwk".to_string());
    match complete_second_factor(
        &h,
        pending.clone(),
        "otp",
        CeremonyClient::Browser,
        None,
        None,
    )
    .await
    {
        Err(HostError(PendingError::StepUp(unmet))) => {
            assert_eq!(unmet.amr, vec!["hwk".to_string()])
        }
        other => panic!("expected the new policy's step-up, got {:?}", other.err()),
    }
    assert_eq!(signed_in_sessions(&h, pending.profile_id).await, 0);
    assert!(
        live_pending(&h.store, pending, CeremonyClient::Browser, None)
            .await
            .unwrap()
            .is_ok()
    );
}

/// A recovery code completing a sign-in decided again after a policy write is
/// spent once, by the commit that signs in.
#[tokio::test]
async fn a_completion_decided_again_spends_its_recovery_code_once() {
    let h = host().await;
    h.write_policy().await;
    let (pending, _) = pending(&h).await;
    let hashes: Vec<String> = ["AAAA-1111", "BBBB-2222"]
        .iter()
        .map(|code| crate::hash_code(&crate::normalize_code(code)))
        .collect();
    let set = Credential::new(
        pending.profile_id,
        CredentialType::Recovery,
        CredentialData::new(serde_json::to_vec(&hashes).unwrap()),
        None,
    );
    h.store.create_credential(&set, ctx()).await.unwrap();
    let ceremonies = crate::second_factor::FactorCeremonies::<ProfileId>::new(
        "https://sid.example.com".to_string(),
        "profile",
        Arc::new(InProcessCeremonyState::new()),
        h.keys.clone(),
    );
    let (spend, left) = ceremonies
        .recovery_spend(&h.store, pending.profile_id, "AAAA-1111")
        .await
        .unwrap();
    assert_eq!(left, 1);
    *h.policy_writes.lock().unwrap() = 1;
    complete_second_factor(
        &h,
        pending.clone(),
        crate::second_factor::RECOVERY_CODE_AMR,
        CeremonyClient::Browser,
        None,
        Some(spend),
    )
    .await
    .expect("the completion is decided again and spends the code");
    assert_eq!(
        crate::second_factor::codes_left(&h.store, pending.profile_id)
            .await
            .unwrap(),
        1
    );
    assert_eq!(signed_in_sessions(&h, pending.profile_id).await, 1);
}

/// A recovery code verified while the sign-in still owes its passkey is kept
/// with the context before it is spent, and counts only once spent: a stop
/// between the two writes leaves the code unspent and the context proving
/// nothing more, and the same code then verifies again into the
/// registration step, spent once. Bug prevented: a code spent while the
/// context kept nothing, refused on retry and counted as a failed sign-in.
#[tokio::test]
async fn a_recovery_code_kept_before_its_spend_counts_only_once_spent() {
    let h = host().await;
    *h.passkey.lock().unwrap() = true;
    let (pending, _) = pending(&h).await;
    let hashes: Vec<String> = ["AAAA-1111", "BBBB-2222"]
        .iter()
        .map(|code| crate::hash_code(&crate::normalize_code(code)))
        .collect();
    let set = Credential::new(
        pending.profile_id,
        CredentialType::Recovery,
        CredentialData::new(serde_json::to_vec(&hashes).unwrap()),
        None,
    );
    h.store.create_credential(&set, ctx()).await.unwrap();
    let ceremonies = crate::second_factor::FactorCeremonies::<ProfileId>::new(
        "https://sid.example.com".to_string(),
        "profile",
        Arc::new(InProcessCeremonyState::new()),
        h.keys.clone(),
    );
    let spend = || async {
        ceremonies
            .recovery_spend(&h.store, pending.profile_id, "AAAA-1111")
            .await
            .unwrap()
            .0
    };

    // The process stops after the factor is kept, before the spend commits.
    let factor = CompletingFactor::from(crate::second_factor::RECOVERY_CODE_AMR);
    assert!(h.proofs.keep_factor(&pending, &factor, true).await.unwrap());
    assert!(
        !may_register_passkey(&h, &pending).await.unwrap(),
        "an unspent code proves nothing"
    );

    // The retry with the same code verifies, spends it and owes the passkey.
    let outcome = complete_second_factor(
        &h,
        pending.clone(),
        crate::second_factor::RECOVERY_CODE_AMR,
        CeremonyClient::Browser,
        None,
        Some(spend().await),
    )
    .await
    .expect("the same code verifies again");
    assert!(matches!(outcome, PendingOutcome::RegisterPasskey));
    assert!(may_register_passkey(&h, &pending).await.unwrap());
    assert_eq!(
        crate::second_factor::codes_left(&h.store, pending.profile_id)
            .await
            .unwrap(),
        1
    );
}

/// Two pending sign-ins verify the same recovery code at once while each
/// still owes its passkey: one spend commits, and only that context counts
/// the code. The other, whose spend lost, proves nothing more. Bug
/// prevented: one single-use code completing two sign-ins, the loser taking
/// the winner's spend as its own.
#[tokio::test]
async fn a_recovery_code_counts_only_for_the_context_that_spent_it() {
    let h = host().await;
    *h.passkey.lock().unwrap() = true;
    let (first, _) = pending(&h).await;
    let mut second = Session::new_awaiting_second_factor(
        first.profile_id,
        None,
        AuthLevel::Basic,
        vec!["pwd".to_string()],
    );
    BrowserCredential::bind(&mut second);
    let hashes: Vec<String> = ["AAAA-1111", "BBBB-2222"]
        .iter()
        .map(|code| crate::hash_code(&crate::normalize_code(code)))
        .collect();
    let set = Credential::new(
        first.profile_id,
        CredentialType::Recovery,
        CredentialData::new(serde_json::to_vec(&hashes).unwrap()),
        None,
    );
    h.store.create_credential(&set, ctx()).await.unwrap();
    let ceremonies = crate::second_factor::FactorCeremonies::<ProfileId>::new(
        "https://sid.example.com".to_string(),
        "profile",
        Arc::new(InProcessCeremonyState::new()),
        h.keys.clone(),
    );
    // Both read the set before either spends.
    let spend = || async {
        ceremonies
            .recovery_spend(&h.store, first.profile_id, "AAAA-1111")
            .await
            .unwrap()
            .0
    };
    let for_first = spend().await;
    // The second's spend, read before the first committed, then loses.
    let for_second = spend().await;
    let factor = CompletingFactor::from(crate::second_factor::RECOVERY_CODE_AMR);
    // The second keeps its evidence first and is then outrun by the first.
    assert!(h.proofs.keep_factor(&second, &factor, true).await.unwrap());
    let won = complete_second_factor(
        &h,
        first.clone(),
        crate::second_factor::RECOVERY_CODE_AMR,
        CeremonyClient::Browser,
        None,
        Some(for_first),
    )
    .await
    .expect("the first spend commits");
    assert!(matches!(won, PendingOutcome::RegisterPasskey));
    assert!(may_register_passkey(&h, &first).await.unwrap());
    // The second's spend of the code already spent commits nothing.
    assert!(
        complete_second_factor(
            &h,
            second.clone(),
            crate::second_factor::RECOVERY_CODE_AMR,
            CeremonyClient::Browser,
            None,
            Some(for_second),
        )
        .await
        .is_err()
    );
    assert!(
        !may_register_passkey(&h, &second).await.unwrap(),
        "the code paid for the first context only"
    );
}

/// A policy written again before the second commit is not chased further:
/// the completion is fenced, nothing commits and the context stays pending.
#[tokio::test]
async fn a_policy_written_twice_fences_the_completion() {
    let h = host().await;
    h.write_policy().await;
    let (pending, _) = pending(&h).await;
    *h.policy_writes.lock().unwrap() = 2;
    assert!(matches!(
        complete_second_factor(
            &h,
            pending.clone(),
            "otp",
            CeremonyClient::Browser,
            None,
            None
        )
        .await,
        Err(HostError(PendingError::Fenced))
    ));
    assert_eq!(signed_in_sessions(&h, pending.profile_id).await, 0);
    assert!(h.completed.lock().unwrap().is_empty());
}

/// Regression: a pending context completed by a user-verifying passkey was
/// held at the multi-factor level, so an Elevated requirement never offered
/// the passkey that reaches it. The factor's level holds as a step-up's
/// time-bound elevation; a code stays at the multi-factor level.
#[test]
fn a_factor_completes_at_the_level_it_reaches() {
    let pending = Session::<ProfileId>::new_awaiting_second_factor(
        ProfileId::generate(),
        None,
        AuthLevel::Basic,
        vec!["pwd".to_string()],
    );
    let requirements = LoginRequirements {
        min_acr: AuthLevel::Elevated,
        required_amr: BTreeSet::new(),
        max_authentication_age: None,
        enforcement: EnforcementMode::Hard,
        new_device: crate::anomaly::RuleReaction::StepUp,
        fence: None,
        mfa: MfaEnforcement::Optional,
        passkey_satisfies_mfa: true,
        account_protection: AuthLevel::Basic,
        passkey_enrollment: false,
    };
    let now = Timestamp::now();
    let passkey = CompletingFactor {
        methods: vec!["hwk", "pop", "mfa"],
        level: AuthLevel::Elevated,
    };
    assert!(passkey.meets(&requirements, &pending, now));
    let completed = passkey.completes(&pending);
    assert_eq!(completed.assurance_level, AuthLevel::Standard);
    assert!(
        completed
            .elevation
            .is_some_and(|e| e.level == AuthLevel::Elevated && e.until > now)
    );
    assert!(!CompletingFactor::from("otp").meets(&requirements, &pending, now));
}

/// A context that never completed has nothing to deliver again.
#[tokio::test]
async fn an_uncompleted_context_has_nothing_to_redeliver() {
    let h = host().await;
    let (pending, _) = pending(&h).await;
    let context = CompletedContext::of(&pending, CeremonyClient::Browser, None).unwrap();
    assert!(
        redeliver_second_factor(&h, &context)
            .await
            .unwrap()
            .is_none()
    );
}
