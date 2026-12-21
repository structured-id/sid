// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;

use sid_core::models::{OperationContext, OperationKey, Profile, ProfileId};
use sid_plugin::{CeremonyStateStore, InProcessCeremonyState, StorageBackend};
use sid_storage::sqlite::SqliteBackend;

use super::*;
use crate::test_support::key_manager;

struct Fixture {
    store: SqliteBackend,
    keys: Arc<dyn KeyManager>,
    factors: FactorCeremonies<ProfileId>,
}

async fn fixture() -> Fixture {
    let ceremonies: Arc<dyn CeremonyStateStore> = Arc::new(InProcessCeremonyState::new());
    let keys = key_manager();
    Fixture {
        store: SqliteBackend::new_in_memory().await.unwrap(),
        factors: FactorCeremonies::new(
            "https://sid.example.com".into(),
            "profile",
            ceremonies,
            keys.clone(),
        ),
        keys,
    }
}

fn ctx() -> MutationContext {
    AuditEntry::system("test", "second_factor").into()
}

async fn account(f: &Fixture) -> ProfileId {
    let profile = Profile::new(Some("alice"));
    f.store.create_profile(&profile, ctx()).await.unwrap();
    profile.id
}

/// `owner` with an enrolled TOTP authenticator: its seed and recovery codes.
async fn enrolled(f: &Fixture, owner: ProfileId) -> (Vec<u8>, TotpEnrolled) {
    let started = f
        .factors
        .totp_enrollment_start(&f.store, owner, "alice".into())
        .await
        .unwrap();
    let secret = f.factors.take_totp_enrollment(owner).await.unwrap();
    assert_eq!(secret, started.shared_secret);
    let code = crate::generate_current_totp(&secret);
    let done = f
        .factors
        .enroll_totp(&f.store, f.keys.as_ref(), owner, &secret, &code)
        .await
        .unwrap();
    (secret, done)
}

/// The first TOTP authenticator is stored sealed (never the bare seed) and
/// comes with recovery codes; a second start is refused while it is active.
#[tokio::test]
async fn first_totp_is_sealed_and_comes_with_recovery_codes() {
    let f = fixture().await;
    let alice = account(&f).await;
    let (secret, done) = enrolled(&f, alice).await;
    assert_eq!(done.recovery_codes.len(), 10);
    let stored = f
        .store
        .get_credential(done.credential_id)
        .await
        .unwrap()
        .unwrap();
    assert!(crate::sealed_secret::is_sealed(stored.data.expose()));
    assert_ne!(stored.data.expose(), secret.as_slice());
    assert_eq!(codes_left(&f.store, alice).await.unwrap(), 10);
    assert!(matches!(
        f.factors
            .totp_enrollment_start(&f.store, alice, "alice".into())
            .await,
        Err(FactorError::AlreadyEnrolled)
    ));
}

/// Another account's pending enrollment is not this account's: it reads as
/// expired, and the owner's own one is still there.
#[tokio::test]
async fn another_accounts_enrollment_reads_as_expired() {
    let f = fixture().await;
    let alice = account(&f).await;
    let bob = ProfileId::generate();
    f.factors
        .totp_enrollment_start(&f.store, alice, "alice".into())
        .await
        .unwrap();
    assert!(matches!(
        f.factors.take_totp_enrollment(bob).await,
        Err(FactorError::Expired(_))
    ));
    assert!(f.factors.take_totp_enrollment(alice).await.is_ok());
}

/// A wrong code at the finish enrolls nothing.
#[tokio::test]
async fn a_wrong_code_enrolls_nothing() {
    let f = fixture().await;
    let alice = account(&f).await;
    f.factors
        .totp_enrollment_start(&f.store, alice, "alice".into())
        .await
        .unwrap();
    let secret = f.factors.take_totp_enrollment(alice).await.unwrap();
    let wrong = if crate::generate_current_totp(&secret) == "000000" {
        "111111"
    } else {
        "000000"
    };
    assert!(matches!(
        f.factors
            .enroll_totp(&f.store, f.keys.as_ref(), alice, &secret, wrong)
            .await,
        Err(FactorError::AuthenticationFailed)
    ));
    assert!(
        f.store
            .get_credentials_by_profile(alice, None)
            .await
            .unwrap()
            .is_empty()
    );
}

/// A TOTP code verifies once (RFC 6238 §5.2): the code the enrollment
/// spent is refused, the next step's code verifies, and then it too is spent.
#[tokio::test]
async fn a_totp_code_verifies_once() {
    let f = fixture().await;
    let alice = account(&f).await;
    let (secret, _) = enrolled(&f, alice).await;
    let spent = crate::generate_current_totp(&secret);
    assert!(matches!(
        f.factors
            .verify_totp(&f.store, f.keys.as_ref(), alice, &spent)
            .await,
        Err(FactorError::AuthenticationFailed)
    ));
    let next = crate::generate_next_totp(&secret);
    f.factors
        .verify_totp(&f.store, f.keys.as_ref(), alice, &next)
        .await
        .unwrap();
    assert!(matches!(
        f.factors
            .verify_totp(&f.store, f.keys.as_ref(), alice, &next)
            .await,
        Err(FactorError::AuthenticationFailed)
    ));
}

/// A store where another reader reseals a credential first: the reseal this
/// reader asks for finds `other` already written and is not applied.
struct ResealedFirst {
    inner: SqliteBackend,
    other: Vec<u8>,
}

#[async_trait::async_trait]
impl CredentialStore for ResealedFirst {
    type Owner = ProfileId;
    async fn get_credential(
        &self,
        id: CredentialId,
    ) -> sid_core::Result<Option<Credential<ProfileId>>> {
        self.inner.get_credential(id).await
    }
    async fn get_credentials_by_profile(
        &self,
        profile_id: ProfileId,
        credential_type: Option<CredentialType>,
    ) -> sid_core::Result<Vec<Credential<ProfileId>>> {
        self.inner
            .get_credentials_by_profile(profile_id, credential_type)
            .await
    }
    async fn holds_opaque_credentials(&self) -> sid_core::Result<bool> {
        self.inner.holds_opaque_credentials().await
    }
    async fn create_credential(
        &self,
        credential: &Credential<ProfileId>,
        ctx: MutationContext,
    ) -> sid_core::Result<()> {
        self.inner.create_credential(credential, ctx).await
    }
    async fn set_credential_label(
        &self,
        id: CredentialId,
        label: Option<&str>,
        ctx: MutationContext,
    ) -> sid_core::Result<bool> {
        self.inner.set_credential_label(id, label, ctx).await
    }
    async fn change_password(
        &self,
        id: CredentialId,
        expected: &[u8],
        new: &Credential<ProfileId>,
        history: Option<&sid_core::models::HistoryCommit<ProfileId>>,
        ctx: MutationContext,
    ) -> sid_core::Result<bool> {
        self.inner
            .change_password(id, expected, new, history, ctx)
            .await
    }
    async fn get_password_history(
        &self,
        owner: ProfileId,
    ) -> sid_core::Result<sid_core::models::PasswordHistory<ProfileId>> {
        self.inner.get_password_history(owner).await
    }
    async fn history_write_cutoff(&self) -> sid_core::Result<Option<jiff::Timestamp>> {
        self.inner.history_write_cutoff().await
    }
    async fn raise_history_write_cutoff(
        &self,
        not_before: jiff::Timestamp,
        ctx: MutationContext,
    ) -> sid_core::Result<jiff::Timestamp> {
        self.inner.raise_history_write_cutoff(not_before, ctx).await
    }
    async fn reseal_credential_data(
        &self,
        id: CredentialId,
        expected: &[u8],
        data: &[u8],
        ctx: MutationContext,
    ) -> sid_core::Result<bool> {
        // The other reader's reseal lands first.
        self.inner
            .reseal_credential_data(id, expected, &self.other, ctx.clone())
            .await?;
        self.inner
            .reseal_credential_data(id, expected, data, ctx)
            .await
    }
    async fn mark_credential_used(
        &self,
        id: CredentialId,
        ctx: MutationContext,
    ) -> sid_core::Result<bool> {
        self.inner.mark_credential_used(id, ctx).await
    }
    async fn replace_credential_data(
        &self,
        id: CredentialId,
        expected: &[u8],
        data: &[u8],
        ctx: MutationContext,
    ) -> sid_core::Result<bool> {
        self.inner
            .replace_credential_data(id, expected, data, ctx)
            .await
    }
    async fn replace_credential(
        &self,
        credential: &Credential<ProfileId>,
        ctx: MutationContext,
    ) -> sid_core::Result<()> {
        self.inner.replace_credential(credential, ctx).await
    }
    async fn enroll_credential(
        &self,
        credential: &Credential<ProfileId>,
        recovery: Option<&Credential<ProfileId>>,
        ctx: MutationContext,
    ) -> sid_core::Result<()> {
        self.inner
            .enroll_credential(credential, recovery, ctx)
            .await
    }
    async fn delete_credential(
        &self,
        id: CredentialId,
        ctx: MutationContext,
    ) -> sid_core::Result<()> {
        self.inner.delete_credential(id, ctx).await
    }
    async fn revoke_credential(
        &self,
        id: CredentialId,
        ctx: MutationContext,
    ) -> sid_core::Result<sid_core::models::CredentialRevocation> {
        self.inner.revoke_credential(id, ctx).await
    }
    async fn delete_credentials_by_profile(
        &self,
        profile_id: ProfileId,
        ctx: MutationContext,
    ) -> sid_core::Result<u64> {
        self.inner
            .delete_credentials_by_profile(profile_id, ctx)
            .await
    }
    async fn ensure_webauthn_user_handle(
        &self,
        profile_id: ProfileId,
        rp_id: &str,
        candidate: sid_core::models::WebAuthnUserHandle,
        ctx: MutationContext,
    ) -> sid_core::Result<sid_core::models::WebAuthnUserHandle> {
        self.inner
            .ensure_webauthn_user_handle(profile_id, rp_id, candidate, ctx)
            .await
    }
    async fn get_profile_by_webauthn_user_handle(
        &self,
        rp_id: &str,
        handle: sid_core::models::WebAuthnUserHandle,
    ) -> sid_core::Result<Option<ProfileId>> {
        self.inner
            .get_profile_by_webauthn_user_handle(rp_id, handle)
            .await
    }
}

/// Regression: after a key rotation two readers resealed the same TOTP seed;
/// the one that lost kept the old ciphertext in the fence its code proved, so
/// the effect it paid for always failed at commit though the authenticator
/// was active and unchanged. The fence now names the data the store holds,
/// which seals the same seed.
#[tokio::test]
async fn a_lost_reseal_fences_on_the_data_the_store_holds() {
    let old = crate::test_support::key_manager_with([5u8; 32], &[1]);
    let new = crate::test_support::key_manager_with([5u8; 32], &[1, 2]);
    let store = SqliteBackend::new_in_memory().await.unwrap();
    let profile = Profile::new(Some("alice"));
    store.create_profile(&profile, ctx()).await.unwrap();
    let alice = profile.id;
    let seed = crate::generate_secret();
    let context = crate::sealed_secret::totp_context(alice);
    let credential = Credential::new(
        alice,
        CredentialType::Totp,
        CredentialData::new(
            crate::sealed_secret::seal(old.as_ref(), &context, &seed)
                .await
                .unwrap(),
        ),
        None,
    );
    store.create_credential(&credential, ctx()).await.unwrap();
    let other = crate::sealed_secret::seal(new.as_ref(), &context, &seed)
        .await
        .unwrap();
    let raced = ResealedFirst {
        inner: store,
        other: other.clone(),
    };
    let factors = FactorCeremonies::new(
        "https://sid.example.com".into(),
        "profile",
        Arc::new(InProcessCeremonyState::new()),
        new.clone(),
    );

    let spend = factors
        .verify_totp(
            &raced,
            new.as_ref(),
            alice,
            &crate::generate_current_totp(&seed),
        )
        .await
        .unwrap();

    let stored = raced
        .inner
        .get_credential(credential.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.data.expose(), other.as_slice());
    assert_eq!(spend.spend.credential, credential.id);
    assert_eq!(
        spend.spend.read.as_slice(),
        stored.data.expose(),
        "the fence names the data the store holds"
    );
}

/// An account without TOTP has nothing to verify against.
#[tokio::test]
async fn verify_without_totp_is_not_enrolled() {
    let f = fixture().await;
    let alice = account(&f).await;
    assert!(matches!(
        f.factors
            .verify_totp(&f.store, f.keys.as_ref(), alice, "123456")
            .await,
        Err(FactorError::NotEnrolled(_))
    ));
}

/// A recovery code's spend removes exactly that code from the set as read,
/// and a code the set does not hold spends nothing.
#[tokio::test]
async fn a_recovery_spend_removes_its_code_from_the_set_as_read() {
    let f = fixture().await;
    let alice = account(&f).await;
    let (_, done) = enrolled(&f, alice).await;
    assert!(matches!(
        f.factors
            .recovery_spend(&f.store, alice, "NOT-A-CODE")
            .await,
        Err(FactorError::AuthenticationFailed)
    ));
    let (spend, remaining) = f
        .factors
        .recovery_spend(&f.store, alice, &done.recovery_codes[0])
        .await
        .unwrap();
    assert_eq!(remaining, 9);
    let set = f
        .store
        .get_credentials_by_profile(alice, Some(CredentialType::Recovery))
        .await
        .unwrap()
        .remove(0);
    assert_eq!(spend.spend.credential, set.id);
    assert_eq!(spend.spend.read, set.data.expose());
    let left: Vec<String> = serde_json::from_slice(&spend.spend.left).unwrap();
    let hash = crate::hash_code(&crate::normalize_code(&done.recovery_codes[0]));
    assert_eq!(left.len(), 9);
    assert!(!left.contains(&hash));
}

/// The operation `key` in the store's current period.
async fn operation(f: &Fixture, key: &str) -> OperationContext {
    let period = f
        .store
        .current_operation_period(jiff::Timestamp::now(), jiff::SignedDuration::from_hours(1))
        .await
        .unwrap()
        .period;
    OperationContext::new(OperationKey::parse(key).unwrap(), period)
}

/// A regenerated set replaces the old one, and a retry of the same command
/// names the set it issued instead of issuing another.
#[tokio::test]
async fn regenerated_codes_replace_the_old_set_once_per_command() {
    use sid_proto::keyed::authn::auth_service::GenerateRecoveryCodes;
    let f = fixture().await;
    let alice = account(&f).await;
    let (_, done) = enrolled(&f, alice).await;
    let request = sid_proto::sid::v1::GenerateRecoveryCodesRequest::default();
    let context = operation(&f, "regen-1").await;
    let command = || {
        f.factors
            .command::<GenerateRecoveryCodes>(alice, context.clone(), &request)
    };
    let codes = f
        .factors
        .regenerate_recovery_codes(&f.store, &f.store, alice, command())
        .await
        .unwrap();
    assert_eq!(codes.len(), 10);
    assert!(matches!(
        f.factors
            .recovery_spend(&f.store, alice, &done.recovery_codes[0])
            .await,
        Err(FactorError::AuthenticationFailed)
    ));
    let set = f
        .store
        .get_credentials_by_profile(alice, Some(CredentialType::Recovery))
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.status.is_active())
        .unwrap();
    match f
        .factors
        .regenerate_recovery_codes(&f.store, &f.store, alice, command())
        .await
    {
        Err(FactorError::RecoveryCodesIssued(id)) => assert_eq!(id, set.id.0.as_bytes()),
        other => panic!("expected the issued set, got {:?}", other.map(|c| c.len())),
    }
}

fn requirements(mfa: sid_core::models::MfaEnforcement) -> LoginRequirements {
    LoginRequirements {
        min_acr: AuthLevel::Basic,
        required_amr: Default::default(),
        max_authentication_age: None,
        enforcement: sid_core::models::EnforcementMode::Hard,
        new_device: crate::anomaly::RuleReaction::StepUp,
        fence: None,
        mfa,
        passkey_satisfies_mfa: false,
        account_protection: AuthLevel::Basic,
        passkey_enrollment: false,
    }
}

/// Factors offered to a password sign-in that owes one: an enrolled TOTP
/// authenticator and, behind the protection it establishes, recovery codes;
/// an account with no protection yet may enroll TOTP first, one with
/// protection may not.
#[tokio::test]
async fn offered_and_enrollable_factors_follow_the_accounts_protection() {
    use sid_core::models::MfaEnforcement;
    let f = fixture().await;
    let alice = account(&f).await;
    let now = jiff::Timestamp::now();
    let first = crate::login_policy::local_authentication(
        alice,
        AuthLevel::Basic,
        &["pwd".to_string()],
        now,
    );
    let required = requirements(MfaEnforcement::Required)
        .for_account(&f.store, alice)
        .await
        .unwrap();
    assert!(
        offered_factors(&f.store, alice, &required, &first, now)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        enrollable_factors(&f.store, alice, &required, &first, false, now)
            .await
            .unwrap(),
        vec![StepUpMethod::Totp]
    );

    enrolled(&f, alice).await;
    let optional = requirements(MfaEnforcement::Optional)
        .for_account(&f.store, alice)
        .await
        .unwrap();
    assert_eq!(optional.account_protection, AuthLevel::Standard);
    assert_eq!(
        offered_factors(&f.store, alice, &optional, &first, now)
            .await
            .unwrap(),
        vec![StepUpMethod::Totp, StepUpMethod::RecoveryCode]
    );
    assert!(
        enrollable_factors(&f.store, alice, &optional, &first, false, now)
            .await
            .unwrap()
            .is_empty()
    );
}

/// What is tested: under a policy requiring a passkey, the next step of a
/// password sign-in is exactly one. Without MFA owed the authentication is
/// met, so only the passkey registration is offered and no TOTP is asked.
/// With MFA owed and no factor yet, TOTP enrollment comes first (registering
/// a key alone meets no MFA). With an enrolled TOTP the account's
/// protection is proved by it first. Once the account holds an active
/// passkey nothing is owed for the enrollment.
/// Bug prevented: a sign-in that only owes the registration being asked for
/// a TOTP code, or offered a choice when one step is allowed.
#[tokio::test]
async fn a_required_passkey_is_the_one_next_step_once_authenticated() {
    use sid_core::models::MfaEnforcement;
    let f = fixture().await;
    let alice = account(&f).await;
    let now = jiff::Timestamp::now();
    let first = crate::login_policy::local_authentication(
        alice,
        AuthLevel::Basic,
        &["pwd".to_string()],
        now,
    );
    let owing = |mfa| {
        let mut r = requirements(mfa);
        r.passkey_enrollment = true;
        r
    };

    let optional = owing(MfaEnforcement::Optional)
        .for_account(&f.store, alice)
        .await
        .unwrap();
    assert!(
        offered_factors(&f.store, alice, &optional, &first, now)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        enrollable_factors(&f.store, alice, &optional, &first, false, now)
            .await
            .unwrap(),
        vec![StepUpMethod::Webauthn]
    );

    let required = owing(MfaEnforcement::Required)
        .for_account(&f.store, alice)
        .await
        .unwrap();
    assert_eq!(
        enrollable_factors(&f.store, alice, &required, &first, false, now)
            .await
            .unwrap(),
        vec![StepUpMethod::Totp]
    );

    enrolled(&f, alice).await;
    let protected = owing(MfaEnforcement::Optional)
        .for_account(&f.store, alice)
        .await
        .unwrap();
    assert!(protected.passkey_enrollment);
    assert_eq!(
        offered_factors(&f.store, alice, &protected, &first, now)
            .await
            .unwrap(),
        vec![StepUpMethod::Totp, StepUpMethod::RecoveryCode]
    );

    let passkey = Credential::new(
        alice,
        CredentialType::WebAuthn,
        CredentialData::new(vec![1]),
        None,
    );
    f.store.create_credential(&passkey, ctx()).await.unwrap();
    assert!(
        !owing(MfaEnforcement::Optional)
            .for_account(&f.store, alice)
            .await
            .unwrap()
            .passkey_enrollment
    );
}

/// The removal of `credential` as the keyed command `context` names, run as
/// a host runs it: both shared steps inside the command.
async fn remove(
    f: &Fixture,
    owner: ProfileId,
    credential: CredentialId,
    context: &OperationContext,
) -> Result<DeleteMfaCredentialResponse, FactorError> {
    use crate::operation::{CommandError, Effect};
    use sid_proto::keyed::authn::auth_service::DeleteMfaCredential;
    let request = sid_proto::sid::v1::DeleteMfaCredentialRequest {
        credential_id: Some(
            sid_ids::CredentialId::from_uuid(credential.0)
                .unwrap()
                .into(),
        ),
    };
    let command = f
        .factors
        .command::<DeleteMfaCredential>(owner, context.clone(), &request);
    let effect = |e: FactorError| match e {
        FactorError::Store(e) => Effect::Store(e),
        e => Effect::Refused(e),
    };
    command
        .execute(&f.store, || async {
            let kind = removable_factor(&f.store, owner, credential)
                .await
                .map_err(effect)?;
            f.factors
                .remove_factor(&f.store, owner, credential, kind, |response| {
                    command.completion(prost::Message::encode_to_vec(response))
                })
                .await
                .map_err(effect)
        })
        .await
        .map_err(|e| match e {
            CommandError::Refused(e) => e,
            CommandError::Operation(e) => FactorError::Operation(e),
        })
}

/// A removed TOTP authenticator is revoked with its record kept, stops
/// verifying, and a retry of the same command answers as the removal did
/// instead of reading the credential it removed as not found.
#[tokio::test]
async fn a_removed_totp_stops_verifying_and_a_retry_answers_alike() {
    let f = fixture().await;
    let alice = account(&f).await;
    let (secret, done) = enrolled(&f, alice).await;
    let context = operation(&f, "remove-1").await;
    let removed = remove(&f, alice, done.credential_id, &context)
        .await
        .unwrap();
    assert!(removed.deleted);
    assert_eq!(removed.credential_type, "totp");
    let stored = f
        .store
        .get_credential(done.credential_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!stored.status.is_active());
    assert!(matches!(
        f.factors
            .verify_totp(
                &f.store,
                f.keys.as_ref(),
                alice,
                &crate::generate_next_totp(&secret)
            )
            .await,
        Err(FactorError::NotEnrolled(_))
    ));
    assert_eq!(
        remove(&f, alice, done.credential_id, &context)
            .await
            .unwrap(),
        removed
    );
    // A new command for the same credential finds it removed.
    let again = operation(&f, "remove-2").await;
    assert!(matches!(
        remove(&f, alice, done.credential_id, &again).await,
        Err(FactorError::CredentialNotFound(id)) if id == done.credential_id
    ));
}

/// A TOTP enrolled again after the account's last factor was removed keeps
/// the active recovery-code set it still holds: the codes are a fallback the
/// account already has, and enrollment does not silently replace them
/// (mfa-step-up.md, recovery codes). Bug prevented: the codes the user saved
/// stopping working because a new factor was enrolled.
#[tokio::test]
async fn a_new_totp_keeps_the_recovery_codes_the_account_holds() {
    let f = fixture().await;
    let alice = account(&f).await;
    let (_, first) = enrolled(&f, alice).await;
    let codes = recovery_set_of(&f, alice).await;
    let context = operation(&f, "remove-1").await;
    remove(&f, alice, first.credential_id, &context)
        .await
        .unwrap();

    f.factors
        .totp_enrollment_start(&f.store, alice, "alice".into())
        .await
        .unwrap();
    let secret = f.factors.take_totp_enrollment(alice).await.unwrap();
    // The account's current step was spent by the first enrollment.
    let code = crate::generate_next_totp(&secret);
    let again = f
        .factors
        .enroll_totp(&f.store, f.keys.as_ref(), alice, &secret, &code)
        .await
        .unwrap();
    assert!(again.recovery_codes.is_empty(), "no new codes are issued");
    assert_eq!(recovery_set_of(&f, alice).await, codes, "the set is kept");
    assert_eq!(codes_left(&f.store, alice).await.unwrap(), 10);
}

/// A TOTP enrolled again after the last factor was removed issues a new set
/// when the set the account still holds has no code left: an exhausted set
/// stays active after its last spend, and keeping it would leave the
/// account with no recovery fallback. Bug prevented: re-enrollment treating
/// an empty set as codes the account holds.
#[tokio::test]
async fn a_new_totp_replaces_an_exhausted_recovery_set() {
    let f = fixture().await;
    let alice = account(&f).await;
    let (_, first) = enrolled(&f, alice).await;
    for code in &first.recovery_codes {
        let (spend, _) = f
            .factors
            .recovery_spend(&f.store, alice, code)
            .await
            .unwrap();
        assert!(
            f.store
                .replace_credential_data(
                    spend.spend.credential,
                    &spend.spend.read,
                    &spend.spend.left,
                    ctx(),
                )
                .await
                .unwrap()
        );
    }
    assert_eq!(codes_left(&f.store, alice).await.unwrap(), 0);
    let context = operation(&f, "remove-1").await;
    remove(&f, alice, first.credential_id, &context)
        .await
        .unwrap();

    f.factors
        .totp_enrollment_start(&f.store, alice, "alice".into())
        .await
        .unwrap();
    let secret = f.factors.take_totp_enrollment(alice).await.unwrap();
    let code = crate::generate_next_totp(&secret);
    let again = f
        .factors
        .enroll_totp(&f.store, f.keys.as_ref(), alice, &secret, &code)
        .await
        .unwrap();
    assert_eq!(again.recovery_codes.len(), 10, "a new set is issued");
    assert_eq!(codes_left(&f.store, alice).await.unwrap(), 10);
}

/// The id of `owner`'s active recovery-code set.
async fn recovery_set_of(f: &Fixture, owner: ProfileId) -> CredentialId {
    f.store
        .get_credentials_by_profile(owner, Some(CredentialType::Recovery))
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.status.is_active())
        .expect("an active recovery set")
        .id
}

/// Another account's factor reads as not found, so its id reveals nothing,
/// and a password is not a second factor to remove.
#[tokio::test]
async fn only_the_accounts_own_second_factors_are_removable() {
    let f = fixture().await;
    let alice = account(&f).await;
    let bob = Profile::new(Some("bob"));
    f.store.create_profile(&bob, ctx()).await.unwrap();
    let bob = bob.id;
    let (_, done) = enrolled(&f, alice).await;
    assert!(matches!(
        removable_factor(&f.store, bob, done.credential_id).await,
        Err(FactorError::CredentialNotFound(_))
    ));
    let password = Credential::new(
        alice,
        CredentialType::Opaque,
        CredentialData::new(vec![1]),
        None,
    );
    f.store.create_credential(&password, ctx()).await.unwrap();
    assert!(matches!(
        removable_factor(&f.store, alice, password.id).await,
        Err(FactorError::InvalidField {
            field: "credential_id",
            ..
        })
    ));
    assert_eq!(
        removable_factor(&f.store, alice, done.credential_id)
            .await
            .unwrap(),
        CredentialType::Totp
    );
}

/// A passkey that is the account's last way to sign in stays, and the
/// refusal names it.
#[tokio::test]
async fn the_last_passkey_stays() {
    let f = fixture().await;
    let alice = account(&f).await;
    let passkey = Credential::new(
        alice,
        CredentialType::WebAuthn,
        CredentialData::new(vec![1]),
        None,
    );
    f.store.create_credential(&passkey, ctx()).await.unwrap();
    let context = operation(&f, "remove-last").await;
    assert!(matches!(
        remove(&f, alice, passkey.id, &context).await,
        Err(FactorError::LastSignInMethod(id)) if id == passkey.id
    ));
    assert!(
        f.store
            .get_credential(passkey.id)
            .await
            .unwrap()
            .unwrap()
            .status
            .is_active()
    );
}

/// Events about an account name it by the authority's account kind.
#[test]
fn events_name_the_account_by_its_kind() {
    let ceremonies: Arc<dyn CeremonyStateStore> = Arc::new(InProcessCeremonyState::new());
    let factors = FactorCeremonies::<ProfileId>::new(
        "https://sid.example.com".into(),
        "profile",
        ceremonies,
        key_manager(),
    );
    let id = ProfileId::generate();
    assert_eq!(factors.subject(id), format!("profile/{id}"));
}
