use std::sync::Arc;

use sid_authn::login_policy::{FixedLoginPolicy, LoginPolicySource};
use sid_core::models::{AuditEntry, Credential, CredentialData, CredentialFence, CredentialType};
use sid_proto::sid::v1::StepUpMethod;

use super::*;

async fn storage() -> Arc<dyn StorageBackend> {
    Arc::new(
        sid_storage::sqlite::SqliteBackend::new_in_memory()
            .await
            .unwrap(),
    )
}

fn keys() -> Arc<dyn sid_keys::KeyManager> {
    Arc::new(
        sid_keys::SoftwareKeyManager::new(
            secrecy::SecretBox::new(Box::new([0x5Au8; 32])),
            vec![sid_keys::KeyVersionParams::new(1, vec![0x01; 32], "key-v1")],
            Arc::new(sid_crypto::RustCryptoPrimitives::new()),
        )
        .unwrap(),
    )
}

fn sign_in(storage: Arc<dyn StorageBackend>) -> SignIn {
    let jwt = JwtService::new(
        include_bytes!("../../../sid-authn/tests/fixtures/test_ed25519_private.pem"),
        include_bytes!("../../../sid-authn/tests/fixtures/test_ed25519_public.pem"),
        "https://sid.example.com".to_string(),
    )
    .unwrap();
    sign_in_with(storage, Some(Arc::new(jwt)))
}

/// Sign-in of a host that serves browsers alone: no token signer.
fn browser_only(storage: Arc<dyn StorageBackend>) -> SignIn {
    sign_in_with(storage, None)
}

fn sign_in_with(storage: Arc<dyn StorageBackend>, jwt: Option<Arc<JwtService>>) -> SignIn {
    let cache: Arc<dyn sid_plugin::cache::CacheBackend> =
        Arc::new(sid_plugin::cache::InMemoryCacheBackend::new());
    let ceremonies: Arc<dyn sid_plugin::CeremonyStateStore> = storage.clone();
    SignIn::new(SignInParts {
        storage,
        jwt,
        revocation: Arc::new(RevocationCache::new(
            std::time::Duration::from_secs(900),
            cache.clone(),
        )),
        issuer: "https://sid.example.com".to_string(),
        anomaly: Arc::new(AnomalyDetector::ce_default(ceremonies.clone())),
        ip_intelligence: Arc::new(IpIntelligenceAggregator::new(
            vec![],
            cache,
            std::time::Duration::from_secs(60),
        )),
        geoip: Arc::new(GeoIpChain::empty()),
        captcha_gate: CaptchaGate::new(ceremonies, keys()),
        captcha_provider: Arc::new(sid_authn::captcha::SidPowProvider::new([0u8; 32], 4, 300)),
        opaque: opaque(),
        keys: keys(),
        passkeys: true,
    })
}

fn opaque() -> Arc<OpaqueRouter> {
    use sid_plugin::crypto::OpaqueOperations;
    let primary = Box::new(sid_authn::opaque::PallasOpaque::new());
    let setup = primary.create_setup(None).unwrap();
    Arc::new(OpaqueRouter::new(primary, setup))
}

async fn requirements() -> LoginRequirements {
    FixedLoginPolicy::of(&SecurityPolicy::ce_default())
        .requirements(None)
        .await
        .unwrap()
}

/// The full session the sign-in rules admit for `profile`'s password
/// sign-in from `client_ip`: the only way a session is delivered.
async fn admitted(
    sign_in: &SignIn,
    profile: &Profile,
    client_ip: Option<IpAddr>,
) -> AdmittedSession<ProfileId> {
    let amr = LoginMethod::Password.amr();
    sign_in
        .evaluate(
            profile.id,
            client_ip,
            (
                AttemptAuthentication::Local {
                    method: "opaque",
                    assurance: AuthLevel::Basic,
                    amr: &amr,
                },
                AttemptContext::default(),
            ),
            &requirements().await,
        )
        .await
        .unwrap()
}

async fn stored_profile(storage: &dyn StorageBackend) -> Profile {
    let profile = Profile::new(Some("alice"));
    storage
        .create_profile(&profile, AuditEntry::system("test", "profile").into())
        .await
        .unwrap();
    profile
}

/// The lockout refuses an identity once its failed attempts reach the brute
/// force limit, and never one that failed nothing: the check runs before any
/// password work for known and unknown identities alike.
#[tokio::test]
async fn lockout_follows_failed_attempts() {
    let sign_in = sign_in(storage().await);
    sign_in.refuse_if_locked("alice").await.unwrap();
    for _ in 0..5 {
        sign_in.record_failed_login("alice", None).await.unwrap();
    }
    assert!(matches!(
        sign_in.refuse_if_locked("alice").await,
        Err(SignInError::Rules(SignInRefusal::TooManyAttempts(d))) if d == sign_in.anomaly().lockout_duration()
    ));
    sign_in.refuse_if_locked("bob").await.unwrap();
}

/// A full session lives for the policy's absolute lifetime, a day when the
/// policy sets none, and carries the sign-in scopes.
#[tokio::test]
async fn new_session_follows_policy_lifetime() {
    let mut sign_in = sign_in(storage().await);
    let profile = ProfileId::generate();
    let mut policy = SecurityPolicy::ce_default();
    policy.session.max_lifetime_hours = 0;
    sign_in.set_policy(policy.clone());
    assert_eq!(sign_in.session_lifetime(), SignedDuration::from_hours(24));
    policy.session.max_lifetime_hours = 3;
    sign_in.set_policy(policy);
    assert_eq!(sign_in.session_lifetime(), SignedDuration::from_hours(3));
    let session = sign_in.new_session(profile, None);
    assert_eq!(session.profile_id, profile);
    assert_eq!(session.scopes, ["openid", "profile", "email"]);
    let lifetime = session.expires_at.duration_since(Timestamp::now());
    assert!(lifetime > SignedDuration::from_mins(179) && lifetime <= SignedDuration::from_hours(3));
}

/// A native client gets the stored session's access token, expiring no
/// later than the session; nothing renews it without a proved key.
#[tokio::test]
async fn native_sign_in_stores_session_and_issues_token() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let profile = stored_profile(storage.as_ref()).await;
    let session = admitted(&sign_in, &profile, None).await;
    let signed_in = sign_in
        .sign_in(&profile, session, CeremonyClient::Native, None, None, None)
        .await
        .unwrap();
    let stored = storage
        .get_session(signed_in.session_id)
        .await
        .unwrap()
        .expect("the session is stored");
    assert_eq!(stored.profile_id, profile.id);
    assert!(signed_in.expires_in > 0);
    assert!(matches!(
        signed_in.delivery,
        Delivery::Bearer { refresh: None, .. }
    ));
}

/// The browser sign-in page gets the IdP session cookie and no access
/// token; the stored session keeps only its secret's hash.
#[tokio::test]
async fn browser_sign_in_delivers_cookie() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let profile = stored_profile(storage.as_ref()).await;
    let session = admitted(&sign_in, &profile, None).await;
    let signed_in = sign_in
        .sign_in(&profile, session, CeremonyClient::Browser, None, None, None)
        .await
        .unwrap();
    assert!(!matches!(signed_in.delivery, Delivery::Bearer { .. }));
    let stored = storage
        .get_session(signed_in.session_id)
        .await
        .unwrap()
        .expect("the session is stored");
    assert!(stored.browser_secret_hash.is_some());
}

/// The record of a session's creation names the client address the session
/// was signed in from, as the session stores it. Bug prevented: the audit
/// record kept no address, so a sign-in could not be traced to its client.
#[tokio::test]
async fn the_session_creation_audit_names_the_client_address() {
    use sid_plugin::AuditLog as _;
    let backend = Arc::new(
        sid_storage::sqlite::SqliteBackend::new_in_memory()
            .await
            .unwrap(),
    );
    let storage: Arc<dyn StorageBackend> = backend.clone();
    let sign_in = sign_in(storage.clone());
    let profile = stored_profile(storage.as_ref()).await;
    let address: IpAddr = "198.51.100.23".parse().unwrap();
    let session = admitted(&sign_in, &profile, Some(address)).await;
    let signed_in = sign_in
        .sign_in(&profile, session, CeremonyClient::Browser, None, None, None)
        .await
        .unwrap();

    let records = sid_storage::sqlite::SqliteAuditLog::new(backend.pool().clone())
        .query(&format!("profile:{}", profile.id), None, None)
        .await
        .unwrap();
    let created = records
        .iter()
        .find(|r| r.action == "session.create")
        .expect("the creation is audited");
    assert_eq!(created.resource, signed_in.session_id.to_string());
    assert_eq!(created.ip_address, Some(address));
}

/// The bug: a host serving browsers alone had to hand sign-in a token signer
/// and its PEM pair it never uses. Without one, a browser sign-in and a
/// browser sign-in owing a second factor both deliver the session cookie.
#[tokio::test]
async fn a_browser_only_host_signs_browsers_in_without_a_token_signer() {
    let storage = storage().await;
    let sign_in = browser_only(storage.clone());
    sign_in.serves(CeremonyClient::Browser).unwrap();
    let profile = stored_profile(storage.as_ref()).await;
    let signed_in = sign_in
        .sign_in(
            &profile,
            admitted(&sign_in, &profile, None).await,
            CeremonyClient::Browser,
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(!matches!(signed_in.delivery, Delivery::Bearer { .. }));
    assert!(
        storage
            .get_session(signed_in.session_id)
            .await
            .unwrap()
            .expect("the session is stored")
            .browser_secret_hash
            .is_some()
    );

    let (pending, csrf) = sign_in
        .sign_in_pending(
            &profile,
            sign_in.new_session(profile.id, None),
            CeremonyClient::Browser,
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(!matches!(pending.delivery, Delivery::Bearer { .. }));
    assert!(
        csrf.is_some(),
        "the pending page completes with its CSRF token"
    );
}

/// A native client on a browser-only host is refused as a capability this
/// host does not serve, before any session commits; never handed a cookie it
/// did not ask for.
#[tokio::test]
async fn a_browser_only_host_refuses_native_clients_and_commits_nothing() {
    let storage = storage().await;
    let sign_in = browser_only(storage.clone());
    assert!(matches!(
        sign_in.serves(CeremonyClient::Native),
        Err(SignInError::BearerNotServed)
    ));
    let profile = stored_profile(storage.as_ref()).await;
    let session = admitted(&sign_in, &profile, None).await;
    let refused = sign_in
        .sign_in(&profile, session, CeremonyClient::Native, None, None, None)
        .await;
    assert!(matches!(refused, Err(SignInError::BearerNotServed)));
    assert!(
        storage
            .list_active_sessions(
                &sid_core::models::SessionFilter::default(),
                Timestamp::now()
            )
            .await
            .unwrap()
            .is_empty(),
        "nothing committed"
    );
    assert!(matches!(
        sign_in
            .native_access(&profile, &sign_in.new_session(profile.id, None), None)
            .await,
        Err(SignInError::BearerNotServed)
    ));
}

/// The bug: a browser-only host sharing a store with native sessions rotated
/// a presented refresh generation before refusing to deliver its successor,
/// so the client's next exchange read as reuse and ended the session. The
/// refresh is now refused before the generation is even looked up.
#[tokio::test]
async fn a_browser_only_host_refuses_a_native_refresh_before_rotating() {
    let storage = storage().await;
    let sign_in = browser_only(storage.clone());
    let ceremonies: Arc<dyn sid_plugin::CeremonyStateStore> = storage;
    let refused = sign_in
        .refresh_native(
            &sid_authn::dpop::DPopValidator::new(ceremonies),
            sid_authn::native_session::RefreshRequest {
                proof: "not-a-proof",
                method: "POST",
                url: "https://sid.example.com/v1/auth/refresh",
                credential: "not-a-credential",
                exchange: sid_core::models::NativeExchange::from_bytes(&[1; 16]).unwrap(),
            },
        )
        .await;
    assert!(matches!(refused, Err(SignInError::BearerNotServed)));
}

/// A sign-in whose proved credential changed before the session committed
/// commits nothing and is refused as fenced, so it is started again.
#[tokio::test]
async fn sign_in_with_changed_credential_is_fenced() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let profile = stored_profile(storage.as_ref()).await;
    // The password the sign-in proved: its record changes before the commit.
    let credential = Credential::new(
        profile.id,
        CredentialType::Opaque,
        CredentialData::new(b"first".to_vec()),
        None,
    );
    storage
        .create_credential(&credential, AuditEntry::system("test", "credential").into())
        .await
        .unwrap();
    let fence = CredentialFence {
        id: credential.id,
        data: CredentialData::new(b"first".to_vec()),
    };
    assert!(
        storage
            .replace_credential_data(
                credential.id,
                b"first",
                b"second",
                AuditEntry::system("test", "credential").into(),
            )
            .await
            .unwrap()
    );
    let session = admitted(&sign_in, &profile, None).await;
    let refused = sign_in
        .sign_in(
            &profile,
            session,
            CeremonyClient::Native,
            None,
            Some(SignInProof::Credential(&fence)),
            None,
        )
        .await;
    assert!(matches!(refused, Err(SignInError::Fenced)));
    assert!(
        storage
            .list_active_sessions(
                &sid_core::models::SessionFilter::default(),
                Timestamp::now()
            )
            .await
            .unwrap()
            .is_empty(),
        "the fenced sign-in committed no session"
    );
}

/// A first factor the CE default requirements accept is admitted under
/// their fence, with nothing owed.
#[tokio::test]
async fn first_factor_admitted_under_default_requirements() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let profile = stored_profile(storage.as_ref()).await;
    let requirements = requirements().await;
    let decision = sign_in
        .first_factor(
            profile.id,
            None,
            (LoginMethod::Password, AuthLevel::Basic),
            AttemptContext::default(),
            &requirements,
        )
        .await
        .unwrap();
    assert!(matches!(
        decision,
        FirstFactor::Admitted(admitted)
            if admitted.fence() == requirements.fence
                && admitted.kind() == AdmittedKind::Full
                && *admitted.owner() == profile.id
    ));
}

/// An active credential of `credential_type` for `profile`.
async fn enrolled(
    storage: &dyn StorageBackend,
    profile: ProfileId,
    credential_type: CredentialType,
) {
    let credential = Credential::new(
        profile,
        credential_type,
        CredentialData::new(b"enrolled".to_vec()),
        None,
    );
    storage
        .create_credential(&credential, AuditEntry::system("test", "credential").into())
        .await
        .unwrap();
}

/// The first-factor decision on a password sign-in of `profile` under `policy`.
async fn password_first_factor(
    sign_in: &SignIn,
    profile: ProfileId,
    policy: &SecurityPolicy,
) -> FirstFactor<ProfileId> {
    let requirements = FixedLoginPolicy::of(policy)
        .requirements(None)
        .await
        .unwrap();
    sign_in
        .first_factor(
            profile,
            None,
            (LoginMethod::Password, AuthLevel::Basic),
            AttemptContext::default(),
            &requirements,
        )
        .await
        .unwrap()
}

// Regression: under optional MFA an account that enabled TOTP is not signed
// in by its password alone: the sign-in awaits that factor. Before the
// factor is enabled the password admits.
#[tokio::test]
async fn an_enabled_totp_is_required_under_optional_mfa() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let profile = stored_profile(storage.as_ref()).await;
    let policy = SecurityPolicy::ce_default();
    assert!(matches!(
        password_first_factor(&sign_in, profile.id, &policy).await,
        FirstFactor::Admitted(_)
    ));
    enrolled(storage.as_ref(), profile.id, CredentialType::Totp).await;
    assert!(matches!(
        password_first_factor(&sign_in, profile.id, &policy).await,
        FirstFactor::AwaitsSecondFactor { factors, enrollable, .. }
            if factors == vec![StepUpMethod::Totp] && enrollable.is_empty()
    ));
}

// Regression: required MFA is required of a basic sign-in with no method
// named: an account without a factor is offered its enrollment, one with
// TOTP is asked for it; CE has no grace, so soft enforcement does the same.
#[tokio::test]
async fn required_mfa_asks_a_factor_or_its_enrollment() {
    use sid_core::models::security_policy::MfaEnforcement;
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let profile = stored_profile(storage.as_ref()).await;
    for mode in [EnforcementMode::Hard, EnforcementMode::Soft] {
        let mut policy = SecurityPolicy::ce_default();
        policy.auth.mfa_enforcement = MfaEnforcement::Required;
        policy.enforcement.mode = mode;
        assert_eq!(policy.auth.min_acr, AuthLevel::Basic);
        assert!(policy.auth.required_amr.is_empty());
        assert!(
            matches!(
                password_first_factor(&sign_in, profile.id, &policy).await,
                FirstFactor::AwaitsSecondFactor { factors, enrollable, .. }
                    if factors.is_empty() && enrollable == vec![StepUpMethod::Totp]
            ),
            "{mode:?}"
        );
    }
    enrolled(storage.as_ref(), profile.id, CredentialType::Totp).await;
    let mut policy = SecurityPolicy::ce_default();
    policy.auth.mfa_enforcement = MfaEnforcement::Required;
    assert!(matches!(
        password_first_factor(&sign_in, profile.id, &policy).await,
        FirstFactor::AwaitsSecondFactor { factors, .. } if factors == vec![StepUpMethod::Totp]
    ));
}

// Regression: recovery codes left after the account disabled its TOTP are a
// recovery mechanism, not an enabled factor: the password signs in again
// rather than owing a factor the account no longer has.
#[tokio::test]
async fn recovery_codes_alone_are_no_enabled_factor() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let profile = stored_profile(storage.as_ref()).await;
    enrolled(storage.as_ref(), profile.id, CredentialType::Recovery).await;
    assert!(matches!(
        password_first_factor(&sign_in, profile.id, &SecurityPolicy::ce_default()).await,
        FirstFactor::Admitted(_)
    ));
}

// Regression: under required MFA an account left with recovery codes alone
// has no factor to be asked for and no established protection barring its
// first one: the password sign-in is offered TOTP enrollment, not refused.
#[tokio::test]
async fn required_mfa_offers_enrollment_to_an_account_with_recovery_codes_alone() {
    use sid_core::models::security_policy::MfaEnforcement;
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let profile = stored_profile(storage.as_ref()).await;
    enrolled(storage.as_ref(), profile.id, CredentialType::Recovery).await;
    let mut policy = SecurityPolicy::ce_default();
    policy.auth.mfa_enforcement = MfaEnforcement::Required;
    assert!(matches!(
        password_first_factor(&sign_in, profile.id, &policy).await,
        FirstFactor::AwaitsSecondFactor { factors, enrollable, .. }
            if factors.is_empty() && enrollable == vec![StepUpMethod::Totp]
    ));
}

// Regression: under audit enforcement a policy part TOTP cannot meet (a
// higher level) does not withhold the TOTP the account's protection owes:
// the password sign-in awaits it.
#[tokio::test]
async fn an_audited_policy_still_offers_the_owed_totp() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let profile = stored_profile(storage.as_ref()).await;
    enrolled(storage.as_ref(), profile.id, CredentialType::Totp).await;
    let mut policy = SecurityPolicy::ce_default();
    policy.auth.min_acr = AuthLevel::Elevated;
    policy.enforcement.mode = EnforcementMode::Audit;
    assert!(matches!(
        password_first_factor(&sign_in, profile.id, &policy).await,
        FirstFactor::AwaitsSecondFactor { factors, .. } if factors == vec![StepUpMethod::Totp]
    ));
}

// A passkey ceremony that satisfies MFA admits an account with enabled TOTP
// without a further factor; a password does not.
#[tokio::test]
async fn a_sufficient_passkey_needs_no_further_factor() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let profile = stored_profile(storage.as_ref()).await;
    enrolled(storage.as_ref(), profile.id, CredentialType::Totp).await;
    enrolled(storage.as_ref(), profile.id, CredentialType::WebAuthn).await;
    let requirements = requirements().await;
    let method = passkey(true);
    let decision = sign_in
        .first_factor(
            profile.id,
            None,
            (method, method.auth_level(true)),
            AttemptContext::default(),
            &requirements,
        )
        .await
        .unwrap();
    assert!(matches!(decision, FirstFactor::Admitted(_)));
    assert!(matches!(
        password_first_factor(&sign_in, profile.id, &SecurityPolicy::ce_default()).await,
        FirstFactor::AwaitsSecondFactor { .. }
    ));
}

/// A password sign-in of a principal nobody holds is started like any other
/// and refused at its finish like a wrong password, each refusal counted
/// against the principal until the lockout refuses the next start.
#[tokio::test]
async fn unknown_principal_password_sign_in_is_refused_and_counted() {
    let sign_in = sign_in(storage().await);
    for _ in 0..5 {
        let started = sign_in
            .password_start("nobody@example.com", &credential_request(), None)
            .await
            .unwrap();
        assert!(!started.credential_response.is_empty());
        assert!(matches!(
            sign_in
                .password_finish(&started.login_id, b"not a finalization", None)
                .await,
            Err(SignInError::Password(
                PasswordSignInError::AuthenticationFailed
            ))
        ));
    }
    assert!(matches!(
        sign_in
            .password_start("nobody@example.com", &credential_request(), None)
            .await,
        Err(SignInError::Rules(SignInRefusal::TooManyAttempts(_)))
    ));
}

/// Each answered start is one attempt whether or not its finish ever comes,
/// for a principal nobody holds and for an account alike, from any replica
/// over the shared store; the limit admits five and refuses the sixth.
#[tokio::test]
async fn an_unfinished_password_sign_in_is_an_attempt() {
    let storage = storage().await;
    let profile = stored_profile(storage.as_ref()).await;
    let replicas = [sign_in(storage.clone()), sign_in(storage)];
    for principal in ["nobody@example.com", profile.username.as_deref().unwrap()] {
        for attempt in 0..5 {
            replicas[attempt % 2]
                .password_start(principal, &credential_request(), None)
                .await
                .unwrap();
        }
        for replica in &replicas {
            let sixth = replica
                .password_start(principal, &credential_request(), None)
                .await;
            assert!(
                matches!(
                    sixth.err(),
                    Some(SignInError::Rules(SignInRefusal::TooManyAttempts(_)))
                ),
                "{principal}"
            );
        }
    }
}

/// A client's OPAQUE credential request (KE1) for some password.
fn credential_request() -> Vec<u8> {
    let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
    sid_opaque_ke::ClientLogin::<sid_pake_core::pallas_opaque::PallasCipherSuite>::start(
        &mut rng,
        b"correct-horse-battery-staple",
    )
    .unwrap()
    .message
    .serialize()
    .to_vec()
}

/// A finish of a login that was never started is refused as expired.
#[tokio::test]
async fn unknown_login_finish_is_expired() {
    let sign_in = sign_in(storage().await);
    assert!(matches!(
        sign_in
            .password_finish(&OpaqueLoginId::generate(), b"finalization", None)
            .await,
        Err(SignInError::Password(PasswordSignInError::Expired))
    ));
}

/// An identifier that is no principal is refused as invalid, not answered
/// as an unknown account.
#[tokio::test]
async fn invalid_identifier_is_refused() {
    let sign_in = sign_in(storage().await);
    assert!(matches!(
        sign_in.resolve_profile("").await,
        Err(SignInError::InvalidIdentifier(_))
    ));
    assert!(
        sign_in
            .resolve_profile("nobody@example.com")
            .await
            .unwrap()
            .is_none()
    );
}

/// A first factor that owes a second keeps the credential it proved for the
/// pending context: the completion finds it while it holds, a replaced one
/// is fenced, and a context without a kept proof has ended.
#[tokio::test]
async fn pending_context_keeps_first_factor_proof() {
    let storage = storage().await;
    let sign_in = sign_in(storage.clone());
    let profile = stored_profile(storage.as_ref()).await;
    let credential = Credential::new(
        profile.id,
        CredentialType::Totp,
        CredentialData::new(b"first".to_vec()),
        None,
    );
    storage
        .create_credential(&credential, AuditEntry::system("test", "credential").into())
        .await
        .unwrap();
    let fence = CredentialFence {
        id: credential.id,
        data: CredentialData::new(b"first".to_vec()),
    };
    // The decision the rules make for a password sign-in that owes the TOTP
    // the account enabled.
    let decision = password_first_factor(&sign_in, profile.id, &SecurityPolicy::ce_default()).await;
    assert!(matches!(decision, FirstFactor::AwaitsSecondFactor { .. }));
    let signed = sign_in
        .complete_first_factor(
            &profile,
            CeremonyClient::Native,
            None,
            Some(ProvedFirstFactor::Credential(&fence)),
            decision,
        )
        .await
        .unwrap();
    assert_eq!(signed.second_factors, [i32::from(StepUpMethod::Totp)]);
    let pending = storage
        .get_session(signed.signed_in.session_id)
        .await
        .unwrap()
        .expect("the pending context is stored");
    assert!(pending.awaits_second_factor());
    let kept = sign_in.first_factor_fence(&pending).await.unwrap().unwrap();
    assert!(matches!(kept, FirstFactorFence::Credential(f) if f.id == credential.id));
    storage
        .replace_credential_data(
            credential.id,
            b"first",
            b"second",
            AuditEntry::system("test", "credential").into(),
        )
        .await
        .unwrap();
    assert!(matches!(
        sign_in.first_factor_fence(&pending).await,
        Err(SignInError::Fenced)
    ));
    let other = Session::new_awaiting_second_factor(
        profile.id,
        None,
        AuthLevel::Basic,
        vec!["pwd".to_string()],
    );
    assert!(matches!(
        sign_in.first_factor_fence(&other).await,
        Err(SignInError::SessionEnded)
    ));
}

/// A password sign-in records the password level and `pwd`; a passkey with
/// user verification reaches the multi-factor level when the policy lets a
/// passkey satisfy MFA, and one without stays at the basic level.
#[test]
fn login_method_assurance() {
    assert_eq!(LoginMethod::Password.auth_level(true), AuthLevel::Basic);
    assert_eq!(LoginMethod::Password.amr(), ["pwd"]);
    let verified = LoginMethod::Passkey {
        user_verified: true,
        key_amr: "hwk",
    };
    assert_eq!(verified.auth_level(true), AuthLevel::Standard);
    assert_eq!(verified.auth_level(false), AuthLevel::Basic);
    let unverified = LoginMethod::Passkey {
        user_verified: false,
        key_amr: "hwk",
    };
    assert_eq!(unverified.auth_level(true), AuthLevel::Basic);
}

/// An admitted sign-in's inputs name its principal assignment and revision,
/// so one relinked under a new revision is a different operation.
#[test]
fn admitted_inputs_follow_assignment_revision() {
    let profile = ProfileId::generate();
    let principal = sid_core::models::PrincipalId::new();
    let first = PrincipalAssignmentFence {
        profile,
        principal,
        revision: 1,
    };
    let second = PrincipalAssignmentFence {
        revision: 2,
        ..first
    };
    assert_ne!(admitted_inputs(first), admitted_inputs(second));
    assert_eq!(admitted_inputs(first), admitted_inputs(first));
}

/// A refusal of the rules converts into the sign-in's refusal unchanged.
#[test]
fn refusal_converts_into_rules_error() {
    assert!(matches!(
        SignInError::from(SignInRefusal::Refused),
        SignInError::Rules(SignInRefusal::Refused)
    ));
}

// ── Login requirements wiring ──────────
//
// The level and methods a sign-in's session records, judged by the login
// requirements the installation's fixed policy states, with a client's own
// as authorization adds them: what the auth flow decides for each method.

use sid_authn::login_policy::LoginDecision;
use sid_core::models::security_policy::EnforcementMode;

/// The decision on a session signed in by `method` under `policy`, for
/// `client` when given.
async fn sign_in_decision(
    policy: &SecurityPolicy,
    client: Option<&sid_core::models::OAuth2Client>,
    method: LoginMethod,
) -> LoginDecision {
    let now = Timestamp::now();
    let probe = sid_authn::login_policy::local_authentication(
        sid_core::models::ProfileId::generate(),
        method.auth_level(policy.auth.passkey_satisfies_mfa),
        &method.amr(),
        now,
    );
    let mut requirements = FixedLoginPolicy::of(policy)
        .requirements(None)
        .await
        .unwrap();
    if let Some(client) = client {
        requirements = requirements.with_client(client, None);
    }
    requirements.decide(&probe, now)
}

const PASSWORD: LoginMethod = LoginMethod::Password;

fn passkey(user_verified: bool) -> LoginMethod {
    LoginMethod::Passkey {
        user_verified,
        key_amr: "hwk",
    }
}

/// Helper: construct a test OAuth2Client with specific overrides.
fn test_client_with_acr(
    name: &str,
    required_acr: Option<sid_core::models::session::AuthLevel>,
    enforcement_mode: EnforcementMode,
) -> sid_core::models::OAuth2Client {
    sid_core::models::OAuth2Client {
        client_id: name.to_string(),
        project_id: sid_core::models::ProjectId::SYSTEM,
        application_id: sid_core::models::ApplicationId::generate(),
        default_resource: None,
        application_type: sid_core::models::ApplicationType::Web,
        client_secret_hash: None,
        jwks: None,
        participant_admission: None,
        redirect_uris: vec![],
        allowed_scopes: vec![],
        grant_types: vec![],
        client_name: name.to_string(),
        logo_uri: None,
        active: true,
        token_endpoint_auth_method: sid_core::models::TokenEndpointAuthMethod::None,
        response_types: vec![],
        subject_type: sid_core::models::SubjectType::Public,
        id_token_signed_response_alg: sid_core::models::SigningAlgorithm::Rs256,
        sector_identifier_uri: None,
        contacts: vec![],
        client_id_issued_at: Timestamp::now(),
        client_secret_expires_at: None,
        registration_iat: None,
        registration_access_token_hash: None,
        required_acr,
        required_amr: vec![],
        enforcement_mode,
        min_device_assurance: None,
        require_verified_email: None,
        require_verified_phone: None,
        backchannel_logout_uri: None,
        backchannel_logout_session_required: false,
        backchannel_logout_retries: sid_core::models::LogoutRetries::DEFAULT,
        post_logout_redirect_uris: vec![],
        dpop: Default::default(),
        claim_mappings: vec![],
        claim_requests: vec![],
        login_strategy: sid_core::models::LoginStrategy::LocalFirst,
        show_federation_button: true,
        federation_timeout_ms: 500,
        unified_input: false,
        org_id: None,
        revision: 0,
        created_at: Timestamp::now(),
    }
}

fn standard(mode: EnforcementMode) -> SecurityPolicy {
    let mut policy = SecurityPolicy::ce_default();
    policy.auth.min_acr = sid_core::models::session::AuthLevel::Standard;
    policy.enforcement.mode = mode;
    policy
}

// The CE baseline (Basic) admits a password sign-in.
#[tokio::test]
async fn a_password_sign_in_passes_the_baseline() {
    let decision = sign_in_decision(&SecurityPolicy::ce_default(), None, PASSWORD).await;
    assert!(matches!(decision, LoginDecision::Allow { audited } if audited.is_empty()));
}

// A Standard requirement asks a password sign-in (Basic) to step up to
// Standard, naming the level.
#[tokio::test]
async fn a_password_sign_in_steps_up_to_a_standard_requirement() {
    let decision = sign_in_decision(&standard(EnforcementMode::Hard), None, PASSWORD).await;
    let LoginDecision::StepUp(unmet) = decision else {
        panic!("a Basic sign-in passed a Standard requirement");
    };
    assert_eq!(
        unmet.acr,
        Some(sid_core::models::session::AuthLevel::Standard)
    );
}

// A passkey that verified the user is Standard and meets it; one that did not
// is a single factor and steps up.
#[tokio::test]
async fn a_passkey_meets_standard_only_with_user_verification() {
    let policy = standard(EnforcementMode::Hard);
    assert!(matches!(
        sign_in_decision(&policy, None, passkey(true)).await,
        LoginDecision::Allow { .. }
    ));
    assert!(matches!(
        sign_in_decision(&policy, None, passkey(false)).await,
        LoginDecision::StepUp(_)
    ));
}

// Audit enforcement allows the unmet requirement and still reports it.
#[tokio::test]
async fn audit_enforcement_allows_and_reports() {
    let decision = sign_in_decision(&standard(EnforcementMode::Audit), None, PASSWORD).await;
    let LoginDecision::Allow { audited } = decision else {
        panic!("audit enforcement refused");
    };
    assert!(!audited.is_empty());
}

// A client requiring Standard makes a password sign-in step up while a
// verified passkey passes; a client asking less than the organization changes
// nothing.
#[tokio::test]
async fn a_client_only_strengthens_the_requirement() {
    let strict = test_client_with_acr(
        "strict-app",
        Some(sid_core::models::session::AuthLevel::Standard),
        EnforcementMode::Hard,
    );
    let baseline = SecurityPolicy::ce_default();
    assert!(matches!(
        sign_in_decision(&baseline, Some(&strict), PASSWORD).await,
        LoginDecision::StepUp(_)
    ));
    assert!(matches!(
        sign_in_decision(&baseline, Some(&strict), passkey(true)).await,
        LoginDecision::Allow { .. }
    ));

    let lenient = test_client_with_acr(
        "lenient-app",
        Some(sid_core::models::session::AuthLevel::Basic),
        EnforcementMode::Audit,
    );
    assert!(matches!(
        sign_in_decision(&standard(EnforcementMode::Hard), Some(&lenient), PASSWORD).await,
        LoginDecision::StepUp(_)
    ));
}
