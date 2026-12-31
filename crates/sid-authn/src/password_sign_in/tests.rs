// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use sid_core::models::{CredentialRevocation, Profile, ProfileId};
use sid_opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters,
};
use sid_plugin::{CeremonyStateStore, InProcessCeremonyState};
use sid_plugin::{CurveId, OpaqueOperations, StorageBackend};
use sid_storage::sqlite::SqliteBackend;

use super::*;
use crate::opaque::{DefaultCipherSuite, RistrettoOpaque};
use crate::test_support::key_manager;

const PASSWORD: &[u8] = b"correct horse battery staple";
const HERE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
const ELSEWHERE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 2));
/// The limit of the default configuration.
const LIMIT: u64 = 5;

#[derive(Debug)]
enum HostError {
    SignIn(PasswordSignInError),
    Refused(SignInRefusal),
}

impl From<SignInRefusal> for HostError {
    fn from(e: SignInRefusal) -> Self {
        Self::Refused(e)
    }
}

impl From<PasswordSignInError> for HostError {
    fn from(e: PasswordSignInError) -> Self {
        Self::SignIn(e)
    }
}

/// A host over an in-memory SQLite store: principals map to Profiles, wrong
/// passwords are recorded in memory.
struct Host {
    store: SqliteBackend,
    router: OpaqueRouter,
    pending: ChallengeStore<PendingSignIn<ProfileId>>,
    principals: Mutex<HashMap<String, ProfileId>>,
    anomaly: AnomalyDetector,
    /// The address requests come from.
    client: Mutex<Option<IpAddr>>,
    /// Each wrong password: the account it was given for.
    failures: Mutex<Vec<Option<ProfileId>>>,
    gone: Mutex<HashSet<ProfileId>>,
    /// Opening a password writes it back in this new stored form, as a
    /// reseal under a newer key version does.
    reseal_to: Mutex<Option<Vec<u8>>>,
    /// The ceremony state store the sign-in states live in.
    ceremonies: Arc<dyn CeremonyStateStore>,
}

#[async_trait]
impl PasswordSignInHost for Host {
    type Owner = ProfileId;
    type Account = ProfileId;
    type Error = HostError;

    fn credentials(&self) -> &dyn CredentialStore<Owner = ProfileId> {
        &self.store
    }
    fn opaque(&self) -> &OpaqueRouter {
        &self.router
    }
    fn pending(&self) -> &ChallengeStore<PendingSignIn<ProfileId>> {
        &self.pending
    }
    async fn resolve(&self, principal: &str) -> Result<Option<ProfileId>, HostError> {
        Ok(self.principals.lock().unwrap().get(principal).copied())
    }
    fn anomaly(&self) -> &AnomalyDetector {
        &self.anomaly
    }
    fn client_address(&self) -> Option<IpAddr> {
        *self.client.lock().unwrap()
    }
    async fn record_wrong_password(&self, owner: Option<&ProfileId>) -> Result<(), HostError> {
        self.failures.lock().unwrap().push(owner.copied());
        Ok(())
    }
    async fn stored_password(
        &self,
        credential: &Credential<ProfileId>,
    ) -> Result<OpenedPassword, HostError> {
        // A stored password here is a version byte and the record: two forms
        // of one record differ in that byte only, as two sealings do.
        let record = StoredCredential {
            curve: CurveId::Ristretto255,
            setup: self.router.primary_setup_id(),
            data: credential.data.expose()[1..].to_vec(),
        };
        let resealed = self.reseal_to.lock().unwrap().take();
        let stored = match resealed {
            Some(resealed) => {
                assert!(
                    self.store
                        .reseal_credential_data(
                            credential.id,
                            credential.data.expose(),
                            &resealed,
                            ctx()
                        )
                        .await
                        .unwrap()
                );
                CredentialData::new(resealed)
            }
            None => credential.data.clone(),
        };
        Ok(OpenedPassword { record, stored })
    }
    fn opaque_credential_identifier(&self, credential: &Credential<ProfileId>) -> [u8; 16] {
        credential.opaque_credential_identifier()
    }
    async fn account(&self, owner: &ProfileId) -> Result<Option<ProfileId>, HostError> {
        Ok((!self.gone.lock().unwrap().contains(owner)).then_some(*owner))
    }
}

async fn host() -> Host {
    let primary = Box::new(RistrettoOpaque::new());
    let setup = primary.create_setup(None).unwrap();
    let ceremonies: Arc<dyn CeremonyStateStore> = Arc::new(InProcessCeremonyState::new());
    Host {
        store: SqliteBackend::new_in_memory().await.unwrap(),
        router: OpaqueRouter::new(primary, setup),
        pending: ChallengeStore::new(
            ceremonies.clone(),
            key_manager(),
            "sign-in",
            Duration::from_secs(60),
        ),
        principals: Mutex::default(),
        anomaly: AnomalyDetector::ce_default(ceremonies.clone()),
        client: Mutex::new(Some(HERE)),
        failures: Mutex::default(),
        gone: Mutex::default(),
        reseal_to: Mutex::default(),
        ceremonies,
    }
}

fn ctx() -> sid_core::models::MutationContext {
    AuditEntry::system("test", "password_sign_in").into()
}

/// A Profile signing in by `principal`, with nothing stored for it yet.
async fn account(h: &Host, principal: &str) -> ProfileId {
    let profile = Profile::new(Some(principal));
    h.store.create_profile(&profile, ctx()).await.unwrap();
    h.principals
        .lock()
        .unwrap()
        .insert(principal.to_string(), profile.id);
    profile.id
}

/// `record`'s stored form under key `version`.
fn sealed(version: u8, record: &[u8]) -> Vec<u8> {
    [&[version][..], record].concat()
}

/// `owner`'s password, registered through the router as a client would.
async fn with_password(h: &Host, owner: ProfileId) -> Credential<ProfileId> {
    let identifier = *uuid::Uuid::now_v7().as_bytes();
    let mut rng = UnwrapErr(SysRng);
    let client = ClientRegistration::<DefaultCipherSuite>::start(&mut rng, PASSWORD).unwrap();
    let (response, _) = h
        .router
        .registration_start(&client.message.serialize(), &identifier)
        .unwrap();
    let upload = client
        .state
        .finish(
            &mut rng,
            PASSWORD,
            sid_opaque_ke::RegistrationResponse::deserialize(&response).unwrap(),
            ClientRegistrationFinishParameters::default(),
        )
        .unwrap();
    let stored = h
        .router
        .registration_finish(&upload.message.serialize())
        .unwrap();
    let mut password = Credential::new(
        owner,
        CredentialType::Opaque,
        CredentialData::new(sealed(1, &stored.data)),
        None,
    );
    password.opaque_credential_identifier = Some(identifier);
    h.store.create_credential(&password, ctx()).await.unwrap();
    password
}

/// An answered start as its client holds it: the login and the finalization
/// the client derives (garbage when the password does not open the record).
async fn begin(
    h: &Host,
    principal: &str,
    password: &[u8],
) -> Result<(OpaqueLoginId, Vec<u8>), HostError> {
    let mut rng = UnwrapErr(SysRng);
    let client = ClientLogin::<DefaultCipherSuite>::start(&mut rng, password).unwrap();
    let started = start(h, principal, &client.message.serialize()).await?;
    let finalization = sid_opaque_ke::CredentialResponse::deserialize(&started.credential_response)
        .ok()
        .and_then(|response| {
            client
                .state
                .finish(
                    &mut rng,
                    password,
                    response,
                    ClientLoginFinishParameters::default(),
                )
                .ok()
        })
        .map_or_else(|| vec![0u8; 64], |f| f.message.serialize().to_vec());
    Ok((started.login_id, finalization))
}

/// A client's whole sign-in with `password`.
async fn sign_in(
    h: &Host,
    principal: &str,
    password: &[u8],
) -> Result<Verified<ProfileId>, HostError> {
    let (login, finalization) = begin(h, principal, password).await?;
    finish(h, &login, &finalization).await
}

/// The attempts counted against `identity` and against the address `ip`.
async fn counted(h: &Host, identity: &str, ip: IpAddr) -> (u64, u64) {
    let read = |namespace, key| {
        let store = h.ceremonies.clone();
        async move { store.read_count(namespace, &key).await.unwrap() }
    };
    (
        read(
            "anomaly-attempts",
            sid_core::models::CeremonyKey::from(identity.to_owned()),
        )
        .await,
        read(crate::anomaly::IP_ATTEMPTS, crate::anomaly::ip_key(ip)).await,
    )
}

/// Some counted attempt, for a stored state.
async fn attempt() -> OpenAttempt {
    AnomalyDetector::ce_default(Arc::new(InProcessCeremonyState::new()))
        .open_attempt("nobody", Some(HERE), uuid::Uuid::now_v7())
        .await
        .unwrap()
        .unwrap()
}

fn too_many(e: &HostError) -> bool {
    matches!(e, HostError::Refused(SignInRefusal::TooManyAttempts(_)))
}

fn wrong_password(e: &HostError) -> bool {
    matches!(
        e,
        HostError::SignIn(PasswordSignInError::AuthenticationFailed)
    )
}

/// An answer is one attempt whether or not its finish comes, for an account,
/// an account without a password and a principal nobody holds alike; a wrong
/// finish adds none, and only it reaches the host's history. The limit
/// admits five answers and refuses the sixth, leaving nothing counted for it.
/// Bug prevented: a client testing passwords against the answer without ever
/// finishing.
#[tokio::test]
async fn each_answer_is_one_attempt() {
    let h = host().await;
    let owner = account(&h, "with-password").await;
    with_password(&h, owner).await;
    let without = account(&h, "without-password").await;
    for (round, (principal, holder)) in [
        ("with-password", Some(owner)),
        ("without-password", Some(without)),
        ("nobody", None),
    ]
    .into_iter()
    .enumerate()
    {
        let identity = holder.map_or_else(|| principal.to_owned(), |o| o.to_string());
        let from = IpAddr::from([198, 51, 100, u8::try_from(round).unwrap()]);
        *h.client.lock().unwrap() = Some(from);
        h.failures.lock().unwrap().clear();
        for n in 1..=LIMIT {
            let (login, finalization) = begin(&h, principal, b"a guess").await.unwrap();
            assert_eq!(counted(&h, &identity, from).await, (n, n), "{principal}");
            assert!(h.failures.lock().unwrap().is_empty(), "not proven wrong");
            if n == LIMIT {
                // The last admitted attempt is judged like the others.
                let e = refused(finish(&h, &login, &finalization).await);
                assert!(wrong_password(&e), "{principal}: {e:?}");
            }
        }
        assert_eq!(*h.failures.lock().unwrap(), vec![holder], "{principal}");
        let e = begin(&h, principal, b"a guess").await.err().unwrap();
        assert!(too_many(&e), "{principal}: {e:?}");
        assert_eq!(counted(&h, &identity, from).await, (LIMIT, LIMIT));
    }
}

/// A right password takes back its own attempt alone, from the address it
/// started at, so signing in any number of times never locks an account and
/// never excuses the guesses of others.
#[tokio::test]
async fn a_right_password_takes_back_its_own_attempt() {
    let h = host().await;
    let owner = account(&h, "ivan").await;
    with_password(&h, owner).await;
    let identity = owner.to_string();
    for _ in 0..LIMIT - 1 {
        begin(&h, "ivan", b"a guess").await.unwrap();
    }
    for _ in 0..2 * LIMIT {
        let (login, finalization) = begin(&h, "ivan", PASSWORD).await.unwrap();
        assert_eq!(counted(&h, &identity, HERE).await, (LIMIT, LIMIT));
        // The completion comes from another address.
        *h.client.lock().unwrap() = Some(ELSEWHERE);
        finish(&h, &login, &finalization).await.unwrap();
        *h.client.lock().unwrap() = Some(HERE);
        assert_eq!(counted(&h, &identity, HERE).await, (LIMIT - 1, LIMIT - 1));
        assert_eq!(counted(&h, &identity, ELSEWHERE).await.1, 0);
        assert!(!h.anomaly.lockout_active(&identity).await.unwrap());
        // A repeated finish takes nothing more back.
        assert!(finish(&h, &login, &finalization).await.is_err());
        assert_eq!(counted(&h, &identity, HERE).await, (LIMIT - 1, LIMIT - 1));
    }
}

/// The attempt that reaches the limit locks every other one out, those in
/// flight and those not started, and still completes itself; a lockout that
/// proven failures start meanwhile stops it like any other.
#[tokio::test]
async fn the_attempt_at_the_limit_completes_itself_alone() {
    for proven_failure in [false, true] {
        let h = host().await;
        let owner = account(&h, "judy").await;
        with_password(&h, owner).await;
        let identity = owner.to_string();
        let mut open = Vec::new();
        for _ in 0..LIMIT {
            open.push(begin(&h, "judy", PASSWORD).await.unwrap());
        }
        let (last, finalization) = open.pop().unwrap();
        let (earlier, its_finalization) = open.pop().unwrap();
        let e = refused(finish(&h, &earlier, &its_finalization).await);
        assert!(too_many(&e), "{e:?}");
        assert!(too_many(&begin(&h, "judy", PASSWORD).await.err().unwrap()));

        if proven_failure {
            h.anomaly.record_failed_attempt(&identity).await.unwrap();
            let e = refused(finish(&h, &last, &finalization).await);
            assert!(too_many(&e), "{e:?}");
            assert!(h.anomaly.lockout_active(&identity).await.unwrap());
        } else {
            finish(&h, &last, &finalization).await.unwrap();
            assert!(!h.anomaly.lockout_active(&identity).await.unwrap());
            assert_eq!(counted(&h, &identity, HERE).await.0, LIMIT - 1);
        }
    }
}

/// Of starts made at once over the shared store the limit admits exactly
/// five, and refused ones leave nothing counted.
#[tokio::test(flavor = "multi_thread")]
async fn concurrent_starts_share_one_budget() {
    let h = host().await;
    let owner = account(&h, "mallory").await;
    with_password(&h, owner).await;
    let h = Arc::new(h);
    let mut starts = tokio::task::JoinSet::new();
    for _ in 0..20 {
        let h = h.clone();
        starts.spawn(async move { begin(&h, "mallory", b"a guess").await });
    }
    let answers = starts.join_all().await;
    let (answered, refused): (Vec<_>, Vec<_>) = answers.into_iter().partition(Result::is_ok);
    assert_eq!(answered.len(), 5);
    assert!(refused.into_iter().all(|r| too_many(&r.err().unwrap())));
    assert_eq!(counted(&h, &owner.to_string(), HERE).await, (LIMIT, LIMIT));
}

/// An attempt that cannot be counted gets no answer, for a real and an
/// unknown principal alike.
#[tokio::test]
async fn an_unavailable_attempt_store_answers_no_start() {
    let mut h = host().await;
    let owner = account(&h, "niaj").await;
    with_password(&h, owner).await;
    h.anomaly = AnomalyDetector::ce_default(Arc::new(crate::test_support::DownCeremonies));
    for principal in ["niaj", "nobody"] {
        let e = begin(&h, principal, PASSWORD).await.err().unwrap();
        assert!(
            matches!(e, HostError::Refused(SignInRefusal::Unavailable(_))),
            "{principal}: {e:?}"
        );
    }
}

fn refused(r: Result<Verified<ProfileId>, HostError>) -> HostError {
    r.err().expect("the sign-in was refused")
}

/// A password written back in a new stored form while its sign-in opened it
/// (a reseal under a newer key version) fences the session on that new form,
/// the one the store holds: the first sign-in after a key rotation is not
/// refused.
#[tokio::test]
async fn a_resealed_password_fences_on_its_new_form() {
    let h = host().await;
    let owner = account(&h, "rotated").await;
    let password = with_password(&h, owner).await;
    *h.reseal_to.lock().unwrap() = Some(b"the same record, sealed anew".to_vec());

    let verified = sign_in(&h, "rotated", PASSWORD).await.unwrap();
    let stored = h.store.get_credential(password.id).await.unwrap().unwrap();
    assert_eq!(verified.proved_by.id, password.id);
    assert!(
        verified.proved_by.data == stored.data,
        "the fence holds the stored form"
    );
}

/// A state this build cannot read (stored by an earlier build, without the
/// password's stored form) is answered as an expired sign-in, so the client
/// starts again; no session can be fenced on a form it does not carry.
#[tokio::test]
async fn an_unreadable_state_is_an_expired_sign_in() {
    let h = host().await;
    let owner = account(&h, "upgraded").await;
    let password = with_password(&h, owner).await;
    let earlier: ChallengeStore<serde_json::Value> = ChallengeStore::new(
        h.ceremonies.clone(),
        key_manager(),
        "sign-in",
        Duration::from_secs(60),
    );
    let login = OpaqueLoginId::generate();
    earlier
        .insert(
            &login.into_uuid().into(),
            &serde_json::json!({ "Password": {
                "state": LoginState(vec![1]),
                "profile_id": owner,
                "credential_id": password.id,
            }}),
        )
        .await
        .unwrap();

    let e = refused(finish(&h, &login, &[0u8; 64]).await);
    assert!(
        matches!(e, HostError::SignIn(PasswordSignInError::Expired)),
        "{e:?}"
    );
}

/// Another reader reseals the password after this sign-in started (the same
/// record in a new stored form): the sign-in still succeeds and fences its
/// session on the form the store holds now. A password changed after the
/// start keeps the form the start read, which the store no longer holds.
#[tokio::test]
async fn a_password_resealed_after_the_start_fences_on_the_new_form() {
    for change in [false, true] {
        let h = host().await;
        let principal = format!("resealed-{change}");
        let owner = account(&h, &principal).await;
        let password = with_password(&h, owner).await;

        let mut rng = UnwrapErr(SysRng);
        let client = ClientLogin::<DefaultCipherSuite>::start(&mut rng, PASSWORD).unwrap();
        let started = start(&h, &principal, &client.message.serialize())
            .await
            .unwrap();
        let finalization = client
            .state
            .finish(
                &mut rng,
                PASSWORD,
                sid_opaque_ke::CredentialResponse::deserialize(&started.credential_response)
                    .unwrap(),
                ClientLoginFinishParameters::default(),
            )
            .unwrap()
            .message
            .serialize()
            .to_vec();

        let record = &password.data.expose()[1..];
        let rewritten = if change {
            sealed(2, b"another record")
        } else {
            sealed(2, record)
        };
        assert!(
            h.store
                .reseal_credential_data(password.id, password.data.expose(), &rewritten, ctx())
                .await
                .unwrap()
        );

        let verified = finish(&h, &started.login_id, &finalization).await.unwrap();
        let stored = h.store.get_credential(password.id).await.unwrap().unwrap();
        if change {
            assert!(verified.proved_by.data == password.data, "the form read");
            assert!(verified.proved_by.data != stored.data);
        } else {
            assert!(verified.proved_by.data == stored.data, "the store's form");
        }
    }
}

/// The right password signs its account in and marks the password used.
#[tokio::test]
async fn right_password_signs_in() {
    let h = host().await;
    let owner = account(&h, "alice").await;
    let password = with_password(&h, owner).await;

    let verified = sign_in(&h, "alice", PASSWORD).await.unwrap();
    assert_eq!(verified.account, owner);
    // The session it creates is fenced on the password exactly as read.
    assert_eq!(verified.proved_by.id, password.id);
    assert_eq!(verified.proved_by.data, password.data);
    let stored = h.store.get_credential(password.id).await.unwrap().unwrap();
    assert!(
        stored.last_used_at.is_some(),
        "the password was not marked used"
    );
    assert!(h.failures.lock().unwrap().is_empty());
}

/// A wrong password is refused, counted against the account and reported as
/// an attempt against it.
#[tokio::test]
async fn wrong_password_counts_against_the_account() {
    let h = host().await;
    let owner = account(&h, "bob").await;
    with_password(&h, owner).await;

    let e = refused(sign_in(&h, "bob", b"wrong password").await);
    assert!(
        matches!(
            e,
            HostError::SignIn(PasswordSignInError::AuthenticationFailed)
        ),
        "{e:?}"
    );
    assert_eq!(*h.failures.lock().unwrap(), vec![Some(owner)]);
    assert_eq!(counted(&h, &owner.to_string(), HERE).await, (1, 1));
}

/// An unknown principal gets a decoy answered like a real start; the finish
/// is refused and counted against the principal, against no account.
#[tokio::test]
async fn unknown_principal_gets_a_decoy() {
    let h = host().await;
    let e = refused(sign_in(&h, "nobody", PASSWORD).await);
    assert!(
        matches!(
            e,
            HostError::SignIn(PasswordSignInError::AuthenticationFailed)
        ),
        "{e:?}"
    );
    assert_eq!(*h.failures.lock().unwrap(), vec![None]);
    assert_eq!(counted(&h, "nobody", HERE).await, (1, 1));
}

/// An account without a password is answered like an unknown principal,
/// its failure counted against the account and reported as against it.
#[tokio::test]
async fn account_without_password_gets_a_decoy() {
    let h = host().await;
    let owner = account(&h, "carol").await;
    let passkey = Credential::new(owner, CredentialType::WebAuthn, vec![1], None);
    h.store.create_credential(&passkey, ctx()).await.unwrap();

    let e = refused(sign_in(&h, "carol", PASSWORD).await);
    assert!(
        matches!(
            e,
            HostError::SignIn(PasswordSignInError::AuthenticationFailed)
        ),
        "{e:?}"
    );
    assert_eq!(*h.failures.lock().unwrap(), vec![Some(owner)]);
    assert_eq!(counted(&h, &owner.to_string(), HERE).await, (1, 1));
}

/// An account holding only an imported password hash is sent to migration.
#[tokio::test]
async fn imported_hash_requires_migration() {
    let h = host().await;
    let owner = account(&h, "dave").await;
    let imported = Credential::new(owner, CredentialType::LegacyHash, vec![2], None);
    h.store.create_credential(&imported, ctx()).await.unwrap();

    let e = refused(sign_in(&h, "dave", PASSWORD).await);
    assert!(
        matches!(e, HostError::SignIn(PasswordSignInError::MigrationRequired)),
        "{e:?}"
    );
}

/// A lockout refuses the start, and a finish whose start preceded it.
#[tokio::test]
async fn lockout_refuses_start_and_finish() {
    let h = host().await;
    let owner = account(&h, "erin").await;
    with_password(&h, owner).await;
    let (login, right) = begin(&h, "erin", PASSWORD).await.unwrap();
    let (other, _) = begin(&h, "erin", PASSWORD).await.unwrap();
    // Failures of another method (a passkey, a second factor) lock it.
    for _ in 0..LIMIT - 2 {
        h.anomaly
            .record_failed_attempt(&owner.to_string())
            .await
            .unwrap();
    }
    let e = refused(sign_in(&h, "erin", PASSWORD).await);
    assert!(too_many(&e), "{e:?}");
    // A right and a wrong password are answered alike.
    for (login, finalization) in [(login, right), (other, vec![0u8; 64])] {
        let e = refused(finish(&h, &login, &finalization).await);
        assert!(too_many(&e), "{e:?}");
    }
    assert!(
        h.failures.lock().unwrap().is_empty(),
        "a refused attempt was recorded as a wrong password"
    );
}

/// A started sign-in finishes once: a second finish finds it expired.
#[tokio::test]
async fn state_is_taken_once() {
    let h = host().await;
    let owner = account(&h, "frank").await;
    with_password(&h, owner).await;
    let mut rng = UnwrapErr(SysRng);
    let client = ClientLogin::<DefaultCipherSuite>::start(&mut rng, PASSWORD).unwrap();
    let started = start(&h, "frank", &client.message.serialize())
        .await
        .unwrap();
    let response =
        sid_opaque_ke::CredentialResponse::deserialize(&started.credential_response).unwrap();
    let finalization = client
        .state
        .finish(
            &mut rng,
            PASSWORD,
            response,
            ClientLoginFinishParameters::default(),
        )
        .unwrap()
        .message
        .serialize()
        .to_vec();

    finish(&h, &started.login_id, &finalization).await.unwrap();
    let e = finish(&h, &started.login_id, &finalization)
        .await
        .err()
        .unwrap();
    assert!(
        matches!(e, HostError::SignIn(PasswordSignInError::Expired)),
        "{e:?}"
    );
    // A login nobody started finds no state either.
    let e = finish(&h, &OpaqueLoginId::generate(), &finalization)
        .await
        .err()
        .unwrap();
    assert!(
        matches!(e, HostError::SignIn(PasswordSignInError::Expired)),
        "{e:?}"
    );
}

/// A password revoked while the sign-in was in flight neither signs in nor
/// comes back to active.
#[tokio::test]
async fn password_revoked_in_flight_signs_nobody_in() {
    let h = host().await;
    let owner = account(&h, "grace").await;
    let password = with_password(&h, owner).await;
    let passkey = Credential::new(owner, CredentialType::WebAuthn, vec![3], None);
    h.store.create_credential(&passkey, ctx()).await.unwrap();

    let mut rng = UnwrapErr(SysRng);
    let client = ClientLogin::<DefaultCipherSuite>::start(&mut rng, PASSWORD).unwrap();
    let started = start(&h, "grace", &client.message.serialize())
        .await
        .unwrap();
    assert_eq!(
        h.store.revoke_credential(password.id, ctx()).await.unwrap(),
        CredentialRevocation::Revoked
    );
    let response =
        sid_opaque_ke::CredentialResponse::deserialize(&started.credential_response).unwrap();
    let finalization = client
        .state
        .finish(
            &mut rng,
            PASSWORD,
            response,
            ClientLoginFinishParameters::default(),
        )
        .unwrap()
        .message
        .serialize()
        .to_vec();

    let e = finish(&h, &started.login_id, &finalization)
        .await
        .err()
        .unwrap();
    assert!(
        matches!(
            e,
            HostError::SignIn(PasswordSignInError::AuthenticationFailed)
        ),
        "{e:?}"
    );
    let stored = h.store.get_credential(password.id).await.unwrap().unwrap();
    assert!(!stored.status.is_active());
}

/// An account that can no longer sign in when the password is verified
/// signs nobody in, and its password is not marked used.
#[tokio::test]
async fn account_gone_in_flight_signs_nobody_in() {
    let h = host().await;
    let owner = account(&h, "heidi").await;
    let password = with_password(&h, owner).await;
    h.gone.lock().unwrap().insert(owner);

    let e = refused(sign_in(&h, "heidi", PASSWORD).await);
    assert!(
        matches!(
            e,
            HostError::SignIn(PasswordSignInError::AuthenticationFailed)
        ),
        "{e:?}"
    );
    let stored = h.store.get_credential(password.id).await.unwrap().unwrap();
    assert!(stored.last_used_at.is_none());
}

/// A password state is stored under the tag `PasswordFenced`: a build that
/// does not fence its session (it knows only `Password`) cannot read it and
/// so cannot finish it unfenced. The owner keeps its field name `profile_id`.
#[tokio::test]
async fn a_fenced_state_is_unreadable_to_an_unfenced_build() {
    let json = serde_json::to_value(PendingSignIn::Password {
        state: LoginState(vec![1]),
        owner: ProfileId::generate(),
        credential_id: CredentialId::new(),
        credential_data: sid_core::models::CredentialData::new(vec![2]),
        attempt: attempt().await,
    })
    .unwrap();
    assert!(json.get("Password").is_none(), "{json}");
    assert!(json["PasswordFenced"].get("credential_data").is_some());
    // A decoy moves with it: across builds a real and a decoy state answer
    // alike, so the answer does not tell whether the account exists.
    let decoy = serde_json::to_value(PendingSignIn::<ProfileId>::Decoy {
        owner: None,
        attempt: attempt().await,
    })
    .unwrap();
    assert!(decoy.get("Decoy").is_none(), "{decoy}");
    assert!(decoy.get("DecoyFenced").is_some(), "{decoy}");
}

/// A decoy state stored by an earlier build is answered like an earlier
/// build's password state: an expired sign-in.
#[tokio::test]
async fn an_earlier_decoy_state_is_an_expired_sign_in() {
    let h = host().await;
    let earlier: ChallengeStore<serde_json::Value> = ChallengeStore::new(
        h.ceremonies.clone(),
        key_manager(),
        "sign-in",
        Duration::from_secs(60),
    );
    let login = OpaqueLoginId::generate();
    earlier
        .insert(
            &login.into_uuid().into(),
            &serde_json::json!({ "Decoy": { "identity": "nobody" } }),
        )
        .await
        .unwrap();
    let e = refused(finish(&h, &login, &[0u8; 64]).await);
    assert!(
        matches!(e, HostError::SignIn(PasswordSignInError::Expired)),
        "{e:?}"
    );
}

/// The stored state names the owner `profile_id`, the field name its states
/// have always carried.
#[tokio::test]
async fn stored_state_names_the_owner_profile_id() {
    let owner = ProfileId::generate();
    let json = serde_json::to_value(PendingSignIn::Password {
        state: LoginState(vec![1]),
        owner,
        credential_id: CredentialId::new(),
        credential_data: sid_core::models::CredentialData::new(vec![2]),
        attempt: attempt().await,
    })
    .unwrap();
    assert_eq!(
        json["PasswordFenced"]["profile_id"],
        serde_json::json!(owner)
    );
}
