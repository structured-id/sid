// SPDX-License-Identifier: AGPL-3.0-only
//! The change sequence over a real store, OPAQUE and attempt counters: what
//! each step requires, what it releases and what stays charged.

use std::net::Ipv4Addr;

use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use serde::Deserialize;
use sid_core::models::{CredentialData, CredentialId, CredentialType, Profile, ProfileId};
use sid_opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, Identifiers, RegistrationResponse,
};
use sid_plugin::crypto::{CurveId, OpaqueOperations};
use sid_plugin::{CeremonyStateStore, InProcessCeremonyState, StorageBackend};
use sid_storage::sqlite::SqliteBackend;

use super::super::tests::manager;
use super::super::{HistoryEvaluation, PasswordOperationError};
use super::*;
use crate::anomaly::AnomalyConfig;
use crate::opaque::PallasOpaque;
use crate::opaque_zkpp::ZkppConfig;
use sid_core::models::security_policy::NetworkPolicy;
use sid_ids::PasswordOperationId;
use sid_pake_core::pallas_opaque::PallasCipherSuite;

const CURRENT: &[u8] = b"correct horse battery staple";
const NEW: &[u8] = b"a new and different passphrase";
/// Guesses the change's own budget lets through before its lockout.
const GUESSES: u32 = 3;

/// The tests' change purpose, as an authority records one.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChangeOf {
    owner: ProfileId,
    credential: CredentialId,
    password: [u8; 16],
}

impl OperationPurpose for ChangeOf {
    fn method(&self) -> &'static str {
        CHANGE_METHOD
    }
}

#[derive(Debug)]
enum Refused {
    Operation(PasswordOperationError),
    Enrollment(EnrollmentRefusal),
    SignIn(SignInRefusal),
    Password(PasswordSignInError),
    /// The operation belongs to another change.
    NotThisChange,
}

impl From<PasswordOperationError> for Refused {
    fn from(e: PasswordOperationError) -> Self {
        Self::Operation(e)
    }
}
impl From<EnrollmentRefusal> for Refused {
    fn from(e: EnrollmentRefusal) -> Self {
        Self::Enrollment(e)
    }
}
impl From<SignInRefusal> for Refused {
    fn from(e: SignInRefusal) -> Self {
        Self::SignIn(e)
    }
}
impl From<PasswordSignInError> for Refused {
    fn from(e: PasswordSignInError) -> Self {
        Self::Password(e)
    }
}

/// How the tests' authority keeps `record` unsealed: its setup, then its
/// password file.
fn kept_form(record: &StoredCredential) -> Vec<u8> {
    [record.setup.0.as_slice(), &record.data].concat()
}

/// The Pallas record `kept` holds, as [`kept_form`] wrote it.
fn stored_form(kept: &[u8]) -> StoredCredential {
    let (setup, data) = kept.split_first_chunk::<32>().expect("a kept record");
    StoredCredential {
        curve: CurveId::Pallas,
        setup: sid_plugin::crypto::OpaqueSetupId(*setup),
        data: data.to_vec(),
    }
}

/// An authority over an in-memory store whose passwords are stored
/// unsealed, on one OPAQUE server setup for sign-in and installation.
struct Authority {
    store: Arc<SqliteBackend>,
    operations: PasswordOperations<SqliteBackend, ChangeOf>,
    router: OpaqueRouter,
    zkpp: Arc<ZkppOpaqueServer>,
    anomaly: AnomalyDetector,
    /// The store of the anomaly counters.
    counters: Arc<InProcessCeremonyState>,
}

impl Authority {
    /// The attempts counted against `ip` in the current window.
    async fn ip_attempts(&self, ip: IpAddr) -> u64 {
        // Counting one more reads the count; the extra one is subtracted.
        self.counters
            .count_in_window(
                crate::anomaly::IP_ATTEMPTS,
                &crate::anomaly::ip_key(ip),
                crate::anomaly::IP_WINDOW,
            )
            .await
            .unwrap()
            - 1
    }
}

#[async_trait]
impl PasswordChangeHost for Authority {
    type Owner = ProfileId;
    type Purpose = ChangeOf;
    type Store = SqliteBackend;
    type Error = Refused;

    const CHANGED: &'static str = "credential.password_change";

    fn operations(&self) -> &PasswordOperations<SqliteBackend, ChangeOf> {
        &self.operations
    }
    fn opaque(&self) -> &OpaqueRouter {
        &self.router
    }
    fn anomaly(&self) -> &AnomalyDetector {
        &self.anomaly
    }
    async fn stored_password(
        &self,
        credential: &Credential<ProfileId>,
    ) -> Result<StoredCredential, Refused> {
        Ok(stored_form(credential.data.expose()))
    }
    async fn seal_password(
        &self,
        _: ProfileId,
        record: &StoredCredential,
    ) -> Result<Vec<u8>, Refused> {
        Ok(kept_form(record))
    }
    fn opaque_credential_identifier(&self, credential: &Credential<ProfileId>) -> [u8; 16] {
        credential.opaque_credential_identifier()
    }
    fn change_purpose(
        &self,
        owner: ProfileId,
        credential: &Credential<ProfileId>,
        password: [u8; 16],
    ) -> ChangeOf {
        ChangeOf {
            owner,
            credential: credential.id,
            password,
        }
    }
    fn own_change(
        &self,
        purpose: &ChangeOf,
        owner: ProfileId,
        credential: &Credential<ProfileId>,
    ) -> Result<(), Refused> {
        if purpose.owner == owner && purpose.credential == credential.id {
            Ok(())
        } else {
            Err(Refused::NotThisChange)
        }
    }
    fn actor(&self, owner: ProfileId) -> String {
        format!("profile:{owner}")
    }
}

async fn authority() -> Authority {
    let store = Arc::new(SqliteBackend::new_in_memory().await.unwrap());
    let ceremonies: Arc<dyn CeremonyStateStore> = store.clone();
    let evaluation = Arc::new(HistoryEvaluation::new(
        Arc::new(store.history_keys()),
        ceremonies.clone(),
        manager(3),
    ));
    let operations = PasswordOperations::new(
        store.clone(),
        ceremonies,
        manager(4),
        sid_core::models::OrgId::generate(),
        evaluation,
    );
    let primary = Box::new(PallasOpaque::new());
    let setup = primary.create_setup(None).unwrap();
    let router = OpaqueRouter::new(primary, setup);
    let zkpp = Arc::new(
        ZkppOpaqueServer::new(
            &router,
            vec![],
            ZkppConfig {
                require_proof: false,
                policy_version: 1,
            },
        )
        .unwrap(),
    );
    let counters = Arc::new(InProcessCeremonyState::new());
    let anomaly = AnomalyDetector::new(
        AnomalyConfig {
            brute_force_max_attempts: GUESSES,
            brute_force_window_secs: 300,
            brute_force_lockout_secs: 60,
            ..Default::default()
        },
        NetworkPolicy::default(),
        counters.clone(),
    );
    Authority {
        store,
        operations,
        router,
        zkpp,
        anomaly,
        counters,
    }
}

fn ctx() -> MutationContext {
    AuditEntry::system("test", "password_change").into()
}

/// A Profile with the password `CURRENT`, installed as a client would.
async fn owner_with_password(a: &Authority) -> (ProfileId, Credential<ProfileId>) {
    let profile = Profile::new(Some("changer"));
    a.store.create_profile(&profile, ctx()).await.unwrap();
    let identifier = *uuid::Uuid::now_v7().as_bytes();
    let mut rng = UnwrapErr(SysRng);
    let client = ClientRegistration::<PallasCipherSuite>::start(&mut rng, CURRENT).unwrap();
    let response = a
        .zkpp
        .opaque_start(&client.message.serialize(), &identifier)
        .unwrap();
    let upload = client
        .state
        .finish(
            &mut rng,
            CURRENT,
            RegistrationResponse::deserialize(&response).unwrap(),
            ClientRegistrationFinishParameters::default(),
        )
        .unwrap();
    let record = a.zkpp.opaque_finish(&upload.message.serialize()).unwrap();
    let mut password = Credential::new(
        profile.id,
        CredentialType::Opaque,
        CredentialData::new(kept_form(&record)),
        None,
    );
    password.opaque_credential_identifier = Some(identifier);
    password.label = Some("main".to_string());
    a.store.create_credential(&password, ctx()).await.unwrap();
    (profile.id, password)
}

fn change(
    owner: ProfileId,
    credential: &Credential<ProfileId>,
    required: bool,
) -> OwnChange<'_, ProfileId> {
    OwnChange {
        owner,
        credential,
        current_password_required: required,
    }
}

/// A client's change in progress: the new password's request it fixed and
/// its sign-in with the password it believes is current.
struct Client {
    registration: sid_opaque_ke::ClientRegistrationStartResult<PallasCipherSuite>,
    login: sid_opaque_ke::ClientLoginStartResult<PallasCipherSuite>,
}

fn client(password: &[u8]) -> Client {
    let mut rng = UnwrapErr(SysRng);
    Client {
        registration: ClientRegistration::<PallasCipherSuite>::start(&mut rng, NEW).unwrap(),
        login: ClientLogin::<PallasCipherSuite>::start(&mut rng, password).unwrap(),
    }
}

/// `credential`'s id as a request names it.
fn wire(credential: &Credential<ProfileId>) -> Option<sid_ids_proto::CredentialId> {
    Some(
        sid_ids::CredentialId::from_uuid(credential.id.0)
            .expect("a stored credential id is a UUIDv7")
            .into(),
    )
}

fn challenge_request(
    credential: &Credential<ProfileId>,
    client: &Client,
    proves: bool,
) -> PasswordChangeChallengeRequest {
    PasswordChangeChallengeRequest {
        credential_id: wire(credential),
        registration_request: client.registration.message.serialize().to_vec(),
        credential_request: if proves {
            client.login.message.serialize().to_vec()
        } else {
            Vec::new()
        },
    }
}

/// The KE3 the client derives from `ke2` for `password` under `context`;
/// garbage when that password does not open the record.
fn finalization(client: Client, password: &[u8], ke2: &[u8], context: &[u8]) -> Vec<u8> {
    let mut rng = UnwrapErr(SysRng);
    client
        .login
        .state
        .finish(
            &mut rng,
            password,
            CredentialResponse::deserialize(ke2).unwrap(),
            ClientLoginFinishParameters::new(Some(context), Identifiers::default(), None),
        )
        .map_or_else(|_| vec![0u8; 64], |f| f.message.serialize().to_vec())
}

fn operation_of(response: &PasswordChangeChallengeResponse) -> PasswordOperationId {
    operation_id(response.history.as_ref().unwrap().operation_id.as_ref()).unwrap()
}

fn execute_request(
    credential: &Credential<ProfileId>,
    id: PasswordOperationId,
    finalization: Vec<u8>,
) -> PasswordChangeExecuteRequest {
    PasswordChangeExecuteRequest {
        credential_id: wire(credential),
        operation_id: Some(id.into()),
        credential_finalization: finalization,
    }
}

fn from() -> Option<IpAddr> {
    Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)))
}

/// The right current password, confirmed under this change's context,
/// releases the new password's response to the request the challenge fixed
/// and clears the change's guess budget.
#[tokio::test]
async fn the_proven_current_password_releases_the_new_response() {
    let a = authority().await;
    let (owner, password) = owner_with_password(&a).await;
    let c = client(CURRENT);
    let request = challenge_request(&password, &c, true);
    let fixed = request.registration_request.clone();

    let challenged = challenge(&a, &a.zkpp, change(owner, &password, true), request)
        .await
        .unwrap();
    let id = operation_of(&challenged);
    let ke3 = finalization(
        c,
        CURRENT,
        &challenged.credential_response,
        &change_context(&id, &fixed),
    );
    let executed = execute(
        &a,
        &a.zkpp,
        change(owner, &password, true),
        from(),
        execute_request(&password, id, ke3),
    )
    .await
    .unwrap();

    assert!(
        RegistrationResponse::<PallasCipherSuite>::deserialize(&executed.registration_response)
            .is_ok()
    );
    // One guess was charged at the challenge and cleared by the proof.
    for _ in 0..GUESSES {
        assert!(
            a.anomaly
                .count_attempt(&current_password_guesses(owner))
                .await
                .unwrap()
        );
    }
}

/// A repeat of an already proven execute (its reply was lost) answers again
/// but clears nothing: wrong guesses another change of the same owner made
/// meanwhile stay charged, the change's budget keeps counting them, and the
/// owner's sign-in stays open.
#[tokio::test]
async fn a_repeated_proven_execute_keeps_later_guesses_charged() {
    let a = authority().await;
    let (owner, password) = owner_with_password(&a).await;

    // The first change proves the current password; its reply is lost.
    let c = client(CURRENT);
    let request = challenge_request(&password, &c, true);
    let fixed = request.registration_request.clone();
    let challenged = challenge(&a, &a.zkpp, change(owner, &password, true), request)
        .await
        .unwrap();
    let proven = operation_of(&challenged);
    let ke3 = finalization(
        c,
        CURRENT,
        &challenged.credential_response,
        &change_context(&proven, &fixed),
    );
    execute(
        &a,
        &a.zkpp,
        change(owner, &password, true),
        from(),
        execute_request(&password, proven, ke3.clone()),
    )
    .await
    .unwrap();

    // A second change guesses wrong: one guess is charged.
    let wrong = client(b"a wrong guess");
    let request = challenge_request(&password, &wrong, true);
    let fixed = request.registration_request.clone();
    let challenged = challenge(&a, &a.zkpp, change(owner, &password, true), request)
        .await
        .unwrap();
    let guessed = operation_of(&challenged);
    let bad = finalization(
        wrong,
        b"a wrong guess",
        &challenged.credential_response,
        &change_context(&guessed, &fixed),
    );
    assert!(
        execute(
            &a,
            &a.zkpp,
            change(owner, &password, true),
            from(),
            execute_request(&password, guessed, bad),
        )
        .await
        .is_err()
    );

    // The first change's execute is repeated and answers again.
    let repeated = execute(
        &a,
        &a.zkpp,
        change(owner, &password, true),
        from(),
        execute_request(&password, proven, ke3),
    )
    .await
    .unwrap();
    assert!(
        RegistrationResponse::<PallasCipherSuite>::deserialize(&repeated.registration_response)
            .is_ok()
    );

    // The wrong guess is still charged: only the rest of the budget remains.
    let guesses = current_password_guesses(owner);
    for left in 1..GUESSES {
        assert!(a.anomaly.count_attempt(&guesses).await.unwrap(), "{left}");
    }
    assert!(!a.anomaly.count_attempt(&guesses).await.unwrap());
    assert!(!a.anomaly.lockout_active(&owner.to_string()).await.unwrap());
}

/// A KE3 the client finished as an ordinary sign-in (the empty context)
/// does not confirm a change: the confirmation is bound to this operation
/// and its new request, so a relayed sign-in cannot authorize it.
#[tokio::test]
async fn an_ordinary_sign_in_does_not_confirm_a_change() {
    let a = authority().await;
    let (owner, password) = owner_with_password(&a).await;
    let c = client(CURRENT);
    let challenged = challenge(
        &a,
        &a.zkpp,
        change(owner, &password, true),
        challenge_request(&password, &c, true),
    )
    .await
    .unwrap();
    let id = operation_of(&challenged);
    let ke3 = finalization(c, CURRENT, &challenged.credential_response, &[]);

    let refused = execute(
        &a,
        &a.zkpp,
        change(owner, &password, true),
        from(),
        execute_request(&password, id, ke3),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            refused,
            Refused::Password(PasswordSignInError::AuthenticationFailed)
        ),
        "{refused:?}"
    );
}

/// Each challenge charges its KE2 to the change's own budget, so guesses
/// through changes end in a lockout of changes while the account's sign-in
/// budget stays untouched; a wrong KE3 is also counted against its address.
#[tokio::test]
async fn wrong_current_passwords_stay_charged_to_the_change() {
    let a = authority().await;
    let (owner, password) = owner_with_password(&a).await;
    for _ in 0..GUESSES {
        let c = client(b"a wrong guess");
        let request = challenge_request(&password, &c, true);
        let fixed = request.registration_request.clone();
        let challenged = challenge(&a, &a.zkpp, change(owner, &password, true), request)
            .await
            .unwrap();
        let id = operation_of(&challenged);
        let ke3 = finalization(
            c,
            b"a wrong guess",
            &challenged.credential_response,
            &change_context(&id, &fixed),
        );
        let refused = execute(
            &a,
            &a.zkpp,
            change(owner, &password, true),
            from(),
            execute_request(&password, id, ke3),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                refused,
                Refused::Password(PasswordSignInError::AuthenticationFailed)
            ),
            "{refused:?}"
        );
    }

    let c = client(CURRENT);
    let refused = challenge(
        &a,
        &a.zkpp,
        change(owner, &password, true),
        challenge_request(&password, &c, true),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(refused, Refused::SignIn(SignInRefusal::TooManyAttempts(_))),
        "{refused:?}"
    );
    assert!(!a.anomaly.lockout_active(&owner.to_string()).await.unwrap());
    assert_eq!(a.ip_attempts(from().unwrap()).await, u64::from(GUESSES));
}

/// A change that must prove the current password is refused without its
/// sign-in before any operation is prepared, and one without the new
/// password's request is refused first of all.
#[tokio::test]
async fn a_required_proof_and_the_new_request_are_checked_first() {
    let a = authority().await;
    let (owner, password) = owner_with_password(&a).await;
    let c = client(CURRENT);

    let refused = challenge(
        &a,
        &a.zkpp,
        change(owner, &password, true),
        challenge_request(&password, &c, false),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            refused,
            Refused::Enrollment(EnrollmentRefusal::CurrentPasswordRequired)
        ),
        "{refused:?}"
    );

    let mut request = challenge_request(&password, &c, true);
    request.registration_request.clear();
    let refused = challenge(&a, &a.zkpp, change(owner, &password, true), request)
        .await
        .unwrap_err();
    assert!(
        matches!(
            refused,
            Refused::Operation(PasswordOperationError::Required {
                field: "registration_request",
                ..
            })
        ),
        "{refused:?}"
    );
    // Neither refusal charged a guess.
    for _ in 0..GUESSES {
        assert!(
            a.anomaly
                .count_attempt(&current_password_guesses(owner))
                .await
                .unwrap()
        );
    }
}

/// A finish whose change began without the current password is refused
/// once the authority requires it, and stays pending; with the requirement
/// met it prepares the replacement under the replaced credential's id and
/// label, audited as a change.
#[tokio::test]
async fn a_finish_prepares_the_replacement_only_under_its_requirement() {
    let a = authority().await;
    let (owner, password) = owner_with_password(&a).await;
    let c = client(CURRENT);
    let challenged = challenge(
        &a,
        &a.zkpp,
        change(owner, &password, false),
        challenge_request(&password, &c, false),
    )
    .await
    .unwrap();
    let id = operation_of(&challenged);
    let executed = execute(
        &a,
        &a.zkpp,
        change(owner, &password, false),
        from(),
        execute_request(&password, id, Vec::new()),
    )
    .await
    .unwrap();
    let mut rng = UnwrapErr(SysRng);
    let upload = c
        .registration
        .state
        .finish(
            &mut rng,
            NEW,
            RegistrationResponse::deserialize(&executed.registration_response).unwrap(),
            ClientRegistrationFinishParameters::default(),
        )
        .unwrap();
    let finish_request = || PasswordChangeFinishRequest {
        credential_id: wire(&password),
        operation_id: Some(id.into()),
        registration_record: upload.message.serialize().to_vec(),
        proof: None,
    };

    let refused = match finish(
        &a,
        a.zkpp.clone(),
        change(owner, &password, true),
        finish_request(),
        |_| Ok(()),
    )
    .await
    {
        Err(refused) => refused,
        Ok(_) => panic!("an unproven change finished under a requirement"),
    };
    assert!(
        matches!(
            refused,
            Refused::Enrollment(EnrollmentRefusal::CurrentPasswordRequired)
        ),
        "{refused:?}"
    );

    let ready = finish(
        &a,
        a.zkpp.clone(),
        change(owner, &password, false),
        finish_request(),
        |_| Ok(()),
    )
    .await
    .unwrap()
    .expect("the operation stayed pending for the finish");
    assert_eq!(ready.credential.id, password.id);
    assert_eq!(ready.credential.label, password.label);
    assert_eq!(ready.credential.created_at, password.created_at);
    assert_eq!(
        ready.credential.opaque_credential_identifier,
        Some(ready.finished.operation.credential_identifier)
    );
    assert_ne!(
        ready.credential.opaque_credential_identifier,
        password.opaque_credential_identifier
    );
    assert_eq!(ready.ctx.audit.action, Authority::CHANGED);
}
