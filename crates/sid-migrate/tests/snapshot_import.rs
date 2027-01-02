// SPDX-License-Identifier: AGPL-3.0-only
//! The portable snapshot between SQLite installations with the
//! authentication core's rules: what a transfer restores is usable after it
//! (passwords open, retained history is enforced), and what it may not take
//! is refused before anything is written.

use sid_authn::snapshot_rules::AuthnSnapshotRules;
use sid_core::models::{AuditEntry, BindingScope, MutationContext, Profile};
use sid_plugin::crypto::StoredCredential;
use sid_plugin::storage::StorageBackend;
use sid_plugin::{
    ClientResourceRegistry, CredentialStore, InstanceSecretStore, IssuerStore, OperationResultStore,
};
use sid_storage::snapshot::{self, ImportResult, Snapshot, SnapshotError, VerifyResult};
use sid_storage::sqlite::SqliteBackend;

/// The installations here keep their DEK under the field keys, whose version
/// parameters travel with the snapshot.
const FIELD: sid_authn::installation_dek::InstallationDekWrapping =
    sid_authn::installation_dek::InstallationDekWrapping::FieldKeys;

/// The current time cut down to whole `unit`s, as a store of that precision
/// keeps it.
fn now_in(unit: jiff::Unit) -> jiff::Timestamp {
    jiff::Timestamp::now()
        .round(
            jiff::TimestampRound::new()
                .smallest(unit)
                .mode(jiff::RoundMode::Trunc),
        )
        .expect("truncation stays in range")
}

/// `at` with its fraction of a second replaced by `nanos`.
fn with_nanos(at: jiff::Timestamp, nanos: i32) -> jiff::Timestamp {
    jiff::Timestamp::new(at.as_second(), nanos).expect("a nanosecond within the second")
}

/// A standalone SQLite installation's stores: the backend, its audit log
/// and the history evaluator's key store, all in the same database.
struct Stores<'a> {
    backend: &'a SqliteBackend,
    audit: sid_storage::sqlite::SqliteAuditLog,
    keys: sid_storage::sqlite::SqliteHistoryKeyStore,
}

impl<'a> Stores<'a> {
    fn of(backend: &'a SqliteBackend) -> Self {
        Self {
            backend,
            audit: sid_storage::sqlite::SqliteAuditLog::new(backend.pool().clone()),
            keys: backend.history_keys(),
        }
    }

    fn store(&self) -> snapshot::Store<'_> {
        snapshot::Store {
            storage: self.backend,
            audit: &self.audit,
            history_keys: &self.keys,
        }
    }
}

/// Export a standalone SQLite installation.
async fn export(source: &SqliteBackend) -> Result<Snapshot, SnapshotError> {
    snapshot::export(Stores::of(source).store(), &AuthnSnapshotRules).await
}

/// Import into a standalone SQLite installation.
async fn import(
    target: &SqliteBackend,
    snapshot: &Snapshot,
) -> Result<ImportResult, SnapshotError> {
    snapshot::import(
        Stores::of(target).store(),
        &AuthnSnapshotRules,
        &sid_crypto::RustCryptoPrimitives::new(),
        snapshot,
    )
    .await
}

/// Verify one standalone SQLite installation against another.
async fn verify(
    source: &SqliteBackend,
    target: &SqliteBackend,
) -> Result<VerifyResult, SnapshotError> {
    snapshot::verify(
        Stores::of(source).store(),
        Stores::of(target).store(),
        &AuthnSnapshotRules,
    )
    .await
}

/// An uninitialized installation, the only kind a snapshot is imported into.
async fn uninitialized() -> SqliteBackend {
    SqliteBackend::new_in_memory().await.unwrap()
}

/// The history epoch the credential service records for `owner` from the
/// evaluator's `epoch`.
fn recorded(
    owner: sid_core::models::ProfileId,
    epoch: &sid_core::models::KeyEpoch,
) -> sid_core::models::HistoryEpoch {
    let d = epoch.descriptor();
    sid_core::models::HistoryEpoch {
        id: d.id,
        owner,
        suite: d.suite,
        public_key: d.public_key,
        ksf: d.ksf,
        ksf_salt: d.ksf_salt,
        status: epoch.status,
        created_at: epoch.created_at,
    }
}

/// A standalone installation of authority `org`: an initialized source.
async fn installation(org: &sid_core::models::Organization) -> SqliteBackend {
    let backend = SqliteBackend::new_in_memory().await.unwrap();
    backend
        .insert_instance_organization(org, AuditEntry::system("test", "org").into())
        .await
        .unwrap();
    backend
}

/// One proved password operation: the new password record, the checker's
/// verdict, its evidence and the epochs it was made under (active first).
type Proved = (
    StoredCredential,
    sid_authn::password_history::CheckedPassword,
    sid_core::models::HistoryEvidence,
    Vec<sid_core::models::HistoryEpochDescriptor>,
);

/// Exercise the genuine combined proof before the checker: the password in
/// the policy/history witness must also produce this operation's OPAQUE input.
/// The operation covers the epochs the history requires, or the evaluator's
/// active epoch for an owner without history.
async fn prove_restored_password(
    storage: &SqliteBackend,
    installation: &[u8; 16],
    owner: sid_core::models::ProfileId,
    evaluator: &sid_authn::password_history::HistoryEvaluator,
    server: &sid_authn::opaque_zkpp::ZkppOpaqueServer,
    prover: &sid_pake_core::prover::ZkppProver,
    password: &[u8],
) -> Result<Proved, sid_authn::password_history::HistoryCheckError> {
    use ff::PrimeField;
    use group::GroupEncoding;
    use pasta_curves::pallas;
    use rand::{rand_core::UnwrapErr, rngs::SysRng};
    use sid_authn::password_history::*;
    use sid_opaque_ke::{
        ClientRegistration, ClientRegistrationFinishParameters, RegistrationResponse,
    };
    use sid_pake_core::{
        binding::operation_context, history as relation, pallas_opaque::PallasCipherSuite,
        prover::HistoryEvaluation,
    };
    use sid_plugin::history_keys::HistoryKeyStore;
    let history = storage.get_password_history(owner).await.unwrap();
    let domain = owner_domain(installation, owner);
    let key_store = storage.history_keys();
    let mut epochs: Vec<_> = history
        .required_epochs()
        .into_iter()
        .map(|e| e.descriptor())
        .collect();
    if epochs.is_empty() {
        let keys = key_store.get_key_epochs(&domain).await.unwrap();
        epochs.push(keys.active_epoch().unwrap().descriptor());
    }
    let domains: Vec<_> = epochs.iter().map(OperationDomain::of).collect();
    let d = pallas::Base::from_repr(domain).unwrap();
    let r = relation::random_blind(rand::rng());
    let blinded = relation::blind_request(relation::history_input(d, password), r).to_bytes();
    let mut keys = Vec::new();
    for epoch in &epochs {
        keys.push((
            epoch.id,
            key_store.get_epoch_key(epoch.id).await.unwrap().unwrap(),
        ));
    }
    let operation = uuid::Uuid::now_v7();
    let evaluation = evaluator
        .evaluate(&blinded, &domain, &keys, operation.as_bytes())
        .await
        .unwrap();
    let proofs: Vec<_> = evaluation
        .evaluations
        .iter()
        .map(|a| RelayedProof {
            challenge: a.challenge,
            response: a.response,
        })
        .collect();
    let mut rng = UnwrapErr(SysRng);
    let start = ClientRegistration::<PallasCipherSuite>::start(&mut rng, password).unwrap();
    let request = start.message.serialize().to_vec();
    let blind =
        pallas::Scalar::from_repr(start.state.serialize()[..32].try_into().unwrap()).unwrap();
    let proof = prover
        .prove(
            password,
            blind,
            &operation_context(operation.as_bytes(), &request),
            &HistoryEvaluation {
                d,
                domains: domains
                    .iter()
                    .map(|domain| pallas::Base::from_repr(domain.comparison_domain).unwrap())
                    .collect(),
                r,
                evaluations: evaluation
                    .evaluations
                    .iter()
                    .map(|answer| pallas::Affine::from_bytes(&answer.evaluated).unwrap())
                    .collect(),
            },
        )
        .unwrap();
    let public = server
        .verify(&proof, operation.as_bytes(), &request, domains.len())
        .unwrap()
        .inputs;
    let checked = HistoryChecker::new(KsfAdmission::new(64, std::time::Duration::from_secs(5)))
        .check(
            &public,
            CheckRequest {
                owner_domain: domain,
                domains: &domains,
                epochs: &epochs,
                proofs: &proofs,
                context: operation.as_bytes(),
                history: &history,
            },
        )
        .await?;
    let response = server.opaque_start(&request, operation.as_bytes()).unwrap();
    let upload = start
        .state
        .finish(
            &mut rng,
            password,
            RegistrationResponse::deserialize(&response).unwrap(),
            ClientRegistrationFinishParameters::default(),
        )
        .unwrap();
    Ok((
        server.opaque_finish(&upload.message.serialize()).unwrap(),
        checked,
        sid_core::models::HistoryEvidence {
            operation,
            policy_version: 1,
        },
        epochs,
    ))
}

/// A passkey the source installation registered signs in on a clean target
/// after a transfer: same RP ID and origin, a new ceremony with a fresh
/// challenge on the target, the same authenticator without registering
/// again, and the sign-in resolves to the same local ProfileId through the
/// transferred user-handle association. The authenticator's private key is
/// never in the snapshot: only the public credential record and the handle
/// travel. This is the storage boundary of a self-hosted move, not an HTTP
/// sign-in or a SaaS-to-self-hosted (Portable) export.
#[tokio::test]
async fn a_passkey_signs_in_on_the_target_without_registering_again() {
    use sid_authn::webauthn::soft_authenticator::SoftAuthenticator;
    use sid_authn::webauthn::{
        DiscoverableAssertionResponse, RegistrationResponse, WebAuthnServer,
    };
    use sid_core::models::{Credential, CredentialType, WebAuthnUserHandle};
    use sid_crypto::RustCryptoPrimitives;
    use sid_keys::{KeyVersionParams, SoftwareKeyManager};
    use std::sync::Arc;

    const RP: &str = "sid.example.com";
    const ORIGIN: &str = "https://sid.example.com";
    let org = sid_core::models::Organization::implicit_community();
    let source = installation(&org).await;
    let ctx = || AuditEntry::system("test", "passkey-transfer").into();
    let profile = Profile::new(Some("passkey-transfer"));
    source.create_profile(&profile, ctx()).await.unwrap();
    let params = KeyVersionParams::new(1, vec![7; 32], "passkey-transfer-key");
    source.insert_key_version(&params, ctx()).await.unwrap();
    // The ceremony's own state is sealed under the installation's field keys;
    // each side opens only its own ceremonies.
    let server = |versions| {
        let keys = SoftwareKeyManager::new(
            secrecy::SecretBox::new(Box::new([9; 32])),
            versions,
            Arc::new(RustCryptoPrimitives::new()),
        )
        .unwrap();
        WebAuthnServer::new(
            RP,
            &url::Url::parse(ORIGIN).unwrap(),
            Arc::new(sid_plugin::InProcessCeremonyState::new()),
            Arc::new(keys),
        )
        .unwrap()
    };

    let at_source = server(vec![params.clone()]);
    let handle = source
        .ensure_webauthn_user_handle(profile.id, RP, WebAuthnUserHandle(rand::random()), ctx())
        .await
        .unwrap();
    let mut authenticator = SoftAuthenticator::new(ORIGIN, RP);
    let start = at_source
        .registration_start::<Credential>(handle, "passkey-transfer", &[])
        .await
        .unwrap();
    let passkey = at_source
        .registration_finish(
            &RegistrationResponse::parse(&authenticator.register(&start.options)).unwrap(),
        )
        .await
        .unwrap();
    let credential = Credential::new(profile.id, CredentialType::WebAuthn, passkey.data, None);
    source.create_credential(&credential, ctx()).await.unwrap();

    let snapshot = export(&source).await.unwrap();
    let target = uninitialized().await;
    import(&target, &snapshot).await.unwrap();

    // A new process on the target: its own ceremony store, a new challenge.
    let at_target = server(target.list_key_versions().await.unwrap());
    let start = at_target.discoverable_authentication_start().await.unwrap();
    let response =
        DiscoverableAssertionResponse::parse(&authenticator.assert(&start.options)).unwrap();
    let returned = response.user_handle();
    let owner = target
        .get_profile_by_webauthn_user_handle(RP, returned)
        .await
        .unwrap()
        .expect("the transferred handle names its account");
    assert_eq!(owner, profile.id, "the same local ProfileId");
    let passkeys = target
        .get_credentials_by_profile(owner, Some(CredentialType::WebAuthn))
        .await
        .unwrap();
    let verified = at_target
        .discoverable_authentication_finish(&response, returned, &passkeys)
        .await
        .expect("the source's authenticator signs in on the target");
    assert_eq!(verified.credential, credential.id);
    assert!(verified.user_verified);
}

/// RFC 9807 password files depend on the server setup, not only on the user's
/// credential identifier. A transfer followed by restart must open the same
/// password and enforce its proved history; generating a replacement setup
/// strands the imported account. This is a native/storage drill, not HTTP/RPC
/// authentication, device-performance qualification or complete recovery.
#[tokio::test]
async fn opaque_login_survives_serialized_transfer_and_restart() {
    use rand::{rand_core::UnwrapErr, rngs::SysRng};
    use sid_authn::opaque::{OpaqueRouter, PallasOpaque, server_setup};
    use sid_core::models::{Credential, CredentialType};
    use sid_crypto::RustCryptoPrimitives;
    use sid_keys::{KeyVersionParams, SoftwareKeyManager};
    use sid_opaque_ke::{
        ClientLogin, ClientLoginFinishParameters, ClientRegistration,
        ClientRegistrationFinishParameters, CredentialResponse, RegistrationResponse,
    };
    use sid_pake_core::pallas_opaque::PallasCipherSuite;
    use sid_plugin::crypto::CurveId;
    use std::sync::Arc;

    use sid_plugin::history_keys::HistoryKeyStore;
    let org = sid_core::models::Organization::implicit_community();
    let installation_id = *org.id.as_bytes();
    let source = installation(&org).await;
    let ctx = || AuditEntry::system("test", "opaque-restore").into();
    let profile = Profile::new(Some("opaque-restore"));
    source.create_profile(&profile, ctx()).await.unwrap();
    let params = KeyVersionParams::new(1, vec![7; 32], "restore-key");
    source.insert_key_version(&params, ctx()).await.unwrap();
    let manager = |master, versions| {
        SoftwareKeyManager::new(
            secrecy::SecretBox::new(Box::new(master)),
            versions,
            Arc::new(RustCryptoPrimitives::new()),
        )
        .unwrap()
    };
    let keys = manager([9; 32], vec![params]);
    let setup = server_setup::load_or_create(&source, &source, &keys, FIELD, &PallasOpaque::new())
        .await
        .unwrap();
    let router = |setup| OpaqueRouter::new(Box::new(PallasOpaque::new()), setup);
    let before = router(setup);
    let password = b"Rest0redStr0ngP@ss1";
    let identifier = *uuid::Uuid::now_v7().as_bytes();
    let mut rng = UnwrapErr(SysRng);
    let start = ClientRegistration::<PallasCipherSuite>::start(&mut rng, password).unwrap();
    let (response, _) = before
        .registration_start(&start.message.serialize(), &identifier)
        .unwrap();
    let upload = start
        .state
        .finish(
            &mut rng,
            password,
            RegistrationResponse::deserialize(&response).unwrap(),
            ClientRegistrationFinishParameters::default(),
        )
        .unwrap();
    let file = before
        .registration_finish(&upload.message.serialize())
        .unwrap();
    let sealed_record = sid_authn::sealed_secret::seal_password(&keys, profile.id, &file)
        .await
        .unwrap();
    let mut credential = Credential::new(profile.id, CredentialType::Opaque, sealed_record, None);
    credential.opaque_curve = Some(CurveId::Pallas as u8);
    credential.opaque_credential_identifier = Some(identifier);
    source.create_credential(&credential, ctx()).await.unwrap();

    // The archive contains both a genuine OPAQUE password and its proved
    // nonempty history. The small KSF is a functional fixture, not a benchmark.
    // The evaluator seals under its own custody's versions.
    source
        .history_keys()
        .insert_key_version(
            &KeyVersionParams::new(1, vec![8; 32], "history-restore-key"),
            AuditEntry::system("test", "opaque-restore"),
        )
        .await
        .unwrap();
    let evaluator = sid_authn::password_history::HistoryEvaluator::new(Arc::new(manager(
        [9; 32],
        source.history_keys().list_key_versions().await.unwrap(),
    )));
    let epoch = evaluator
        .new_epoch(
            sid_authn::password_history::owner_domain(&installation_id, profile.id),
            sid_core::models::HistoryKsf {
                memory_kib: 64,
                passes: 1,
                lanes: 1,
            },
        )
        .await
        .unwrap();
    source
        .history_keys()
        .create_first_epoch(
            &epoch,
            uuid::Uuid::now_v7(),
            AuditEntry::system("test", "opaque-restore"),
        )
        .await
        .unwrap();
    let shape = sid_pake_core::circuit::CircuitShape {
        policy: sid_pake_core::types::CE_DEFAULT_POLICY,
        history_domains: 1,
    };
    let params = sid_pake_core::keygen::generate_params(sid_pake_core::circuit::ZKPP_K);
    let pk = sid_pake_core::keygen::generate_pk(&params, shape).unwrap();
    let make_server = |router: &OpaqueRouter| {
        sid_authn::opaque_zkpp::ZkppOpaqueServer::new(
            router,
            vec![sid_pake_core::verifier::ZkppVerifier::new(
                params.clone(),
                pk.get_vk().clone(),
                shape,
            )],
            sid_authn::opaque_zkpp::ZkppConfig::default(),
        )
        .unwrap()
    };
    let prover = sid_pake_core::prover::ZkppProver::new(params.clone(), pk.clone(), shape);
    let (file, checked, evidence, epochs) = prove_restored_password(
        &source,
        &installation_id,
        profile.id,
        &evaluator,
        &make_server(&before),
        &prover,
        password,
    )
    .await
    .unwrap();
    let mut proved = credential.clone();
    proved.data = sid_authn::sealed_secret::seal_password(&keys, profile.id, &file)
        .await
        .unwrap()
        .into();
    proved.opaque_credential_identifier = Some(*evidence.operation.as_bytes());
    proved.policy_evidence = sid_core::models::PolicyEvidence::Verified {
        policy_version: 1,
        artifact: sid_pake_core::verifier::ZkppVerifier::new(
            params.clone(),
            pk.get_vk().clone(),
            shape,
        )
        .artifact(),
    };
    let commit = sid_core::models::HistoryCommit {
        owner: profile.id,
        expected_revision: source
            .get_password_history(profile.id)
            .await
            .unwrap()
            .revision,
        epochs,
        entries: checked.new_entries,
        evidence,
        retention: 1,
        max_age_days: 0,
    };
    assert!(
        source
            .change_password(
                credential.id,
                credential.data.expose(),
                &proved,
                Some(&commit),
                ctx()
            )
            .await
            .unwrap()
    );
    credential = proved;

    let snapshot = export(&source).await.unwrap();
    let snapshot: Snapshot =
        serde_json::from_slice(&serde_json::to_vec(&snapshot).unwrap()).unwrap();
    // An archive may not install credentials before resolving missing key
    // metadata, a substituted sealing context or conflicting destination state.
    let mut missing = snapshot.clone();
    missing.opaque_server_setup = None;
    let blank = uninitialized().await;
    assert!(import(&blank, &missing).await.is_err());
    assert_eq!(blank.count_profiles().await.unwrap(), 0);
    missing = snapshot.clone();
    missing.key_versions.clear();
    assert!(import(&blank, &missing).await.is_err());
    assert_eq!(blank.count_profiles().await.unwrap(), 0);
    let mut substituted = snapshot.clone();
    substituted.opaque_server_setup = Some(
        sid_authn::sealed_secret::seal(
            &keys,
            &sid_authn::instance_secret::context(sid_core::models::InstanceSecret::CaptchaKey),
            b"another-secret",
        )
        .await
        .unwrap(),
    );
    assert!(import(&blank, &substituted).await.is_err());
    assert_eq!(blank.count_profiles().await.unwrap(), 0);
    substituted.opaque_server_setup = Some(vec![0; 4097]);
    assert!(import(&blank, &substituted).await.is_err());
    assert_eq!(blank.count_profiles().await.unwrap(), 0);
    substituted.opaque_server_setup = Some(
        sid_authn::sealed_secret::seal(
            &keys,
            &sid_authn::instance_secret::context(
                sid_core::models::InstanceSecret::OpaqueServerSetup,
            ),
            &[],
        )
        .await
        .unwrap(),
    );
    assert!(import(&blank, &substituted).await.is_err());
    assert_eq!(blank.count_profiles().await.unwrap(), 0);
    server_setup::load_or_create(&blank, &blank, &keys, FIELD, &PallasOpaque::new())
        .await
        .unwrap();
    assert!(import(&blank, &snapshot).await.is_err());
    assert_eq!(blank.count_profiles().await.unwrap(), 0);
    // Its DEK is under the field keys: without that version's parameters the
    // restore could not open it, so such a snapshot is refused.
    let mut without_params = snapshot.clone();
    without_params.key_versions.clear();
    assert!(matches!(
        snapshot::validate(&without_params, &AuthnSnapshotRules),
        Err(SnapshotError::Invalid(ref m)) if m.contains("key derivation version")
    ));
    let target = uninitialized().await;
    import(&target, &snapshot).await.unwrap();
    // A second import of the same snapshot resumes it and adds nothing.
    import(&target, &snapshot).await.unwrap();
    assert!(verify(&source, &target).await.unwrap().passed);
    // Matching record counts/history cannot hide a different setup. Model a
    // mismatched archive; verification must name the setup disagreement.
    let mut mismatched = snapshot.clone();
    mismatched.opaque_server_setup = blank
        .get_instance_secret(sid_core::models::InstanceSecret::OpaqueServerSetup)
        .await
        .unwrap();
    let altered = uninitialized().await;
    import(&altered, &mismatched).await.unwrap();
    let comparison = verify(&source, &altered).await.unwrap();
    assert!(comparison.counts.iter().all(|c| c.matches), "{comparison}");
    assert_eq!(
        comparison.integrity_issues,
        vec!["OPAQUE server setup differs"]
    );
    assert!(!comparison.passed);
    // The same holds for the installation key, compared as ordered bytes:
    // two different ciphertext bytes swapped make a key that opens nothing,
    // with every count and its public metadata unchanged.
    let mut permuted = snapshot.clone();
    let dek = permuted.installation_dek.as_mut().unwrap();
    let last = dek.len() - 1;
    // Within the tag and ciphertext at the end, never the format's prefix.
    let swap = (last - 16..last)
        .rev()
        .find(|&i| dek[i] != dek[last])
        .unwrap();
    dek.swap(swap, last);
    let swapped = uninitialized().await;
    import(&swapped, &permuted).await.unwrap();
    let comparison = verify(&source, &swapped).await.unwrap();
    assert_eq!(
        comparison.integrity_issues,
        vec!["installation key differs"]
    );
    assert!(!comparison.passed);
    let restored = manager([9; 32], target.list_key_versions().await.unwrap());
    let setup =
        server_setup::load_or_create(&target, &target, &restored, FIELD, &PallasOpaque::new())
            .await
            .unwrap();
    assert!(
        setup.0 == before.setup().0,
        "restore generated a different OPAQUE setup"
    );
    let after = router(setup);
    let stored = target.get_credential(credential.id).await.unwrap().unwrap();
    let (record, _) = sid_authn::sealed_secret::stored_password(&restored, &target, &stored)
        .await
        .unwrap();
    let login = ClientLogin::<PallasCipherSuite>::start(&mut rng, password).unwrap();
    let (response, state) = after
        .login_start(
            &record,
            &login.message.serialize(),
            &stored.opaque_credential_identifier(),
            &[],
        )
        .unwrap();
    let finished = login
        .state
        .finish(
            &mut rng,
            password,
            CredentialResponse::deserialize(&response).unwrap(),
            ClientLoginFinishParameters::default(),
        )
        .expect("the restored password opens its envelope");
    let session = after
        .login_finish(&state, &finished.message.serialize(), &[])
        .unwrap();
    assert!(session.expose_secret() == finished.session_key.as_slice());
    let evaluator = sid_authn::password_history::HistoryEvaluator::new(Arc::new(manager(
        [9; 32],
        target.history_keys().list_key_versions().await.unwrap(),
    )));
    let history_before = target.get_password_history(profile.id).await.unwrap();
    assert_eq!(history_before.entries.len(), 1);
    let rejected = prove_restored_password(
        &target,
        &installation_id,
        profile.id,
        &evaluator,
        &make_server(&after),
        &prover,
        password,
    )
    .await;
    assert!(matches!(
        rejected,
        Err(sid_authn::password_history::HistoryCheckError::Reused)
    ));
    assert_eq!(
        target.get_password_history(profile.id).await.unwrap(),
        history_before
    );
    assert!(target.get_credential(credential.id).await.unwrap().unwrap() == stored);

    let new_password = b"NewRest0redStr0ngP@ss2";
    let (file, checked, evidence, epochs) = prove_restored_password(
        &target,
        &installation_id,
        profile.id,
        &evaluator,
        &make_server(&after),
        &prover,
        new_password,
    )
    .await
    .unwrap();
    let mut changed = stored.clone();
    changed.data = sid_authn::sealed_secret::seal_password(&restored, profile.id, &file)
        .await
        .unwrap()
        .into();
    changed.opaque_credential_identifier = Some(*evidence.operation.as_bytes());
    let commit = sid_core::models::HistoryCommit {
        owner: profile.id,
        expected_revision: history_before.revision,
        epochs,
        entries: checked.new_entries,
        evidence,
        retention: 1,
        max_age_days: 0,
    };
    assert!(
        target
            .change_password(
                stored.id,
                stored.data.expose(),
                &changed,
                Some(&commit),
                ctx()
            )
            .await
            .unwrap()
    );
    assert!(
        !target
            .change_password(
                stored.id,
                stored.data.expose(),
                &changed,
                Some(&commit),
                ctx()
            )
            .await
            .unwrap()
    );
    let history_after = target.get_password_history(profile.id).await.unwrap();
    assert_eq!(history_after.entries.len(), 1);
    assert_eq!(history_after.revision, history_before.revision + 1);
    let snapshot = export(&target).await.unwrap();
    let snapshot: Snapshot =
        serde_json::from_slice(&serde_json::to_vec(&snapshot).unwrap()).unwrap();
    let restarted = uninitialized().await;
    import(&restarted, &snapshot).await.unwrap();
    let restart_keys = manager([9; 32], restarted.list_key_versions().await.unwrap());
    let setup = server_setup::load_or_create(
        &restarted,
        &restarted,
        &restart_keys,
        FIELD,
        &PallasOpaque::new(),
    )
    .await
    .unwrap();
    let restart_router = router(setup);
    let changed = restarted
        .get_credential(credential.id)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        changed.policy_evidence,
        sid_core::models::PolicyEvidence::Verified {
            policy_version: 1,
            ..
        }
    ));
    assert_eq!(
        restarted.get_password_history(profile.id).await.unwrap(),
        history_after
    );
    let (file, _) = sid_authn::sealed_secret::stored_password(&restart_keys, &restarted, &changed)
        .await
        .unwrap();
    for (password, should_open) in [
        (new_password.as_slice(), true),
        (password.as_slice(), false),
    ] {
        let login = ClientLogin::<PallasCipherSuite>::start(&mut rng, password).unwrap();
        let (response, state) = restart_router
            .login_start(
                &file,
                &login.message.serialize(),
                &changed.opaque_credential_identifier(),
                &[],
            )
            .unwrap();
        let finished = login.state.finish(
            &mut rng,
            password,
            CredentialResponse::deserialize(&response).unwrap(),
            ClientLoginFinishParameters::default(),
        );
        if should_open {
            let finished = finished.expect("the new password opens after a second restore");
            let session = restart_router
                .login_finish(&state, &finished.message.serialize(), &[])
                .unwrap();
            assert!(session.expose_secret() == finished.session_key.as_slice());
        } else {
            assert!(finished.is_err(), "the replaced password still signs in");
        }
    }
    let wrong = manager([10; 32], target.list_key_versions().await.unwrap());
    assert!(
        server_setup::load_or_create(&target, &target, &wrong, FIELD, &PallasOpaque::new())
            .await
            .is_err()
    );
}

/// A restore must preserve enforced constraints, not just opaque bytes. This
/// drills the evaluator/checker phase with real blinded inputs, DLEQ and KSF;
/// proof acceptance and complete account recovery are separate tests. The small
/// KSF checks behavior, not production performance or approved parameters.
#[tokio::test]
async fn restored_history_refuses_passwords_from_active_and_rotated_epochs() {
    use ff::PrimeField;
    use group::GroupEncoding;
    use pasta_curves::pallas;
    use sid_authn::password_history::*;
    use sid_core::models::*;
    use sid_crypto::RustCryptoPrimitives;
    use sid_keys::{KeyVersionParams, SoftwareKeyManager};
    use sid_pake_core::{
        history as relation,
        types::{DomainPublicInputs, HistoryTag, ZkppPublicInputs},
    };
    use sid_plugin::history_keys::HistoryKeyStore;
    use std::{sync::Arc, time::Duration};

    /// Check `password` against `history` with the keys `key_store` holds.
    async fn check_password(
        key_store: &dyn HistoryKeyStore,
        evaluator: &HistoryEvaluator,
        history: &PasswordHistory,
        owner: ProfileId,
        installation: &[u8; 16],
        password: &[u8],
    ) -> Result<CheckedPassword, HistoryCheckError> {
        let owner_domain = owner_domain(installation, owner);
        let d = pallas::Base::from_repr(owner_domain).unwrap();
        let r = relation::random_blind(rand::rng());
        let u = relation::history_input(d, password);
        let b = relation::blind_request(u, r).to_bytes();
        let epochs: Vec<_> = history
            .required_epochs()
            .into_iter()
            .map(|e| e.descriptor())
            .collect();
        let domains: Vec<_> = epochs.iter().map(OperationDomain::of).collect();
        let mut keys = Vec::new();
        for epoch in &epochs {
            keys.push((
                epoch.id,
                key_store.get_epoch_key(epoch.id).await.unwrap().unwrap(),
            ));
        }
        let context = uuid::Uuid::now_v7();
        let evaluation = evaluator
            .evaluate(&b, &owner_domain, &keys, context.as_bytes())
            .await
            .unwrap();
        let proofs: Vec<_> = evaluation
            .evaluations
            .iter()
            .map(|a| RelayedProof {
                challenge: a.challenge,
                response: a.response,
            })
            .collect();
        let public = ZkppPublicInputs {
            owner_domain: d.to_repr(),
            blinded: b,
            domains: domains
                .iter()
                .zip(&evaluation.evaluations)
                .map(|(domain, answer)| {
                    let c = pallas::Base::from_repr(domain.comparison_domain).unwrap();
                    let z = pallas::Affine::from_bytes(&answer.evaluated).unwrap();
                    DomainPublicInputs {
                        comparison_domain: domain.comparison_domain,
                        evaluated: answer.evaluated,
                        tag: HistoryTag::new(relation::finalize_tag(c, u, r, z).to_repr()),
                    }
                })
                .collect(),
        };
        HistoryChecker::new(KsfAdmission::new(64, Duration::from_secs(5)))
            .check(
                &public,
                CheckRequest {
                    owner_domain,
                    domains: &domains,
                    epochs: &epochs,
                    proofs: &proofs,
                    context: context.as_bytes(),
                    history,
                },
            )
            .await
    }

    let org = Organization::implicit_community();
    let installation_id = *org.id.as_bytes();
    let source = installation(&org).await;
    let profile = Profile::new(Some("restore-enforcement"));
    let ctx = || AuditEntry::system("test", "restore-enforcement").into();
    let audit = || AuditEntry::system("test", "restore-enforcement");
    source.create_profile(&profile, ctx()).await.unwrap();
    let domain = owner_domain(&installation_id, profile.id);
    let params = KeyVersionParams::new(1, vec![7; 32], "restore-key");
    source
        .history_keys()
        .insert_key_version(&params, audit())
        .await
        .unwrap();
    let manager = |master, versions| {
        Arc::new(
            SoftwareKeyManager::new(
                secrecy::SecretBox::new(Box::new(master)),
                versions,
                Arc::new(RustCryptoPrimitives::new()),
            )
            .unwrap(),
        )
    };
    let evaluator = HistoryEvaluator::new(manager([9; 32], vec![params.clone()]));
    let ksf = HistoryKsf {
        memory_kib: 64,
        passes: 1,
        lanes: 1,
    };
    let mut old = evaluator.new_epoch(domain, ksf).await.unwrap();
    let mut active = evaluator.new_epoch(domain, ksf).await.unwrap();
    let now = now_in(jiff::Unit::Microsecond);
    old.epoch.created_at = now;
    active.epoch.created_at = now;
    source
        .history_keys()
        .create_first_epoch(&old, uuid::Uuid::now_v7(), audit())
        .await
        .unwrap();
    let first = PasswordHistory {
        revision: 1,
        epochs: vec![recorded(profile.id, &old.epoch)],
        entries: vec![],
    };
    let accepted = check_password(
        &source.history_keys(),
        &evaluator,
        &first,
        profile.id,
        &installation_id,
        b"OldStr0ngP@ss1",
    )
    .await
    .unwrap();
    let first_entry = accepted.new_entries[0].1;
    old.epoch.status = HistoryEpochUse::CompareOnly;
    // The second active key lives in an independent staging store: importing
    // the complete archives below is the only mutation of the source.
    let staging = SqliteBackend::new_in_memory().await.unwrap();
    staging
        .history_keys()
        .create_first_epoch(&active, uuid::Uuid::now_v7(), audit())
        .await
        .unwrap();
    let second = PasswordHistory {
        revision: 1,
        epochs: vec![recorded(profile.id, &active.epoch)],
        entries: vec![],
    };
    let accepted = check_password(
        &staging.history_keys(),
        &evaluator,
        &second,
        profile.id,
        &installation_id,
        b"OtherStr0ngP@ss2",
    )
    .await
    .unwrap();
    let second_entry = accepted.new_entries[0].1;
    let mut archive = HistoryArchive {
        owner: profile.id,
        revision: 3,
        epochs: vec![
            recorded(profile.id, &old.epoch),
            recorded(profile.id, &active.epoch),
        ],
        entries: vec![
            HistoryEntry {
                epoch: active.epoch.id,
                seq: 2,
                entry: second_entry,
                evidence: HistoryEvidence {
                    operation: uuid::Uuid::now_v7(),
                    policy_version: 1,
                },
                created_at: now,
            },
            HistoryEntry {
                epoch: old.epoch.id,
                seq: 1,
                entry: first_entry,
                evidence: HistoryEvidence {
                    operation: uuid::Uuid::now_v7(),
                    policy_version: 1,
                },
                created_at: now,
            },
        ],
    };
    archive.epochs.sort_by_key(|e| (e.created_at, e.id));
    // The evaluator's archive of the same owner: both keys, the old one
    // replaced when the history was at revision 2.
    let mut key_epochs = vec![old.clone(), active.clone()];
    key_epochs.sort_by_key(|e| (e.epoch.created_at, e.epoch.id));
    let keys = KeyArchive {
        owner_domain: domain,
        epochs: key_epochs,
        replaced: vec![(old.epoch.id, 2)],
        created_by: Vec::new(),
        lifecycle: None,
        uses: Vec::new(),
    };
    // A compare-only epoch emptied by retention is a valid state: the
    // evaluator retires it at the owner's next preparation, from the live
    // set the credential service sends, so a transfer carries it as it is.
    let mut emptied = archive.clone();
    emptied.entries.retain(|e| e.epoch != old.epoch.id);
    emptied
        .validate()
        .expect("a compare-only epoch without entries is a valid history");
    // An operation evaluates only the epochs holding its comparison window,
    // but every live epoch stays in the lifecycle: past the deepest window
    // plus the active epoch no retention could produce the archive, so it is
    // refused. At the limit it is accepted.
    let with_live = async |extra: usize| {
        let mut wide = archive.clone();
        for seq in (3..).take(extra) {
            let mut epoch = recorded(
                profile.id,
                &evaluator.new_epoch(domain, ksf).await.unwrap().epoch,
            );
            epoch.created_at = now;
            epoch.status = HistoryEpochUse::CompareOnly;
            wide.entries.push(HistoryEntry {
                epoch: epoch.id,
                seq,
                entry: first_entry,
                evidence: HistoryEvidence {
                    operation: uuid::Uuid::now_v7(),
                    policy_version: 1,
                },
                created_at: now,
            });
            wide.epochs.push(epoch);
        }
        wide.epochs.sort_by_key(|e| (e.created_at, e.id));
        wide.entries
            .sort_by_key(|e| (std::cmp::Reverse(e.seq), e.epoch));
        wide
    };
    let limit = sid_core::models::password_history::MAX_LIVE_HISTORY_DOMAINS;
    assert!(with_live(limit - 2).await.validate().is_ok());
    assert!(
        with_live(limit - 1).await.validate().is_err(),
        "an archive with more live epochs than any retention holds was accepted"
    );
    // Only epochs a proof must evaluate count: an emptied compare-only epoch
    // beside a full set is never selected, and the next preparation retires it.
    let mut at_limit_with_empty = with_live(limit - 2).await;
    let mut empty = recorded(
        profile.id,
        &evaluator.new_epoch(domain, ksf).await.unwrap().epoch,
    );
    empty.created_at = now;
    empty.status = HistoryEpochUse::CompareOnly;
    at_limit_with_empty.epochs.push(empty);
    at_limit_with_empty
        .epochs
        .sort_by_key(|e| (e.created_at, e.id));
    at_limit_with_empty
        .validate()
        .expect("an emptied compare-only epoch does not count toward the domain limit");
    // Use a clean source for the complete nonempty archive; exact import never
    // overwrites history that was already prepared on the preceding backend.
    let source = installation(&org).await;
    source.create_profile(&profile, ctx()).await.unwrap();
    source
        .history_keys()
        .insert_key_version(&params, audit())
        .await
        .unwrap();
    source
        .history_keys()
        .import_keys(&keys, audit())
        .await
        .unwrap();
    source
        .import_password_history(&archive, ctx())
        .await
        .unwrap();
    let snapshot = export(&source).await.unwrap();
    let bytes = serde_json::to_vec(&snapshot).unwrap();
    let snapshot: Snapshot = serde_json::from_slice(&bytes).unwrap();
    // The evaluator's active epoch is the history's, or a replacement the
    // history does not record yet (a rotation not committed when the
    // snapshot was taken). Another recorded epoch active on the key side is a
    // corrupted snapshot: every later operation of the owner would be
    // refused, so it is refused before import.
    let with_keys = |epochs: Vec<NewKeyEpoch>, replaced: Vec<(HistoryEpochId, i64)>| {
        let mut snapshot = snapshot.clone();
        let mut epochs = epochs;
        epochs.sort_by_key(|e| (e.epoch.created_at, e.epoch.id));
        let mut replaced = replaced;
        replaced.sort();
        snapshot.history_keys = vec![KeyArchive {
            owner_domain: domain,
            epochs,
            replaced,
            created_by: Vec::new(),
            lifecycle: None,
            uses: Vec::new(),
        }];
        snapshot
    };
    let status = |epoch: &NewKeyEpoch, status| {
        let mut epoch = epoch.clone();
        epoch.epoch.status = status;
        epoch
    };
    let diverged = with_keys(
        vec![
            status(&old, HistoryEpochUse::Active),
            status(&active, HistoryEpochUse::CompareOnly),
        ],
        vec![(active.epoch.id, 3)],
    );
    assert!(
        snapshot::validate(&diverged, &AuthnSnapshotRules).is_err(),
        "a recorded epoch active only on the key side was accepted"
    );
    let rotated = evaluator.new_epoch(domain, ksf).await.unwrap();
    let rotated = with_keys(
        vec![
            old.clone(),
            status(&active, HistoryEpochUse::CompareOnly),
            rotated,
        ],
        vec![(old.epoch.id, 2), (active.epoch.id, 3)],
    );
    snapshot::validate(&rotated, &AuthnSnapshotRules)
        .expect("a rotation the history does not record yet is a valid state");
    let target = uninitialized().await;
    import(&target, &snapshot).await.unwrap();
    let history = target.get_password_history(profile.id).await.unwrap();
    assert_eq!(history.entries.len(), 2);
    assert_eq!(
        target.history_keys().export_keys(&domain).await.unwrap(),
        Some(keys)
    );
    let restored = HistoryEvaluator::new(manager(
        [9; 32],
        target.history_keys().list_key_versions().await.unwrap(),
    ));
    for retained in [b"OldStr0ngP@ss1".as_slice(), b"OtherStr0ngP@ss2".as_slice()] {
        assert_eq!(
            check_password(
                &target.history_keys(),
                &restored,
                &history,
                profile.id,
                &installation_id,
                retained
            )
            .await
            .unwrap_err(),
            HistoryCheckError::Reused
        );
    }
    let accepted = check_password(
        &target.history_keys(),
        &restored,
        &history,
        profile.id,
        &installation_id,
        b"NewStr0ngP@ss3",
    )
    .await
    .unwrap();
    assert_eq!(accepted.new_entries.len(), 1);
    assert_eq!(accepted.new_entries[0].0, active.epoch.id);
    let epoch = history.required_epochs()[0].id;
    let wrapped = target
        .history_keys()
        .get_epoch_key(epoch)
        .await
        .unwrap()
        .unwrap();
    let d = pallas::Base::from_repr(domain).unwrap();
    let blinded = relation::blind_request(
        relation::history_input(d, b"NewStr0ngP@ss3"),
        relation::random_blind(rand::rng()),
    )
    .to_bytes();
    let wrong = HistoryEvaluator::new(manager(
        [10; 32],
        target.history_keys().list_key_versions().await.unwrap(),
    ));
    assert!(
        wrong
            .evaluate(&blinded, &domain, &[(epoch, wrapped)], b"restore-refusal")
            .await
            .is_err()
    );
}

/// A valid evaluator public key: the Pallas generator, compressed.
fn history_public_key() -> [u8; 32] {
    use group::{Curve, Group, GroupEncoding};
    pasta_curves::pallas::Point::generator()
        .to_affine()
        .to_bytes()
}

/// The evaluator's epoch of `owner` in `installation_id`, with a sealed key
/// bound to it (never unsealed by the transfer).
fn sealed_epoch(
    installation_id: &[u8; 16],
    owner: sid_core::models::ProfileId,
) -> sid_core::models::NewKeyEpoch {
    use sid_core::models::*;
    let id = HistoryEpochId::generate();
    let owner_domain = sid_authn::password_history::owner_domain(installation_id, owner);
    NewKeyEpoch {
        epoch: KeyEpoch {
            id,
            owner_domain,
            suite: HistorySuite::PallasPoseidonV1,
            public_key: history_public_key(),
            ksf: HistoryKsf::DEFAULT,
            ksf_salt: [4; 32],
            status: HistoryEpochUse::Active,
            created_at: now_in(jiff::Unit::Millisecond),
        },
        key: WrappedHistoryKey(
            sid_keys::EncryptedField {
                key_version: 1,
                nonce: [0; 12],
                context: history_key_context(id, &owner_domain),
                ciphertext: vec![5; 48],
            }
            .to_bytes(),
        ),
    }
}

/// Moving credentials must also move the history that prevents password
/// reuse and the evaluator's keys it is compared under. A snapshot whose
/// history names an epoch without its key installs nothing.
#[tokio::test]
async fn password_history_survives_migration() {
    use sid_plugin::history_keys::HistoryKeyStore;
    let org = sid_core::models::Organization::implicit_community();
    let source = installation(&org).await;
    let profile = Profile::new(Some("history-migration"));
    let ctx = || AuditEntry::system("test", "history").into();
    source.create_profile(&profile, ctx()).await.unwrap();
    let epoch = sealed_epoch(org.id.as_bytes(), profile.id);
    source
        .insert_key_version(
            &sid_keys::KeyVersionParams::new(1, vec![1; 16], "key-v1"),
            ctx(),
        )
        .await
        .unwrap();
    source
        .history_keys()
        .insert_key_version(
            &sid_keys::KeyVersionParams::new(1, vec![6; 16], "history-v1"),
            AuditEntry::system("test", "history"),
        )
        .await
        .unwrap();
    source
        .history_keys()
        .create_first_epoch(
            &epoch,
            uuid::Uuid::now_v7(),
            AuditEntry::system("test", "history"),
        )
        .await
        .unwrap();
    // Even this storage-only credential fixture needs the instance setup:
    // a complete archive must not adopt an orphaned OPAQUE password file.
    let keys = sid_keys::SoftwareKeyManager::new(
        secrecy::SecretBox::new(Box::new([9; 32])),
        source.list_key_versions().await.unwrap(),
        std::sync::Arc::new(sid_crypto::RustCryptoPrimitives::new()),
    )
    .unwrap();
    sid_authn::opaque::server_setup::load_or_create(
        &source,
        &source,
        &keys,
        FIELD,
        &sid_authn::opaque::PallasOpaque::new(),
    )
    .await
    .unwrap();
    let password = sid_core::models::Credential::new(
        profile.id,
        sid_core::models::CredentialType::Opaque,
        b"before".to_vec(),
        None,
    );
    source.create_credential(&password, ctx()).await.unwrap();
    let mut changed = password.clone();
    changed.data = sid_core::models::CredentialData::new(b"after".to_vec());
    let commit = sid_core::models::HistoryCommit {
        owner: profile.id,
        expected_revision: source
            .get_password_history(profile.id)
            .await
            .unwrap()
            .revision,
        epochs: vec![epoch.epoch.descriptor()],
        entries: vec![(epoch.epoch.id, [9; 32])],
        evidence: sid_core::models::HistoryEvidence {
            operation: uuid::Uuid::now_v7(),
            policy_version: 1,
        },
        retention: 24,
        max_age_days: 0,
    };
    assert!(
        source
            .change_password(password.id, b"before", &changed, Some(&commit), ctx())
            .await
            .unwrap()
    );
    let before = source.get_password_history(profile.id).await.unwrap();
    let snapshot = export(&source).await.unwrap();

    // Without the evaluator's keys the history could not be compared: the
    // snapshot is refused before anything is written.
    let mut keyless = snapshot.clone();
    keyless.history_keys.clear();
    let blank = uninitialized().await;
    assert!(import(&blank, &keyless).await.is_err());
    assert_eq!(blank.count_profiles().await.unwrap(), 0);

    // A key retired by the evaluator cannot serve the entry retained under
    // it: every later replacement would find the history unavailable.
    let mut retired = snapshot.clone();
    retired.history_keys[0].epochs[0].epoch.status = sid_core::models::HistoryEpochUse::Retired;
    let blank = uninitialized().await;
    assert!(import(&blank, &retired).await.is_err());
    assert_eq!(blank.count_profiles().await.unwrap(), 0);

    let target = uninitialized().await;
    import(&target, &snapshot).await.unwrap();
    assert_eq!(
        target.get_password_history(profile.id).await.unwrap(),
        before
    );
    assert_eq!(
        target
            .history_keys()
            .get_epoch_key(epoch.epoch.id)
            .await
            .unwrap(),
        Some(epoch.key.clone())
    );
    import(&target, &snapshot).await.unwrap();
    assert_eq!(
        target.get_password_history(profile.id).await.unwrap(),
        before
    );
    let mut corrupted = snapshot.clone();
    corrupted.password_histories[0].1.as_mut().unwrap().entries[0].entry = [10; 32];
    assert!(import(&target, &corrupted).await.is_err());
    assert_eq!(
        target.get_password_history(profile.id).await.unwrap(),
        before
    );
    assert_eq!(
        target
            .get_credential(password.id)
            .await
            .unwrap()
            .unwrap()
            .data
            .expose(),
        b"after"
    );
    corrupted.password_histories.clear();
    assert!(import(&blank, &corrupted).await.is_err());
    assert_eq!(blank.count_profiles().await.unwrap(), 0);
    assert!(verify(&source, &target).await.unwrap().passed);
    // Equal counts are insufficient: a different target profile must not hide
    // the complete loss of the source owner's nonempty history.
    let wrong = installation(&org).await;
    wrong
        .create_profile(&Profile::new(Some("wrong-history-owner")), ctx())
        .await
        .unwrap();
    for params in &snapshot.key_versions {
        wrong.insert_key_version(params, ctx()).await.unwrap();
    }
    assert!(!verify(&source, &wrong).await.unwrap().passed);
}

/// History input domains include the installation organization: importing
/// under a different organization would make retained passwords incomparable.
#[tokio::test]
async fn history_transfer_refuses_a_different_authority() {
    let source = SqliteBackend::new_in_memory().await.unwrap();
    let ctx = || AuditEntry::system("test", "authority").into();
    let org = sid_core::models::Organization::implicit_community();
    source
        .insert_instance_organization(&org, ctx())
        .await
        .unwrap();
    let profile = Profile::new(Some("authority-transfer"));
    source.create_profile(&profile, ctx()).await.unwrap();
    let snapshot = export(&source).await.unwrap();
    let target = installation(&sid_core::models::Organization::implicit_community()).await;
    assert!(matches!(
        import(&target, &snapshot).await,
        Err(SnapshotError::Target(_))
    ));
    assert_eq!(target.count_profiles().await.unwrap(), 0);
}

/// A self-registered profile moves with its email contact and the claim
/// that names it: the import failed before contacts moved, since the claim's
/// source contact was missing. After the move the address still routes
/// sign-in to the same profile with the same assignment.
#[tokio::test]
async fn a_registered_profile_moves_with_its_contacts() {
    use sid_core::models::*;
    let org = Organization::implicit_community();
    let source = installation(&org).await;
    let profile = Profile::new(Some("registered"));
    let registration = NewRegistration::new(
        profile.clone(),
        SignupIdentifier::Email {
            key: "registered@sid.example.com",
            address: "registered@sid.example.com",
            revision: INSTALLATION_EMAIL_POLICY_REVISION,
        },
        None,
    )
    .unwrap();
    source
        .register_profile(&registration, AuditEntry::system("test", "register").into())
        .await
        .unwrap();

    let snapshot = export(&source).await.unwrap();
    let target = uninitialized().await;
    import(&target, &snapshot).await.unwrap();
    assert_eq!(
        target
            .get_profile_by_principal(PrincipalType::Email, "registered@sid.example.com")
            .await
            .unwrap()
            .map(|p| p.id),
        Some(profile.id)
    );
    assert_eq!(
        target.list_profile_emails(profile.id).await.unwrap().len(),
        source.list_profile_emails(profile.id).await.unwrap().len()
    );
    assert_eq!(
        target
            .get_principal_by_value(PrincipalType::Email, "registered@sid.example.com")
            .await
            .unwrap(),
        source
            .get_principal_by_value(PrincipalType::Email, "registered@sid.example.com")
            .await
            .unwrap()
    );
    assert!(verify(&source, &target).await.unwrap().passed);
}

/// A pending closure and a cancelled one move as they stand: the pending one
/// keeps its grace deadline, the cancelled one has none and keeps its count,
/// so the target's maintenance executes only the pending one.
/// Bug prevented: a cancelled closure restored as pending, executed (the
/// account erased) once its old deadline passed.
#[tokio::test]
async fn pending_and_cancelled_closures_move_as_they_stand() {
    use sid_core::models::*;
    let org = Organization::implicit_community();
    let source = installation(&org).await;
    let mut closures = Vec::new();
    for cancel in [false, true] {
        let profile = Profile::new(None::<String>);
        source
            .create_profile(&profile, AuditEntry::system("test", "create").into())
            .await
            .unwrap();
        let mut closing = source.get_profile(profile.id).await.unwrap().unwrap();
        closing
            .transition_status(ProfileStatus::ClosureRequested)
            .unwrap();
        let request = ClosureRequest::new(profile.id, ClosureMode::Voluntary, profile.id)
            .with_grace_period_days(30);
        assert!(
            source
                .request_profile_closure(
                    &closing,
                    &request,
                    AuditEntry::system("test", "close").into()
                )
                .await
                .unwrap()
        );
        if cancel {
            let mut restored = source.get_profile(profile.id).await.unwrap().unwrap();
            restored.as_closing().expect("closing").cancel();
            assert!(
                source
                    .cancel_profile_closure(&restored, AuditEntry::system("test", "cancel").into())
                    .await
                    .unwrap()
            );
        }
        closures.push(profile.id);
    }

    let snapshot = export(&source).await.unwrap();
    let target = uninitialized().await;
    import(&target, &snapshot).await.unwrap();
    let pending = target
        .get_closure_request(closures[0])
        .await
        .unwrap()
        .unwrap();
    assert!(pending.is_pending());
    assert_eq!(
        Some(pending),
        source.get_closure_request(closures[0]).await.unwrap()
    );
    let cancelled = target
        .get_closure_request(closures[1])
        .await
        .unwrap()
        .unwrap();
    assert!(
        !cancelled.is_pending(),
        "the cancelled closure stays cancelled"
    );
    assert_eq!(cancelled.cancel_count, 1);
    assert_eq!(
        Some(cancelled),
        source.get_closure_request(closures[1]).await.unwrap()
    );
}

/// An initialized installation of the same authority is not an import
/// destination: only the interrupted import of this same snapshot is
/// resumed there. A different snapshot of that authority, or one whose
/// contents changed under the same id, is refused before anything is
/// written.
#[tokio::test]
async fn only_the_same_snapshot_resumes_into_an_initialized_target() {
    let org = sid_core::models::Organization::implicit_community();
    let source = installation(&org).await;
    let ctx = || AuditEntry::system("test", "resume").into();
    source
        .create_profile(&Profile::new(Some("resume-a")), ctx())
        .await
        .unwrap();
    let first = export(&source).await.unwrap();

    // The same authority, initialized on its own: not a destination.
    let initialized = installation(&org).await;
    assert!(matches!(
        import(&initialized, &first).await,
        Err(SnapshotError::Target(_))
    ));
    assert_eq!(initialized.count_profiles().await.unwrap(), 0);

    let target = uninitialized().await;
    import(&target, &first).await.unwrap();
    import(&target, &first)
        .await
        .expect("the same snapshot resumes");

    // A later snapshot of the same source is another import.
    source
        .create_profile(&Profile::new(Some("resume-b")), ctx())
        .await
        .unwrap();
    let second = export(&source).await.unwrap();
    assert!(matches!(
        import(&target, &second).await,
        Err(SnapshotError::Target(_))
    ));
    // The first snapshot's id with changed contents is not its import.
    let mut changed = first.clone();
    changed.profiles = second.profiles.clone();
    changed.password_histories = second.password_histories.clone();
    assert!(matches!(
        import(&target, &changed).await,
        Err(SnapshotError::Target(_))
    ));
    assert_eq!(target.count_profiles().await.unwrap(), 1);
}

/// Import restores the installation organization and the issuer registry
/// with every sealed signing-key generation and the device key bindings,
/// live and revoked, exactly as the source held them.
#[tokio::test]
async fn the_issuer_registry_and_device_bindings_move_with_the_snapshot() {
    use sid_core::models::*;
    let mut org = Organization::implicit_community();
    // A time below the microsecond, as a host clock reporting nanoseconds
    // gives it.
    org.created_at = with_nanos(org.created_at, 123_456_789);
    let now = now_in(jiff::Unit::Millisecond);
    let handle = IssuerHandle::generate();
    let issuer = OidcIssuer {
        id: IssuerId::generate(),
        canonical_url: format!("https://sid.example.com/i/{handle}"),
        handle,
        authority: IssuerAuthority::Local,
        recipient_org: org.id,
        created_at: now,
    };
    let source = uninitialized().await;
    provision_issuer(&source, &org, &issuer).await;
    let ctx = || AuditEntry::system("test", "registry").into();
    let profile = Profile::new(Some("device-owner"));
    source.create_profile(&profile, ctx()).await.unwrap();
    let mut bindings = Vec::new();
    for revoked in [false, true] {
        let device = Device::new(profile.id, DeviceType::Mobile);
        source.create_device(&device, ctx()).await.unwrap();
        let mut binding = DeviceAttestation::new_ce(
            device.id,
            profile.id,
            DeviceAttestationFormat::None,
            KeyStorageType::Software,
            if revoked {
                r#"{"crv":"Ed25519","kty":"OKP","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#
            } else {
                r#"{"crv":"Ed25519","kty":"OKP","x":"Gb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE"}"#
            }
            .to_owned(),
        );
        binding.created_at = now;
        binding.updated_at = now;
        if revoked {
            binding.status = AttestationStatus::Revoked;
            binding.revoked_at = Some(now);
        }
        let thumbprint =
            sid_authn::device_key_proof::stored_key_thumbprint(&binding.public_jwk).unwrap();
        source
            .import_device_attestation(&binding, &thumbprint, ctx())
            .await
            .unwrap();
        bindings.push(binding);
    }
    // A session bound to a device moves with the device it is bound to.
    let mut bound = Session::new(
        profile.id,
        None,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    bound.device = Some(bindings[0].device_id);
    source.create_session(&bound, ctx()).await.unwrap();

    // The organization as the source holds it: its creation time at the
    // store's precision, not the host clock's.
    let held = source.instance_organization().await.unwrap();
    assert_eq!(held.as_ref().map(|o| o.id), Some(org.id));
    let snapshot = export(&source).await.unwrap();
    assert_eq!(snapshot.organization, held);
    assert_eq!(snapshot.oidc_issuers.len(), 1);
    assert_eq!(snapshot.device_attestations.len(), 2);

    let target = uninitialized().await;
    let result = import(&target, &snapshot).await.unwrap();
    assert_eq!((result.organizations, result.oidc_issuers), (1, 1));
    assert_eq!(result.device_attestations, 2);
    assert_eq!(target.instance_organization().await.unwrap(), held);
    assert_eq!(
        target.oidc_issuer_by_handle(&issuer.handle).await.unwrap(),
        Some(issuer.clone())
    );
    assert_eq!(
        target.oidc_issuer_signing_keys(issuer.id).await.unwrap(),
        source.oidc_issuer_signing_keys(issuer.id).await.unwrap()
    );
    for binding in &bindings {
        assert_eq!(
            target
                .get_device_attestation_by_device_id(binding.device_id)
                .await
                .unwrap()
                .as_ref(),
            Some(binding)
        );
    }
    assert_eq!(
        sid_plugin::GrantStore::get_session(&target, bound.id)
            .await
            .unwrap()
            .unwrap()
            .device,
        Some(bindings[0].device_id)
    );
    assert!(verify(&source, &target).await.unwrap().passed);
}

/// The issuer this installation keeps for another organization it issues to
/// moves with that organization's reference: export and import accept an
/// issuer serving a held reference, and the target serves it as the source
/// did. An issuer serving an organization the snapshot neither is nor
/// references is still refused. Bug prevented: an installation that
/// registered one foreign site never being able to back up or move again.
#[tokio::test]
async fn an_issuer_for_a_referenced_organization_moves_with_it() {
    use sid_core::models::*;
    let org = Organization::implicit_community();
    let now = now_in(jiff::Unit::Millisecond);
    let issuer_for = |recipient_org: OrgId| {
        let handle = IssuerHandle::generate();
        OidcIssuer {
            id: IssuerId::generate(),
            canonical_url: format!("https://sid.example.com/i/{handle}"),
            handle,
            authority: IssuerAuthority::Local,
            recipient_org,
            created_at: now,
        }
    };
    let own = issuer_for(org.id);
    let source = uninitialized().await;
    provision_issuer(&source, &org, &own).await;
    let reference = OrganizationReference {
        id: OrgId::generate(),
        created_at: now,
    };
    source
        .insert_organization_reference(&reference, AuditEntry::system("test", "reference").into())
        .await
        .unwrap();
    let foreign = issuer_for(reference.id);
    let key = IssuerSigningKey {
        issuer_id: foreign.id,
        generation: 1,
        key_id: "kid-foreign".into(),
        public_key: sid_core::models::IssuerPublicKey::Ed25519([4; 32]),
        sealed_private_key: vec![2],
        created_at: now,
        published_at: Some(now),
        activated_at: Some(now),
    };
    source
        .insert_oidc_issuer(
            &foreign,
            &[key],
            AuditEntry::system("test", "issuer").into(),
        )
        .await
        .unwrap();

    let snapshot = export(&source)
        .await
        .expect("an issuer for a reference exports");
    assert_eq!(snapshot.oidc_issuers.len(), 2);
    let target = uninitialized().await;
    import(&target, &snapshot)
        .await
        .expect("an issuer for a reference imports");
    assert_eq!(
        target.oidc_issuer_by_handle(&foreign.handle).await.unwrap(),
        Some(foreign.clone())
    );
    assert!(verify(&source, &target).await.unwrap().passed);

    // An issuer for an organization the snapshot does not name.
    let mut stray = snapshot.clone();
    stray.organization_references.clear();
    assert!(import(&uninitialized().await, &stray).await.is_err());
}

/// An archive carries the snapshot encrypted under the operator's key: it
/// opens into the same snapshot, imports, and does not open under another
/// key.
#[tokio::test]
async fn an_archive_moves_a_snapshot_encrypted() {
    use sid_storage::snapshot::archive;
    let crypto = sid_crypto::RustCryptoPrimitives::new();
    let org = sid_core::models::Organization::implicit_community();
    let source = installation(&org).await;
    source
        .create_profile(
            &Profile::new(Some("archived")),
            AuditEntry::system("test", "archive").into(),
        )
        .await
        .unwrap();
    let snapshot = export(&source).await.unwrap();
    let key = archive::ArchiveKey::from_bytes(&[7; 32]).unwrap();
    let sealed = archive::seal(&snapshot, &key, &crypto).unwrap();
    assert!(
        !sealed.windows(8).any(|w| w == b"archived"),
        "the archive holds the snapshot encrypted"
    );
    let other = archive::ArchiveKey::from_bytes(&[8; 32]).unwrap();
    assert!(archive::open(&sealed, &other, &crypto).is_err());

    let opened = archive::open(&sealed, &key, &crypto).unwrap();
    let target = uninitialized().await;
    import(&target, &opened).await.unwrap();
    assert!(verify(&source, &target).await.unwrap().passed);
}

/// The DB archive preserves sealed random key material and public derivation
/// metadata; restoring the independent master key opens the original secret,
/// while a different master key cannot silently create substitute history.
#[tokio::test]
async fn history_key_restore_requires_the_original_external_key() {
    use sid_core::models::*;
    use sid_crypto::RustCryptoPrimitives;
    use sid_keys::{KeyManager, KeyVersionParams, SoftwareKeyManager};
    use std::sync::Arc;
    let params = KeyVersionParams::new(1, vec![7; 16], "restore-key-v1");
    let manager = |master| {
        SoftwareKeyManager::new(
            secrecy::SecretBox::new(Box::new(master)),
            vec![params.clone()],
            Arc::new(RustCryptoPrimitives::new()),
        )
        .unwrap()
    };
    use sid_plugin::history_keys::HistoryKeyStore;
    let keys = manager([9u8; 32]);
    let org = Organization::implicit_community();
    let source = installation(&org).await;
    let ctx = || AuditEntry::system("test", "restore").into();
    let profile = Profile::new(Some("history-key-restore"));
    source.create_profile(&profile, ctx()).await.unwrap();
    source
        .history_keys()
        .insert_key_version(&params, AuditEntry::system("test", "restore"))
        .await
        .unwrap();
    // An owner with a key and no history yet (prepared, never committed).
    let mut epoch = sealed_epoch(org.id.as_bytes(), profile.id);
    let id = epoch.epoch.id;
    let secret = [0xcc; 32];
    let sealed = keys
        .encrypt(&secret, &history_key_context(id, &epoch.epoch.owner_domain))
        .await
        .unwrap();
    epoch.key = WrappedHistoryKey(sealed.to_bytes());
    source
        .history_keys()
        .create_first_epoch(
            &epoch,
            uuid::Uuid::now_v7(),
            AuditEntry::system("test", "restore"),
        )
        .await
        .unwrap();
    let snapshot = export(&source).await.unwrap();
    let encoded = serde_json::to_vec(&snapshot).unwrap();
    let restored: Snapshot = serde_json::from_slice(&encoded).unwrap();
    let target = uninitialized().await;
    import(&target, &restored).await.unwrap();
    assert_eq!(
        target.history_keys().list_key_versions().await.unwrap(),
        vec![params.clone()]
    );
    let wrapped = target
        .history_keys()
        .get_epoch_key(id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(wrapped, epoch.key);
    let field = sid_keys::EncryptedField::from_bytes(&wrapped.0).unwrap();
    let recovered_keys = manager([9u8; 32]);
    let context = history_key_context(id, &epoch.epoch.owner_domain);
    assert_eq!(
        recovered_keys.decrypt(&field, &context).await.unwrap(),
        secret
    );
    assert!(manager([10u8; 32]).decrypt(&field, &context).await.is_err());
    let mut missing_version = restored.clone();
    missing_version.history_key_versions.clear();
    let blank = uninitialized().await;
    assert!(import(&blank, &missing_version).await.is_err());
    assert_eq!(blank.count_profiles().await.unwrap(), 0);
    // A key sealed for another owner's domain is refused.
    let mut swapped = restored;
    let key = &mut swapped.history_keys[0].epochs[0].key;
    let mut field = sid_keys::EncryptedField::from_bytes(&key.0).unwrap();
    field.context = history_key_context(
        id,
        &sid_authn::password_history::owner_domain(org.id.as_bytes(), ProfileId::generate()),
    );
    *key = WrappedHistoryKey(field.to_bytes());
    assert!(import(&blank, &swapped).await.is_err());
    assert_eq!(blank.count_profiles().await.unwrap(), 0);
}

/// The evaluator holds its own key custody: its keys move with the key
/// versions its store records, however those differ from the credential
/// service's field-key versions (here rotated independently, with other
/// salts and a version the credential service never had). The restored
/// evaluator opens its key; a snapshot without the evaluator's versions is
/// refused before anything is written.
#[tokio::test]
async fn history_keys_move_with_the_evaluators_own_key_versions() {
    use sid_core::models::*;
    use sid_crypto::RustCryptoPrimitives;
    use sid_keys::{KeyManager, KeyVersionParams, SoftwareKeyManager};
    use sid_plugin::history_keys::HistoryKeyStore;
    use std::sync::Arc;
    let field_version = KeyVersionParams::new(1, vec![1; 16], "field-v1");
    let evaluator_versions = vec![
        KeyVersionParams::new(1, vec![2; 16], "history-v1"),
        KeyVersionParams::new(2, vec![3; 16], "history-v2"),
    ];
    let evaluator_keys = |versions| {
        SoftwareKeyManager::new(
            secrecy::SecretBox::new(Box::new([9u8; 32])),
            versions,
            Arc::new(RustCryptoPrimitives::new()),
        )
        .unwrap()
    };
    let org = Organization::implicit_community();
    let source = installation(&org).await;
    let ctx = || AuditEntry::system("test", "custody").into();
    let profile = Profile::new(Some("evaluator-custody"));
    source.create_profile(&profile, ctx()).await.unwrap();
    source
        .insert_key_version(&field_version, ctx())
        .await
        .unwrap();
    for params in &evaluator_versions {
        source
            .history_keys()
            .insert_key_version(params, AuditEntry::system("test", "custody"))
            .await
            .unwrap();
    }
    let mut epoch = sealed_epoch(org.id.as_bytes(), profile.id);
    let id = epoch.epoch.id;
    let secret = [0xcd; 32];
    let sealed = evaluator_keys(evaluator_versions.clone())
        .encrypt(&secret, &history_key_context(id, &epoch.epoch.owner_domain))
        .await
        .unwrap();
    assert_eq!(sealed.key_version, 2, "sealed under the evaluator's newest");
    epoch.key = WrappedHistoryKey(sealed.to_bytes());
    source
        .history_keys()
        .create_first_epoch(
            &epoch,
            uuid::Uuid::now_v7(),
            AuditEntry::system("test", "custody"),
        )
        .await
        .unwrap();

    let snapshot = export(&source).await.unwrap();
    assert_eq!(snapshot.key_versions, vec![field_version.clone()]);
    assert_eq!(snapshot.history_key_versions, evaluator_versions);

    let mut without = snapshot.clone();
    without.history_key_versions.clear();
    let blank = uninitialized().await;
    assert!(import(&blank, &without).await.is_err());
    assert_eq!(blank.count_profiles().await.unwrap(), 0);

    let target = uninitialized().await;
    import(&target, &snapshot).await.unwrap();
    assert_eq!(
        target.list_key_versions().await.unwrap(),
        vec![field_version]
    );
    let restored = target.history_keys().list_key_versions().await.unwrap();
    assert_eq!(restored, evaluator_versions);
    let wrapped = target
        .history_keys()
        .get_epoch_key(id)
        .await
        .unwrap()
        .unwrap();
    let field = sid_keys::EncryptedField::from_bytes(&wrapped.0).unwrap();
    assert_eq!(
        evaluator_keys(restored)
            .decrypt(&field, &history_key_context(id, &epoch.epoch.owner_domain))
            .await
            .unwrap(),
        secret
    );
    assert!(verify(&source, &target).await.unwrap().passed);
}

/// A raised history write cutoff moves with the snapshot: both the credential
/// service's and the evaluator's, so the restored installation keeps refusing
/// writes under a withdrawn key. A store that raised a cutoff of its own has
/// a history of its own and is refused before anything is written.
#[tokio::test]
async fn history_write_cutoffs_move_with_the_snapshot() {
    use sid_core::models::*;
    use sid_plugin::history_keys::HistoryKeyStore;
    let at = |micros| jiff::Timestamp::from_microsecond(micros).unwrap();
    let org = Organization::implicit_community();
    let source = installation(&org).await;
    let credential_cutoff = at(1_790_000_000_000_000);
    let evaluator_cutoff = at(1_790_000_001_000_000);
    source
        .raise_history_write_cutoff(
            credential_cutoff,
            AuditEntry::system("test", "cutoff").into(),
        )
        .await
        .unwrap();
    source
        .history_keys()
        .raise_write_cutoff(evaluator_cutoff, AuditEntry::system("test", "cutoff"))
        .await
        .unwrap();

    let snapshot = export(&source).await.unwrap();
    let target = uninitialized().await;
    import(&target, &snapshot).await.unwrap();
    assert_eq!(
        target.history_write_cutoff().await.unwrap(),
        Some(credential_cutoff)
    );
    assert_eq!(
        target.history_keys().write_cutoff().await.unwrap(),
        Some(evaluator_cutoff)
    );
    assert!(verify(&source, &target).await.unwrap().passed);
    let behind = verify(&source, &installation(&org).await).await.unwrap();
    assert!(!behind.passed, "a target without the cutoffs is reported");

    // A store that raised its own cutoffs has a history of its own: its
    // audit chain of the cutoff is another one, and it is no destination.
    // Nothing is written to it.
    let later = at(1_790_000_002_000_000);
    let ahead = uninitialized().await;
    ahead
        .raise_history_write_cutoff(later, AuditEntry::system("test", "cutoff").into())
        .await
        .unwrap();
    ahead
        .history_keys()
        .raise_write_cutoff(later, AuditEntry::system("test", "cutoff"))
        .await
        .unwrap();
    assert!(matches!(
        import(&ahead, &snapshot).await,
        Err(SnapshotError::Target(_))
    ));
    assert_eq!(ahead.history_write_cutoff().await.unwrap(), Some(later));
    assert_eq!(
        ahead.history_keys().write_cutoff().await.unwrap(),
        Some(later)
    );
}

/// A migrated instance gives every pairwise client the `sub` it already
/// holds: the bindings move with their ids, and a second import is a no-op.
#[tokio::test]
async fn service_bindings_survive_migration() {
    let source = installation(&sid_core::models::Organization::implicit_community()).await;
    let profile = Profile::new(Some("migrating"));
    source
        .create_profile(&profile, AuditEntry::system("test", "profile").into())
        .await
        .unwrap();
    let scope = BindingScope::try_from("org-migrating".to_string()).unwrap();
    let before = source
        .service_binding(
            profile.id,
            &scope,
            AuditEntry::system("test", "binding").into(),
        )
        .await
        .unwrap();

    let snapshot = export(&source).await.unwrap();
    assert_eq!(snapshot.service_bindings.len(), 1);

    let target = SqliteBackend::new_in_memory().await.unwrap();
    let first = import(&target, &snapshot).await.unwrap();
    assert_eq!(first.service_bindings, 1);
    let second = import(&target, &snapshot).await.unwrap();
    assert_eq!(second.service_bindings, 0, "a repeated import adds nothing");

    let after = target
        .find_service_binding(profile.id, &scope)
        .await
        .unwrap()
        .expect("the binding moved");
    assert_eq!(after.binding_id, before.binding_id);
    assert_eq!(after.binding_index, before.binding_index);
}

/// A snapshot from a backend that keeps microseconds (PostgreSQL) imports
/// into SQLite and resumes: the stored credential keeps its exact
/// timestamps, so the retried credential phase recognizes it.
#[tokio::test]
async fn credentials_with_microsecond_timestamps_resume_their_import() {
    use sid_core::models::{Credential, CredentialType};

    let source = installation(&sid_core::models::Organization::implicit_community()).await;
    let profile = Profile::new(Some("microseconds"));
    source
        .create_profile(&profile, AuditEntry::system("test", "profile").into())
        .await
        .unwrap();
    let mut snapshot = export(&source).await.unwrap();
    let mut credential = Credential::new(profile.id, CredentialType::Totp, vec![1, 2, 3], None);
    let at = jiff::Timestamp::from_microsecond(1_760_000_000_123_456).unwrap();
    credential.created_at = at;
    credential.last_used_at = Some(at);
    snapshot.credentials.push(credential.clone());

    let target = SqliteBackend::new_in_memory().await.unwrap();
    assert_eq!(import(&target, &snapshot).await.unwrap().credentials, 1);
    let second = import(&target, &snapshot)
        .await
        .expect("a resumed import recognizes the stored credential");
    assert_eq!(second.credentials, 0);
    let stored = target.get_credential(credential.id).await.unwrap().unwrap();
    assert_eq!(stored.created_at, at);
}

/// Store the installation organization and its issuer in `backend`, as an
/// initialized source has them.
async fn provision_issuer(
    backend: &SqliteBackend,
    org: &sid_core::models::Organization,
    issuer: &sid_core::models::OidcIssuer,
) {
    backend
        .insert_instance_organization(org, AuditEntry::system("test", "org").into())
        .await
        .unwrap();
    let key = sid_core::models::IssuerSigningKey {
        issuer_id: issuer.id,
        generation: 1,
        key_id: "kid".into(),
        public_key: sid_core::models::IssuerPublicKey::Ed25519([3; 32]),
        sealed_private_key: vec![1],
        created_at: issuer.created_at,
        published_at: Some(issuer.created_at),
        activated_at: Some(issuer.created_at),
    };
    backend
        .insert_oidc_issuer(issuer, &[key], AuditEntry::system("test", "issuer").into())
        .await
        .unwrap();
}

/// Applications move with their roles: a resource keeps its id and
/// indicator, a retired one stays retired (its indicator stays reserved), a
/// client keeps its application and default resource, and access moves with
/// its scopes. A second import adds nothing.
#[tokio::test]
async fn applications_resources_and_access_survive_migration() {
    use sid_core::models::{
        Application, ApplicationId, IssuerAuthority, IssuerHandle, IssuerId, OidcIssuer,
        Organization, ProjectId, ProtectedResource, ResourceAccess, ResourceId, ResourceIndicator,
        ResourceState,
    };

    let org = Organization::implicit_community();
    let handle = IssuerHandle::generate();
    let now = now_in(jiff::Unit::Millisecond);
    let issuer = OidcIssuer {
        id: IssuerId::generate(),
        canonical_url: format!("https://sid.example.com/i/{handle}"),
        handle,
        authority: IssuerAuthority::Local,
        recipient_org: org.id,
        created_at: now,
    };
    let source = SqliteBackend::new_in_memory().await.unwrap();
    provision_issuer(&source, &org, &issuer).await;
    let ctx = || -> MutationContext { AuditEntry::system("test", "app").into() };
    let app = |name: &str| Application {
        id: ApplicationId::generate(),
        project_id: ProjectId::SYSTEM,
        name: name.into(),
        system: None,
        operated_by_organization: false,
        pages: None,
        revision: 0,
        created_at: now,
        updated_at: now,
    };
    let resource = |app: &Application, path: &str| ProtectedResource {
        id: ResourceId::generate(),
        application_id: Some(app.id),
        issuer_id: issuer.id,
        indicator: ResourceIndicator::parse(&format!("https://resources.example/{path}")).unwrap(),
        scopes: vec!["orders.read".into()],
        state: ResourceState::Active,
        revision: 0,
        created_at: now,
        updated_at: now,
    };

    let api_app = app("Orders API");
    let api = resource(&api_app, "orders");
    source
        .create_application(&api_app, None, Some(&api), ctx())
        .await
        .unwrap();
    let old_app = app("Old API");
    let old = resource(&old_app, "old");
    source
        .create_application(&old_app, None, Some(&old), ctx())
        .await
        .unwrap();
    source
        .delete_application(
            old_app.id,
            &sid_core::models::SessionEnd::new(sid_core::models::RevocationReason::Admin, "test"),
            ctx(),
        )
        .await
        .unwrap();

    let web_app = app("Web");
    let mut web = client_for(&web_app);
    web.org_id = Some(org.id);
    source
        .create_application(&web_app, Some(&web), None, ctx())
        .await
        .unwrap();
    let access = ResourceAccess {
        client_id: web.client_id.clone(),
        resource_id: api.id,
        scopes: vec!["orders.read".into()],
        created_at: now,
    };
    source.set_resource_access(&access, ctx()).await.unwrap();
    web.default_resource = Some(api.id);
    assert!(source.update_oauth2_client(&web, ctx()).await.unwrap());

    // A machine user calling the API, with a credential, and the token
    // inspector role held by the machine and by the web client.
    use sid_core::models::machine_user::{MachineCredentialType, MachineUserCredential};
    use sid_core::models::{
        MachineOwner, MachineUser, Role, RoleAssignment, RoleAssignmentPrincipal,
    };
    source.ensure_system_project(ctx()).await.unwrap();
    let ci = MachineUser::new(ProjectId::SYSTEM, "ci", "CI", MachineOwner::System);
    source.create_machine_user(&ci, ctx()).await.unwrap();
    source
        .add_machine_credential(
            &MachineUserCredential::new(ci.id, "kid-ci", MachineCredentialType::ClientSecret, "h"),
            None,
            ctx(),
        )
        .await
        .unwrap();
    let ci_access = ResourceAccess {
        client_id: ci.client_id.clone(),
        resource_id: api.id,
        scopes: vec!["orders.read".into()],
        created_at: now,
    };
    source.set_resource_access(&ci_access, ctx()).await.unwrap();
    let inspector = Role::token_inspector();
    source.create_role(&inspector, ctx()).await.unwrap();
    let assignments = [
        RoleAssignment::new(RoleAssignmentPrincipal::MachineUser(ci.id), inspector.id)
            .on_resource(api.id),
        RoleAssignment::new(
            RoleAssignmentPrincipal::OAuthClient(web.client_id.clone()),
            inspector.id,
        )
        .on_resource(api.id),
    ];
    for assignment in &assignments {
        source
            .create_role_assignment(assignment, ctx())
            .await
            .unwrap();
    }

    let snapshot = export(&source).await.unwrap();
    assert_eq!(snapshot.applications.len(), 2);
    assert_eq!(snapshot.protected_resources.len(), 2);
    assert_eq!(snapshot.resource_access.len(), 2);
    assert_eq!(snapshot.role_assignments.len(), 2);

    // The issuer the resources name moves with the snapshot.
    let target = uninitialized().await;
    let first = import(&target, &snapshot).await.unwrap();
    assert_eq!(first.applications, 2);
    assert_eq!(first.protected_resources, 2);
    assert_eq!(first.oauth2_clients, 1);
    assert_eq!(first.resource_access, 2);
    assert_eq!(first.role_assignments, 2);
    let second = import(&target, &snapshot).await.unwrap();
    assert_eq!(
        (
            second.applications,
            second.protected_resources,
            second.oauth2_clients,
            second.resource_access,
            second.machine_users,
            second.machine_credentials,
            second.role_assignments,
        ),
        (0, 0, 0, 0, 0, 0, 0),
        "a repeated import adds nothing"
    );
    assert!(
        target
            .resource_access(&ci.client_id, api.id)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        target
            .list_role_assignments_for_oauth_client(&web.client_id)
            .await
            .unwrap()[0]
            .resource_scope(),
        Some(api.id)
    );
    assert_eq!(
        target
            .list_role_assignments_for_machine_user(ci.id)
            .await
            .unwrap()[0]
            .id,
        assignments[0].id
    );

    assert_eq!(
        target.get_protected_resource(api.id).await.unwrap(),
        Some(api.clone())
    );
    let retired = target
        .get_protected_resource(old.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retired.state, ResourceState::Retired);
    assert_eq!(retired.application_id, None);
    let moved = target
        .get_oauth2_client(&web.client_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(moved.application_id, web_app.id);
    assert_eq!(moved.default_resource, Some(api.id));
    assert_eq!(
        target
            .resource_access(&web.client_id, api.id)
            .await
            .unwrap()
            .unwrap()
            .scopes,
        access.scopes
    );
}

/// A client role of `app`, as an administrator registers one.
/// A snapshot writes applications' claim mappings, so it is held to the same
/// field ownership as issuance: one whose application maps to a field the
/// issuer owns, gives a destination two producers, reads an unknown source
/// or fabricates a holder's standard claim is refused whole, and nothing of
/// it reaches the target. Mappings that satisfy the contract move with it.
/// Bug prevented: an import stored mappings that every later issuance of the
/// application would have to skip or fail on.
#[tokio::test]
async fn a_snapshot_with_mappings_that_break_field_ownership_is_refused() {
    use sid_core::models::claim_mapping::ClaimMapping;
    use sid_core::models::{
        Application, ApplicationId, IssuerAuthority, IssuerHandle, IssuerId, OidcIssuer,
        Organization, ProjectId,
    };

    let org = Organization::implicit_community();
    let handle = IssuerHandle::generate();
    let now = now_in(jiff::Unit::Millisecond);
    let issuer = OidcIssuer {
        id: IssuerId::generate(),
        canonical_url: format!("https://sid.example.com/i/{handle}"),
        handle,
        authority: IssuerAuthority::Local,
        recipient_org: org.id,
        created_at: now,
    };
    let source = SqliteBackend::new_in_memory().await.unwrap();
    provision_issuer(&source, &org, &issuer).await;
    let web_app = Application {
        id: ApplicationId::generate(),
        project_id: ProjectId::SYSTEM,
        name: "Web".into(),
        system: None,
        operated_by_organization: false,
        pages: None,
        revision: 0,
        created_at: now,
        updated_at: now,
    };
    let mapping = |source: &str, target: &str| ClaimMapping {
        source: source.to_string(),
        target: target.to_string(),
        transform: None,
        condition: None,
    };
    let mut web = client_for(&web_app);
    web.org_id = Some(org.id);
    web.claim_mappings = vec![
        mapping("literal(acme)", "org_name"),
        mapping("profile.email", "email"),
    ];
    source
        .create_application(
            &web_app,
            Some(&web),
            None,
            AuditEntry::system("test", "app").into(),
        )
        .await
        .unwrap();
    let valid = export(&source).await.expect("valid mappings export");

    for broken in [
        vec![mapping("literal(attacker)", "sub")],
        vec![
            mapping("literal(acme)", "org_name"),
            mapping("literal(other)", "org_name"),
        ],
        vec![mapping("profile.roles", "roles_text")],
        vec![mapping("literal(true)", "email_verified")],
        vec![mapping(
            "literal(forged)",
            "https://structured.id/claims/binding-presentation",
        )],
        vec![ClaimMapping {
            transform: Some(sid_core::models::claim_mapping::ClaimTransform::Uppercase),
            ..mapping("profile.display_name", "name")
        }],
    ] {
        let mut snapshot = valid.clone();
        snapshot
            .oauth2_clients
            .iter_mut()
            .find(|client| client.client_id == web.client_id)
            .expect("the application's client")
            .claim_mappings = broken.clone();
        let target = uninitialized().await;
        let refused = import(&target, &snapshot).await;
        assert!(
            matches!(&refused, Err(SnapshotError::Invalid(why)) if why.contains(&web.client_id)),
            "{broken:?}: {refused:?}"
        );
        assert!(
            target
                .get_oauth2_client(&web.client_id)
                .await
                .unwrap()
                .is_none(),
            "nothing of a refused snapshot is written"
        );
    }

    let target = uninitialized().await;
    import(&target, &valid)
        .await
        .expect("valid mappings import");
    assert_eq!(
        target
            .get_oauth2_client(&web.client_id)
            .await
            .unwrap()
            .expect("the application's client")
            .claim_mappings,
        web.claim_mappings
    );
}

fn client_for(app: &sid_core::models::Application) -> sid_core::models::OAuth2Client {
    use sid_core::models::*;
    OAuth2Client {
        client_id: format!("client-{}", app.id),
        project_id: app.project_id,
        application_id: app.id,
        default_resource: None,
        application_type: ApplicationType::Web,
        client_secret_hash: None,
        jwks: None,
        participant_admission: None,
        redirect_uris: vec!["https://app.sid.example.com/cb".into()],
        allowed_scopes: vec!["openid".into()],
        grant_types: vec!["authorization_code".into()],
        client_name: app.name.clone(),
        logo_uri: None,
        active: true,
        token_endpoint_auth_method: TokenEndpointAuthMethod::ClientSecretBasic,
        response_types: vec!["code".into()],
        subject_type: SubjectType::Public,
        id_token_signed_response_alg: sid_core::models::SigningAlgorithm::Rs256,
        sector_identifier_uri: None,
        contacts: vec![],
        client_id_issued_at: app.created_at,
        client_secret_expires_at: None,
        registration_iat: None,
        registration_access_token_hash: None,
        required_acr: None,
        required_amr: vec![],
        enforcement_mode: EnforcementMode::Audit,
        min_device_assurance: None,
        require_verified_email: None,
        require_verified_phone: None,
        backchannel_logout_uri: None,
        backchannel_logout_session_required: false,
        backchannel_logout_retries: sid_core::models::LogoutRetries::try_from(2).unwrap(),
        post_logout_redirect_uris: vec![],
        dpop: Default::default(),
        claim_mappings: vec![],
        claim_requests: vec![],
        login_strategy: LoginStrategy::LocalFirst,
        show_federation_button: true,
        federation_timeout_ms: 500,
        unified_input: false,
        org_id: None,
        revision: 0,
        created_at: app.created_at,
    }
}

/// A keyed creation begun before a migration resumes under the identifier it
/// bound: the snapshot carries the binding, a repeated import adds nothing,
/// and the target resolves the same identifier for the command.
#[tokio::test]
async fn operation_resource_bindings_survive_migration() {
    use sid_core::models::{OperationKey, OperationResourceBinding};

    let source = SqliteBackend::new_in_memory().await.unwrap();
    let binding = OperationResourceBinding {
        namespace: "profile:p".into(),
        key: OperationKey::parse("create-org-1").unwrap(),
        method: "sid.v1.OrgService/CreateOrg".into(),
        fingerprint: sid_core::models::operation::fingerprint(b"inputs"),
        period: None,
        resource: uuid::Uuid::now_v7(),
    };
    source.bind_operation_resource(&binding).await.unwrap();

    let snapshot = export(&source).await.unwrap();
    assert_eq!(snapshot.operation_resources, vec![binding.clone()]);

    let target = SqliteBackend::new_in_memory().await.unwrap();
    assert_eq!(
        import(&target, &snapshot)
            .await
            .unwrap()
            .operation_resources,
        1
    );
    assert_eq!(
        import(&target, &snapshot)
            .await
            .unwrap()
            .operation_resources,
        0,
        "a repeated import adds nothing"
    );
    let resumed = OperationResourceBinding {
        resource: uuid::Uuid::now_v7(),
        ..binding.clone()
    };
    assert_eq!(
        target.bind_operation_resource(&resumed).await.unwrap(),
        binding.resource
    );
}

/// Regression: work a stopped source still holds claimed (its worker gone)
/// is restored due again, its claim dropped as every import does, and the
/// restored store still verifies against its source.
#[tokio::test]
async fn work_claimed_at_the_source_verifies_once_restored() {
    use sid_core::models::{NewWork, WorkKind, WorkState};
    use sid_plugin::WorkStore;

    let source = installation(&sid_core::models::Organization::implicit_community()).await;
    let kind = WorkKind::new("snapshot_probe").unwrap();
    let work = NewWork::new(kind.clone(), vec![]);
    source.enqueue_work(&work).await.unwrap();
    let claimed = source
        .claim_work(
            &[kind],
            "gone-worker",
            1,
            std::time::Duration::from_secs(60),
        )
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);

    let target = uninitialized().await;
    import(&target, &export(&source).await.unwrap())
        .await
        .unwrap();
    assert_eq!(
        target.get_work(work.id).await.unwrap().unwrap().state,
        WorkState::Pending,
        "the source's claim does not travel"
    );
    let verified = verify(&source, &target).await.unwrap();
    assert!(verified.passed, "{verified}");
}

/// A keyed command completed before a migration is still completed after it:
/// the retry finds the recorded result and executes nothing on the target.
#[tokio::test]
async fn operation_results_survive_migration() {
    use sid_core::models::{OperationCompletion, OperationKey, Project};

    let source = SqliteBackend::new_in_memory().await.unwrap();
    let key = OperationKey::parse("create-project-1").unwrap();
    let completion = OperationCompletion::new(
        "profile:p",
        key.clone(),
        "sid.v1.ProjectService/CreateProject",
        b"inputs",
        b"result".to_vec(),
    );
    let ctx: MutationContext = AuditEntry::system("test", "project").into();
    source
        .create_project(
            &Project::new("before".to_string(), None),
            ctx.with_operation(completion.clone()),
        )
        .await
        .unwrap();

    let snapshot = export(&source).await.unwrap();
    assert_eq!(snapshot.operation_results.len(), 1);

    let target = SqliteBackend::new_in_memory().await.unwrap();
    let first = import(&target, &snapshot).await.unwrap();
    assert_eq!(first.operation_results, 1);
    let second = import(&target, &snapshot).await.unwrap();
    assert_eq!(
        second.operation_results, 0,
        "a repeated import adds nothing"
    );

    let moved = target
        .get_operation_result("profile:p", &key)
        .await
        .unwrap()
        .expect("the completion moved");
    assert_eq!(moved.completion, completion);
    assert_eq!(
        moved.completed_at,
        snapshot.operation_results[0].completed_at
    );

    let retry: MutationContext = AuditEntry::system("test", "project").into();
    let refused = target
        .create_project(
            &Project::new("retry".to_string(), None),
            retry.with_operation(completion),
        )
        .await;
    assert!(
        matches!(refused, Err(sid_core::Error::OperationCompleted(_))),
        "{refused:?}"
    );
}

/// Administrative assignments move with their envelope and provenance, and
/// a redelegated one imports after the assignment it depends on wherever
/// the snapshot lists it (the export walks profiles, not dependencies).
#[tokio::test]
async fn administrative_assignments_survive_migration() {
    use sid_core::models::{
        AdminEnvelope, AdminOperation, AssignmentProvenance, ProjectId, RecipientKind, Role,
        RoleAssignment, RoleAssignmentPrincipal,
    };

    let source = installation(&sid_core::models::Organization::implicit_community()).await;
    let ctx = || -> MutationContext { AuditEntry::system("test", "admin").into() };
    source.ensure_system_project(ctx()).await.unwrap();
    let mut working = Role::new(ProjectId::SYSTEM, "editor", "Editor");
    working.permissions = vec!["documents:read".into()];
    source.create_role(&working, ctx()).await.unwrap();
    let administrator = Role::new(ProjectId::SYSTEM, "admins", "Admins");
    source.create_role(&administrator, ctx()).await.unwrap();
    let mut holders = Vec::new();
    for name in ["root-holder", "delegate", "worker"] {
        let profile = Profile::new(Some(name));
        source.create_profile(&profile, ctx()).await.unwrap();
        holders.push(profile.id);
    }

    let envelope = AdminEnvelope {
        operations: [AdminOperation::Assign, AdminOperation::Redelegate].into(),
        roles: [working.id].into(),
        permission_ceiling: ["documents:read".to_string()].into(),
        recipient_kinds: [RecipientKind::Profile].into(),
        recipient_group: None,
        max_validity_secs: Some(86_400),
    };
    let root = RoleAssignment::new(
        RoleAssignmentPrincipal::Profile(holders[0]),
        administrator.id,
    )
    .administering(envelope.clone())
    .granted(AssignmentProvenance {
        granted_by: "user:admin".into(),
        basis: None,
        depends_on: None,
        ceiling: None,
    });
    let mut narrower = envelope.clone();
    narrower.operations = [AdminOperation::Assign].into();
    let delegated = RoleAssignment::new(
        RoleAssignmentPrincipal::Profile(holders[1]),
        administrator.id,
    )
    .administering(narrower)
    .granted(AssignmentProvenance {
        granted_by: format!("user:{}", holders[0]),
        basis: Some(root.id),
        depends_on: Some(root.id),
        ceiling: None,
    });
    // A working grant made under the root envelope keeps its ceiling.
    let worked = RoleAssignment::new(RoleAssignmentPrincipal::Profile(holders[2]), working.id)
        .granted(AssignmentProvenance {
            granted_by: format!("user:{}", holders[0]),
            basis: Some(root.id),
            depends_on: None,
            ceiling: Some(envelope.permission_ceiling.clone()),
        });
    // A grant to a group, withheld from its grantor: the exclusion moves
    // with it, or the grantor would hold its own grant after a restore.
    let team = sid_core::models::Group::new(ProjectId::SYSTEM, "team");
    source.create_group(&team, ctx()).await.unwrap();
    let mut to_team = RoleAssignment::new(RoleAssignmentPrincipal::Group(team.id), working.id)
        .granted(AssignmentProvenance {
            granted_by: format!("user:{}", holders[0]),
            basis: Some(root.id),
            depends_on: None,
            ceiling: Some(envelope.permission_ceiling.clone()),
        });
    to_team.withheld_from = Some(holders[0]);
    for assignment in [&root, &delegated, &worked, &to_team] {
        source
            .create_role_assignment(assignment, ctx())
            .await
            .unwrap();
    }

    let mut snapshot = export(&source).await.unwrap();
    assert_eq!(snapshot.role_assignments.len(), 4);
    // The dependent first, as the export may list it.
    snapshot
        .role_assignments
        .sort_by_key(|a| a.provenance.as_ref().and_then(|p| p.depends_on).is_none());

    let target = SqliteBackend::new_in_memory().await.unwrap();
    let first = import(&target, &snapshot).await.unwrap();
    assert_eq!(first.role_assignments, 4);
    let second = import(&target, &snapshot).await.unwrap();
    assert_eq!(second.role_assignments, 0, "a repeated import adds nothing");

    for original in [&root, &delegated, &worked, &to_team] {
        let moved = target
            .get_role_assignment(original.id)
            .await
            .unwrap()
            .expect("the assignment moved");
        assert_eq!(moved.admin, original.admin);
        assert_eq!(moved.provenance, original.provenance);
        assert_eq!(moved.withheld_from, original.withheld_from);
    }

    // The dependency moved too: ending the source ends the redelegation.
    target.delete_role_assignment(root.id, ctx()).await.unwrap();
    assert!(
        target
            .get_role_assignment(delegated.id)
            .await
            .unwrap()
            .is_none()
    );
}

/// Resuming an import compares each stored record with the archive's: a
/// record changed in the target since the first pass is refused and kept as
/// the target holds it, never overwritten from the archive or counted as
/// restored. Covers an upserting store path (metadata, impersonation grants)
/// and a record whose create found it only by its id (a device).
#[tokio::test]
async fn a_resumed_import_refuses_a_changed_target_record() {
    use sid_core::models::{
        Device, DeviceType, ImpersonationGrant, ImpersonationTargetType, MachineOwner, MachineUser,
        ProfileMetadata, ProjectId,
    };
    let org = sid_core::models::Organization::implicit_community();
    let source = installation(&org).await;
    let ctx = || AuditEntry::system("test", "changed").into();
    let profile = Profile::new(Some("changed-owner"));
    source.create_profile(&profile, ctx()).await.unwrap();
    let meta = ProfileMetadata::new(profile.id, "team", serde_json::json!("core"));
    source.set_profile_metadata(&meta, ctx()).await.unwrap();
    let device = Device::new(profile.id, DeviceType::Mobile);
    source.create_device(&device, ctx()).await.unwrap();
    source.ensure_system_project(ctx()).await.unwrap();
    let ci = MachineUser::new(ProjectId::SYSTEM, "ci", "CI", MachineOwner::System);
    source.create_machine_user(&ci, ctx()).await.unwrap();
    let grant = ImpersonationGrant::new(
        ci.id,
        ImpersonationTargetType::User,
        profile.id.to_string(),
        vec!["openid".into()],
    );
    source
        .save_impersonation_grant(&grant, ctx())
        .await
        .unwrap();
    let snapshot = export(&source).await.unwrap();

    // Metadata changed in the target after the first pass.
    let target = uninitialized().await;
    import(&target, &snapshot).await.unwrap();
    let changed = ProfileMetadata::new(profile.id, "team", serde_json::json!("edge"));
    target.set_profile_metadata(&changed, ctx()).await.unwrap();
    import(&target, &snapshot)
        .await
        .expect_err("changed metadata is refused");
    assert_eq!(
        target
            .get_profile_metadata(profile.id, "team")
            .await
            .unwrap()
            .map(|m| m.value),
        Some(changed.value)
    );

    // An impersonation grant widened in the target.
    let target = uninitialized().await;
    import(&target, &snapshot).await.unwrap();
    let mut widened = grant.clone();
    widened.allowed_scopes = vec!["*".into()];
    target
        .save_impersonation_grant(&widened, ctx())
        .await
        .unwrap();
    import(&target, &snapshot)
        .await
        .expect_err("a widened grant is refused");
    assert_eq!(
        target.list_impersonation_grants(ci.id).await.unwrap()[0].allowed_scopes,
        widened.allowed_scopes
    );

    // A device trusted in the target: same id, other contents.
    let target = uninitialized().await;
    import(&target, &snapshot).await.unwrap();
    target
        .set_device_trust(device.id, true, 10, ctx())
        .await
        .unwrap();
    let trusted = target.get_device(device.id).await.unwrap();
    import(&target, &snapshot)
        .await
        .expect_err("a changed device is refused");
    assert_eq!(target.get_device(device.id).await.unwrap(), trusted);
    assert_ne!(trusted.as_ref(), Some(&device));
}

/// A resumed import restores a member's assignment to one group when the
/// target already holds the same member's assignment to another: an
/// assignment is compared with the target's record of that group only.
/// Bug prevented: the target's record of another group taken for a changed
/// record of this one, refusing the import.
#[tokio::test]
async fn a_resumed_import_restores_one_of_a_members_groups() {
    use sid_core::models::{Group, GroupMember, ProjectId};
    let org = sid_core::models::Organization::implicit_community();
    let source = installation(&org).await;
    let ctx = || AuditEntry::system("test", "groups").into();
    let profile = Profile::new(Some("two-groups"));
    source.create_profile(&profile, ctx()).await.unwrap();
    source.ensure_system_project(ctx()).await.unwrap();
    let groups = [
        Group::new(ProjectId::SYSTEM, "resumed-first"),
        Group::new(ProjectId::SYSTEM, "resumed-second"),
    ];
    for group in &groups {
        source.create_group(group, ctx()).await.unwrap();
        source
            .add_to_group(&GroupMember::new(group.id, profile.id), ctx())
            .await
            .unwrap();
    }
    let snapshot = export(&source).await.unwrap();

    // Whichever group the archive lists first, the other is restored beside
    // it.
    for lost in &groups {
        let target = uninitialized().await;
        import(&target, &snapshot).await.unwrap();
        target
            .remove_from_group(lost.id, profile.id, ctx())
            .await
            .unwrap();
        let resumed = import(&target, &snapshot)
            .await
            .expect("the missing assignment is restored");
        assert_eq!(resumed.group_members, 1);
        for group in &groups {
            assert!(
                target
                    .list_group_members(group.id)
                    .await
                    .unwrap()
                    .iter()
                    .any(|m| m.profile_id == profile.id)
            );
        }
    }
}

/// A store lists sessions and groups in no dependency order: an application
/// session can precede the IdP session it was authenticated by, a child
/// group its parent. The import restores each after what it references.
#[tokio::test]
async fn dependents_listed_first_restore_after_their_references() {
    use sid_core::models::{Group, ProjectId, Session};
    use sid_plugin::GrantStore;
    let org = sid_core::models::Organization::implicit_community();
    let source = installation(&org).await;
    let ctx = || AuditEntry::system("test", "order").into();
    let profile = Profile::new(Some("ordered"));
    source.create_profile(&profile, ctx()).await.unwrap();
    let expires = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
    let idp = Session::new(profile.id, None, expires);
    source.create_session(&idp, ctx()).await.unwrap();
    let mut application = Session::new(profile.id, None, expires);
    application.authenticated_by = Some(idp.id);
    // A relying party's session: it names the issuer and subject of its
    // tokens, which travel with it.
    application.client_id = Some("relying-party".into());
    let handle = sid_core::models::IssuerHandle::generate();
    let issuer = sid_core::models::OidcIssuer {
        id: sid_core::models::IssuerId::generate(),
        canonical_url: format!("https://sid.example.com/i/{handle}"),
        handle,
        authority: sid_core::models::IssuerAuthority::Local,
        recipient_org: org.id,
        created_at: now_in(jiff::Unit::Millisecond),
    };
    let key = sid_core::models::IssuerSigningKey {
        issuer_id: issuer.id,
        generation: 1,
        key_id: "kid".into(),
        public_key: sid_core::models::IssuerPublicKey::Ed25519([3; 32]),
        sealed_private_key: vec![1],
        created_at: issuer.created_at,
        published_at: Some(issuer.created_at),
        activated_at: Some(issuer.created_at),
    };
    source
        .insert_oidc_issuer(&issuer, &[key], ctx())
        .await
        .unwrap();
    application.issued = Some(sid_core::models::IssuedSubject {
        issuer_id: issuer.id,
        sub: uuid::Uuid::now_v7(),
    });
    source.create_session(&application, ctx()).await.unwrap();
    source.ensure_system_project(ctx()).await.unwrap();
    let parent = Group::new(ProjectId::SYSTEM, "parent");
    source.create_group(&parent, ctx()).await.unwrap();
    let mut child = Group::new(ProjectId::SYSTEM, "child");
    child.parent_group_id = Some(parent.id);
    source.create_group(&child, ctx()).await.unwrap();

    let mut snapshot = export(&source).await.unwrap();
    // Each dependent ahead of what it references, whatever the store listed.
    snapshot
        .sessions
        .sort_by_key(|s| s.authenticated_by.is_none());
    snapshot.groups.sort_by_key(|g| g.parent_group_id.is_none());
    assert_eq!(snapshot.sessions[0].id, application.id);
    assert_eq!(snapshot.groups[0].id, child.id);

    let target = uninitialized().await;
    let restored = import(&target, &snapshot).await.unwrap();
    assert_eq!(restored.sessions, 2);
    assert_eq!(restored.groups, 2);
    let restored_application = target.get_session(application.id).await.unwrap().unwrap();
    assert_eq!(restored_application.authenticated_by, Some(idp.id));
    assert_eq!(
        restored_application.issued, application.issued,
        "the session lost the subject its tokens were issued"
    );
    assert_eq!(
        target
            .get_group(child.id)
            .await
            .unwrap()
            .and_then(|g| g.parent_group_id),
        Some(parent.id)
    );
}

/// A browser stays subscribed across a restore, whether the session that set
/// it still lives or ran out, also when the import is repeated. Signing out
/// of the restored session ends its own subscription there and no other.
/// Bug prevented: a browser signed out after a migration still receiving the
/// user's notifications, and one whose session ran out losing them.
#[tokio::test]
async fn a_restored_push_subscription_follows_its_session() {
    use sid_core::models::{
        PushEndpointDigest, PushSubscription, RevocationReason, Session, SessionEnd,
    };
    use sid_plugin::GrantStore;
    let source = installation(&sid_core::models::Organization::implicit_community()).await;
    let ctx = || -> MutationContext { AuditEntry::system("test", "push").into() };
    let profile = Profile::new(Some("subscribed"));
    source.create_profile(&profile, ctx()).await.unwrap();
    let expires = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
    let mut set = Vec::new();
    for browser in ["live", "other", "expired", "expired, still stored"] {
        let session = Session::new(profile.id, None, expires);
        source.create_session(&session, ctx()).await.unwrap();
        let subscription = PushSubscription {
            endpoint: PushEndpointDigest::of(browser),
            profile_id: profile.id,
            session_id: Some(session.id),
            sealed: browser.into(),
            set_at: now_in(jiff::Unit::Microsecond),
        };
        let kept = source.set_push_subscription(&subscription, ctx()).await;
        assert!(kept.unwrap());
        set.push(subscription);
    }
    let [live, other, expired, stored] = &set[..] else {
        unreachable!()
    };
    let end = SessionEnd::new(RevocationReason::Expired, "system");
    source
        .delete_session(expired.session_id.unwrap(), &end, ctx())
        .await
        .unwrap();

    let mut snapshot = export(&source).await.unwrap();
    for session in &mut snapshot.sessions {
        if Some(session.id) == stored.session_id {
            session.expires_at = session.created_at;
        }
    }
    let target = uninitialized().await;
    import(&target, &snapshot).await.unwrap();
    import(&target, &snapshot).await.unwrap();
    let held = async || {
        let held = target.list_push_subscriptions(profile.id).await.unwrap();
        let held = held.into_iter().map(|s| s.endpoint);
        held.collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(held().await, set.iter().map(|s| s.endpoint).collect());

    let end = SessionEnd::new(RevocationReason::UserRequested, "user");
    target
        .delete_session(live.session_id.unwrap(), &end, ctx())
        .await
        .unwrap();
    let left = [other.endpoint, expired.endpoint, stored.endpoint];
    assert_eq!(held().await, left.into());
}

/// An installation claimed at the source restores with the account its
/// claim enrolled: the prepared administrative Work keeps its identifier,
/// login and installation administrator role, the target prepares no other
/// account, and a claim stored again at the target enrolls nothing.
/// Bug prevented: a restore that loses the claimed Work, or reopens the
/// claim of an installation already claimed.
#[tokio::test]
async fn a_completed_claim_restores_its_prepared_work() {
    use sid_core::models::{
        AdministrativeWork, InstanceSecret, NewRegistration, ProfileType, RoleAssignment,
        SignupIdentifier,
    };

    let ctx = || -> MutationContext { AuditEntry::system("test", "claim").into() };
    let empty_work = || {
        let mut work = Profile::new(None::<&str>);
        work.profile_type = ProfileType::Corporate;
        work
    };
    let claiming = |work: sid_core::models::ProfileId, name: &str, claim: &[u8]| {
        let mut profile = empty_work();
        profile.id = work;
        profile.username = Some(name.to_owned());
        NewRegistration::new(profile, SignupIdentifier::Username(name), None)
            .unwrap()
            .claiming_instance(claim.to_vec())
    };
    let administers = async |backend: &SqliteBackend, profile| {
        backend
            .list_role_assignments_for_profile(profile)
            .await
            .unwrap()
            .iter()
            .any(RoleAssignment::administers_installation)
    };

    // The source prepares its account and the claim enrolls it.
    let source = installation(&sid_core::models::Organization::implicit_community()).await;
    let work = source
        .prepare_administrative_work(&empty_work(), ctx())
        .await
        .unwrap();
    let claim = uuid::Uuid::now_v7().as_bytes().to_vec();
    source
        .insert_instance_secret(InstanceSecret::AdminClaim, &claim, ctx())
        .await
        .unwrap();
    source
        .register_profile(&claiming(work, "first-admin", &claim), ctx())
        .await
        .expect("the claim enrolls the prepared account");
    let claimed = Some(AdministrativeWork {
        profile: work,
        claimed: true,
        holder: None,
    });
    assert_eq!(source.administrative_work().await.unwrap(), claimed);
    assert!(administers(&source, work).await);

    let target = uninitialized().await;
    import(&target, &export(&source).await.unwrap())
        .await
        .unwrap();

    // The same account, still the claimed one, with its login and role.
    assert_eq!(target.administrative_work().await.unwrap(), claimed);
    let restored = target
        .get_profile(work)
        .await
        .unwrap()
        .expect("the claimed account moved");
    assert_eq!(restored.username.as_deref(), Some("first-admin"));
    assert_eq!(restored.profile_type, ProfileType::Corporate);
    assert!(administers(&target, work).await);
    // A preparation at the target answers the restored account.
    assert_eq!(
        target
            .prepare_administrative_work(&empty_work(), ctx())
            .await
            .unwrap(),
        work
    );
    // A claim stored again at the target enrolls nothing.
    let again = uuid::Uuid::now_v7().as_bytes().to_vec();
    target
        .insert_instance_secret(InstanceSecret::AdminClaim, &again, ctx())
        .await
        .unwrap();
    let reopened = target
        .register_profile(&claiming(work, "second-admin", &again), ctx())
        .await;
    assert!(
        matches!(reopened, Err(sid_core::Error::InvalidState(_))),
        "{reopened:?}"
    );
    assert_eq!(target.administrative_work().await.unwrap(), claimed);

    let verified = verify(&source, &target).await.unwrap();
    assert!(verified.passed, "{verified}");
}
