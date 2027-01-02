//! An application embedding the packaged engine as an external host would:
//! its own runtime, store, keys and crypto provider, nothing from the
//! workspace that built the archives. The host's store is SQLite or its own
//! CoordiNode database, named by the first argument. Each step states what
//! it shows and fails the process when the engine does otherwise.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ff::PrimeField;
use group::GroupEncoding;
use pasta_curves::pallas;
use secrecy::{ExposeSecret, SecretString};
use sid::admin::Admin;
use sid::auth_mail::StandardMail;
use sid::authorization::{Authorization, InstallationAdministrator};
use sid::devices::DeviceKeyError;
use sid::devices::{DeviceKeys, KeyCaller, LocalAccess};
use sid::lifecycle::{Drained, Engine, EngineParts};
use sid::machines::MachineError;
use sid::machines::Machines;
use sid::oauth::{OAuth, OAuthError, OAuthParts};
use sid::passkey::{Assertion, PasskeyError, Passkeys};
use sid::password_operation::PasswordOperations;
use sid::projects::ProjectError;
use sid::projects::Projects;
use sid::registration::Registration;
use sid::second_factor::{Enroller, FactorCaller, SecondFactorError, SecondFactors};
use sid::sign_in::completions::Completer;
use sid::sign_in::{AttemptContext, SignIn, SignInParts};
use sid::snapshot::{ArchiveKey, Store};
use sid::work::{CeMail, CeWork, CeWorkParts};
use sid::{Installation, InstallationSettings, IssuerSelection};
use sid_authn::caller::Caller;
use sid_authn::caller::CallerError;
use sid_authn::jwt::JwtService;
use sid_authn::oauth2::TokenError;
use sid_authn::opaque_zkpp::ZkppOpaqueServer;
use sid_authn::opaque_zkpp::setup::{ZkppSettings, spawn_zkpp_server};
use sid_authn::password_operation::{HistoryEvaluation, PasswordHistoryAuthority};
use sid_authn::work_runner::{RetrySchedule, RunnerConfig, WorkHandler, WorkOutcome};
use sid_core::models::security_policy::SecurityPolicy;
use sid_core::models::{
    ClaimedWork, NewWork, OperationContext, OperationKey, ProjectId, WorkKind, WorkState,
};
use sid_pake_core::binding::operation_context;
use sid_pake_core::circuit::{CircuitShape, ZKPP_K};
use sid_pake_core::client::{ComparisonDomain, EvaluatorAnswer};
use sid_pake_core::history::EvaluationProof;
use sid_pake_core::pallas_opaque::PallasCipherSuite;
use sid_pake_core::prover::ZkppProver;
use sid_pake_core::types::CE_DEFAULT_POLICY;
use sid_plugin::history_keys::HistoryKeyStore;
use sid_plugin::notification::{
    ChannelHealth, DeliveryError, DeliveryReceipt, NotificationChannel, Recipient, RenderedMessage,
};
use sid_plugin::storage::StorageBackend;
use sid_proto::sid::v1::attestation::{
    AttestationStatus as DeviceAttestationStatus, DeviceEnrollmentChallenge,
    DeviceEnrollmentPurpose, FinishDeviceEnrollmentRequest, GetDeviceAttestationRequest,
    ListDeviceAttestationsRequest, RevokeDeviceKeyRequest, RotateDeviceKeyRequest,
    StartDeviceEnrollmentRequest,
};
use sid_proto::sid::v1::authn::{OpaqueZkppRegistrationFinishRequest, PasswordRegistrationProof};
use sid_proto::sid::v1::{
    AddMachineCredentialRequest, CreateMachineUserRequest, CreateProjectRequest,
    ListMachineCredentialsRequest, MachineCredentialStatus, MachineCredentialType,
    RevokeMachineCredentialRequest, SetResourceAccessRequest,
};

type Failure = Box<dyn std::error::Error>;

const ISSUER: &str = "https://id.sid.example.com";
/// The WebAuthn relying party the issuer's origin belongs to.
const RP_ID: &str = "id.sid.example.com";
const WORK_KIND: &str = "host_probe";
const ROOT: &str = "root@sid.example.com";
const GUEST: &str = "guest@sid.example.com";
/// The mailbox a code requested for the guest is bound to.
const MAILBOX: &str = "guest.mail@sid.example.com";
/// The redirect URI of the host's own single-page application.
const REDIRECT: &str = "https://app.sid.example.com/callback";
/// Where the host serves the installation's account pages.
const ACCOUNT_PAGES: &str = "https://account.sid.example.com";
/// The host application's own API, the resource its tokens are for.
const API: &str = "https://api.sid.example.com/orders";

/// `result` is the refusal `expected` names; success or any other failure
/// (a store error, a misconfiguration) fails the run.
fn refused<T, E: std::fmt::Debug>(
    result: Result<T, E>,
    expected: impl FnOnce(&E) -> bool,
    what: &str,
) -> Result<(), Failure> {
    match result {
        Ok(_) => Err(format!("not verified: {what}: it succeeded").into()),
        Err(e) if expected(&e) => {
            println!("verified: {what}");
            Ok(())
        }
        Err(e) => Err(format!("not verified: {what}: refused otherwise: {e:?}").into()),
    }
}

fn check(holds: bool, what: &str) -> Result<(), Failure> {
    if holds {
        println!("verified: {what}");
        Ok(())
    } else {
        Err(format!("not verified: {what}").into())
    }
}

/// Read until `done` holds for what was read, for at most ten seconds. When
/// it never does, the failure tells the stored state last read apart from
/// reads that failed or did not return.
async fn until<T: std::fmt::Debug>(
    what: &str,
    mut read: impl AsyncFnMut() -> Result<T, Failure>,
    done: impl Fn(&T) -> bool,
) -> Result<(), Failure> {
    let started = std::time::Instant::now();
    let (mut answered, mut failed) = (0u32, 0u32);
    let (mut last, mut last_failure) = (None, None);
    let mut asked = started;
    let reading = async {
        loop {
            asked = std::time::Instant::now();
            match read().await {
                Ok(value) if done(&value) => return,
                Ok(value) => {
                    answered += 1;
                    last = Some((started.elapsed(), value));
                }
                Err(e) => {
                    failed += 1;
                    last_failure = Some((started.elapsed(), e.to_string()));
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    if tokio::time::timeout(Duration::from_secs(10), reading)
        .await
        .is_ok()
    {
        println!("verified: {what}");
        return Ok(());
    }
    Err(format!(
        "not verified: {what}: {answered} reads answered, the last {last:?}; {failed} failed, \
         the last {last_failure:?}; the latest began {:?} ago",
        asked.elapsed()
    )
    .into())
}

/// The host's files: the databases and the master key, under one directory.
struct Host {
    dir: PathBuf,
}

impl Host {
    fn new() -> Self {
        let dir =
            std::env::temp_dir().join(format!("sid-engine-consumer-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("host directory");
        Self { dir }
    }

    fn database(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn master_key(&self) -> PathBuf {
        self.dir.join("master.key")
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.dir) {
            eprintln!("host directory {} left behind: {e}", self.dir.display());
        }
    }
}

fn settings(master_key: &Path) -> InstallationSettings {
    InstallationSettings {
        master_key: master_key.to_path_buf(),
        crypto: Arc::new(sid_crypto::RustCryptoPrimitives::new()),
        cache: Arc::new(sid_plugin::cache::InMemoryCacheBackend::new()),
        access_token_ttl: sid_authn::jwt::AccessTokenTtl::default(),
        management: None,
        sod_warnings: Vec::new(),
        // The host's own installation: its issuer is provisioned at the root.
        issuer_selection: IssuerSelection::ProvisionAtRoot {
            issuer: url::Url::parse(ISSUER).expect("issuer URL"),
        },
    }
}

/// The host's token service, over its own signing key.
fn tokens() -> Result<Arc<JwtService>, Failure> {
    Ok(Arc::new(JwtService::new(
        include_bytes!("../keys/test_ed25519_private.pem"),
        include_bytes!("../keys/test_ed25519_public.pem"),
        ISSUER.to_owned(),
    )?))
}

/// What sign-in uses on `installation`. With `jwt`, native clients get
/// bearer tokens; without one the host serves browsers alone, which sign in
/// with the session cookie and need no token signer or PEM pair.
fn sign_in_parts(installation: &Installation, jwt: Option<Arc<JwtService>>) -> SignInParts {
    let storage = installation.storage.clone();
    let cache: Arc<dyn sid_plugin::cache::CacheBackend> =
        Arc::new(sid_plugin::cache::InMemoryCacheBackend::new());
    let ceremonies: Arc<dyn sid_plugin::CeremonyStateStore> = storage.clone();
    SignInParts {
        storage,
        jwt,
        revocation: installation.revocation_cache.clone(),
        issuer: ISSUER.to_owned(),
        anomaly: Arc::new(sid_authn::anomaly::AnomalyDetector::ce_default(
            ceremonies.clone(),
        )),
        ip_intelligence: Arc::new(sid_authn::ip_intelligence::IpIntelligenceAggregator::new(
            vec![],
            cache,
            Duration::from_secs(60),
        )),
        geoip: Arc::new(sid_authn::geoip::GeoIpChain::empty()),
        captcha_gate: sid_authn::captcha::CaptchaGate::new(
            ceremonies,
            installation.key_manager.clone(),
        ),
        captcha_provider: Arc::new(sid_authn::captcha::SidPowProvider::new(
            installation.captcha_pow_key,
            4,
            300,
        )),
        opaque: installation.opaque_router.clone(),
        keys: installation.key_manager.clone(),
        passkeys: true,
    }
}

/// `principal`'s password sign-in with `password` on `sign_in` for
/// `client`, as far as its first factor takes it.
async fn password_first_factor(
    sign_in: &SignIn,
    policy: &dyn sid_authn::login_policy::LoginPolicySource,
    principal: &str,
    password: &[u8],
    client: sid_authn::sign_in_delivery::CeremonyClient,
) -> Result<sid::sign_in::FirstFactorSignedIn, Failure> {
    let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
    let login = sid_opaque_ke::ClientLogin::<PallasCipherSuite>::start(&mut rng, password)?;
    let started = sign_in
        .password_start(principal, &login.message.serialize(), None)
        .await?;
    let response = sid_opaque_ke::CredentialResponse::<PallasCipherSuite>::deserialize(
        &started.credential_response,
    )?;
    let finished = login.state.finish(
        &mut rng,
        password,
        response,
        sid_opaque_ke::ClientLoginFinishParameters::default(),
    )?;
    Ok(sign_in
        .password_sign_in(
            policy,
            &started.login_id,
            &finished.message.serialize(),
            Completer {
                client,
                client_ip: None,
                context: AttemptContext::default(),
            },
            None,
        )
        .await?)
}

/// The session the cookie a browser sign-in delivered presents.
fn cookie_session(
    delivery: sid_authn::sign_in_delivery::Delivery,
) -> Result<sid_core::models::BrowserSecretHash, Failure> {
    let sid_authn::sign_in_delivery::Delivery::Cookie(set) = delivery else {
        return Err("a browser sign-in delivers a session cookie".into());
    };
    sid_authn::browser_session::BrowserCookie::default()
        .presented_session([set.as_str()])
        .ok_or_else(|| "the session cookie holds its secret".into())
}

/// What a host serves an installation with: sign-in, registration,
/// administration and authorization management over its parts.
struct Served {
    installation: Installation,
    jwt: Arc<JwtService>,
    sign_in: SignIn,
    admin: Admin,
    authorization: Authorization,
    registration: Registration,
    /// The installation's password operations; its history evaluator runs
    /// in the host's process, over the host's database (`history`).
    passwords: PasswordOperations,
    history: Arc<HistoryEvaluation>,
    projects: Projects,
    machines: Machines,
    /// Shared with the account client the host runs in this process.
    oauth: Arc<OAuth>,
    devices: DeviceKeys,
    factors: SecondFactors,
    passkeys: Passkeys,
}

/// Whether a registration's finish carries the client's proof.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Proof {
    Made,
    Omitted,
}

/// An application's client of password registration: the ZKPP prover of
/// each history shape it was asked for, under the CE policy, and the
/// password operations it started, each with its owner domain.
#[derive(Default)]
struct Client {
    provers: BTreeMap<usize, ZkppProver>,
    operations: BTreeMap<uuid::Uuid, [u8; 32]>,
    /// Those of them started with the installation's claim: they install
    /// the first password of the account the installation prepared, so no
    /// new account's enrollment is admitted for them.
    claiming: std::collections::BTreeSet<uuid::Uuid>,
}

impl Client {
    fn prover(&mut self, history_domains: usize) -> Result<&ZkppProver, Failure> {
        if let std::collections::btree_map::Entry::Vacant(slot) =
            self.provers.entry(history_domains)
        {
            let shape = CircuitShape {
                policy: CE_DEFAULT_POLICY,
                history_domains,
            };
            let params = sid_pake_core::keygen::generate_params(ZKPP_K);
            let pk = sid_pake_core::keygen::generate_pk(&params, shape)
                .map_err(|e| format!("proving key: {e:?}"))?;
            slot.insert(ZkppProver::new(params, pk, shape));
        }
        Ok(&self.provers[&history_domains])
    }
}

/// A device's own signing key, as the device's client holds it.
struct DeviceKey {
    private: jsonwebtoken::EncodingKey,
    jwk: serde_json::Value,
}

impl DeviceKey {
    /// An Ed25519 key from its PKCS#8 private and SPKI public PEM.
    fn ed25519(private_pem: &[u8], public_pem: &str) -> Result<Self, Failure> {
        use base64::Engine;
        let body: String = public_pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        let der = base64::engine::general_purpose::STANDARD.decode(body)?;
        // The raw 32-byte public key ends the SPKI DER.
        let start = der.len().checked_sub(32).ok_or("an Ed25519 key")?;
        let raw = &der[start..];
        Ok(Self {
            private: jsonwebtoken::EncodingKey::from_ed_pem(private_pem)?,
            jwk: serde_json::json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "x": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw),
            }),
        })
    }

    fn thumbprint(&self) -> Result<String, Failure> {
        Ok(sid_authn::device_key_proof::stored_key_thumbprint(
            &self.jwk.to_string(),
        )?)
    }

    /// This key's proof over `challenge` at `issuer` for `purpose`, naming
    /// `key` as the proposed key.
    fn proof(
        &self,
        challenge: &DeviceEnrollmentChallenge,
        issuer: &str,
        purpose: &str,
        key: &str,
    ) -> Result<String, Failure> {
        use base64::Engine;
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
        header.typ = Some(sid_authn::device_key_proof::DEVICE_KEY_PROOF_TYPE.to_owned());
        header.jwk = Some(serde_json::from_value(self.jwk.clone())?);
        let device: sid_ids::DeviceId = sid_ids_proto::required(challenge.device_id.as_ref())?;
        let claims = serde_json::json!({
            "chl": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&challenge.challenge),
            "purpose": purpose,
            "iss": issuer,
            "dev": device.to_string(),
            "key": key,
        });
        Ok(jsonwebtoken::encode(&header, &claims, &self.private)?)
    }
}

/// The installation's ZKPP server, once its verifying keys are made from
/// the parameters cached under `cache`; proofs are required.
async fn zkpp_server(
    installation: &Installation,
    cache: &Path,
) -> Result<Arc<ZkppOpaqueServer>, Failure> {
    let (slot, ready) = spawn_zkpp_server(
        &installation.opaque_router,
        &ZkppSettings::parse(None, None, None)?,
        cache,
    )?;
    let made = tokio::time::timeout(Duration::from_secs(300), ready.wait())
        .await
        .map_err(|_| "the ZKPP verifying keys are made in time")?;
    if !made {
        return Err("the ZKPP verifying keys could not be made".into());
    }
    Ok(Option::clone(&slot.load_full()).ok_or("the ready ZKPP server is in its slot")?)
}

fn array32(bytes: &[u8], what: &str) -> Result<[u8; 32], Failure> {
    Ok(bytes.try_into().map_err(|_| format!("{what}: 32 bytes"))?)
}

fn base(bytes: &[u8], what: &str) -> Result<pallas::Base, Failure> {
    Ok(Option::from(pallas::Base::from_repr(array32(bytes, what)?))
        .ok_or_else(|| format!("{what}: a base-field element"))?)
}

fn scalar(bytes: &[u8], what: &str) -> Result<pallas::Scalar, Failure> {
    Ok(
        Option::from(pallas::Scalar::from_repr(array32(bytes, what)?))
            .ok_or_else(|| format!("{what}: a scalar"))?,
    )
}

fn point(bytes: &[u8], what: &str) -> Result<pallas::Affine, Failure> {
    Ok(
        Option::from(pallas::Affine::from_bytes(&array32(bytes, what)?))
            .ok_or_else(|| format!("{what}: a curve point"))?,
    )
}

impl Served {
    async fn new(
        installation: Installation,
        history: Arc<dyn HistoryKeyStore>,
        master_key: &Path,
    ) -> Result<Self, Failure> {
        let jwt = tokens()?;
        let storage = installation.storage.clone();
        let (passwords, evaluation) = PasswordOperations::with_authority(
            storage.clone(),
            storage.clone(),
            installation.key_manager.clone(),
            installation.organization.id,
            PasswordHistoryAuthority::in_process(
                history,
                master_key,
                Arc::new(sid_crypto::RustCryptoPrimitives::new()),
                None,
            )
            .await?,
        );
        let history = evaluation.ok_or("the history evaluator runs in the host")?;
        let cache: Arc<dyn sid_plugin::cache::CacheBackend> =
            Arc::new(sid_plugin::cache::InMemoryCacheBackend::new());
        let sign_in = SignIn::new(sign_in_parts(&installation, Some(jwt.clone())));
        let cascade = Arc::new(
            sid_authn::revocation_cascade::RevocationCascadeService::new(
                storage.clone(),
                installation.revocation_cache.clone(),
            ),
        );
        let oauth = Arc::new(OAuth::new(OAuthParts {
            storage: storage.clone(),
            oauth2: Arc::new(sid_authn::oauth2::OAuth2Server::new(*jwt.issuance())),
            jwt: Some(jwt.clone()),
            issuers: installation.issuers.clone(),
            installation_org: installation.organization.id,
            authz: Arc::new(sid_authz::CeAuthzEngine::new(storage.clone())),
            revocation: installation.revocation_cache.clone(),
            cascade: cascade.clone(),
            cache,
            login_policy: Arc::new(sid_authn::login_policy::FixedLoginPolicy::of(
                &SecurityPolicy::ce_default(),
            )),
            installation_url: ISSUER.to_owned(),
            keys: installation.key_manager.clone(),
        }));
        // One relying party serves second factors and passkey sign-in.
        let webauthn = Some(Arc::new(sid_authn::webauthn::WebAuthnServer::new(
            RP_ID,
            &url::Url::parse(ISSUER)?,
            storage.clone(),
            installation.key_manager.clone(),
        )?));
        Ok(Self {
            passkeys: Passkeys::new(
                webauthn.clone(),
                storage.clone(),
                installation.key_manager.clone(),
            ),
            projects: Projects::new(
                storage.clone(),
                installation.issuer.clone(),
                installation.issuers.clone(),
            ),
            machines: Machines::new(
                storage.clone(),
                installation.revocation_cache.clone(),
                installation.organization.id,
            ),
            oauth,
            devices: DeviceKeys::new(storage.clone(), installation.key_manager.clone()),
            factors: SecondFactors::new(
                webauthn,
                ISSUER.to_owned(),
                storage.clone(),
                installation.key_manager.clone(),
            ),
            admin: Admin::new(storage.clone(), cascade),
            authorization: installation.authorization(sid_authz::cedar::CedarService::new()),
            registration: Registration::new(
                storage,
                installation.key_manager.clone(),
                ISSUER.to_owned(),
            ),
            installation,
            jwt,
            sign_in,
            passwords,
            history,
        })
    }

    /// Register `principal` with `password` as its client would: the
    /// password operation's OPAQUE start, the history evaluation by the
    /// installation's evaluator, the client's proof bound to the operation
    /// and its request (unless `proof` omits it), and the finish that
    /// verifies it and commits the account with its first credential and
    /// history.
    async fn register(
        &self,
        client: &mut Client,
        zkpp: &Arc<ZkppOpaqueServer>,
        principal: &str,
        password: &[u8],
        claim: Option<&SecretString>,
        enabled: bool,
        proof: Proof,
    ) -> Result<(), Failure> {
        let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
        let started = sid_pake_core::client::start_registration(&mut rng, password)?;
        let request = started.request.serialize().to_vec();
        let start = self
            .registration
            .start(
                &self.passwords,
                zkpp,
                principal,
                claim.map(|c| c.expose_secret()),
                None,
                request.clone(),
                enabled,
            )
            .await?;
        let context = start.history.ok_or("the start names its operation")?;
        let operation = sid_authn::password_operation::operation_id(context.operation_id.as_ref())?;
        let operation = uuid::Uuid::from_bytes(*operation.as_bytes());
        client
            .operations
            .insert(operation, array32(&context.owner_domain, "owner domain")?);
        if claim.is_some() {
            client.claiming.insert(operation);
        }
        let proof = match proof {
            Proof::Made => Some(
                self.proof(client, &context, password, started.blind(), &request)
                    .await?,
            ),
            Proof::Omitted => None,
        };
        let record = started
            .state
            .finish(
                &mut rng,
                password,
                sid_opaque_ke::RegistrationResponse::<PallasCipherSuite>::deserialize(
                    &start.registration_response,
                )?,
                sid_opaque_ke::ClientRegistrationFinishParameters::default(),
            )?
            .message
            .serialize()
            .to_vec();
        self.registration
            .finish(
                &self.passwords,
                zkpp.clone(),
                OpaqueZkppRegistrationFinishRequest {
                    operation_id: context.operation_id,
                    registration_record: record,
                    proof,
                },
                SecurityPolicy::ce_default().password.history_max_age_days,
                enabled,
            )
            .await?;
        Ok(())
    }

    /// The client's proof for `password`, whose registration started with
    /// `blind` and sent `request`, in the password operation `context`
    /// names: the history evaluation by the installation's evaluator, and
    /// the proof bound to the operation and its request.
    async fn proof(
        &self,
        client: &mut Client,
        context: &sid_proto::sid::v1::PasswordHistoryContext,
        password: &[u8],
        blind: pallas::Scalar,
        request: &[u8],
    ) -> Result<PasswordRegistrationProof, Failure> {
        let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
        let operation = sid_authn::password_operation::operation_id(context.operation_id.as_ref())?;
        let asked = sid_pake_core::client::history_request(
            &mut rng,
            base(&context.owner_domain, "owner domain")?,
            password,
        )
        .ok_or("the password fits the circuit")?;
        let answers = self
            .history
            .evaluate(&operation, &asked.blinded.to_bytes())
            .await?;
        let domains = context
            .domains
            .iter()
            .map(|d| {
                Ok(ComparisonDomain {
                    domain: base(&d.comparison_domain, "comparison domain")?,
                    evaluator_public_key: point(&d.evaluator_public_key, "evaluator key")?,
                })
            })
            .collect::<Result<Vec<_>, Failure>>()?;
        let evaluated = answers
            .iter()
            .map(|a| {
                let proof = a.proof.as_ref().ok_or("an evaluation proof")?;
                Ok(EvaluatorAnswer {
                    evaluation: point(&a.evaluated_element, "evaluation")?,
                    proof: EvaluationProof {
                        c: scalar(&proof.challenge, "challenge")?,
                        s: scalar(&proof.response, "response")?,
                    },
                })
            })
            .collect::<Result<Vec<_>, Failure>>()?;
        let history = sid_pake_core::client::verified_history(
            password,
            operation.as_bytes(),
            &asked,
            &domains,
            &evaluated,
        )?;
        let bound = client.prover(domains.len())?.prove(
            password,
            blind,
            &operation_context(operation.as_bytes(), request),
            &history,
        )?;
        Ok(PasswordRegistrationProof {
            zkpp_proof: bound.snark_proof.0,
            instances: bound
                .instances
                .iter()
                .map(|i| i.to_repr().to_vec())
                .collect(),
            evaluation_proofs: answers.into_iter().filter_map(|a| a.proof).collect(),
        })
    }

    /// `principal` signed in with `password` in a browser: the session its
    /// cookie presents.
    async fn browser_sign_in(
        &self,
        principal: &str,
        password: &[u8],
    ) -> Result<sid_core::models::BrowserSecretHash, Failure> {
        let policy = sid_authn::login_policy::FixedLoginPolicy::of(&SecurityPolicy::ce_default());
        let signed_in = password_first_factor(
            &self.sign_in,
            &policy,
            principal,
            password,
            sid_authn::sign_in_delivery::CeremonyClient::Browser,
        )
        .await?;
        cookie_session(signed_in.signed_in.delivery)
    }

    /// The caller of the session `presented` by its cookie, as the host's
    /// browser adapter admits it after its Origin and CSRF checks.
    async fn admitted(
        &self,
        presented: &sid_core::models::BrowserSecretHash,
    ) -> Result<sid_authn::caller::BrowserCaller, sid_authn::caller::BrowserSessionRefusal> {
        sid_authn::caller::authenticate_browser_session(
            self.installation.storage.as_ref(),
            presented,
            None::<[&str; 0]>,
        )
        .await
    }

    /// `caller`'s change of its password from `current` to `password`, as
    /// its client makes it, up to the finish: the request that finishes it.
    async fn prepared_change(
        &self,
        client: &mut Client,
        zkpp: &Arc<ZkppOpaqueServer>,
        caller: &Caller,
        current: &[u8],
        password: &[u8],
    ) -> Result<sid_proto::sid::v1::PasswordChangeFinishRequest, Failure> {
        use sha2::Digest;
        let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
        // The login policy in force, which the change's sign-in rules read.
        let policy = sid_authn::login_policy::FixedLoginPolicy::of(&SecurityPolicy::ce_default());
        let passwords = sid::password::Passwords::new(&self.sign_in, &self.passwords, &policy);
        let stored = self
            .installation
            .storage
            .get_credentials_by_profile(
                caller.profile_id,
                Some(sid_core::models::CredentialType::Opaque),
            )
            .await?
            .into_iter()
            .next()
            .ok_or("the account has a password")?;
        let credential_id: Option<sid_ids_proto::CredentialId> =
            Some(sid_ids::CredentialId::from_uuid(stored.id.0)?.into());
        let started = sid_pake_core::client::start_registration(&mut rng, password)?;
        let request = started.request.serialize().to_vec();
        let login = sid_opaque_ke::ClientLogin::<PallasCipherSuite>::start(&mut rng, current)?;
        let challenge = passwords
            .change_challenge(
                zkpp,
                caller,
                sid_proto::sid::v1::PasswordChangeChallengeRequest {
                    credential_id: credential_id.clone(),
                    credential_request: login.message.serialize().to_vec(),
                    registration_request: request.clone(),
                },
            )
            .await?;
        let context = challenge.history.ok_or("the change names its operation")?;
        let operation = sid_authn::password_operation::operation_id(context.operation_id.as_ref())?;
        // The current password is confirmed for this change alone: ASCII
        // "SID-PASSWORD-CHANGE-v1", the operation id, SHA-256 of the new
        // password's registration request.
        let mut confirms = b"SID-PASSWORD-CHANGE-v1".to_vec();
        confirms.extend_from_slice(operation.as_bytes());
        confirms.extend_from_slice(&sha2::Sha256::digest(&request));
        let confirmed = login.state.finish(
            &mut rng,
            current,
            sid_opaque_ke::CredentialResponse::<PallasCipherSuite>::deserialize(
                &challenge.credential_response,
            )?,
            sid_opaque_ke::ClientLoginFinishParameters {
                context: Some(&confirms),
                ..sid_opaque_ke::ClientLoginFinishParameters::default()
            },
        )?;
        let executed = passwords
            .change_execute(
                zkpp,
                caller,
                None,
                sid_proto::sid::v1::PasswordChangeExecuteRequest {
                    operation_id: context.operation_id.clone(),
                    credential_id: credential_id.clone(),
                    credential_finalization: confirmed.message.serialize().to_vec(),
                },
            )
            .await?;
        let proof = self
            .proof(client, &context, password, started.blind(), &request)
            .await?;
        let record = started
            .state
            .finish(
                &mut rng,
                password,
                sid_opaque_ke::RegistrationResponse::<PallasCipherSuite>::deserialize(
                    &executed.registration_response,
                )?,
                sid_opaque_ke::ClientRegistrationFinishParameters::default(),
            )?
            .message
            .serialize()
            .to_vec();
        Ok(sid_proto::sid::v1::PasswordChangeFinishRequest {
            operation_id: context.operation_id,
            credential_id,
            registration_record: record,
            proof: Some(proof),
        })
    }

    /// A signed-in owner changes their password and the host replaces their
    /// sessions: the changing browser's old cookie and another earlier
    /// session's cookie lose access with the commit, and only the fresh
    /// secret continues. A change whose reply was lost is recovered by
    /// signing in with the new password, and repeating the original finish
    /// afterwards neither changes the password again nor ends that session.
    async fn password_change_replaces_sessions(
        &self,
        client: &mut Client,
        zkpp: &Arc<ZkppOpaqueServer>,
    ) -> Result<(), Failure> {
        const OWNER: &str = "owner@sid.example.com";
        const FIRST: &[u8] = b"Correct-Horse-Battery-1";
        const SECOND: &[u8] = b"Correct-Horse-Battery-2";
        const THIRD: &[u8] = b"Correct-Horse-Battery-3";
        let cookie = sid_authn::browser_session::BrowserCookie::default();
        let policy = sid_authn::login_policy::FixedLoginPolicy::of(&SecurityPolicy::ce_default());
        let passwords = sid::password::Passwords::new(&self.sign_in, &self.passwords, &policy);
        self.register(client, zkpp, OWNER, FIRST, None, true, Proof::Made)
            .await?;

        let (changing, copied) = (
            self.browser_sign_in(OWNER, FIRST).await?,
            self.browser_sign_in(OWNER, FIRST).await?,
        );
        let browser = self.admitted(&changing).await?;
        let lost = self
            .prepared_change(client, zkpp, &browser.caller, FIRST, THIRD)
            .await?;
        let finish = self
            .prepared_change(client, zkpp, &browser.caller, FIRST, SECOND)
            .await?;
        check(
            self.admitted(&copied).await.is_ok(),
            "a second session of the owner is open before the change",
        )?;

        let continued = passwords
            .change_finish_replacing_sessions(zkpp.clone(), &browser, &cookie, finish.clone())
            .await?
            .ok_or("the change commits once")?;
        let fresh = cookie_session(continued.delivery)?;
        check(
            self.admitted(&changing).await.is_err(),
            "the changing browser's old cookie opens no session after the change",
        )?;
        check(
            self.admitted(&copied).await.is_err(),
            "another earlier session's cookie opens no session after the change",
        )?;
        let after = self.admitted(&fresh).await?;
        check(
            after.session.authenticated_at == browser.session.authenticated_at
                && after.session.amr == browser.session.amr
                && after.session.id != browser.session.id,
            "the replacement session keeps when and how the browser authenticated",
        )?;
        check(
            self.browser_sign_in(OWNER, FIRST).await.is_err(),
            "the replaced password no longer signs in",
        )?;
        // The change prepared over the replaced password cannot commit: the
        // password and the open session stay as they were.
        check(
            passwords
                .change_finish_replacing_sessions(zkpp.clone(), &after, &cookie, lost)
                .await
                .is_err()
                && self.admitted(&fresh).await.is_ok()
                && self.browser_sign_in(OWNER, THIRD).await.is_err(),
            "a change whose commit is refused leaves the password and the sessions",
        )?;

        // The reply was lost: the owner signs in with the new password, and
        // the original finish repeated from there ends nothing.
        let recovered = self.browser_sign_in(OWNER, SECOND).await?;
        let again = passwords
            .change_finish_replacing_sessions(
                zkpp.clone(),
                &self.admitted(&recovered).await?,
                &cookie,
                finish.clone(),
            )
            .await?;
        check(
            again.is_none(),
            "a repeated finish of a completed change delivers no session",
        )?;
        check(
            self.admitted(&recovered).await.is_ok() && self.admitted(&fresh).await.is_ok(),
            "a repeated finish ends no session opened since the change",
        )?;
        check(
            self.admitted(&changing).await.is_err(),
            "a repeated finish cannot be made with the retired cookie",
        )?;
        check(
            self.browser_sign_in(OWNER, SECOND).await.is_ok(),
            "the changed password still signs in after the repeated finish",
        )
    }

    /// `principal` signed in natively with `password`; the caller its
    /// verified token names, and the token.
    async fn password_sign_in(
        &self,
        principal: &str,
        password: &[u8],
    ) -> Result<(Caller, SecretString), Failure> {
        let policy = sid_authn::login_policy::FixedLoginPolicy::of(&SecurityPolicy::ce_default());
        let signed_in = self
            .password_first_factor(&policy, principal, password)
            .await?;
        if !signed_in.second_factors.is_empty() {
            return Err(format!("{principal} owes a second factor").into());
        }
        self.bearer(signed_in.signed_in.delivery)
    }

    /// The caller and token a native sign-in delivers.
    fn bearer(
        &self,
        delivery: sid_authn::sign_in_delivery::Delivery,
    ) -> Result<(Caller, SecretString), Failure> {
        let sid_authn::sign_in_delivery::Delivery::Bearer { token, .. } = delivery else {
            return Err("a native sign-in delivers a bearer token".into());
        };
        let claims = self.jwt.validate_access_token(token.expose_secret())?;
        Ok((Caller::from_claims(&claims)?, token))
    }

    /// `principal`'s native password sign-in with `password` under `policy`,
    /// as far as its first factor takes it.
    async fn password_first_factor(
        &self,
        policy: &dyn sid_authn::login_policy::LoginPolicySource,
        principal: &str,
        password: &[u8],
    ) -> Result<sid::sign_in::FirstFactorSignedIn, Failure> {
        password_first_factor(
            &self.sign_in,
            policy,
            principal,
            password,
            sid_authn::sign_in_delivery::CeremonyClient::Native,
        )
        .await
    }

    /// A native passkey sign-in with `key`, for `principal`'s account or,
    /// without one, the account the authenticator's credential names.
    async fn passkey_sign_in(
        &self,
        key: &mut sid_authn::webauthn::soft_authenticator::SoftAuthenticator,
        principal: Option<&str>,
    ) -> Result<sid::sign_in::FirstFactorSignedIn, PasskeyError> {
        let started = self
            .passkeys
            .authentication_start(sid_proto::sid::v1::WebAuthnAuthenticationStartRequest {
                principal: principal.map(str::to_owned),
            })
            .await?;
        // The login is bound to the ceremony at start; the assertion carries
        // only the authenticator's answer.
        let assertion = Assertion::parse(&key.assert(&started.options))?;
        self.passkeys
            .authentication_finish(
                &self.sign_in,
                &sid_authn::login_policy::FixedLoginPolicy::of(&SecurityPolicy::ce_default()),
                assertion,
                sid_authn::sign_in_delivery::CeremonyClient::Native,
                None,
                AttemptContext::default(),
                None,
            )
            .await
    }

    /// The installation's one-time codes, over its store and keys: what
    /// requests a code and what mails it read the same sessions.
    fn codes(&self) -> sid_authn::otp::OtpService {
        sid_authn::otp::OtpService::new(
            self.installation.storage.clone(),
            sid_authn::otp::CodeDelivery {
                keys: self.installation.key_manager.clone(),
            },
        )
    }

    /// Stop serving: every part lets go of the store, then the installation
    /// stops what it runs itself.
    async fn close(self) {
        let Self {
            installation,
            jwt,
            sign_in,
            admin,
            authorization,
            registration,
            passwords,
            history,
            projects,
            machines,
            oauth,
            devices,
            factors,
            passkeys,
        } = self;
        drop((
            jwt,
            sign_in,
            admin,
            authorization,
            registration,
            passwords,
            history,
        ));
        drop((projects, machines, oauth, devices, factors, passkeys));
        installation.close().await;
    }

    /// A token the machine user `client_id` obtains for itself with its
    /// client secret (RFC 6749 §4.4) for the installation's authorization
    /// API.
    async fn machine_token(
        &self,
        client_id: &str,
        secret: &str,
    ) -> Result<sid_proto::sid::v1::OAuth2TokenResponse, OAuthError> {
        let request = sid_proto::sid::v1::OAuth2TokenRequest {
            grant_type: "client_credentials".into(),
            client_id: Some(client_id.to_owned()),
            client_secret: Some(secret.to_owned()),
            scope: Some(sid_core::models::authz::AUTHZ_CHECK.into()),
            issuer_handle: self.installation.issuer.handle.to_string(),
            resource: vec![
                self.installation
                    .authorization_api
                    .indicator
                    .as_str()
                    .to_owned(),
            ],
            ..Default::default()
        };
        let target = sid_authn::resource::RequestTarget {
            method: "POST".into(),
            uri: format!("{ISSUER}/oauth2/token"),
        };
        self.oauth.token(&request, None, None, None, &target).await
    }

    /// The authorization code `caller`'s sign-in grants `client_id` for
    /// `openid` at the host's redirect URI, bound to the PKCE challenge of
    /// `verifier` (RFC 7636 §4.2, S256).
    async fn authorization_code(
        &self,
        caller: &Caller,
        client_id: &str,
        verifier: &str,
        nonce: &str,
    ) -> Result<String, Failure> {
        use base64::Engine;
        use sha2::Digest;
        let request = sid_proto::sid::v1::OAuth2AuthorizeRequest {
            client_id: client_id.to_owned(),
            redirect_uri: REDIRECT.into(),
            response_type: "code".into(),
            scope: Some("openid".into()),
            state: Some("host-state".into()),
            nonce: Some(nonce.to_owned()),
            code_challenge: Some(
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(sha2::Sha256::digest(verifier.as_bytes())),
            ),
            code_challenge_method: Some("S256".into()),
            issuer_handle: self.installation.issuer.handle.to_string(),
            resource: vec![API.into()],
            ..Default::default()
        };
        self.authorized(caller, request).await
    }

    /// The authorization code `caller`'s sign-in grants for `request`, the
    /// user approving every claim the review shows a value for.
    async fn authorized(
        &self,
        caller: &Caller,
        request: sid_proto::sid::v1::OAuth2AuthorizeRequest,
    ) -> Result<String, Failure> {
        let (client, issuer) = self.oauth.authorize_client(&request, None).await?;
        let session = self
            .installation
            .storage
            .get_session(sid_core::models::SessionId::parse(&caller.session_id)?)
            .await?
            .ok_or("the caller's session")?;
        use sid::oauth::authorization::{Authorized, BrowserAuthorization};
        use sid::oauth::consent::{Interaction, Submission, SubmittedDecision};
        let answer = match self
            .oauth
            .authorize_with(&client, &issuer, &session, request, false)
            .await?
        {
            Authorized::Code(answer) => answer,
            // The user's first authorization of the client: the host shows
            // the review itself and records their decision in process, then
            // the issuer continues the operation (authz/consent-flow.md,
            // holder consent authority).
            // A standing consent that presents held values: the host presents
            // them as the review opened them, without a decision.
            Authorized::ConsentOwed(operation) | Authorized::PresentationOwed(operation) => {
                let id = self.oauth.hold_for_consent(&operation).await?;
                let review = self
                    .oauth
                    .review_consent(
                        &self.sign_in,
                        &issuer,
                        Some(&session),
                        Interaction::InProcess,
                        id,
                    )
                    .await?;
                // One choice per claim the review shows: its value where the
                // profile has one, nothing where it has none.
                let choices: Vec<_> = review
                    .shown
                    .iter()
                    .map(|(name, value)| {
                        let sharing = match value {
                            Some(_) => sid_core::models::ClaimSharing::Static,
                            None => sid_core::models::ClaimSharing::None,
                        };
                        (name.clone(), sharing)
                    })
                    .collect();
                let chosen = |name: &str| {
                    choices.iter().any(|(n, sharing)| {
                        n == name && *sharing != sid_core::models::ClaimSharing::None
                    })
                };
                let decision = match &review.presentation {
                    Some(held) => SubmittedDecision::Present {
                        presented: held.shared.clone(),
                        attested: held.attested.clone(),
                    },
                    // Each shared value the review opened for a federation
                    // site is presented with its opening, and each approved
                    // confirmation without value with its place.
                    None => SubmittedDecision::Approve {
                        presented: review
                            .presentable
                            .iter()
                            .flat_map(|p| &p.openings)
                            .filter(|opening| chosen(&opening.name))
                            .cloned()
                            .collect(),
                        attested: review
                            .presentable
                            .iter()
                            .flat_map(|p| &p.inclusions)
                            .filter(|inclusion| chosen(&inclusion.name))
                            .cloned()
                            .collect(),
                        choices,
                        // The host invites nobody: no review asks about one.
                        link_invitation: false,
                    },
                };
                self.oauth
                    .submit_consent(
                        &self.sign_in,
                        &issuer,
                        Some(&session),
                        Interaction::InProcess,
                        Submission {
                            operation: id,
                            revision: review.operation.revision,
                            csrf: review.csrf.to_vec(),
                            decision,
                        },
                    )
                    .await?;
                match self
                    .oauth
                    .continue_operation(&self.sign_in, &issuer, Some(session), id)
                    .await?
                    .outcome
                {
                    BrowserAuthorization::Answer(answer) => answer,
                    _ => return Err("the approved authorization issued no answer".into()),
                }
            }
        };
        match answer.result {
            Some(sid_proto::sid::v1::o_auth2_authorize_response::Result::AuthorizationCode(
                code,
            )) => Ok(code),
            other => Err(format!("no authorization code: {other:?}").into()),
        }
    }

    /// The host's own account pages sign `caller` in through the account
    /// client it runs in this process: the registered confidential client,
    /// authenticating each token call with its key, over the installation's
    /// token and revocation operations, with no listener and no transport.
    /// The browser session it keeps is redeemed, refreshed and ended as one
    /// served over the network is.
    async fn account_pages_sign_in_in_process(&self, caller: &Caller) -> Result<(), Failure> {
        use sid::account_client::{AccountClient, InstallationIssuers};
        use sid_authn::application_session::{
            ApplicationClient, AuthorizationAnswer, BrowserRequest, BrowserSessions, GrantOutcome,
        };
        const PAGES: &str = ACCOUNT_PAGES;
        let storage = self.installation.storage.clone();

        // The installation registers the account client for the host's key.
        let (key, _) = sid_authn::client_key::ClientKey::generate_ed25519()?;
        let keys = sid_core::models::ClientKeySet::try_from(
            key.public_jwks()
                .ok_or("the client key has a public form")?,
        )?;
        sid_authn::system_integration::ensure_account_integration(
            storage.as_ref(),
            &self.installation.issuer,
            ISSUER,
            // The host's RustCrypto JWT provider signs no RS256: its cabinet
            // client agrees EdDSA, which its BFF then verifies exactly.
            &sid_authn::system_integration::AccountSettings::new(PAGES, keys)?
                .with_id_token_algorithm(sid_core::models::SigningAlgorithm::EdDSA),
        )
        .await?;

        let client = Arc::new(AccountClient::new(
            key,
            self.oauth.clone(),
            storage.clone(),
        )?);
        let ceremonies: Arc<dyn sid_plugin::CeremonyStateStore> = storage.clone();
        let sessions = BrowserSessions::new(
            client.clone(),
            Arc::new(sid_authn::issuer_directory::IssuerDirectory::new(Arc::new(
                InstallationIssuers::new(self.installation.issuers.clone(), storage.clone()),
            ))),
            Arc::new(sid_authn::bff_session::BffSessionStore::new(
                ceremonies,
                Duration::from_secs(3600),
                Duration::from_secs(900),
                Duration::from_secs(300),
            )),
            self.installation.revocation_cache.clone(),
            "__Host-account".to_owned(),
        );

        // The page starts a sign-in; the browser carries the authorization
        // request to the issuer, where the signed-in user approves it.
        let start = sessions.start_sign_in("/security").await?;
        let asked: BTreeMap<String, String> =
            start.authorize_url.query_pairs().into_owned().collect();
        let field = |name: &str| asked.get(name).cloned();
        let connection = client.connection().await?;
        let code = self
            .authorized(
                caller,
                sid_proto::sid::v1::OAuth2AuthorizeRequest {
                    client_id: field("client_id").ok_or("client_id")?,
                    redirect_uri: field("redirect_uri").ok_or("redirect_uri")?,
                    response_type: field("response_type").ok_or("response_type")?,
                    scope: field("scope"),
                    state: field("state"),
                    nonce: field("nonce"),
                    code_challenge: field("code_challenge"),
                    code_challenge_method: field("code_challenge_method"),
                    issuer_handle: connection.issuer_handle.clone(),
                    resource: field("resource").into_iter().collect(),
                    ..Default::default()
                },
            )
            .await?;

        // A callback without the browser's correlation secret completes
        // nothing; the browser that started the sign-in is signed in.
        let answer = |code: &str| AuthorizationAnswer {
            state: start.state.clone(),
            code: Some(code.to_owned()),
            error: None,
            iss: Some(connection.issuer.clone()),
        };
        check(
            sessions
                .complete_sign_in(None, answer(&code))
                .await
                .is_err(),
            "another browser's callback does not complete the account pages' sign-in",
        )?;
        let signed_in = sessions
            .complete_sign_in(Some(&start.browser_secret), answer(&code))
            .await?;
        check(
            signed_in.return_to == "/security",
            "the account pages' sign-in completes in process and returns where it started",
        )?;

        /// A request of the account pages for session `id`: a read, or a
        /// change echoing the session's CSRF token.
        fn page<'a>(id: &str, change: Option<&'a [u8]>) -> BrowserRequest<'a> {
            BrowserRequest {
                session: Some(id.to_owned()),
                origins: vec![PAGES.as_bytes()],
                csrf: change.into_iter().collect(),
                safe: change.is_none(),
            }
        }
        let id = signed_in.session_id.as_str();
        let session = sessions.read(&page(id, None)).await?;
        check(
            session.claims.sub == caller.profile_id.to_string(),
            "the account pages' session names the signed-in user",
        )?;

        // The grant refreshes through the same client; once the client
        // revokes it, its newest refresh token is refused.
        let held = session
            .refresh_token
            .clone()
            .ok_or("the session holds a refresh token")?;
        let refreshed = client
            .refresh(connection, held.expose_secret().to_owned())
            .await?;
        let newest = refreshed
            .refresh_token
            .clone()
            .ok_or("a refresh answers with the next refresh token")?;
        check(
            refreshed.access_token != session.access_token.expose_secret(),
            "the account client refreshes its grant in process",
        )?;
        client.revoke(connection, newest.clone()).await?;
        check(
            client.refresh(connection, newest).await.is_err(),
            "a grant the account client revoked refreshes no more",
        )?;

        // Ending the session leaves nothing to read, whatever became of the
        // grant already revoked.
        let outcome = sessions
            .end(&page(id, Some(session.csrf_token.as_bytes())))
            .await?;
        check(
            !matches!(outcome, GrantOutcome::None),
            "ending the account pages' session settles the grant it held",
        )?;
        check(
            sessions.read(&page(id, None)).await.is_err(),
            "an ended account pages' session reads nothing",
        )
    }

    /// `client_id` redeems `code` with its PKCE `verifier`.
    async fn redeem(
        &self,
        client_id: &str,
        code: &str,
        verifier: &str,
    ) -> Result<sid_proto::sid::v1::OAuth2TokenResponse, OAuthError> {
        self.token(sid_proto::sid::v1::OAuth2TokenRequest {
            grant_type: "authorization_code".into(),
            code: Some(code.to_owned()),
            redirect_uri: Some(REDIRECT.into()),
            client_id: Some(client_id.to_owned()),
            code_verifier: Some(verifier.to_owned()),
            ..Default::default()
        })
        .await
    }

    /// `client_id` exchanges `refresh_token` for new tokens.
    async fn refresh(
        &self,
        client_id: &str,
        refresh_token: &str,
    ) -> Result<sid_proto::sid::v1::OAuth2TokenResponse, OAuthError> {
        self.token(sid_proto::sid::v1::OAuth2TokenRequest {
            grant_type: "refresh_token".into(),
            refresh_token: Some(refresh_token.to_owned()),
            client_id: Some(client_id.to_owned()),
            ..Default::default()
        })
        .await
    }

    /// A token request to the installation's issuer.
    async fn token(
        &self,
        mut request: sid_proto::sid::v1::OAuth2TokenRequest,
    ) -> Result<sid_proto::sid::v1::OAuth2TokenResponse, OAuthError> {
        request.issuer_handle = self.installation.issuer.handle.to_string();
        let target = sid_authn::resource::RequestTarget {
            method: "POST".into(),
            uri: format!("{ISSUER}/oauth2/token"),
        };
        self.oauth.token(&request, None, None, None, &target).await
    }

    async fn administrator(&self, password: &[u8]) -> Result<InstallationAdministrator, Failure> {
        let (caller, _) = self.password_sign_in(ROOT, password).await?;
        Ok(self
            .authorization
            .installation_administrator(&caller)
            .await?)
    }
}

/// The next keyed call's operation context, named `key`.
async fn operation(storage: &dyn StorageBackend, key: &str) -> Result<OperationContext, Failure> {
    let period = storage
        .current_operation_period(jiff::Timestamp::now(), jiff::SignedDuration::from_hours(1))
        .await?
        .period;
    Ok(OperationContext::new(OperationKey::parse(key)?, period))
}

/// The host's own work kind, done at its first attempt.
struct Probe(WorkKind);

#[async_trait::async_trait]
impl WorkHandler for Probe {
    fn kind(&self) -> &WorkKind {
        &self.0
    }

    fn retry_schedule(&self) -> RetrySchedule {
        const RETRY: RetrySchedule = RetrySchedule::new(&[Duration::from_millis(10)]);
        RETRY
    }

    fn on_dead(&self, _: &ClaimedWork, _: &str) -> Option<NewWork> {
        None
    }

    async fn handle(&self, _: &ClaimedWork) -> WorkOutcome {
        WorkOutcome::Done(None)
    }
}

/// The host's mail transport: it records each message the engine hands it
/// instead of passing it to a provider.
#[derive(Default)]
struct HostChannel {
    sent: std::sync::Mutex<Vec<(String, RenderedMessage)>>,
}

#[async_trait::async_trait]
impl NotificationChannel for HostChannel {
    fn channel_id(&self) -> &str {
        "email"
    }

    async fn deliver(
        &self,
        recipient: &Recipient,
        message: &RenderedMessage,
    ) -> Result<DeliveryReceipt, DeliveryError> {
        self.sent
            .lock()
            .expect("the mail record")
            .push((recipient.email.clone().unwrap_or_default(), message.clone()));
        Ok(DeliveryReceipt {
            message_id: Some(uuid::Uuid::now_v7().to_string()),
            channel: "email".into(),
            timestamp: jiff::Timestamp::now(),
            provider: "host".into(),
        })
    }

    async fn health(&self) -> Result<ChannelHealth, DeliveryError> {
        Ok(ChannelHealth {
            healthy: true,
            message: None,
            last_success: None,
        })
    }
}

/// What the host turns on, each independently of the other.
#[derive(Default, Clone)]
struct Capabilities {
    /// The host's mail transport; none for a host that sends no mail.
    mail: Option<Arc<HostChannel>>,
    /// Whether the host runs a federation site.
    site: bool,
}

/// The installation's engine: the CE work it owes with the host's
/// `capabilities`, assembled by the engine library with its in-process
/// history evaluator, and the host's own `extra` handlers.
fn engine(
    served: &Served,
    capabilities: Capabilities,
    extra: Vec<Arc<dyn WorkHandler>>,
) -> Result<Engine, Failure> {
    let installation = &served.installation;
    let storage = installation.storage.clone();
    let mail = capabilities.mail.map(|channel| CeMail {
        codes: Arc::new(sid::auth_mail::CodeMail::new(
            Arc::new(served.codes()),
            Arc::new(StandardMail::over(channel)),
        )),
        magic_links: None,
        resets: None,
        invitations: None,
    });
    // The host serves no platform: its site's admission has nobody to be
    // delivered to, and the owed work ends without a call.
    let site_admissions = capabilities.site.then(|| {
        Arc::new(sid::federation_site::AdmissionPublications::new(
            Arc::new(sid::federation_site::FederationSite::new(
                storage.clone(),
                installation.key_manager.clone(),
                Arc::new(sid_fed::recipient::Recipient::new(
                    storage.clone(),
                    sid_fed::recipient::ClassicalVerdict,
                )),
                installation.organization.id,
            )),
            None,
        ))
    });
    let cascade = Arc::new(
        sid_authn::revocation_cascade::RevocationCascadeService::new(
            storage.clone(),
            installation.revocation_cache.clone(),
        ),
    );
    let CeWork {
        mut handlers,
        maintenance,
    } = CeWork::assemble(CeWorkParts {
        storage: storage.clone(),
        issuers: installation.issuers.clone(),
        revocation: installation.revocation_cache.clone(),
        event_bus: Arc::new(sid_plugin::event_bus::InProcessEventBus::new()),
        required_receivers: Vec::new(),
        history_evaluation: Some(served.history.clone()),
        issuer: ISSUER.to_owned(),
        closures: Arc::new(sid_authn::account_closure::AccountClosureService::new(
            storage.clone(),
            cascade,
        )),
        mail,
        site_admissions,
        audit_storage: sid::AuditStorage::Kept(sid::AuditRetention::default()),
        migration_deadline_days: sid::maintenance::DEFAULT_MIGRATION_DEADLINE_DAYS,
        source: "engine-package-consumer".into(),
    })
    .expect("the CE work assembles");
    // Admissions settle here, over the host's evaluator, once they are due.
    if !handlers
        .iter()
        .any(|h| h.kind().as_str() == sid_core::models::password_history::ENROLLMENT_ADMISSION_KIND)
    {
        return Err("the CE work settles enrollment admissions in the host's process".into());
    }
    handlers.extend(extra);
    Ok(Engine::new(EngineParts {
        storage,
        worker: format!("host-{}", uuid::Uuid::now_v7()),
        handlers,
        runner: RunnerConfig {
            concurrency: 2,
            lease: Duration::from_secs(30),
            scan_interval: Duration::from_millis(10),
        },
        maintenance,
    })
    .expect("the engine takes its handlers"))
}

/// Owed (pending or claimed) work of the installation that is due now, by
/// kind and state; work scheduled for later is not yet owed.
async fn due_work(storage: &dyn StorageBackend) -> Result<Vec<String>, Failure> {
    let now = jiff::Timestamp::now();
    Ok(storage
        .export_work()
        .await?
        .iter()
        .filter(|w| {
            matches!(w.record.state, WorkState::Pending | WorkState::Claimed)
                && w.record.not_before <= now
                && !owed_to_account_pages(w)
        })
        .map(|w| format!("{} ({:?})", w.record.kind.as_str(), w.record.state))
        .collect())
}

/// Whether `work` is the enrollment admission of one of `operations` as the
/// engine records it: its kind, the operation's id, the operation and its
/// owner domain in the payload, and the due time the admission sets.
/// Whether `work` is the logout the issuer owes this host's account pages.
/// They have no listener here, so after their grant ended it stays owed and
/// is retried, as for any relying party that is down; when its next attempt
/// falls due depends on the retry schedule, not on the scenario.
fn owed_to_account_pages(work: &sid_core::models::WorkSnapshot) -> bool {
    let record = &work.record;
    record.state == WorkState::Pending
        && record.kind.as_str() == "logout.backchannel"
        && record
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains(ACCOUNT_PAGES))
}

fn is_admission(
    work: &sid_core::models::WorkSnapshot,
    operations: &BTreeMap<uuid::Uuid, [u8; 32]>,
) -> bool {
    let record = &work.record;
    let Some(owner_domain) = operations.get(&record.id.0) else {
        return false;
    };
    let Ok(admission) = sid_core::models::EnrollmentAdmission::from_work(&work.payload) else {
        return false;
    };
    record.kind.as_str() == sid_core::models::password_history::ENROLLMENT_ADMISSION_KIND
        && admission.operation == record.id.0
        && admission.owner_domain == *owner_domain
        && admission.work().not_before == Some(record.not_before)
}

/// The installation's CE work (every kind but the host's own) as it stands:
/// the kinds of the completed pieces, and the operations whose enrollment
/// admission is scheduled (pending, not yet due). A logout owed to a client
/// without a logout endpoint ends cancelled. Refused when any other piece
/// ended, or is owed, otherwise than completed.
async fn ce_work_settled(
    storage: &dyn StorageBackend,
    operations: &BTreeMap<uuid::Uuid, [u8; 32]>,
) -> Result<
    (
        std::collections::BTreeSet<String>,
        std::collections::BTreeSet<uuid::Uuid>,
    ),
    Failure,
> {
    let now = jiff::Timestamp::now();
    let mut completed = std::collections::BTreeSet::new();
    let mut scheduled = std::collections::BTreeSet::new();
    for work in storage.export_work().await? {
        let record = &work.record;
        if record.kind.as_str() == WORK_KIND {
            continue;
        }
        match record.state {
            WorkState::Completed => {
                completed.insert(record.kind.as_str().to_owned());
            }
            WorkState::Pending if record.not_before > now && is_admission(&work, operations) => {
                scheduled.insert(record.id.0);
            }
            WorkState::Pending if owed_to_account_pages(&work) => {}
            // The host's clients register no back-channel logout endpoint:
            // their ended sessions' logouts are cancelled, never recorded
            // as delivered.
            WorkState::Cancelled
                if record.kind.as_str() == sid_core::models::LOGOUT_DELIVERY_KIND
                    && record.last_error.as_deref() == Some("no back-channel logout endpoint") => {}
            state => {
                return Err(format!(
                    "CE work {} ({}) stands {state:?}: {:?}",
                    record.id,
                    record.kind.as_str(),
                    record.last_error
                )
                .into());
            }
        }
    }
    Ok((completed, scheduled))
}

async fn work_state(storage: &dyn StorageBackend, work: &NewWork) -> Result<WorkState, Failure> {
    Ok(storage
        .get_work(work.id)
        .await?
        .ok_or("the work is stored")?
        .state)
}

/// The host's database at a path, with the stores a snapshot reads and
/// writes.
trait HostStore: Sized {
    async fn open(path: &Path) -> Result<Self, Failure>;
    fn backend(&self) -> Arc<dyn StorageBackend>;
    /// The password history evaluator's store in the same database.
    fn history_keys(&self) -> Arc<dyn HistoryKeyStore>;
    fn store(&self) -> Store<'_>;
}

#[cfg(feature = "sqlite")]
struct SqliteHost {
    backend: Arc<sid_storage::sqlite::SqliteBackend>,
    audit: sid_storage::sqlite::SqliteAuditLog,
    keys: Arc<sid_storage::sqlite::SqliteHistoryKeyStore>,
}

#[cfg(feature = "sqlite")]
impl HostStore for SqliteHost {
    async fn open(path: &Path) -> Result<Self, Failure> {
        let path = path.to_str().ok_or("a UTF-8 database path")?;
        let backend = Arc::new(sid_storage::sqlite::SqliteBackend::new(path).await?);
        Ok(Self {
            audit: sid_storage::sqlite::SqliteAuditLog::new(backend.pool().clone()),
            keys: Arc::new(backend.history_keys()),
            backend,
        })
    }

    fn backend(&self) -> Arc<dyn StorageBackend> {
        self.backend.clone()
    }

    fn history_keys(&self) -> Arc<dyn HistoryKeyStore> {
        self.keys.clone()
    }

    fn store(&self) -> Store<'_> {
        Store {
            storage: self.backend.as_ref(),
            audit: &self.audit,
            history_keys: self.keys.as_ref(),
        }
    }
}

/// The host's own CoordiNode database in a directory, SID's records in it.
#[cfg(feature = "coordinode")]
struct CoordinodeHost {
    backend: Arc<sid_storage::coordinode::CoordinodeBackend>,
    keys: Arc<sid_storage::coordinode::CoordinodeHistoryKeyStore>,
}

#[cfg(feature = "coordinode")]
impl HostStore for CoordinodeHost {
    async fn open(path: &Path) -> Result<Self, Failure> {
        let path = path.to_path_buf();
        let db =
            tokio::task::spawn_blocking(move || coordinode_embed::Database::open(path)).await??;
        let backend =
            Arc::new(sid_storage::coordinode::CoordinodeBackend::new(Arc::new(db)).await?);
        Ok(Self {
            keys: Arc::new(backend.history_keys()),
            backend,
        })
    }

    fn backend(&self) -> Arc<dyn StorageBackend> {
        self.backend.clone()
    }

    fn history_keys(&self) -> Arc<dyn HistoryKeyStore> {
        self.keys.clone()
    }

    fn store(&self) -> Store<'_> {
        Store {
            storage: self.backend.as_ref(),
            audit: self.backend.as_ref(),
            history_keys: self.keys.as_ref(),
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Failure> {
    // What the engine reports instead of returning (a claim or an outcome
    // its store refused) goes to the host's log.
    tracing_subscriber::fmt()
        .with_max_level(tracing_subscriber::filter::LevelFilter::WARN)
        .with_writer(std::io::stderr)
        .init();
    // The host's selection: pure-Rust primitives, JWT and TLS providers.
    sid_crypto::jwt::rustcrypto::provider()
        .install_default()
        .map_err(|_| "a JWT provider was installed before the host's")?;
    sid_crypto::tls::rustcrypto::provider()
        .install_default()
        .map_err(|_| "a TLS provider was installed before the host's")?;
    match std::env::args().nth(1).as_deref() {
        #[cfg(feature = "sqlite")]
        Some("sqlite") => run::<SqliteHost>().await,
        #[cfg(feature = "coordinode")]
        Some("coordinode") => run::<CoordinodeHost>().await,
        other => Err(format!("no host store {other:?} in this build").into()),
    }
}

async fn run<S: HostStore>() -> Result<(), Failure> {
    const PASSWORD: &[u8] = b"Embedded-Host-7Engine";
    let crypto = sid_crypto::RustCryptoPrimitives::new();
    let host = Host::new();
    let source = S::open(&host.database("source")).await?;
    let served = Served::new(
        Installation::open(source.backend(), settings(&host.master_key())).await?,
        source.history_keys(),
        &host.master_key(),
    )
    .await?;
    let storage = source.backend();
    let zkpp = zkpp_server(&served.installation, &host.database("zkpp")).await?;
    let mut client = Client::default();

    // Bootstrap: a fresh installation offers its claim; nobody registers
    // without it, and the first account registered with it administers.
    // Every password is installed with the client's proof: one without it
    // is refused.
    let claim = served
        .installation
        .admin_claim()
        .await?
        .ok_or("a fresh installation offers its claim")?;
    check(
        served
            .register(&mut client, &zkpp, GUEST, PASSWORD, None, true, Proof::Made)
            .await
            .is_err(),
        "no registration without the claim before the installation is claimed",
    )?;
    check(
        served
            .register(
                &mut client,
                &zkpp,
                ROOT,
                PASSWORD,
                Some(&claim),
                false,
                Proof::Omitted,
            )
            .await
            .is_err(),
        "a password without its proof is refused",
    )?;
    served
        .register(
            &mut client,
            &zkpp,
            ROOT,
            PASSWORD,
            Some(&claim),
            false,
            Proof::Made,
        )
        .await?;
    check(
        served.installation.admin_claim().await?.is_none(),
        "the claim closes once taken",
    )?;
    check(
        served
            .password_sign_in(ROOT, b"a wrong password")
            .await
            .is_err(),
        "a wrong password signs nobody in",
    )?;
    let administrator = served.administrator(PASSWORD).await?;
    println!("verified: the claiming account signs in with its password and administers");

    // A host serving browsers alone gives sign-in no token signer: the same
    // engine signs the account in with the session cookie, and a native
    // client is refused before any session commits.
    {
        use sid_authn::sign_in_delivery::{CeremonyClient, Delivery};
        let browser_only = SignIn::new(sign_in_parts(&served.installation, None));
        let policy = sid_authn::login_policy::FixedLoginPolicy::of(&SecurityPolicy::ce_default());
        let signed_in = password_first_factor(
            &browser_only,
            &policy,
            ROOT,
            PASSWORD,
            CeremonyClient::Browser,
        )
        .await?
        .signed_in;
        let session = storage.get_session(signed_in.session_id).await?;
        check(
            !matches!(signed_in.delivery, Delivery::Bearer { .. })
                && session.is_some_and(|s| s.browser_secret_hash.is_some()),
            "a browser-only host signs a browser in with its cookie, without a token signer",
        )?;
        refused(
            browser_only.serves(CeremonyClient::Native),
            |e| matches!(e, sid::sign_in::SignInError::BearerNotServed),
            "a browser-only host refuses a native client",
        )?;
        drop(browser_only);
    }

    // A registered user without the role is refused administration.
    served
        .register(&mut client, &zkpp, GUEST, PASSWORD, None, true, Proof::Made)
        .await?;
    let passwords = storage
        .list_credentials_by_type(sid_core::models::CredentialType::Opaque, None, 10)
        .await?;
    check(
        passwords.len() == 2
            && passwords
                .iter()
                .all(|c| c.policy_evidence != sid_core::models::PolicyEvidence::Unverified),
        "each installed password carries the evidence of its verified proof",
    )?;
    served
        .password_change_replaces_sessions(&mut client, &zkpp)
        .await?;
    let (guest, guest_token) = served.password_sign_in(GUEST, PASSWORD).await?;
    served.account_pages_sign_in_in_process(&guest).await?;
    check(
        served
            .authorization
            .installation_administrator(&guest)
            .await
            .is_err(),
        "a signed-in user without the role administers nothing",
    )?;

    // A keyed command repeated after a lost answer gets its first result.
    let request = || sid_proto::sid::v1::authz::CreateRoleRequest {
        project_id: Some(ProjectId::SYSTEM.into()),
        name: "editor".into(),
        description: None,
        permissions: vec!["documents.write".into()],
    };
    let create = operation(storage.as_ref(), "create-editor").await?;
    let first = served
        .authorization
        .create_role(&administrator, create.clone(), request())
        .await?
        .role
        .ok_or("the created role")?;
    let replayed = served
        .authorization
        .create_role(&administrator, create.clone(), request())
        .await?;
    check(
        replayed.role.as_ref().map(|r| &r.id) == Some(&first.id),
        "a repeated keyed command answers with its first result",
    )?;

    // While its sign-in is live, a user without the role creates neither a
    // project nor a machine user: refused for its role.
    let denied = |e: &CallerError| matches!(e, CallerError::Denied);
    refused(
        served
            .projects
            .create_project(
                &guest,
                operation(storage.as_ref(), "guest-project").await?,
                CreateProjectRequest {
                    name: "denied".into(),
                    ..Default::default()
                },
            )
            .await,
        |e| matches!(e, ProjectError::Caller(e) if denied(e)),
        "a user without the role creates no project",
    )?;
    refused(
        served
            .machines
            .create_machine_user(
                &guest,
                operation(storage.as_ref(), "guest-machine").await?,
                CreateMachineUserRequest {
                    project_id: Some(ProjectId::SYSTEM.into()),
                    display_name: "denied".into(),
                    ..Default::default()
                },
            )
            .await,
        |e| matches!(e, MachineError::Caller(e) if denied(e)),
        "a user without the role creates no machine user",
    )?;

    // Revocation: the guest's sessions end and its token stops at once.
    let (root, _) = served.password_sign_in(ROOT, PASSWORD).await?;
    served
        .admin
        .revoke_all_sessions(
            &root,
            operation(storage.as_ref(), "revoke-guest").await?,
            sid_proto::sid::v1::RevokeAllSessionsRequest {
                profile_id: Some(guest.profile_id.into()),
            },
        )
        .await?;
    let guest_claims = served
        .jwt
        .validate_access_token(guest_token.expose_secret())?;
    check(
        sid_authn::caller::check_revocation(&served.installation.revocation_cache, &guest_claims)
            .await?,
        "a revoked session's token is refused",
    )?;

    // Projects and machine identities: the administrator creates a project
    // and a machine user in it.
    let project = served
        .projects
        .create_project(
            &root,
            operation(storage.as_ref(), "create-project").await?,
            CreateProjectRequest {
                name: "orders".into(),
                ..Default::default()
            },
        )
        .await?;
    let machine = served
        .machines
        .create_machine_user(
            &root,
            operation(storage.as_ref(), "create-machine").await?,
            CreateMachineUserRequest {
                project_id: project.id.clone(),
                display_name: "orders-worker".into(),
                ..Default::default()
            },
        )
        .await?
        .machine_user
        .ok_or("the created machine user")?;
    let added = served
        .machines
        .add_machine_credential(
            &root,
            operation(storage.as_ref(), "machine-secret").await?,
            AddMachineCredentialRequest {
                machine_user_id: machine.id.clone(),
                credential_type: MachineCredentialType::ClientSecret as i32,
                ..Default::default()
            },
        )
        .await?;
    let kid = added.credential.ok_or("the added credential")?.kid;
    let api = &served.installation.authorization_api;
    refused(
        served
            .machine_token(&machine.client_id, &added.client_secret)
            .await,
        |e| {
            matches!(
                e,
                OAuthError::Target(sid_authn::target::TargetRefusal::NotPermitted)
            )
        },
        "a machine user without access to a resource gets no token for it",
    )?;
    served
        .projects
        .set_resource_access(
            &root,
            operation(storage.as_ref(), "machine-access").await?,
            SetResourceAccessRequest {
                client_id: machine.client_id.clone(),
                resource_id: Some(api.id.into()),
                scopes: vec![sid_core::models::authz::AUTHZ_CHECK.into()],
            },
        )
        .await?;
    let issued = served
        .machine_token(&machine.client_id, &added.client_secret)
        .await?;
    let verifier = sid_authn::resource_token::ResourceTokenVerifier::new(
        served.installation.issuers.clone(),
        served.installation.issuer.clone(),
        api.indicator.clone(),
    )
    .await?;
    let machine_claims = verifier.verify(&issued.access_token).await?;
    // The resource's verifier holds the installation's issuers: it lets go
    // before the host closes the store.
    drop(verifier);
    let machine_id: sid_ids::MachineUserId = sid_ids_proto::required(machine.id.as_ref())?;
    check(
        machine_claims.sub == machine_id.to_string()
            && !sid_authn::caller::check_revocation(
                &served.installation.revocation_cache,
                &machine_claims,
            )
            .await?,
        "the machine user's own token verifies at the resource as the machine user",
    )?;
    refused(
        served
            .machine_token(&machine.client_id, "not-the-secret")
            .await,
        |e| matches!(e, OAuthError::ClientRefused),
        "a wrong client secret gets no token",
    )?;
    // Revoking the credential stops its issued token and every new one.
    served
        .machines
        .revoke_machine_credential(
            &root,
            RevokeMachineCredentialRequest {
                machine_user_id: machine.id.clone(),
                kid: kid.clone(),
            },
        )
        .await?;
    check(
        sid_authn::caller::check_revocation(&served.installation.revocation_cache, &machine_claims)
            .await?,
        "a revoked machine credential stops its issued token",
    )?;
    refused(
        served
            .machine_token(&machine.client_id, &added.client_secret)
            .await,
        |e| matches!(e, OAuthError::ClientRefused),
        "a revoked machine credential obtains no new token",
    )?;

    // Device keys: the owner's own sign-in enrolls a new device's key through
    // the ceremony and rotates it with both keys' proofs; a proof by another
    // key binds nothing, a revoked sign-in starts nothing, and a revoked key
    // is no longer live.
    let issuer = served.installation.issuer.canonical_url.clone();
    let first_key = DeviceKey::ed25519(
        include_bytes!("../keys/device_a_ed25519_private.pem"),
        include_str!("../keys/device_a_ed25519_public.pem"),
    )?;
    let second_key = DeviceKey::ed25519(
        include_bytes!("../keys/device_b_ed25519_private.pem"),
        include_str!("../keys/device_b_ed25519_public.pem"),
    )?;
    let owner = KeyCaller::from(&root);
    let enroll = || StartDeviceEnrollmentRequest {
        purpose: DeviceEnrollmentPurpose::Enroll as i32,
        device_type: sid_proto::sid::v1::identity::DeviceType::Desktop as i32,
        display_name: Some("Laptop".into()),
        ..Default::default()
    };
    refused(
        served
            .devices
            .start_enrollment(
                &mut LocalAccess(&guest),
                &KeyCaller::from(&guest),
                &issuer,
                enroll(),
            )
            .await,
        |e| matches!(e, DeviceKeyError::Denied),
        "a revoked sign-in starts no device-key ceremony",
    )?;
    let challenge = served
        .devices
        .start_enrollment(&mut LocalAccess(&root), &owner, &issuer, enroll())
        .await?;
    let finish = |proof: String| FinishDeviceEnrollmentRequest {
        enrollment_id: challenge.enrollment_id.clone(),
        proof,
        ..Default::default()
    };
    refused(
        served
            .devices
            .finish_enrollment(
                &mut LocalAccess(&root),
                &owner,
                Some(operation(storage.as_ref(), "enroll-foreign").await?),
                finish(second_key.proof(
                    &challenge,
                    &issuer,
                    "enroll",
                    &first_key.thumbprint()?,
                )?),
            )
            .await,
        |e| matches!(e, DeviceKeyError::Proof(_)),
        "a proof by another key binds nothing",
    )?;
    served
        .devices
        .finish_enrollment(
            &mut LocalAccess(&root),
            &owner,
            Some(operation(storage.as_ref(), "enroll-device").await?),
            finish(first_key.proof(&challenge, &issuer, "enroll", &first_key.thumbprint()?)?),
        )
        .await?;
    let device = challenge.device_id.clone();
    // The thumbprint of the device's live key; none when it has no live
    // key, any other failure fails the run.
    let live_key = || async {
        match served
            .devices
            .get_attestation(
                &mut LocalAccess(&root),
                &owner,
                GetDeviceAttestationRequest {
                    device_id: device.clone(),
                },
            )
            .await
        {
            Ok(a) => Ok::<_, Failure>(Some(sid_authn::device_key_proof::stored_key_thumbprint(
                &a.public_jwk,
            )?)),
            Err(DeviceKeyError::NoAttestation(_)) => Ok(None),
            Err(e) => Err(format!("device key: {e:?}").into()),
        }
    };
    check(
        live_key().await? == Some(first_key.thumbprint()?),
        "the enrolled device's live key is the proven one",
    )?;
    let rotation = served
        .devices
        .start_enrollment(
            &mut LocalAccess(&root),
            &owner,
            &issuer,
            StartDeviceEnrollmentRequest {
                purpose: DeviceEnrollmentPurpose::Rotate as i32,
                device_id: device.clone(),
                ..Default::default()
            },
        )
        .await?;
    let next = second_key.thumbprint()?;
    served
        .devices
        .rotate_key(
            &mut LocalAccess(&root),
            &owner,
            Some(operation(storage.as_ref(), "rotate-device").await?),
            RotateDeviceKeyRequest {
                enrollment_id: rotation.enrollment_id.clone(),
                new_key_proof: second_key.proof(&rotation, &issuer, "rotate-new", &next)?,
                current_key_proof: first_key.proof(&rotation, &issuer, "rotate-current", &next)?,
                ..Default::default()
            },
        )
        .await?;
    check(
        live_key().await? == Some(next),
        "a rotation approved by the current key installs the new one",
    )?;
    served
        .devices
        .revoke_key(
            &mut LocalAccess(&root),
            &owner,
            Some(operation(storage.as_ref(), "revoke-device").await?),
            RevokeDeviceKeyRequest {
                device_id: device.clone(),
            },
        )
        .await?;
    check(
        live_key().await?.is_none(),
        "a revoked device key is no longer live",
    )?;

    // OAuth: a public application's client gets an authorization code under
    // the administrator's sign-in, redeems it once with its PKCE verifier,
    // and refreshes; a redeemed code and a rotated refresh token are refused.
    let app = served
        .projects
        .create_application(
            &root,
            operation(storage.as_ref(), "create-app").await?,
            sid_proto::sid::v1::CreateApplicationRequest {
                project_id: project.id.clone(),
                name: "orders-app".into(),
                client: Some(sid_proto::sid::v1::ClientRoleSettings {
                    r#type: sid_proto::sid::v1::ApplicationType::Spa as i32,
                    redirect_uris: vec![REDIRECT.into()],
                    // This host selects RustCrypto, whose JWT provider signs
                    // no RS256: the client agrees EdDSA for its ID tokens.
                    id_token_signed_response_alg:
                        sid_proto::sid::v1::IdTokenSigningAlgorithm::Eddsa.into(),
                    ..Default::default()
                }),
                resource: Some(sid_proto::sid::v1::ResourceRoleSettings {
                    indicator: API.into(),
                    scopes: vec!["orders.read".into()],
                }),
                ..Default::default()
            },
        )
        .await?
        .response
        .application
        .ok_or("the created application")?;
    let api_resource = app.resource.ok_or("the application's resource")?;
    let app = app.client.ok_or("the application's client")?;
    served
        .projects
        .set_resource_access(
            &root,
            operation(storage.as_ref(), "app-access").await?,
            SetResourceAccessRequest {
                client_id: app.client_id.clone(),
                resource_id: api_resource.id.clone(),
                scopes: vec!["orders.read".into()],
            },
        )
        .await?;
    let verifier = {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
    };
    let nonce = uuid::Uuid::now_v7().to_string();
    let code = served
        .authorization_code(&root, &app.client_id, &verifier, &nonce)
        .await?;
    let redeemed = served.redeem(&app.client_id, &code, &verifier).await?;
    // The access token is for the API (its audience), issued to the
    // requesting client; the ID token is for the client (its audience),
    // with the request's nonce and the same subject (RFC 9068 §3, OIDC Core
    // §3.1.3.7).
    let api_tokens = sid_authn::resource_token::ResourceTokenVerifier::new(
        served.installation.issuers.clone(),
        served.installation.issuer.clone(),
        sid_core::models::ResourceIndicator::parse(API)?,
    )
    .await?;
    let access = api_tokens.verify(&redeemed.access_token).await?;
    check(
        access.client_id.as_deref() == Some(app.client_id.as_str()),
        "the access token verifies at the API, issued to the requesting client",
    )?;
    let id_token = redeemed.id_token.as_deref().ok_or("an ID token")?;
    // The client's own validation (OIDC Core §3.1.3.7): the issuer's
    // signature in the algorithm the client agreed (never the token
    // header's), `iss`, an ID token, for this client, with its nonce.
    check(
        app.id_token_signed_response_alg
            == i32::from(sid_proto::sid::v1::IdTokenSigningAlgorithm::Eddsa),
        "the client keeps the EdDSA it agreed",
    )?;
    let id_claims = served
        .installation
        .issuers
        .verifier(&served.installation.issuer)
        .await?
        .validate_id_token(
            id_token,
            &app.client_id,
            &nonce,
            sid_core::models::SigningAlgorithm::EdDSA,
        )?;
    check(
        id_claims.sub == access.sub,
        "the ID token validates for the client with its nonce and the access token's subject",
    )?;
    let invalid_grant = |e: &OAuthError| matches!(e, OAuthError::Token { error, .. } if *error == TokenError::InvalidGrant);
    let rotated = redeemed.refresh_token.clone().ok_or("a refresh token")?;
    let second = served.refresh(&app.client_id, &rotated).await?;
    let current = second
        .refresh_token
        .clone()
        .ok_or("a rotated refresh token")?;
    check(current != rotated, "a refresh rotates the refresh token")?;
    let refreshed = api_tokens.verify(&second.access_token).await?;
    check(
        refreshed.client_id == access.client_id && refreshed.sub == access.sub,
        "a refresh keeps the grant's target, client and subject",
    )?;
    drop(api_tokens);
    // A client that lost the answer retries within the rotation's grace
    // window and is answered; after it, the rotated token is a replay.
    served.refresh(&app.client_id, &rotated).await?;
    println!("verified: a refresh retried within its grace window is answered");
    tokio::time::sleep(Duration::from_secs(
        (sid_core::models::refresh_token::DEFAULT_GRACE_WINDOW_SECS + 1).try_into()?,
    ))
    .await;
    refused(
        served.refresh(&app.client_id, &rotated).await,
        invalid_grant,
        "a rotated refresh token presented after its grace window is refused",
    )?;
    refused(
        served.refresh(&app.client_id, &current).await,
        invalid_grant,
        "the replay ends its family: the current refresh token is refused too",
    )?;
    refused(
        served.redeem(&app.client_id, &code, &verifier).await,
        invalid_grant,
        "a redeemed code is refused",
    )?;
    let fresh_code = served
        .authorization_code(&root, &app.client_id, &verifier, &nonce)
        .await?;
    refused(
        served
            .redeem(&app.client_id, &fresh_code, "not-the-verifier")
            .await,
        invalid_grant,
        "a code redeemed with a wrong PKCE verifier is refused",
    )?;

    // A second factor: the guest signs in again, enrolls a TOTP
    // authenticator under that sign-in and receives recovery codes; from then
    // on its password alone completes no sign-in, a wrong or spent code
    // completes none, the next code does, and a recovery code is spent once.
    // The login policy in force, which enrollment, binding and sign-in all
    // read: the CE baseline makes MFA optional, so setup is voluntary and the
    // enabled protection is not skippable.
    let policy = sid_authn::login_policy::FixedLoginPolicy::of(&SecurityPolicy::ce_default());
    let (guest, guest_token) = served.password_sign_in(GUEST, PASSWORD).await?;
    let enroller = Enroller::Session(guest.clone());
    let totp = served
        .factors
        .totp_enrollment_start(&served.sign_in, &policy, &enroller)
        .await?;
    let enrollment_code = sid_authn::generate_current_totp(&totp.shared_secret);
    let enrolled = served
        .factors
        .totp_enrollment_finish(&served.sign_in, &policy, &enroller, &enrollment_code)
        .await?;
    check(
        !enrolled.recovery_codes.is_empty(),
        "a first second factor comes with recovery codes",
    )?;
    let failed = |e: &SecondFactorError| matches!(e, SecondFactorError::AuthenticationFailed);
    let pending = served
        .password_first_factor(&policy, GUEST, PASSWORD)
        .await?;
    check(
        !pending.second_factors.is_empty(),
        "under optional MFA, once TOTP is enabled the password alone completes no sign-in",
    )?;
    // A policy requiring MFA asks an account without a factor to enroll one,
    // not for a factor it does not have.
    let required = sid_authn::login_policy::FixedLoginPolicy::of(&{
        let mut policy = SecurityPolicy::ce_default();
        policy.auth.mfa_enforcement = sid_core::models::security_policy::MfaEnforcement::Required;
        policy
    });
    let unenrolled = served
        .password_first_factor(&required, ROOT, PASSWORD)
        .await?;
    check(
        unenrolled.second_factors.is_empty() && !unenrolled.enrollable_factors.is_empty(),
        "under required MFA an account without a factor is offered its enrollment",
    )?;
    let pending_session = || async {
        Ok::<_, Failure>(
            served
                .installation
                .storage
                .get_session(pending.signed_in.session_id)
                .await?
                .ok_or("the pending sign-in")?,
        )
    };
    refused(
        served
            .factors
            .verify_totp(
                &served.sign_in,
                &policy,
                FactorCaller::Pending(
                    pending_session().await?,
                    sid_authn::sign_in_delivery::CeremonyClient::Native,
                ),
                None,
                None,
                "000000",
            )
            .await,
        failed,
        "a wrong TOTP code completes no sign-in",
    )?;
    refused(
        served
            .factors
            .verify_totp(
                &served.sign_in,
                &policy,
                FactorCaller::Pending(
                    pending_session().await?,
                    sid_authn::sign_in_delivery::CeremonyClient::Native,
                ),
                None,
                None,
                &enrollment_code,
            )
            .await,
        failed,
        "the code spent by the enrollment completes no sign-in",
    )?;
    let completed = served
        .factors
        .verify_totp(
            &served.sign_in,
            &policy,
            FactorCaller::Pending(
                pending_session().await?,
                sid_authn::sign_in_delivery::CeremonyClient::Native,
            ),
            None,
            None,
            &sid_authn::generate_next_totp(&totp.shared_secret),
        )
        .await?;
    // This policy requires no passkey, so the code completes the sign-in.
    let sid::second_factor::PendingOutcome::SignedIn(completed) = completed else {
        return Err("a TOTP code owing no passkey completes the sign-in".into());
    };
    let (second_factor, second_token) = served.bearer(completed.delivery)?;
    let second_claims = served
        .jwt
        .validate_access_token(second_token.expose_secret())?;
    check(
        second_factor.profile_id == guest.profile_id
            && second_claims.amr.iter().any(|m| m == "otp"),
        "the next code completes the sign-in with the second factor recorded",
    )?;
    // The authenticator is lost: a password sign-in awaiting it is offered
    // the recovery codes, one completes it with `mca` recorded, and a retry
    // of that completion, whose answer was lost, spends nothing more.
    let lost = served
        .password_first_factor(&policy, GUEST, PASSWORD)
        .await?;
    check(
        lost.second_factors
            .contains(&(sid_proto::sid::v1::StepUpMethod::RecoveryCode as i32)),
        "a sign-in awaiting an enabled factor is offered the recovery codes",
    )?;
    let lost_session = served
        .installation
        .storage
        .get_session(lost.signed_in.session_id)
        .await?
        .ok_or("the pending sign-in")?;
    let codes = &enrolled.recovery_codes;
    let recover = |pending: sid_core::models::Session, code: &str| {
        let code = code.to_owned();
        let policy = &policy;
        let served = &served;
        async move {
            served
                .factors
                .verify_recovery_code(
                    &served.sign_in,
                    policy,
                    FactorCaller::Pending(
                        pending,
                        sid_authn::sign_in_delivery::CeremonyClient::Native,
                    ),
                    None,
                    None,
                    &code,
                )
                .await
        }
    };
    let recovered = recover(lost_session.clone(), &codes[0]).await?;
    let (recovered_caller, recovered_token) =
        served.bearer(recovered.signed_in.ok_or("the completed sign-in")?.delivery)?;
    let recovered_claims = served
        .jwt
        .validate_access_token(recovered_token.expose_secret())?;
    check(
        recovered_caller.profile_id == guest.profile_id
            && recovered_claims.amr.iter().any(|m| m == "mca")
            && recovered.remaining == i32::try_from(codes.len() - 1)?,
        "a recovery code completes the pending sign-in, recorded as mca, spent",
    )?;
    // The host retries with the pending context it still holds: the same
    // session and token, whatever code it presents, and nothing spent.
    let again = recover(lost_session, &codes[1]).await?;
    let (_, again_token) =
        served.bearer(again.signed_in.ok_or("the delivered sign-in")?.delivery)?;
    check(
        again.session_id == recovered.session_id
            && again_token.expose_secret() == recovered_token.expose_secret()
            && again.remaining == i32::try_from(codes.len() - 1)?,
        "a retried completion receives the committed sign-in and spends nothing",
    )?;
    // A recovery code is spent once on a signed-in session.
    let signed_in_session = served
        .installation
        .storage
        .get_session(sid_core::models::SessionId::parse(&guest.session_id)?)
        .await?
        .ok_or("the guest's session")?;
    let step_up = |code: &str| {
        let code = code.to_owned();
        let session = signed_in_session.clone();
        let policy = &policy;
        let served = &served;
        async move {
            served
                .factors
                .verify_recovery_code(
                    &served.sign_in,
                    policy,
                    FactorCaller::StepUp(session),
                    None,
                    None,
                    &code,
                )
                .await
        }
    };
    let spent = step_up(&codes[1]).await?;
    check(
        spent.signed_in.is_none() && spent.remaining == i32::try_from(codes.len() - 2)?,
        "the retry spent no code: the next one is spent, one fewer remains",
    )?;
    refused(
        step_up(&codes[1]).await,
        failed,
        "a spent recovery code is refused",
    )?;
    drop(guest_token);

    // A passkey: the guest binds one under its two-factor sign-in and from
    // then on signs in with it alone, naming its account or letting the
    // authenticator name it; an assertion that does not verify signs in
    // nobody.
    let mut key = sid_authn::webauthn::soft_authenticator::SoftAuthenticator::new(ISSUER, RP_ID);
    let options = served
        .passkeys
        .registration_start(&served.sign_in, &policy, &second_factor)
        .await?;
    served
        .passkeys
        .registration_finish(
            &served.sign_in,
            &policy,
            &second_factor,
            sid_proto::sid::v1::WebAuthnRegistrationFinishRequest {
                credential: key.register(&options.options),
                label: Some("Laptop".into()),
            },
        )
        .await?;
    for principal in [Some(GUEST), None] {
        let signed_in = served.passkey_sign_in(&mut key, principal).await?;
        check(
            signed_in.second_factors.is_empty(),
            "a user-verified passkey completes the sign-in without another factor",
        )?;
        let (passkey_caller, passkey_token) = served.bearer(signed_in.signed_in.delivery)?;
        let claims = served
            .jwt
            .validate_access_token(passkey_token.expose_secret())?;
        check(
            passkey_caller.profile_id == guest.profile_id
                && claims.amr.iter().any(|m| m == "hwk" || m == "swk"),
            "the passkey signs in its own account with the key method recorded",
        )?;
    }
    key.behavior.corrupt_signature = true;
    refused(
        served.passkey_sign_in(&mut key, Some(GUEST)).await,
        |e| matches!(e, PasskeyError::AuthenticationFailed),
        "an assertion whose signature does not verify signs in nobody",
    )?;
    key.behavior.corrupt_signature = false;

    // The same engine in a host without a relying party, as one reached only
    // at an IP address: no passkey is named or started, and the guest's
    // password goes on to the authenticator, never past the enrolled factors.
    {
        let domainless = SignIn::new(SignInParts {
            passkeys: false,
            ..sign_in_parts(&served.installation, Some(served.jwt.clone()))
        });
        check(
            domainless.sign_in_methods(GUEST, false)?.available_methods == ["opaque"],
            "a host without a relying party offers the password alone",
        )?;
        let passkeys = Passkeys::new(
            None,
            storage.clone(),
            served.installation.key_manager.clone(),
        );
        refused(
            passkeys
                .registration_start(&domainless, &policy, &second_factor)
                .await,
            |e| {
                matches!(
                    e,
                    PasskeyError::SignIn(sid::sign_in::SignInError::PasskeysNotConfigured)
                )
            },
            "a host without a relying party starts no passkey registration",
        )?;
        let owed = password_first_factor(
            &domainless,
            &policy,
            GUEST,
            PASSWORD,
            sid_authn::sign_in_delivery::CeremonyClient::Native,
        )
        .await?
        .second_factors;
        check(
            owed.contains(&(sid_proto::sid::v1::StepUpMethod::Totp as i32))
                && !owed.contains(&(sid_proto::sid::v1::StepUpMethod::Webauthn as i32)),
            "a host without a relying party asks for the authenticator, not the passkey",
        )?;
    }

    // The CE work the installation committed so far (event relays of the
    // registrations, the guest's session revocation) is settled by the CE
    // handlers the engine assembles; the host's own work, which no handler
    // of this run takes, stays pending through the drain.
    let kind = WorkKind::new(WORK_KIND)?;
    let work = NewWork::new(kind.clone(), vec![]);
    storage.enqueue_work(&work).await?;
    check(
        due_work(storage.as_ref()).await?.len() > 1,
        "the installation owes CE work besides the host's",
    )?;
    // The first start sends no mail and runs no federation site: the CE work
    // assembles without either and settles everything owed so far.
    let running = engine(&served, Capabilities::default(), vec![])?.start();
    until(
        "the CE handlers settle the CE work",
        async || due_work(storage.as_ref()).await,
        |owed| owed.len() == 1,
    )
    .await?;
    running.drain().await?;
    let (completed, scheduled) = ce_work_settled(storage.as_ref(), &client.operations).await?;
    check(
        completed.contains(sid_core::models::event::EVENT_RELAY_KIND)
            && completed.contains(sid_core::models::SESSION_REVOCATION_KIND),
        &format!(
            "the CE handlers complete every piece of CE work the installation owes: {completed:?}"
        ),
    )?;
    // Each new account's registration has an enrollment admission, settled
    // once the operation can no longer commit; until then it is scheduled,
    // and it travels with the installation. The claim's registrations admit
    // no new account.
    check(
        client.operations.len() == 4
            && client.claiming.len() == 2
            && scheduled.iter().eq(client
                .operations
                .keys()
                .filter(|operation| !client.claiming.contains(operation))),
        &format!(
            "each new account's registration leaves exactly its enrollment admission scheduled \
             ({} operations, {} of the claim, {} scheduled)",
            client.operations.len(),
            client.claiming.len(),
            scheduled.len()
        ),
    )?;
    check(
        work_state(storage.as_ref(), &work).await? == WorkState::Pending,
        "a drain keeps pending work",
    )?;
    check(
        tokio::spawn(async { 7 }).await? == 7,
        "the host's runtime stays usable after the drain",
    )?;

    // Restart: the host closes its installation and database and reopens
    // them; the same installation opens, its work still pending.
    let organization = served.installation.organization.clone();
    let issuer = served.installation.issuer.clone();
    served.close().await;
    drop((storage, source, zkpp));
    let source = S::open(&host.database("source")).await?;
    // A lost master is reported as the master to restore: the open writes
    // no substitute, and putting the original back opens the installation.
    let master = std::fs::read(host.master_key())?;
    std::fs::remove_file(host.master_key())?;
    refused(
        Installation::open(source.backend(), settings(&host.master_key())).await,
        |e| {
            matches!(
                e,
                sid::InstallationError::FieldKeys(
                    sid_authn::field_keys::FieldKeyError::MasterMissing { .. }
                )
            )
        },
        "a lost master is reported, never replaced",
    )?;
    check(
        !host.master_key().exists(),
        "no substitute master is written",
    )?;
    std::fs::write(host.master_key(), &master)?;
    let reopened = Served::new(
        Installation::open(source.backend(), settings(&host.master_key())).await?,
        source.history_keys(),
        &host.master_key(),
    )
    .await?;
    check(
        reopened.installation.organization == organization
            && reopened.installation.issuer == issuer,
        "a restart reopens the same installation",
    )?;
    check(
        work_state(source.backend().as_ref(), &work).await? == WorkState::Pending,
        "pending work survives the restart",
    )?;
    // Mail turned on alone: a requested sign-in code goes out as SID's
    // standard message on the host's own channel, to the bound mailbox.
    let channel = Arc::new(HostChannel::default());
    let (_, code) = reopened
        .codes()
        .request_otp(
            sid_authn::otp::OtpPurpose::SignIn,
            GUEST,
            sid_authn::otp::CodeDestination::Email(MAILBOX),
        )
        .await?;
    let running = engine(
        &reopened,
        Capabilities {
            mail: Some(channel.clone()),
            site: false,
        },
        vec![],
    )?
    .start();
    tokio::time::timeout(Duration::from_secs(10), async {
        while channel
            .sent
            .lock()
            .map(|sent| sent.is_empty())
            .unwrap_or(true)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(|_| "the engine hands the owed code mail to the host's channel")?;
    let drained: Drained = running.drain().await?;
    {
        let sent = channel.sent.lock().expect("the mail record");
        let [(to, message)] = sent.as_slice() else {
            return Err(format!("one code mail was owed, {} sent", sent.len()).into());
        };
        check(
            to == MAILBOX
                && message.subject.as_deref() == Some(format!("Your code: {code}").as_str())
                && message.body.contains(&code)
                && message
                    .body_text
                    .as_deref()
                    .is_some_and(|t| t.contains(&code)),
            "the host's channel receives SID's standard code mail for the bound mailbox",
        )?;
    }

    // Snapshot: exported from the drained engine, imported into an
    // uninitialized store without serving, verified and opened as the same
    // authority; an initialized store takes no archive.
    let key = ArchiveKey::from_bytes(&[7; 32])?;
    let sealed = sid::snapshot::export(&drained, source.store(), &key, &crypto).await?;
    let target = S::open(&host.database("target")).await?;
    sid::snapshot::import(target.store(), &sealed, &key, &crypto).await?;
    check(
        sid::snapshot::verify(source.store(), target.store())
            .await?
            .passed,
        "the restored store equals its source",
    )?;
    check(
        sid::snapshot::import(source.store(), &sealed, &key, &crypto)
            .await
            .is_err(),
        "an initialized store takes no archive",
    )?;
    reopened.close().await;
    let restored = Served::new(
        Installation::open(target.backend(), settings(&host.master_key())).await?,
        target.history_keys(),
        &host.master_key(),
    )
    .await?;
    check(
        restored.installation.organization == organization
            && restored.installation.issuer == issuer,
        "the restored installation opens as the same authority",
    )?;

    // The restored installation: its pending work runs once its engine
    // starts, its administrator signs in with the same password, and a keyed
    // command repeated there answers with what the source recorded.
    let target_storage = target.backend();
    // The federation site turned on alone: the work assembles with it and
    // settles what the installation owes.
    let running = engine(
        &restored,
        Capabilities {
            mail: None,
            site: true,
        },
        vec![Arc::new(Probe(kind))],
    )?
    .start();
    until(
        "the restored engine completes the work the source left pending",
        async || Ok(target_storage.get_work(work.id).await?),
        |record| {
            record
                .as_ref()
                .is_some_and(|r| r.state == WorkState::Completed)
        },
    )
    .await?;
    running.drain().await?;
    check(
        due_work(target_storage.as_ref()).await?.is_empty(),
        "the restored installation owes no due work",
    )?;
    check(
        ce_work_settled(target_storage.as_ref(), &client.operations)
            .await?
            .1
            == scheduled,
        "the restored installation keeps the source's scheduled work, every other piece completed",
    )?;
    let administrator = restored.administrator(PASSWORD).await?;
    // Revocations made before the snapshot hold after the restore: the
    // credential and the device key are restored revoked.
    let (restored_root, _) = restored.password_sign_in(ROOT, PASSWORD).await?;
    let credentials = restored
        .machines
        .list_machine_credentials(
            &restored_root,
            ListMachineCredentialsRequest {
                machine_user_id: machine.id.clone(),
            },
        )
        .await?
        .credentials;
    check(
        credentials
            .iter()
            .any(|c| c.kid == kid && c.status == MachineCredentialStatus::Revoked as i32),
        "the restored installation keeps the machine credential revoked",
    )?;
    check(
        sid_authn::caller::check_revocation(
            &restored.installation.revocation_cache,
            &machine_claims,
        )
        .await?,
        "the restored installation stops the revoked credential's token",
    )?;
    refused(
        restored
            .machine_token(&machine.client_id, &added.client_secret)
            .await,
        |e| matches!(e, OAuthError::ClientRefused),
        "the restored installation issues no token for the revoked credential",
    )?;
    let restored_owner = KeyCaller::from(&restored_root);
    let bindings = restored
        .devices
        .list_attestations(
            &mut LocalAccess(&restored_root),
            &restored_owner,
            ListDeviceAttestationsRequest {
                profile_id: Some(restored_root.profile_id.into()),
            },
        )
        .await?
        .attestations;
    check(
        bindings
            .iter()
            .filter(|b| b.device_id == device)
            .all(|b| b.status == DeviceAttestationStatus::Revoked as i32)
            && bindings.iter().any(|b| b.device_id == device),
        "the restored installation keeps the device's keys revoked",
    )?;
    refused(
        restored
            .devices
            .get_attestation(
                &mut LocalAccess(&restored_root),
                &restored_owner,
                GetDeviceAttestationRequest {
                    device_id: device.clone(),
                },
            )
            .await,
        |e| matches!(e, DeviceKeyError::NoAttestation(_)),
        "the restored device has no live key",
    )?;
    let again = restored
        .authorization
        .create_role(&administrator, create, request())
        .await?;
    check(
        again.role.as_ref().map(|r| &r.id) == Some(&first.id),
        "a keyed command repeated after the restore answers with its recorded result",
    )?;
    restored.close().await;
    println!("verified: embedded engine consumer");
    Ok(())
}
