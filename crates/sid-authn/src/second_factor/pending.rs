// SPDX-License-Identifier: AGPL-3.0-only
//! A sign-in's pending second-factor context, for any authenticated account
//! type: the credential its first factor proved, its completion into a full
//! session once a second factor verified, and the redelivery of a committed
//! completion to the same context after a lost response. The host commits
//! and delivers the session as every one of its sign-ins does; this module
//! decides what a completion may commit and what may be delivered again.

use async_trait::async_trait;
use jiff::Timestamp;
use sid_core::models::session::AuthLevel;
use sid_core::models::{
    BrowserSecretHash, Credential, CredentialFence, OperationKey, PrincipalAssignmentFence,
    RevocationReason, Session, SessionEnd, SessionId, SignInProof, UpstreamLinkFence,
};
use sid_keys::KeyManager;
use sid_plugin::{CredentialStore, GrantStore, OperationResultStore};

use super::{FactorOwner, FactorSpend};
use crate::browser_session::{BrowserCookie, BrowserCsrf};
use crate::challenge_store::{ChallengeStore, ChallengeStoreError};
use crate::login_policy::{LoginDecision, LoginRequirements, Unmet};
use crate::sealed_secret::SealedSecretError;
use crate::sign_in_delivery::{CeremonyClient, RetainedDelivery, SignedIn};

/// The namespace of second-factor completions, whose results are their
/// deliveries sealed for a lost response.
pub const SECOND_FACTOR_NAMESPACE: &str = "second-factor-sign-in";

/// The method a second-factor completion records.
pub const SECOND_FACTOR_METHOD: &str = "complete_second_factor";

/// Why a pending context's step gave no result.
#[derive(Debug, thiserror::Error)]
pub enum PendingError {
    /// The pending context, or the session a completion delivered, has
    /// ended.
    #[error("the sign-in has ended")]
    SessionEnded,
    /// The credential the first factor proved changed, or the context ended
    /// under a concurrent completion: nothing commits, the sign-in starts
    /// again.
    #[error("the sign-in's proof or context changed")]
    Fenced,
    /// The completed authentication does not meet the requirements in force.
    #[error("a step-up is required: {0:?}")]
    StepUp(Unmet),
    /// The account no longer signs in, or a completion of this context was
    /// presented by another client; one answer whatever the reason.
    #[error("authentication failed")]
    AuthenticationFailed,
    /// A retained delivery could not be sealed or opened.
    #[error("retained delivery: {0}")]
    Sealed(#[from] SealedSecretError),
    /// A name this module builds was refused.
    #[error("{0}")]
    Internal(String),
    #[error(transparent)]
    State(#[from] ChallengeStoreError),
    #[error("store: {0}")]
    Store(#[from] sid_core::Error),
}

/// What a pending context's first factor proved: a credential (its id and
/// the SHA-256 of the data it held then), the link of the account an
/// upstream provider verified, or the principal assignment a trusted
/// issuer's evidence resolved the account by, with the continuation that
/// admitted sign-in was returning to. Only this form is read: a
/// context kept in another lives at most one sign-in's lifetime, and the
/// sign-in it belongs to starts again.
#[derive(serde::Serialize, serde::Deserialize)]
enum FirstFactorProof {
    Credential {
        credential: uuid::Uuid,
        digest: [u8; 32],
    },
    UpstreamLink(UpstreamLinkFence),
    Assignment {
        assignment: PrincipalAssignmentFence,
        continuation: String,
    },
}

/// What a pending context's first factor established: what it proved (none
/// for a first factor that proved no credential of the account), whether
/// the decision that kept the context owes an anomaly rule's step-up, and
/// the application whose requirements made that decision (none: the
/// organization's), which every later reading of the requirements for this
/// context uses. All belong to this context and live as long as it does.
#[derive(serde::Serialize, serde::Deserialize)]
struct KeptFirstFactor {
    proof: Option<FirstFactorProof>,
    requires_anomaly_step_up: bool,
    client_id: Option<String>,
}

/// Whether `credential` is the one `(id, digest)` names, holding the same
/// data.
fn proves<O>((id, digest): (uuid::Uuid, [u8; 32]), credential: &Credential<O>) -> bool {
    use sha2::Digest;
    let held: [u8; 32] = sha2::Sha256::digest(credential.data.expose()).into();
    credential.id.0 == id && held == digest
}

/// What a pending context's first factor proved, as its completion commits
/// under it: the credential as it holds now, or the upstream link or the
/// assignment, which the commit checks still holds.
#[derive(Debug, Clone)]
pub enum FirstFactorFence {
    Credential(CredentialFence),
    UpstreamLink(UpstreamLinkFence),
    Assignment(PrincipalAssignmentFence),
}

impl FirstFactorFence {
    /// The proof the completion's session commits under.
    pub fn proof(&self) -> SignInProof<'_> {
        match self {
            Self::Credential(fence) => SignInProof::Credential(fence),
            Self::UpstreamLink(link) => SignInProof::UpstreamLink(link),
            Self::Assignment(assignment) => SignInProof::Assignment(*assignment),
        }
    }
}

/// A further factor verified for a pending context whose sign-in still owed
/// a registration then: kept with the context so the registration may follow
/// and the factor is not asked again. A factor a single-use code pays for
/// keeps the prepared spend, which commits only with the completion of this
/// context (the passkey the factor lets it register, and its session) or
/// not at all: until then the code is not spent and the factor authorizes
/// nothing outside this context. Sealed in its store; never printed.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct KeptFactor {
    methods: Vec<String>,
    level: AuthLevel,
    spend: Option<FactorSpend>,
}

/// What each pending context's first factor proved, keyed by the context:
/// its completion commits only while that proof still holds. With it, the
/// further factor a context verified before it owed only a registration.
pub struct FirstFactorProofs {
    proofs: ChallengeStore<KeptFirstFactor>,
    factors: ChallengeStore<KeptFactor>,
    /// The passkey each context's own registration binds, named before it
    /// is bound: a repeated Finish of that context finds its own passkey,
    /// never one another context registered for the account.
    registrations: ChallengeStore<sid_core::models::CredentialId>,
}

impl FirstFactorProofs {
    pub fn new(
        ceremonies: std::sync::Arc<dyn sid_plugin::CeremonyStateStore>,
        keys: std::sync::Arc<dyn KeyManager>,
        ttl: std::time::Duration,
    ) -> Self {
        Self {
            proofs: ChallengeStore::new(
                ceremonies.clone(),
                keys.clone(),
                "first-factor-proof",
                ttl,
            ),
            factors: ChallengeStore::new(
                ceremonies.clone(),
                keys.clone(),
                "pending-verified-factor",
                ttl,
            ),
            registrations: ChallengeStore::new(ceremonies, keys, "pending-registration", ttl),
        }
    }

    /// Name `passkey` as the one `pending`'s own registration binds, before
    /// it is bound; `false` when it could not be kept, and nothing may be
    /// bound then. A stop between the two leaves a name of a passkey that
    /// does not exist, which completes nothing.
    pub async fn registers<O>(
        &self,
        pending: &Session<O>,
        passkey: sid_core::models::CredentialId,
    ) -> Result<bool, PendingError> {
        Ok(self
            .registrations
            .insert_until(&pending.id.into_uuid().into(), &passkey, pending.expires_at)
            .await?)
    }

    /// Whether `pending`'s own registration bound its passkey: the one it
    /// named is an active credential of its account in `credentials`.
    pub async fn registered<O: PartialEq + Copy + Send + Sync>(
        &self,
        credentials: &dyn CredentialStore<Owner = O>,
        pending: &Session<O>,
    ) -> Result<bool, PendingError> {
        let Some(named) = self
            .registrations
            .read(&pending.id.into_uuid().into())
            .await?
        else {
            return Ok(false);
        };
        Ok(credentials
            .get_credential(named)
            .await?
            .is_some_and(|c| c.profile_id == pending.profile_id && c.status.is_active()))
    }

    /// Keep `factor`, verified for `pending`, with the spend of the code that
    /// pays for it, if any, for as long as the context lives; `false` when
    /// it could not be kept. Nothing is spent here: the spend commits with
    /// the context's completion. A retry keeps its own verification again.
    pub async fn keep_factor<O>(
        &self,
        pending: &Session<O>,
        factor: &CompletingFactor<'_>,
        spend: Option<&FactorSpend>,
    ) -> Result<bool, PendingError> {
        let kept = KeptFactor {
            methods: factor.methods.iter().map(|m| (*m).to_owned()).collect(),
            level: factor.level,
            spend: spend.cloned(),
        };
        // A repeated verification of the same context replaces what it kept:
        // the context's one completion spends exactly one code.
        Ok(self
            .factors
            .insert_until(&pending.id.into_uuid().into(), &kept, pending.expires_at)
            .await?)
    }

    /// `pending`'s authentication with the further factor kept for it, if
    /// any, and the spend that factor's code owes the completion: what the
    /// context has proved so far, and what its completion must still pay.
    pub async fn proved<O: Clone>(
        &self,
        pending: &Session<O>,
    ) -> Result<(Session<O>, Option<FactorSpend>), PendingError> {
        let Some(kept) = self.factors.read(&pending.id.into_uuid().into()).await? else {
            return Ok((pending.clone(), None));
        };
        Ok((
            CompletingFactor {
                methods: kept.methods.iter().map(String::as_str).collect(),
                level: kept.level,
            }
            .completes(pending),
            kept.spend,
        ))
    }

    /// Whether the further factor kept for `pending`, if any, still holds in
    /// `credentials`: its credential active and as it was when it proved. A
    /// factor revoked or replaced since lets the context register nothing,
    /// and its completion commits nothing.
    pub async fn kept_factor_holds<O: Copy + Send + Sync>(
        &self,
        credentials: &dyn CredentialStore<Owner = O>,
        pending: &Session<O>,
    ) -> Result<(), PendingError> {
        let Some(spend) = self
            .factors
            .read(&pending.id.into_uuid().into())
            .await?
            .and_then(|kept| kept.spend)
        else {
            return Ok(());
        };
        let holds = credentials
            .get_credential(spend.spend.credential)
            .await?
            .is_some_and(|c| {
                c.status.is_active()
                    && bool::from(subtle::ConstantTimeEq::ct_eq(
                        c.data.expose(),
                        spend.spend.read.as_slice(),
                    ))
            });
        if holds {
            Ok(())
        } else {
            Err(PendingError::Fenced)
        }
    }

    /// Keep the credential `pending`'s first factor proved (none for a
    /// first factor that proved no credential of the account), and whether
    /// the decision owes an anomaly rule's step-up, for as long as the
    /// context lives; `false` when it could not be kept, and the context
    /// must not be delivered (a completion that finds none completes
    /// nothing).
    pub async fn keep<O>(
        &self,
        pending: &Session<O>,
        proved_by: Option<&CredentialFence>,
        requires_anomaly_step_up: bool,
    ) -> Result<bool, PendingError> {
        use sha2::Digest;
        let proof = proved_by.map(|fence| FirstFactorProof::Credential {
            credential: fence.id.0,
            digest: sha2::Sha256::digest(fence.data.expose()).into(),
        });
        self.insert(pending, proof, requires_anomaly_step_up, None)
            .await
    }

    /// Keep `link`, which an upstream sign-in resolved `pending`'s account
    /// by, as [`Self::keep`] keeps a credential.
    pub async fn keep_upstream<O>(
        &self,
        pending: &Session<O>,
        link: &UpstreamLinkFence,
        requires_anomaly_step_up: bool,
    ) -> Result<bool, PendingError> {
        let proof = Some(FirstFactorProof::UpstreamLink(link.clone()));
        self.insert(pending, proof, requires_anomaly_step_up, None)
            .await
    }

    /// Keep `assignment`, which an admitted sign-in returning to
    /// `continuation` for the application `client_id` (none: under the
    /// organization's requirements) resolved `pending`'s account by, as
    /// [`Self::keep`] keeps a credential.
    pub async fn keep_admitted<O>(
        &self,
        pending: &Session<O>,
        assignment: PrincipalAssignmentFence,
        (continuation, client_id): (&str, Option<&str>),
        requires_anomaly_step_up: bool,
    ) -> Result<bool, PendingError> {
        let proof = Some(FirstFactorProof::Assignment {
            assignment,
            continuation: continuation.to_owned(),
        });
        self.insert(
            pending,
            proof,
            requires_anomaly_step_up,
            client_id.map(str::to_owned),
        )
        .await
    }

    async fn insert<O>(
        &self,
        pending: &Session<O>,
        proof: Option<FirstFactorProof>,
        requires_anomaly_step_up: bool,
        client_id: Option<String>,
    ) -> Result<bool, PendingError> {
        let kept = KeptFirstFactor {
            proof,
            requires_anomaly_step_up,
            client_id,
        };
        Ok(self
            .proofs
            .insert_until(&pending.id.into_uuid().into(), &kept, pending.expires_at)
            .await?)
    }

    /// Whether the decision that kept `pending` owes an anomaly rule's
    /// step-up. A context whose record is gone has ended: nothing continues
    /// it.
    pub async fn requires_anomaly_step_up<O>(
        &self,
        pending: &Session<O>,
    ) -> Result<bool, PendingError> {
        Ok(self
            .proofs
            .read(&pending.id.into_uuid().into())
            .await?
            .ok_or(PendingError::SessionEnded)?
            .requires_anomaly_step_up)
    }

    /// The application whose requirements decided `pending` (none: the
    /// organization's). A context whose record is gone has ended.
    pub async fn deciding_client<O>(
        &self,
        pending: &Session<O>,
    ) -> Result<Option<String>, PendingError> {
        Ok(self
            .proofs
            .read(&pending.id.into_uuid().into())
            .await?
            .ok_or(PendingError::SessionEnded)?
            .client_id)
    }

    /// The continuation `pending`'s admitted sign-in was returning to;
    /// `None` for a context its own first factor started, or one ended.
    pub async fn admitted_continuation<O>(
        &self,
        pending: &Session<O>,
    ) -> Result<Option<String>, PendingError> {
        Ok(
            match self.proofs.read(&pending.id.into_uuid().into()).await? {
                Some(KeptFirstFactor {
                    proof: Some(FirstFactorProof::Assignment { continuation, .. }),
                    ..
                }) => Some(continuation),
                _ => None,
            },
        )
    }

    /// What `pending`'s first factor proved: the credential, while it still
    /// holds in `credentials`, or the upstream link or the assignment, which
    /// the commit checks.
    /// It commits with what the context completes, as in a sign-in that
    /// needs no second factor. A credential replaced or revoked since
    /// completes nothing (`Fenced`), and a context whose proof is gone has
    /// ended.
    pub async fn fence<O: Copy + Send + Sync>(
        &self,
        credentials: &dyn CredentialStore<Owner = O>,
        pending: &Session<O>,
    ) -> Result<Option<FirstFactorFence>, PendingError> {
        let proof = self
            .proofs
            .read(&pending.id.into_uuid().into())
            .await?
            .ok_or(PendingError::SessionEnded)?
            .proof;
        let (id, digest) = match proof {
            None => return Ok(None),
            Some(FirstFactorProof::Assignment { assignment, .. }) => {
                return Ok(Some(FirstFactorFence::Assignment(assignment)));
            }
            Some(FirstFactorProof::UpstreamLink(link)) => {
                return Ok(Some(FirstFactorFence::UpstreamLink(link)));
            }
            Some(FirstFactorProof::Credential { credential, digest }) => (credential, digest),
        };
        let credential = credentials
            .get_credentials_by_profile(pending.profile_id, None)
            .await?
            .into_iter()
            .find(|c| c.status.is_active() && proves((id, digest), c))
            .ok_or(PendingError::Fenced)?;
        Ok(Some(FirstFactorFence::Credential(CredentialFence {
            id: credential.id,
            data: credential.data,
        })))
    }
}

/// A pending second-factor context as its client proves it, whether or not
/// it has completed: the context names the completion whose result a retry
/// after a lost response receives, and nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompletedContext {
    /// The sign-in page's context: the hash of its cookie's secret and the
    /// CSRF token it was given (both checked by the browser adapter).
    Browser {
        secret: BrowserSecretHash,
        csrf: String,
    },
    /// A native client's context and the application key a fresh proof of
    /// this request bound to it, when the client proves one.
    Native {
        pending: SessionId,
        key: Option<String>,
    },
}

impl CompletedContext {
    /// The context `client` completes `pending` from, with the key
    /// `native_key` a native client proved; `None` for a browser context
    /// that holds no cookie binding.
    pub fn of<O>(
        pending: &Session<O>,
        client: CeremonyClient,
        native_key: Option<&str>,
    ) -> Option<Self> {
        match client {
            CeremonyClient::Browser => Some(Self::Browser {
                secret: pending.browser_secret_hash?,
                csrf: pending.browser_csrf.as_ref().map(BrowserCsrf::encode)?,
            }),
            CeremonyClient::Native => Some(Self::Native {
                pending: pending.id,
                key: native_key.map(str::to_owned),
            }),
        }
    }

    /// The key of the completion this context names at `issuer`: a browser
    /// context's by its operation's CSRF token, so the page finds its result
    /// whichever cookie it holds after a lost answer.
    fn key(&self, issuer: &str) -> Result<OperationKey, PendingError> {
        let key = match self {
            Self::Browser { csrf, .. } => browser_completion_key(issuer, csrf),
            Self::Native { pending, .. } => format!("native:{pending}"),
        };
        OperationKey::parse(&key)
            .map_err(|e| PendingError::Internal(format!("name a second-factor completion: {e}")))
    }

    /// What a retry must present again: the pending context's own cookie
    /// for a browser (its CSRF token names the record), the application key
    /// a native client proved.
    fn inputs(&self) -> Vec<u8> {
        match self {
            Self::Browser { secret, .. } => secret.as_bytes().to_vec(),
            Self::Native { key, .. } => key.as_deref().unwrap_or_default().as_bytes().to_vec(),
        }
    }
}

/// The key of a browser completion at `issuer` whose pending context the
/// page held with the CSRF token `csrf`. It names the record only; the
/// record still answers only the cookie it binds or the one its own commit
/// installed.
fn browser_completion_key(issuer: &str, csrf: &str) -> String {
    crate::browser_session::BrowserCsrf::operation_key("second-factor completion", issuer, csrf)
}

/// Whether `session`, a full session whose cookie a browser presents with
/// the CSRF token `csrf` of a pending context, is the one that context's
/// completion at this issuer installed: its retained result names
/// `session` and the cookie it delivered is the one `session` holds. Only
/// that result may then be answered again (with no cookie set and no
/// effect); any other session, or none, answers nothing.
pub async fn installed_by_completion<H: PendingSignInHost>(
    host: &H,
    csrf: &str,
    session: &Session<H::Owner>,
) -> Result<bool, H::Error> {
    let completed = CompletedContext::Browser {
        secret: match session.browser_secret_hash {
            Some(secret) => secret,
            None => return Ok(false),
        },
        csrf: csrf.to_owned(),
    };
    let Some(record) = host
        .operations()
        .get_operation_result(SECOND_FACTOR_NAMESPACE, &completed.key(host.issuer())?)
        .await
        .map_err(PendingError::from)?
    else {
        return Ok(false);
    };
    let delivery = RetainedDelivery::open(
        host.keys(),
        &sealing_context(host.issuer(), &completed)?,
        &record.completion.result,
    )
    .await
    .map_err(PendingError::from)?;
    Ok(delivery.deadline > Timestamp::now() && delivery.installed(host.cookie(), session))
}

/// The keyed completion a session commits with: its delivery sealed for a
/// lost response, redelivered to the same context and to no other.
pub struct RetainedCompletion {
    pub namespace: &'static str,
    pub method: &'static str,
    pub completion_key: OperationKey,
    /// The sealing context: this completion at this issuer.
    pub context: String,
    /// The latest end of the completion's redelivery: the pending context's
    /// end. The host's commit ends it no later than the session it stores.
    pub deadline: Timestamp,
    /// What a retry must present again.
    pub inputs: Vec<u8>,
}

/// What the host commits: the full session `admitted` completing `pending`,
/// which ends with `end` in the same commit, spending `spend` and storing
/// the passkey `binds` registered, while `proved_by` and the policy it is
/// held to still hold, with `retained`'s completion when given.
pub struct Completion<'a, O> {
    pub pending: &'a Session<O>,
    pub end: SessionEnd,
    pub admitted: crate::sign_in_security::AdmittedSession<O>,
    pub client: CeremonyClient,
    pub native_key: Option<&'a str>,
    pub proved_by: Option<FirstFactorFence>,
    pub spend: Option<FactorSpend>,
    pub binds: Option<Credential<O>>,
    pub retained: Option<RetainedCompletion>,
}

/// Why the host's commit of a completion gave no session.
pub enum CommitError<E> {
    /// The pending context ended, under a concurrent completion among
    /// others, or the proof or policy it commits under changed.
    Fenced,
    /// Any other refusal or failure, returned as is.
    Other(E),
}

impl<E> From<E> for CommitError<E> {
    fn from(e: E) -> Self {
        Self::Other(e)
    }
}

/// What a pending-context host supplies. One value serves one request.
#[async_trait]
pub trait PendingSignInHost: Send + Sync {
    /// The account a sign-in authenticates.
    type Owner: FactorOwner;
    /// A refusal or failure of the host, returned as is.
    type Error: Send + From<PendingError>;

    fn credentials(&self) -> &dyn CredentialStore<Owner = Self::Owner>;
    fn grants(&self) -> &dyn GrantStore<Owner = Self::Owner>;
    fn operations(&self) -> &dyn OperationResultStore;
    fn keys(&self) -> &dyn KeyManager;
    fn cookie(&self) -> &BrowserCookie;
    fn proofs(&self) -> &FirstFactorProofs;
    /// The issuer completions are sealed to.
    fn issuer(&self) -> &str;

    /// The login requirements in force for `owner` now, with the protection
    /// its credentials establish.
    /// `client_id` names the application whose requirements apply (none:
    /// the organization's).
    async fn requirements(
        &self,
        owner: Self::Owner,
        client_id: Option<&str>,
    ) -> Result<LoginRequirements, Self::Error>;

    /// Whether `owner` may still sign in.
    async fn can_sign_in(&self, owner: Self::Owner) -> Result<bool, Self::Error>;

    /// Commit `completion` and deliver its session's credential to its
    /// client, as every sign-in of this authority is committed and
    /// delivered.
    async fn commit(
        &self,
        completion: Completion<'_, Self::Owner>,
    ) -> Result<SignedIn, CommitError<Self::Error>>;

    /// Whether the bearer credential `delivery` retained for `session` may
    /// be handed out again: its access token not replaced and stopped, its
    /// first refresh generation still the session's current one.
    async fn bearer_deliverable(
        &self,
        delivery: &RetainedDelivery,
        session: &Session<Self::Owner>,
    ) -> Result<bool, Self::Error>;

    /// Record `owner`'s completed sign-in from `ip_address` as evidence for
    /// later sign-ins.
    async fn record_completed(&self, owner: Self::Owner, ip_address: Option<std::net::IpAddr>);
}

/// The verified factor that completes a pending context: the methods it
/// records (RFC 8176), one for a code, a passkey's key method with `pop`
/// and, user-verified, `mfa`; and the level it reaches, at least the
/// multi-factor level. A higher level (a user-verifying passkey reaches
/// Elevated) holds as a step-up's time-bound elevation does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletingFactor<'a> {
    pub methods: Vec<&'a str>,
    pub level: AuthLevel,
}

impl<'a> From<&'a str> for CompletingFactor<'a> {
    fn from(method: &'a str) -> Self {
        Self {
            methods: vec![method],
            level: AuthLevel::Standard,
        }
    }
}

impl CompletingFactor<'_> {
    /// `pending`'s authentication as this factor completes it.
    pub fn completes<O: Clone>(&self, pending: &Session<O>) -> Session<O> {
        let mut completed = pending.clone();
        completed.assurance_level = completed.assurance_level.max(AuthLevel::Standard);
        // A level above the multi-factor one holds for a step-up's window
        // only; an elevation held already at a higher level is kept.
        if self.level >= AuthLevel::Elevated {
            let now = Timestamp::now();
            let held = completed
                .elevation
                .filter(|e| e.until > now)
                .map(|e| e.level);
            if held.is_none_or(|held| self.level >= held) {
                completed.elevation = Some(sid_core::models::session::Elevation {
                    level: self.level,
                    until: now
                        + jiff::SignedDuration::from_mins(
                            sid_core::models::session::ELEVATION_TTL_MINUTES,
                        ),
                });
            }
        }
        for method in &self.methods {
            if !completed.amr.iter().any(|m| m == method) {
                completed.amr.push((*method).to_string());
            }
        }
        completed
    }

    /// Whether `requirements` admit `pending` completed by this factor at
    /// `now`, by the same decision as [`LoginRequirements::decide`].
    pub fn meets<O: Clone>(
        &self,
        requirements: &LoginRequirements,
        pending: &Session<O>,
        now: Timestamp,
    ) -> bool {
        matches!(
            requirements.decide(&self.completes(pending), now),
            LoginDecision::Allow { .. }
        )
    }
}

/// The requirements in force now for `pending`'s account when `pending`
/// completed by the second factor `factor` would meet them; the step-up they
/// ask otherwise. A factor spent on the completion is checked here before it
/// is spent.
pub async fn second_factor_requirements<H: PendingSignInHost>(
    host: &H,
    pending: &Session<H::Owner>,
    factor: &CompletingFactor<'_>,
) -> Result<LoginRequirements, H::Error> {
    let now = Timestamp::now();
    let requirements = current_requirements(host, pending).await?;
    let completed = factor.completes(pending);
    // A factor that leaves only an owed passkey registration is accepted:
    // it is kept and the registration follows it.
    if !factor.meets(&requirements, pending, now)
        && !only_registration_left(&requirements, &completed, now)
    {
        return Err(PendingError::StepUp(requirements.unmet(&completed, now)).into());
    }
    Ok(requirements)
}

/// `judging`, the verification of a single-use code offered as the factor
/// `factor` completing `pending`, in the order every authority keeps: a
/// locked-out account has nothing judged and learns nothing of the
/// requirements; the requirements in force must accept the code's method
/// and the first factor must still hold, both before the code is judged, so
/// no spend is prepared that its completion cannot commit; then the code is
/// judged within the account's sign-in budget, a wrong one (`is_wrong`)
/// counted against the account and `client_ip`. Nothing is spent here: the
/// spend commits with the completion, which checks all of it again. The
/// outer error is the host's refusal; the inner result is the judgement's.
pub async fn judge_single_use_code<H, R, T, E>(
    host: &H,
    rules: &R,
    pending: &Session<H::Owner>,
    factor: &CompletingFactor<'_>,
    client_ip: Option<std::net::IpAddr>,
    judging: impl std::future::Future<Output = Result<T, E>>,
    is_wrong: impl FnOnce(&E) -> bool,
) -> Result<Result<T, E>, H::Error>
where
    H: PendingSignInHost,
    R: crate::sign_in_security::SignInSecurityHost<
            Owner = H::Owner,
            Error = crate::sign_in_security::SignInRefusal,
        >,
    H::Error: From<crate::sign_in_security::SignInRefusal>,
{
    crate::sign_in_security::refuse_if_locked(rules, &pending.profile_id).await?;
    second_factor_requirements(host, pending, factor).await?;
    first_factor_fence(host, pending).await?;
    Ok(crate::sign_in_security::judged_within_budget(
        rules,
        &pending.profile_id,
        client_ip,
        judging,
        is_wrong,
    )
    .await?)
}

/// What `pending`'s first factor proved, while it still holds.
pub async fn first_factor_fence<H: PendingSignInHost>(
    host: &H,
    pending: &Session<H::Owner>,
) -> Result<Option<FirstFactorFence>, H::Error> {
    Ok(host.proofs().fence(host.credentials(), pending).await?)
}

/// `pending` as it stands now when it is still a live context of its
/// account; otherwise the context `client` proves, which may only receive
/// again the sign-in its completion committed.
pub async fn live_pending<O: PartialEq + Send + Sync>(
    grants: &dyn GrantStore<Owner = O>,
    pending: Session<O>,
    client: CeremonyClient,
    native_key: Option<&str>,
) -> Result<Result<Session<O>, CompletedContext>, PendingError> {
    let live = grants.get_session(pending.id).await?.filter(|s| {
        s.profile_id == pending.profile_id && s.awaits_second_factor() && !s.is_expired()
    });
    match live {
        Some(live) => Ok(Ok(live)),
        None => CompletedContext::of(&pending, client, native_key)
            .map(Err)
            .ok_or(PendingError::SessionEnded),
    }
}

/// The sealing context of a completion's delivery: the completion
/// `completed` names at `issuer`.
fn sealing_context(issuer: &str, completed: &CompletedContext) -> Result<String, PendingError> {
    Ok(format!(
        "second-factor-sign-in:{}:{}",
        issuer,
        completed.key(issuer)?.as_str()
    ))
}

/// Complete `pending` with the verified second factor `factor` (RFC 8176):
/// the requirements in force now are met by the completed authentication,
/// the first factor's credential still holds, the pending context ends
/// exactly once and the account gets its session with a new credential,
/// delivered to `client` (with the refresh generation bound to `native_key`
/// when it proved one); the factor's `spend` commits with that session or
/// not at all. A completion that loses to a concurrent one of the same
/// context is answered with the one that committed.
pub async fn complete_second_factor<H: PendingSignInHost>(
    host: &H,
    pending: Session<H::Owner>,
    factor: impl Into<CompletingFactor<'_>>,
    client: CeremonyClient,
    native_key: Option<&str>,
    spend: Option<FactorSpend>,
) -> Result<PendingOutcome, H::Error> {
    let factor = factor.into();
    let owner = pending.profile_id;
    if !host.can_sign_in(owner).await? {
        return Err(PendingError::AuthenticationFailed.into());
    }
    // A factor that meets the authentication of an account that still owes
    // a passkey is kept with the context: the registration is the next
    // step, and the factor is not asked again. A code it spends is not spent
    // now: its spend is kept with the factor and commits with the context's
    // completion, so a stop before that leaves the code unspent.
    let now = Timestamp::now();
    let requirements = current_requirements(host, &pending).await?;
    let completed_by = factor.completes(&pending);
    // A factor too weak for the step-up the decision owes completes nothing,
    // whatever the policy alone would accept.
    if !owed_step_up_answered(host, &pending, &completed_by).await? {
        return Err(PendingError::StepUp(owed_step_up()).into());
    }
    if !factor.meets(&requirements, &pending, now)
        && only_registration_left(&requirements, &completed_by, now)
    {
        if !host
            .proofs()
            .keep_factor(&pending, &factor, spend.as_ref())
            .await?
        {
            return Err(PendingError::Internal("keep the verified factor".into()).into());
        }
        return Ok(PendingOutcome::RegisterPasskey);
    }
    // The delivery commits with the session, sealed to the context the
    // client completed from, and is kept while either may still be used: a
    // retry of that context after a lost response receives it again.
    let completed = CompletedContext::of(&pending, client, native_key);
    let mut spend = spend;
    let mut decided_again = false;
    loop {
        let requirements = second_factor_requirements(host, &pending, &factor).await?;
        // The last attempt spends the factor itself; an earlier one a copy.
        let attempt_spend = if decided_again {
            spend.take()
        } else {
            spend.clone()
        };
        match commit_completion(
            host,
            &pending,
            factor.completes(&pending),
            client,
            native_key,
            &requirements,
            (attempt_spend, None),
            completed.as_ref(),
        )
        .await?
        {
            Some(signed_in) => {
                // Recorded from the address the rules judged at the first factor.
                host.record_completed(owner, pending.ip_address).await;
                return Ok(PendingOutcome::SignedIn(signed_in));
            }
            None => {
                // A concurrent completion of this context committed first.
                if let Some(completed) = &completed
                    && let Some(signed_in) = redeliver_second_factor(host, completed).await?
                {
                    return Ok(PendingOutcome::SignedIn(signed_in));
                }
                // A policy written after the decision fenced the commit: the
                // completion is decided once more under the policy in force
                // now, which refuses it with its own reason or fences it again.
                if decided_again
                    || current_requirements(host, &pending).await?.fence == requirements.fence
                {
                    return Err(PendingError::Fenced.into());
                }
                decided_again = true;
            }
        }
    }
}

/// The requirements in force now for `pending`, read for the application
/// whose requirements decided it (none: the organization's), with the
/// protection the account's credentials establish.
async fn current_requirements<H: PendingSignInHost>(
    host: &H,
    pending: &Session<H::Owner>,
) -> Result<LoginRequirements, H::Error> {
    let client = host.proofs().deciding_client(pending).await?;
    host.requirements(pending.profile_id, client.as_deref())
        .await
}

/// What a pending context's verified factor led to: its sign-in completed,
/// or the passkey registration that is its one next step.
pub enum PendingOutcome {
    SignedIn(SignedIn),
    RegisterPasskey,
}

/// Whether `session`, a pending context's authentication so far, meets the
/// requirements except an owed passkey registration.
fn only_registration_left<O>(
    requirements: &LoginRequirements,
    session: &Session<O>,
    now: Timestamp,
) -> bool {
    requirements.authentication_met(session, now)
        && requirements.unmet(session, now).only_enrollment()
}

/// Whether `proved`, what `pending` has proved so far, answers the anomaly
/// rule's step-up its decision owes, if it owes one: by the same criterion
/// the rules apply, the multi-factor level. A registration adds no level, so
/// it never answers it.
async fn owed_step_up_answered<H: PendingSignInHost>(
    host: &H,
    pending: &Session<H::Owner>,
    proved: &Session<H::Owner>,
) -> Result<bool, H::Error> {
    Ok(!host.proofs().requires_anomaly_step_up(pending).await?
        || crate::sign_in_security::answers_anomaly_step_up(proved.assurance_level))
}

/// Whether the one next step of a sign-in not kept yet is registering the
/// passkey its account owes: `first`, its authentication, meets everything
/// else, and no anomaly rule asks a second factor first
/// (`requires_anomaly_step_up`). [`may_register_passkey`] decides the same
/// for a kept one, with what it has proved since.
pub fn registration_comes_next<O>(
    requirements: &LoginRequirements,
    first: &Session<O>,
    requires_anomaly_step_up: bool,
    now: Timestamp,
) -> bool {
    only_registration_left(requirements, first, now)
        && (!requires_anomaly_step_up
            || crate::sign_in_security::answers_anomaly_step_up(first.assurance_level))
}

/// The step-up an anomaly rule's step-up still owed asks: a second factor.
fn owed_step_up() -> crate::login_policy::Unmet {
    crate::login_policy::Unmet {
        amr: vec!["mfa".to_owned()],
        ..Default::default()
    }
}

/// Whether `pending` may register the passkey its sign-in owes now: its
/// authentication so far (with a factor kept for it) meets everything but
/// that registration, and answers an anomaly rule's step-up its decision
/// owes. A registration may not stand in for a factor the account's
/// protection, the policy or the rules still ask first. A kept factor that
/// no longer holds (its credential revoked or changed, a code's set spent
/// elsewhere meanwhile) allows nothing: the factor is verified again.
pub async fn may_register_passkey<H: PendingSignInHost>(
    host: &H,
    pending: &Session<H::Owner>,
) -> Result<bool, H::Error> {
    Ok(matches!(
        judge_registration(host, pending).await?,
        JudgedRegistration::Owed
    ))
}

/// What a pending context's proofs say of the passkey registration, under
/// the requirements in force.
enum JudgedRegistration {
    /// It is the one step left.
    Owed,
    /// It is not the next step: the decision on the same reading.
    NotNext(LoginDecision),
    /// A kept factor no longer holds: it is verified again first.
    FactorGone,
}

/// Judge `pending`'s registration on one reading of the requirements and of
/// what the context proved.
async fn judge_registration<H: PendingSignInHost>(
    host: &H,
    pending: &Session<H::Owner>,
) -> Result<JudgedRegistration, H::Error> {
    match host
        .proofs()
        .kept_factor_holds(host.credentials(), pending)
        .await
    {
        Ok(()) => {}
        Err(PendingError::Fenced) => return Ok(JudgedRegistration::FactorGone),
        Err(e) => return Err(e.into()),
    }
    let requirements = current_requirements(host, pending).await?;
    let (proved, _) = host.proofs().proved(pending).await?;
    let now = Timestamp::now();
    if only_registration_left(&requirements, &proved, now)
        && owed_step_up_answered(host, pending, &proved).await?
    {
        return Ok(JudgedRegistration::Owed);
    }
    Ok(JudgedRegistration::NotNext(
        requirements.decide(&proved, now),
    ))
}

/// Whether `pending`'s own registration bound the passkey it named: a
/// repeated Finish of that context, its answer lost, may then complete it;
/// a passkey another context registered for the account may not.
pub async fn registered_own_passkey<H: PendingSignInHost>(
    host: &H,
    pending: &Session<H::Owner>,
) -> Result<bool, H::Error>
where
    H::Owner: PartialEq + Copy,
{
    Ok(host
        .proofs()
        .registered(host.credentials(), pending)
        .await?)
}

/// What a pending context that starts a passkey registration is answered.
pub enum RegistrationStart {
    /// The registration is owed: it starts.
    Register,
    /// Its own registration bound the passkey already, its answer lost: the
    /// step-up still owed.
    StepUpOwed(Unmet),
    /// It owes no registration.
    NotOwed,
}

/// Decide what starting a registration means for `pending` now.
pub async fn registration_start<H: PendingSignInHost>(
    host: &H,
    pending: &Session<H::Owner>,
) -> Result<RegistrationStart, H::Error>
where
    H::Owner: PartialEq + Copy,
{
    Ok(match judge_registration(host, pending).await? {
        JudgedRegistration::Owed => RegistrationStart::Register,
        JudgedRegistration::NotNext(LoginDecision::StepUp(unmet))
            if registered_own_passkey(host, pending).await? =>
        {
            RegistrationStart::StepUpOwed(unmet)
        }
        JudgedRegistration::NotNext(_) | JudgedRegistration::FactorGone => {
            RegistrationStart::NotOwed
        }
    })
}

/// What a registration's completion came to.
pub enum RegistrationCompletion {
    /// The sign-in completed; with a passkey given, it was bound in the same
    /// commit.
    SignedIn(SignedIn),
    /// What the context proved meets everything but the registration, and
    /// the account holding the given passkey asks its first assertion next
    /// (`unmet`): the passkey is bound alone, while `condition`, the proof it
    /// rests on as this decision read it, and `assignment`, by which an
    /// admitted return resolved the account, still hold at the write.
    BindAlone {
        condition: Option<sid_core::models::CredentialSpend>,
        assignment: Option<PrincipalAssignmentFence>,
        unmet: Unmet,
    },
}

/// Complete `pending` once it registered the passkey its sign-in owed: the
/// requirements in force now, with the account's credentials as they now
/// stand, are met by what the context proved (its first factor and a factor
/// kept for it). The registration adds no method and no level. Delivered
/// and retained as a second-factor completion is, so a retry after a lost
/// response receives the same session; the step-up the requirements still
/// ask otherwise.
///
/// With `binds`, the verified passkey not yet stored (the registration a
/// code-paid factor allowed), the passkey, the code's spend and the session
/// commit together: judged as the account will stand with it, refused (and
/// nothing stored) when that needs more than the context proved.
pub async fn complete_registration<H: PendingSignInHost>(
    host: &H,
    pending: Session<H::Owner>,
    client: CeremonyClient,
    native_key: Option<&str>,
    binds: Option<Credential<H::Owner>>,
) -> Result<RegistrationCompletion, H::Error> {
    let owner = pending.profile_id;
    if !host.can_sign_in(owner).await? {
        return Err(PendingError::AuthenticationFailed.into());
    }
    let completed = CompletedContext::of(&pending, client, native_key);
    let mut decided_again = false;
    loop {
        let before = current_requirements(host, &pending).await?;
        let requirements = match &binds {
            Some(passkey) => before.clone().with_credential(passkey),
            None => before.clone(),
        };
        let (proved, spend) = host.proofs().proved(&pending).await?;
        let now = Timestamp::now();
        if let LoginDecision::StepUp(unmet) = requirements.decide(&proved, now) {
            // Judged on the same requirements and proofs, before and with
            // the passkey: what the context proved meets everything but the
            // registration, the anomaly's step-up included, and only the
            // passkey on the account asks more (its first assertion). The
            // passkey is then bound alone, under the proof read here; a
            // code-paid registration binds only with its completion, and any
            // other step-up binds nothing.
            let first_key = binds.is_some()
                && spend.as_ref().is_none_or(|kept| !kept.consumes())
                && only_registration_left(&before, &proved, now)
                && owed_step_up_answered(host, &pending, &proved).await?;
            if !first_key {
                return Err(PendingError::StepUp(unmet).into());
            }
            let (first, assignment) = match first_factor_fence(host, &pending).await? {
                Some(FirstFactorFence::Credential(fence)) => {
                    (Some(FactorSpend::still_held(fence).spend), None)
                }
                Some(FirstFactorFence::Assignment(assignment)) => (None, Some(assignment)),
                Some(FirstFactorFence::UpstreamLink(_)) | None => (None, None),
            };
            return Ok(RegistrationCompletion::BindAlone {
                condition: spend.map(|kept| kept.spend).or(first),
                assignment,
                unmet,
            });
        }
        // The registration proved nothing: a step-up the decision owes is
        // answered only by what the context proved before it.
        if !owed_step_up_answered(host, &pending, &proved).await? {
            return Err(PendingError::StepUp(owed_step_up()).into());
        }
        match commit_completion(
            host,
            &pending,
            proved,
            client,
            native_key,
            &requirements,
            (spend, binds.clone()),
            completed.as_ref(),
        )
        .await?
        {
            Some(signed_in) => {
                host.record_completed(owner, pending.ip_address).await;
                return Ok(RegistrationCompletion::SignedIn(signed_in));
            }
            None => {
                if let Some(completed) = &completed
                    && let Some(signed_in) = redeliver_second_factor(host, completed).await?
                {
                    return Ok(RegistrationCompletion::SignedIn(signed_in));
                }
                if decided_again
                    || current_requirements(host, &pending).await?.fence == requirements.fence
                {
                    return Err(PendingError::Fenced.into());
                }
                decided_again = true;
            }
        }
    }
}

/// Commit `pending` completed as `completed_by` authenticates it under
/// `requirements`, spending `spend` and binding the passkey `binds` in the
/// same commit; `None` when a fence stopped the commit.
#[allow(clippy::too_many_arguments)]
async fn commit_completion<H: PendingSignInHost>(
    host: &H,
    pending: &Session<H::Owner>,
    completed_by: Session<H::Owner>,
    client: CeremonyClient,
    native_key: Option<&str>,
    requirements: &LoginRequirements,
    (spend, binds): (Option<FactorSpend>, Option<Credential<H::Owner>>),
    completed: Option<&CompletedContext>,
) -> Result<Option<SignedIn>, H::Error> {
    let owner = pending.profile_id;
    let proved_by = first_factor_fence(host, pending).await?;

    // The full session this completion admits has the authentication the
    // factor completed: `completed_by` is the pending context with it, so
    // the first factor's time, device and external sign-in stay. The session
    // itself is made once, by the host's commit, with its own lifetime.
    let admitted = crate::sign_in_security::AdmittedSession::decided(
        &completed_by,
        crate::sign_in_security::AdmittedKind::Full,
        requirements.fence,
    );
    let retained = match completed {
        Some(completed) => Some(RetainedCompletion {
            namespace: SECOND_FACTOR_NAMESPACE,
            method: SECOND_FACTOR_METHOD,
            completion_key: completed.key(host.issuer())?,
            context: sealing_context(host.issuer(), completed)?,
            deadline: pending.expires_at,
            inputs: completed.inputs(),
        }),
        None => None,
    };
    // The pending context ends in the session's own commit: of concurrent
    // completions one signs in, and one ended meanwhile completes nothing
    // more; it is answered with the completion that committed.
    match host
        .commit(Completion {
            pending,
            end: SessionEnd::new(RevocationReason::SignInCompleted, owner.to_string()),
            admitted,
            client,
            native_key,
            proved_by,
            spend,
            binds,
            retained,
        })
        .await
    {
        Ok(signed_in) => Ok(Some(signed_in)),
        Err(CommitError::Other(e)) => Err(e),
        Err(CommitError::Fenced) => Ok(None),
    }
}

/// The sign-in the second factor of `completed` already completed,
/// delivered again to that context after a lost response: the same session
/// and credential, with no further effect. `None` when no completion of
/// that context committed, or it is no longer kept. A completion of another
/// context, an ended or expired session, an account that can no longer sign
/// in, requirements the session no longer meets, or a bearer credential the
/// host no longer hands out deliver nothing.
pub async fn redeliver_second_factor<H: PendingSignInHost>(
    host: &H,
    completed: &CompletedContext,
) -> Result<Option<SignedIn>, H::Error> {
    let Some(record) = host
        .operations()
        .get_operation_result(SECOND_FACTOR_NAMESPACE, &completed.key(host.issuer())?)
        .await
        .map_err(PendingError::from)?
    else {
        return Ok(None);
    };
    // A completion of this operation presented with another cookie than
    // the pending context's own, or proved by another key, is not this
    // client's.
    if !record.matches(SECOND_FACTOR_METHOD, &completed.inputs(), None) {
        return Err(PendingError::AuthenticationFailed.into());
    }
    let delivery = RetainedDelivery::open(
        host.keys(),
        &sealing_context(host.issuer(), completed)?,
        &record.completion.result,
    )
    .await
    .map_err(PendingError::from)?;
    if delivery.deadline <= Timestamp::now() {
        return Ok(None);
    }
    let ended = || -> H::Error { PendingError::SessionEnded.into() };
    let session = host
        .grants()
        .get_session(delivery.session_id)
        .await
        .map_err(PendingError::from)?
        .filter(|session| !session.is_expired())
        .ok_or_else(ended)?;
    if !host.can_sign_in(session.profile_id).await? {
        return Err(ended());
    }
    // The organization's requirements: an application's own are checked
    // again where its authorization continues.
    let requirements = host.requirements(session.profile_id, None).await?;
    if let LoginDecision::StepUp(unmet) = requirements.decide(&session, Timestamp::now()) {
        return Err(PendingError::StepUp(unmet).into());
    }
    if delivery.bearer_token().is_some() && !host.bearer_deliverable(&delivery, &session).await? {
        return Err(ended());
    }
    delivery
        .signed_in(host.cookie(), &session)
        .map(Some)
        .ok_or_else(ended)
}

#[cfg(test)]
mod tests;
