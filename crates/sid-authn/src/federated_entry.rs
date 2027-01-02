// SPDX-License-Identifier: AGPL-3.0-only
//! Federated entry: this installation as the registered recipient of a
//! trusted issuer's selected-Profile issuance, through the authorization
//! code flow (OpenID Connect Core 1.0 §3.1).
//!
//! The issuer authenticates its holder and returns a code for the recipient's
//! exact redirect URI. The recipient exchanges it, validates the ID Token
//! against that issuer, and gets the subject the issuer names for this
//! recipient with the evidence of how it was authenticated. Admitting that
//! subject (which local identity it resolves to and whether the evidence
//! suffices) is the caller's decision. Nothing here links accounts, discovers
//! other issuers or provisions anyone.

use std::sync::Arc;
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use jsonwebtoken::jwk::JwkSet;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sid_core::models::session::AcceptedEvidence;
use sid_core::models::{AuthLevel, InvitationConfirmation, SiteEnrollment};
use sid_keys::KeyManager;
use sid_plugin::CeremonyStateStore;

use crate::browser_session::{BrowserCookie, BrowserSecret};
use crate::challenge_store::{ChallengeStore, ChallengeStoreError};
use crate::upstream::oidc::{IdTokenExpectation, pkce_challenge, random_token, validate_id_token};

/// How long a started entry waits for its return.
pub const PENDING_TTL: Duration = Duration::from_secs(600);

/// The ID Token claim in which a SID issuer returns the presentation of the
/// Binding it signed in: proof that the Binding's holder was present for
/// this entry. A claim name, not an address to fetch. It is one of the
/// issuer's own fields, which no enrichment writes.
pub use sid_core::models::claim_mapping::PRESENTATION_CLAIM;

/// The ID Token claim carrying the issuing installation's participant
/// certificate beside the presentation.
pub use sid_core::models::claim_mapping::ISSUER_SITE_CLAIM;

/// The ID Token claim confirming that the invitation the entry named was
/// delivered to the holder signed in.
pub use sid_core::models::claim_mapping::INVITATION_CONFIRMATION_CLAIM;

/// What an ID Token carried for the caller to verify, as received.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Carried {
    /// The Binding presentation, when it carried one.
    presentation: Option<Vec<u8>>,
    /// The issuing site's enrollment beside it.
    issuer_site: Option<SiteEnrollment>,
    /// The confirmation of the invitation the entry named.
    invitation_confirmation: Option<InvitationConfirmation>,
}

/// The enrollment an [`ISSUER_SITE_CLAIM`] value carries: an `x5c` array of
/// standard base64 DER (RFC 7517 §4.7), the site's certificate first, within
/// what an enrollment holds; none when the token carries none.
fn issuer_site(value: Option<&serde_json::Value>) -> Result<Option<SiteEnrollment>, EntryError> {
    use base64::Engine as _;
    let Some(value) = value else {
        return Ok(None);
    };
    let malformed = || EntryError::Token("a malformed issuer site certificate".into());
    let mut certificates = value
        .as_array()
        .ok_or_else(malformed)?
        .iter()
        .map(|c| {
            c.as_str()
                .and_then(|c| base64::engine::general_purpose::STANDARD.decode(c).ok())
                .ok_or_else(malformed)
        })
        .collect::<Result<Vec<_>, _>>()?
        .into_iter();
    let certificate = certificates.next().ok_or_else(malformed)?;
    let enrollment = SiteEnrollment {
        certificate,
        chain: certificates.collect(),
    };
    enrollment.check().map_err(|_| malformed())?;
    Ok(Some(enrollment))
}

/// The cache namespace of pending entries.
const NAMESPACE: &str = "federated-entry";

/// What separates a correlation cookie's name from its session cookie's.
const ENTRY_INFIX: &str = "-entry-";

/// The bytes of the state's digest a correlation cookie's name carries.
const ENTRY_DIGEST_BYTES: usize = 8;

/// Whether `name` is the name of a correlation cookie of the entries an
/// issuer whose session cookie is `session` starts: that name, the infix
/// and the lowercase hex digest of one entry's state.
pub fn is_entry_cookie(session: &str, name: &str) -> bool {
    name.strip_prefix(session)
        .and_then(|rest| rest.strip_prefix(ENTRY_INFIX))
        .is_some_and(|digest| {
            digest.len() == 2 * ENTRY_DIGEST_BYTES
                && digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

/// The longest one code exchange may take, at a loaded issuer too: past it
/// the token request is abandoned as of unknown outcome.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(60);

/// How long an exchange's owner holds it: its timeout and the steps around
/// it, with margin for replicas' clock skew. A holder past it has stopped.
const EXCHANGE_LEASE: Duration = Duration::from_secs(90);

/// The end of a lease kept for recording what the exchange came to and for
/// the clock skew: no exchange runs into it.
const EXCHANGE_RECORDING: Duration = Duration::from_secs(15);
const _: () =
    assert!(EXCHANGE_TIMEOUT.as_secs() + EXCHANGE_RECORDING.as_secs() <= EXCHANGE_LEASE.as_secs());

/// The issuer this installation receives issuance from, and its registered
/// client there.
#[derive(Debug, Clone)]
pub struct TrustedIssuer {
    /// The issuer identifier, exactly as its ID Tokens name it.
    pub issuer: String,
    /// This installation's client id at the issuer.
    pub client_id: String,
    /// The client secret, sent as `client_secret_basic` (RFC 6749 §2.3.1).
    pub client_secret: SecretString,
}

/// What an issuer states of itself to its relying parties (OpenID Connect
/// Discovery 1.0 §3), as an entry needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuerMetadata {
    /// The issuer's identifier, exactly as its ID Tokens name it.
    pub issuer: String,
    /// Where the browser is sent to sign in.
    pub authorization_endpoint: String,
    /// The JWS algorithms it signs ID Tokens with.
    pub id_token_algorithms: Vec<String>,
}

/// An authorization code with what proves the entry it was issued for
/// (RFC 6749 §4.1.3, RFC 7636 §4.5).
#[derive(Clone, Copy)]
pub struct EntryCode<'a> {
    pub code: &'a str,
    pub redirect_uri: &'a str,
    pub code_verifier: &'a str,
}

/// What came of redeeming a code once.
#[derive(Debug, Clone)]
pub enum Redemption {
    /// The ID Token the code was redeemed for.
    Answered(SecretString),
    /// The request never reached the issuer; the code is unspent.
    NotSent(String),
    /// The issuer refused the code for the reason it states.
    Refused(String),
    /// The code was redeemed for tokens without an ID Token.
    NoIdToken,
    /// The code may have been spent without a usable answer.
    Unknown(String),
}

/// The issuers of other SID installations, as this installation calls them.
/// A code is redeemed by one attempt: an implementation never repeats it.
#[async_trait::async_trait]
pub trait EntryIssuers: Send + Sync {
    /// The metadata served at `issuer`; whether it is that issuer's is
    /// checked by [`published_metadata`].
    async fn metadata(&self, issuer: &str) -> Result<IssuerMetadata, String>;

    /// The signing keys currently published at `issuer`.
    async fn keys(&self, issuer: &str) -> Result<JwkSet, String>;

    /// Redeem `code` as `client` at its issuer.
    async fn redeem(&self, client: &TrustedIssuer, code: &EntryCode<'_>) -> Redemption;
}

/// The metadata of the issuer whose identifier is exactly `issuer`: what is
/// served at its address must name it (OpenID Connect Discovery 1.0 §4.3).
pub async fn published_metadata(
    issuers: &dyn EntryIssuers,
    issuer: &str,
) -> Result<IssuerMetadata, String> {
    let metadata = issuers.metadata(issuer).await?;
    if metadata.issuer != issuer {
        return Err(format!(
            "the metadata at {issuer} names issuer {}",
            metadata.issuer
        ));
    }
    Ok(metadata)
}

/// The signing keys currently published by the issuer whose identifier is
/// exactly `issuer`, with the metadata that names it.
pub async fn published_keys(
    issuers: &dyn EntryIssuers,
    issuer: &str,
) -> Result<(IssuerMetadata, JwkSet), String> {
    let metadata = published_metadata(issuers, issuer).await?;
    let keys = issuers.keys(issuer).await?;
    Ok((metadata, keys))
}

/// The member of the presentation claim's request that carries the
/// requesting site's signed disclosure request (OpenID Connect Core 1.0
/// §5.5.1 permits members beyond `essential`).
pub const DISCLOSURE_REQUEST_MEMBER: &str = "sid_disclosure";

/// One entry as its requesting site signs its disclosure request for it,
/// `H` being the signer's form of the answer the site holds.
pub struct SignedEntry<'a, H: ?Sized = ()> {
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub nonce: &'a str,
    pub state: &'a str,
    /// The PKCE S256 challenge (RFC 7636 §4.2).
    pub code_challenge: &'a str,
    /// The entry's end.
    pub not_after: Timestamp,
    /// The claims the entry asks for, exactly as retained with it.
    pub claims: &'a [sid_core::models::consent::ClaimRequest],
    /// The answer the requesting site already holds for the known Binding
    /// this entry is for, in its signer's form; none for an unknown Binding.
    pub held_answer: Option<&'a H>,
    /// The requesting site's invitation the visitor arrived with.
    pub invitation: Option<sid_core::models::InviteId>,
}

// A borrowed view: copied whatever the answer's form.
impl<H: ?Sized> Clone for SignedEntry<'_, H> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<H: ?Sized> Copy for SignedEntry<'_, H> {}

// The held answer carries the holder's values: only whether one is offered
// is printed.
impl<H: ?Sized> std::fmt::Debug for SignedEntry<'_, H> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedEntry")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("redirect_uri", &self.redirect_uri)
            .field("claims", &self.claims)
            .field("offers_held_answer", &self.held_answer.is_some())
            .finish_non_exhaustive()
    }
}

/// An entry's signed disclosure request and, when it offers a held answer,
/// the condition to keep with the entry until its return is verified, as
/// the signer encodes it: the offered request, never the held evidence,
/// which the return reads again from where it is kept. Neither is read
/// here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRequest {
    /// The signed statement: a General JWS JSON object.
    pub statement: Vec<u8>,
    /// The digest a statement made for this one sign-in names it by.
    pub digest: [u8; 32],
    pub condition: Option<Vec<u8>>,
}

/// The requesting site's key signing an entry's disclosure request for
/// exactly `entry`.
#[async_trait::async_trait]
pub trait EntrySigner: Send + Sync {
    /// The answer the site holds for an entry's known Binding, in the form
    /// the signer derives its condition from; this crate only hands it on.
    type Held: ?Sized + Sync;

    async fn disclosure_request(
        &self,
        entry: &SignedEntry<'_, Self::Held>,
    ) -> Result<SignedRequest, String>;
}

/// What the request asks the issuer for, beyond the subject.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryRequest {
    /// The assurance the issuer is asked to establish (`acr_values`, OpenID
    /// Connect Core 1.0 §3.1.2.1).
    pub acr: Option<AuthLevel>,
    /// The longest time since the holder's authentication at the issuer
    /// (`max_age`, §3.1.2.1). Every returned ID Token must state `auth_time`.
    pub max_age: Option<Duration>,
    /// The claims the continued request asks for, retained with the entry
    /// exactly as asked: the entry admits nobody whose presentation does not
    /// prove the required ones.
    pub claims: Vec<sid_core::models::consent::ClaimRequest>,
    /// The use of this installation the entry continues (its local client
    /// and resource, as a digest kept here only); none for a page of the
    /// host. Never sent to the issuer.
    pub use_scope: Option<[u8; 32]>,
    /// This installation's invitation the visitor arrived with, by its
    /// reference. It is what the visitor's browser named and grants nothing
    /// by itself: it counts only with the confirmation that it was delivered
    /// to the Binding the entry returns.
    pub invitation: Option<sid_core::models::InviteId>,
}

/// A started entry, kept until its return. Only this shape is read: an entry
/// stored in another one fails to decode and completes nothing, and lives no
/// longer than [`PENDING_TTL`].
#[derive(Clone, Serialize, Deserialize)]
struct Pending {
    /// The issuer and client the entry was started for: another relying
    /// party sharing the store never completes it.
    issuer: String,
    client_id: String,
    nonce: String,
    code_verifier: String,
    redirect_uri: String,
    /// Where the caller continues once the entry is admitted.
    continuation: String,
    /// What the entry asked the issuer for.
    request: EntryRequest,
    /// The entry's end, fixed when it started; no later step extends it.
    deadline: Timestamp,
    /// The condition the signed request offered, kept for the return.
    condition: Option<Vec<u8>>,
    /// The digest of the signed request; none when nothing was signed.
    signed: Option<[u8; 32]>,
}

/// How far a returned entry has come, kept under the browser's binding so a
/// retry of its return resumes where the last one stopped and never redeems
/// its code twice (RFC 6749 §4.1.2).
#[derive(Clone, Serialize, Deserialize)]
enum Progress {
    /// Started; its return has not been exchanged.
    Pending(Pending),
    /// One attempt owns the exchange until `owned_until`; the code may be
    /// spent. Its exchange is bounded by [`EXCHANGE_TIMEOUT`], so an owner
    /// still holding it past the lease has stopped.
    Exchanging {
        pending: Pending,
        owned_until: Timestamp,
    },
    /// The token response arrived and is kept for validation.
    Received { pending: Pending, id_token: String },
    /// The ID Token was validated; admission resumes from here.
    Exchanged {
        pending: Pending,
        subject: String,
        evidence: AcceptedEvidence,
        carried: Carried,
    },
    /// An exchange may have spent the code without a retained answer: the
    /// entry can only be started again, continuing where it would have and
    /// asking for what it asked.
    Ambiguous {
        continuation: String,
        request: EntryRequest,
    },
    /// Ended before its exchange (an error return, or a return to another
    /// redirect URI): nothing completes it. Stored in place of the pending
    /// entry only while that is unchanged, so a concurrent return keeps what
    /// it made of the entry.
    Ended,
}

/// A started entry as the browser receives it.
#[derive(Debug, Clone)]
pub struct Started {
    /// The issuer's authorization URL to send the browser to.
    pub authorization_url: String,
    /// The `Set-Cookie` value that binds the entry to this browser.
    pub set_cookie: String,
}

/// A returned entry: the subject the issuer signed in for this recipient,
/// how it authenticated (the issuer's statement, not this installation's),
/// where the caller continues and what the entry asked the issuer for. The
/// same entry returns the same value to every retry of its return.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Returned {
    pub subject: String,
    pub evidence: AcceptedEvidence,
    pub continuation: String,
    pub requested: EntryRequest,
    /// The entry's stable reference in this browser: the caller keys the
    /// session it admits by it, so a retry finds that session's result
    /// instead of admitting again.
    pub operation: String,
    /// The entry's end: whatever the caller keeps for its retries lives no
    /// longer.
    pub deadline: Timestamp,
    /// The Binding presentation the issuer returned in the ID Token (the
    /// [`PRESENTATION_CLAIM`] value, a JWS in General JSON Serialization), as
    /// received and NOT verified here: the caller verifies its path, the
    /// holder's signature and its statement against [`Self::challenge`] and
    /// [`Self::verifier_context`]. None when the ID Token carried none; the
    /// issuer's signature on the token does not stand in for it.
    pub presentation: Option<Vec<u8>>,
    /// The enrollment of the installation that issued the presented
    /// passport, as the ID Token carried it beside the presentation
    /// ([`ISSUER_SITE_CLAIM`]). NOT verified here: it only says where that
    /// organization's publication is read, once the caller accepted it.
    pub issuer_site: Option<SiteEnrollment>,
    /// The one-time challenge a presentation of this entry must answer: the
    /// entry's nonce.
    pub challenge: String,
    /// The verifier context a presentation of this entry must name: the
    /// redirect URI the entry was started for, exactly as it was sent.
    pub verifier_context: String,
    /// The condition the entry's signed request offered, as its signer
    /// encoded it; none when it offered no held answer.
    pub condition: Option<Vec<u8>>,
    /// The digest of the entry's signed request; none when the entry carried
    /// none.
    pub signed: Option<[u8; 32]>,
    /// The confirmation the ID Token carried that the invitation the entry
    /// named was delivered to this holder. NOT verified here: the caller
    /// holds it to the authority it told of the invitation and, when that
    /// authority signed it, to [`Self::signed`].
    pub invitation_confirmation: Option<InvitationConfirmation>,
}

/// Why an entry did not complete. Every case completes nothing.
#[derive(Debug, thiserror::Error)]
pub enum EntryError {
    /// The state is unknown, expired, already taken or another browser's.
    #[error("the entry is unknown, expired or already completed")]
    Unknown,
    /// The return carries no correlation cookie of this entry: it reached a
    /// browser other than the one that started it.
    #[error("the entry was started in another browser")]
    OtherBrowser,
    /// The return does not name the redirect URI the entry was started for.
    #[error("the return names another redirect URI")]
    RedirectMismatch,
    /// The issuer could not be reached or answered unusably: nothing was
    /// decided, and an entry that had started stays for a retry.
    #[error("the issuer: {0}")]
    Issuer(String),
    /// The issuer refused the entry's code: the entry is over.
    #[error("the issuer refused the code: {0}")]
    Refused(String),
    /// The ID Token is not this issuer's valid token for this entry.
    #[error("the ID Token: {0}")]
    Token(String),
    /// An exchange of this entry's code may have happened without a kept
    /// answer: its code is never redeemed again, and sign-in starts anew at
    /// the entry's continuation, asking for exactly what the entry asked
    /// (`request`), under a fresh context and signature.
    #[error("the entry's exchange outcome is unknown")]
    Ambiguous {
        continuation: String,
        request: EntryRequest,
    },
    /// Another return of this entry is exchanging its code right now: this
    /// return is retried, and then completes the same entry.
    #[error("the entry's exchange is in progress")]
    InProgress,
    /// The requesting site could not sign the entry's disclosure request.
    #[error("the disclosure request: {0}")]
    Signer(String),
    #[error(transparent)]
    Store(#[from] ChallengeStoreError),
}

/// The relying party of one trusted issuer.
pub struct FederatedEntry {
    trusted: TrustedIssuer,
    issuers: Arc<dyn EntryIssuers>,
    pending: ChallengeStore<Progress>,
    /// The authority's browser-session cookie; an entry's correlation cookie
    /// is named after it, so authorities sharing a host never read each
    /// other's.
    cookie: BrowserCookie,
    /// What the state of every entry started here begins with, when the
    /// caller names one: see [`Self::routed_by`].
    route: Option<String>,
}

/// The route the state of a returned entry names, when its relying party
/// was [`FederatedEntry::routed_by`] one. Only a selector: an entry is
/// found only by the relying party of its own issuer and client, whatever
/// its state names.
pub fn route_of(state: &str) -> Option<&str> {
    state.split_once(ROUTE_SEPARATOR).map(|(route, _)| route)
}

/// What separates a route from the random part of a state. Not a character
/// of either: the random part is base64url and a route is given without it.
const ROUTE_SEPARATOR: char = '.';

impl FederatedEntry {
    /// The relying party of `trusted`, reaching it through `issuers`, its
    /// pending entries in `ceremonies` sealed under `keys`, for the authority
    /// whose browser-session cookie is `cookie`.
    pub fn new(
        trusted: TrustedIssuer,
        issuers: Arc<dyn EntryIssuers>,
        ceremonies: Arc<dyn CeremonyStateStore>,
        keys: Arc<dyn KeyManager>,
        cookie: BrowserCookie,
    ) -> Self {
        Self {
            trusted,
            issuers,
            pending: ChallengeStore::new(ceremonies, keys, NAMESPACE, PENDING_TTL),
            cookie,
            route: None,
        }
    }

    /// Begin the state of every entry started here with `route`, so a
    /// caller that receives the returns of several relying parties at one
    /// redirect URI finds, by [`route_of`], which of them a return belongs
    /// to. `route` holds no `.`. The state stays opaque to the issuer
    /// (RFC 6749 §4.1.1) and the route authorizes nothing.
    pub fn routed_by(mut self, route: impl Into<String>) -> Self {
        self.route = Some(route.into());
        self
    }

    /// The correlation cookie of the entry `state` names: one per entry, so
    /// entries started at once in several tabs never replace each other's.
    /// The name is a digest of the state, a fixed short token whatever a
    /// return sends.
    fn correlation(&self, state: &str) -> BrowserCookie {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(state.as_bytes());
        BrowserCookie::new(&format!(
            "{}{ENTRY_INFIX}{}",
            self.cookie.name(),
            hex::encode(&digest[..ENTRY_DIGEST_BYTES])
        ))
        .expect("a __Host- token with a hex suffix is a __Host- token")
    }

    /// The `Set-Cookie` value that removes the correlation cookie of the
    /// entry `state` names; a return clears it whatever comes of it.
    pub fn clear_cookie(&self, state: &str) -> String {
        self.correlation(state).clear()
    }

    /// The trusted issuer's identifier.
    pub fn issuer(&self) -> &str {
        &self.trusted.issuer
    }

    /// Start an entry returning to `redirect_uri`, continuing at
    /// `continuation`: the authorization URL to send the browser to, and the
    /// cookie that binds the entry to that browser (RFC 9700 §4.7.1).
    ///
    /// With `signer`, the requesting site signs the entry's exact claim
    /// requests for this one entry, the empty set included, and the request
    /// carries that statement in the presentation claim's request (OpenID
    /// Connect Core 1.0 §5.5). `held_answer` is the answer the site holds
    /// now for the known Binding this entry is for, read by the caller for
    /// this very entry; it is handed to the signer only, never retained.
    pub async fn start<H: ?Sized + Sync>(
        &self,
        redirect_uri: &str,
        continuation: &str,
        request: &EntryRequest,
        signer: Option<&dyn EntrySigner<Held = H>>,
        held_answer: Option<&H>,
    ) -> Result<Started, EntryError> {
        let metadata = published_metadata(self.issuers.as_ref(), &self.trusted.issuer)
            .await
            .map_err(EntryError::Issuer)?;
        let state = match &self.route {
            Some(route) => format!("{route}{ROUTE_SEPARATOR}{}", random_token()),
            None => random_token(),
        };
        let nonce = random_token();
        let code_verifier = random_token();
        let challenge = pkce_challenge(&code_verifier);
        let deadline = Timestamp::now()
            + SignedDuration::try_from(PENDING_TTL).expect("the pending lifetime fits");
        let mut condition = None;
        let mut digest = None;
        let claims = match signer {
            Some(signer) => {
                let signed = signer
                    .disclosure_request(&SignedEntry {
                        issuer: &self.trusted.issuer,
                        client_id: &self.trusted.client_id,
                        redirect_uri,
                        nonce: &nonce,
                        state: &state,
                        code_challenge: &challenge,
                        not_after: deadline,
                        claims: &request.claims,
                        held_answer,
                        invitation: request.invitation,
                    })
                    .await
                    .map_err(EntryError::Signer)?;
                condition = signed.condition;
                digest = Some(signed.digest);
                let statement: serde_json::Value = serde_json::from_slice(&signed.statement)
                    .map_err(|e| EntryError::Signer(format!("the signed request: {e}")))?;
                Some(
                    serde_json::json!({
                        "id_token": {
                            PRESENTATION_CLAIM: {
                                "essential": true,
                                DISCLOSURE_REQUEST_MEMBER: statement,
                            }
                        }
                    })
                    .to_string(),
                )
            }
            None => None,
        };
        let mut params = vec![
            ("response_type", "code".to_owned()),
            ("client_id", self.trusted.client_id.clone()),
            ("redirect_uri", redirect_uri.to_owned()),
            ("scope", "openid".to_owned()),
            ("state", state.clone()),
            ("nonce", nonce.clone()),
            ("code_challenge", challenge),
            ("code_challenge_method", "S256".to_owned()),
        ];
        if let Some(claims) = claims {
            params.push(("claims", claims));
        }
        if let Some(acr) = request.acr {
            params.push(("acr_values", acr.acr_value().to_owned()));
        }
        if let Some(max_age) = request.max_age {
            params.push(("max_age", max_age.as_secs().to_string()));
        }
        let url = url::Url::parse_with_params(&metadata.authorization_endpoint, &params)
            .map_err(|e| EntryError::Issuer(format!("authorization endpoint: {e}")))?;
        let browser = BrowserSecret::generate();
        self.pending
            .insert_until(
                &self.key(&state, &browser).into(),
                &Progress::Pending(Pending {
                    issuer: self.trusted.issuer.clone(),
                    client_id: self.trusted.client_id.clone(),
                    nonce,
                    code_verifier,
                    redirect_uri: redirect_uri.to_owned(),
                    continuation: continuation.to_owned(),
                    request: request.clone(),
                    deadline,
                    condition,
                    signed: digest,
                }),
                deadline,
            )
            .await?;
        let lifetime = i64::try_from(PENDING_TTL.as_secs()).expect("the pending lifetime fits");
        Ok(Started {
            authorization_url: url.to_string(),
            set_cookie: self.correlation(&state).set(&browser, lifetime),
        })
    }

    /// Complete the entry `state` returned with `code` at `redirect_uri` to
    /// the browser whose `Cookie` header values are `cookies`. The entry is
    /// found only with the correlation cookie of the browser that started it
    /// (RFC 6749 §10.12, RFC 9700 §4.7.1): a return reaching another browser
    /// finds nothing and leaves the entry for its own.
    ///
    /// The entry's progress is kept until its deadline, so a retry of the
    /// same return resumes where the last attempt stopped (the recoverable
    /// federation callback completion contract): before the code is sent it
    /// exchanges again; once the token response or the validated evidence is
    /// kept it continues from that without another exchange; after an
    /// attempt that may have spent the code without a kept answer it is
    /// [`EntryError::Ambiguous`], never a second redemption. Concurrent
    /// returns exchange at most once: one meeting a live exchange is
    /// [`EntryError::InProgress`] and its retry completes the same entry.
    pub async fn complete<'a>(
        &self,
        state: &str,
        cookies: impl IntoIterator<Item = &'a str>,
        code: &str,
        redirect_uri: &str,
    ) -> Result<Returned, EntryError> {
        let browser = self
            .correlation(state)
            .secret(cookies)
            .ok_or(EntryError::OtherBrowser)?;
        let key = self.key(state, &browser);
        let operation = {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(&key))
        };
        let key = key.into();
        // Every step moves the progress forward by one compare-and-set; a
        // step lost to a concurrent return reads the progress again. The
        // bound is the longest chain of steps, so a lost race never loops.
        for _ in 0..5 {
            let read = self
                .pending
                .read_versioned(&key)
                .await?
                .ok_or(EntryError::Unknown)?;
            // Every step is bound to the entry's issuer, client and redirect
            // URI, a resumed one too: kept progress does not lift the binding.
            let bound = match &read.value {
                Progress::Pending(pending)
                | Progress::Exchanging { pending, .. }
                | Progress::Received { pending, .. }
                | Progress::Exchanged { pending, .. } => Some(pending),
                Progress::Ambiguous { .. } | Progress::Ended => None,
            };
            if let Some(pending) = bound {
                if pending.issuer != self.trusted.issuer
                    || pending.client_id != self.trusted.client_id
                {
                    return Err(EntryError::Unknown);
                }
                if pending.redirect_uri != redirect_uri {
                    // A return to another redirect URI ends an unexchanged
                    // entry as it read it; an exchanged one keeps what its
                    // own return needs.
                    if matches!(read.value, Progress::Pending(_)) {
                        self.pending
                            .replace(&key, &read, &Progress::Ended, pending.deadline)
                            .await?;
                    }
                    return Err(EntryError::RedirectMismatch);
                }
            }
            match &read.value {
                Progress::Pending(pending) => {
                    let pending = pending.clone();
                    // Counted from before the lease is recorded, so the
                    // exchange never outlasts it however long that takes.
                    let leased_at = tokio::time::Instant::now();
                    let owned = Progress::Exchanging {
                        pending: pending.clone(),
                        owned_until: Timestamp::now()
                            + SignedDuration::try_from(EXCHANGE_LEASE)
                                .expect("the exchange lease fits"),
                    };
                    // The version this return stored is the one it owns:
                    // a state another return stores later is never adopted.
                    let Some(owned) = self
                        .pending
                        .replace(&key, &read, &owned, pending.deadline)
                        .await?
                    else {
                        continue;
                    };
                    let ambiguous = || EntryError::Ambiguous {
                        continuation: pending.continuation.clone(),
                        request: pending.request.clone(),
                    };
                    // What the attempt leaves of the entry, and what its return
                    // is told unless it goes on.
                    let (next, told) = match self.redeem(code, &pending, leased_at).await {
                        Redemption::Answered(id_token) => (
                            Progress::Received {
                                pending: pending.clone(),
                                id_token: id_token.expose_secret().to_owned(),
                            },
                            None,
                        ),
                        // The request never left: the code is unspent.
                        Redemption::NotSent(reason) => (
                            Progress::Pending(pending.clone()),
                            Some(EntryError::Issuer(reason)),
                        ),
                        Redemption::Refused(reason) => {
                            (Progress::Ended, Some(EntryError::Refused(reason)))
                        }
                        Redemption::NoIdToken => (
                            Progress::Ended,
                            Some(EntryError::Token(
                                "the token response carries no ID Token".into(),
                            )),
                        ),
                        Redemption::Unknown(reason) => {
                            tracing::warn!(
                                issuer = %self.trusted.issuer,
                                %reason,
                                "federated entry: the code's redemption has no known outcome"
                            );
                            (
                                Progress::Ambiguous {
                                    continuation: pending.continuation.clone(),
                                    request: pending.request.clone(),
                                },
                                Some(ambiguous()),
                            )
                        }
                    };
                    if self
                        .pending
                        .replace(&key, &owned, &next, pending.deadline)
                        .await?
                        .is_none()
                    {
                        // Only the owning attempt moves an exchanging entry:
                        // one that lost it changes nothing another recorded.
                        return Err(ambiguous());
                    }
                    if let Some(told) = told {
                        return Err(told);
                    }
                }
                // Another return owns the exchange: while its lease runs it
                // is live and this return retries; past it, it stopped with
                // the code possibly spent, which is recorded once.
                Progress::Exchanging {
                    pending,
                    owned_until,
                } => {
                    if *owned_until > Timestamp::now() {
                        return Err(EntryError::InProgress);
                    }
                    let (continuation, request) =
                        (pending.continuation.clone(), pending.request.clone());
                    let lost = Progress::Ambiguous {
                        continuation: continuation.clone(),
                        request: request.clone(),
                    };
                    if self
                        .pending
                        .replace(&key, &read, &lost, pending.deadline)
                        .await?
                        .is_some()
                    {
                        return Err(EntryError::Ambiguous {
                            continuation,
                            request,
                        });
                    }
                }
                Progress::Ambiguous {
                    continuation,
                    request,
                } => {
                    return Err(EntryError::Ambiguous {
                        continuation: continuation.clone(),
                        request: request.clone(),
                    });
                }
                Progress::Ended => return Err(EntryError::Unknown),
                Progress::Received { pending, id_token } => {
                    let pending = pending.clone();
                    let (subject, evidence, carried) = match self.validate(id_token, &pending).await
                    {
                        Ok(validated) => validated,
                        Err(e @ EntryError::Token(_)) => {
                            if self
                                .pending
                                .replace(&key, &read, &Progress::Ended, pending.deadline)
                                .await?
                                .is_none()
                            {
                                // Another return moved the entry on.
                                continue;
                            }
                            return Err(e);
                        }
                        Err(e) => return Err(e),
                    };
                    let next = Progress::Exchanged {
                        pending: pending.clone(),
                        subject,
                        evidence,
                        carried,
                    };
                    self.pending
                        .replace(&key, &read, &next, pending.deadline)
                        .await?;
                }
                Progress::Exchanged {
                    pending,
                    subject,
                    evidence,
                    carried,
                } => {
                    return Ok(Returned {
                        subject: subject.clone(),
                        evidence: evidence.clone(),
                        continuation: pending.continuation.clone(),
                        requested: pending.request.clone(),
                        operation,
                        deadline: pending.deadline,
                        presentation: carried.presentation.clone(),
                        issuer_site: carried.issuer_site.clone(),
                        challenge: pending.nonce.clone(),
                        verifier_context: pending.redirect_uri.clone(),
                        condition: pending.condition.clone(),
                        signed: pending.signed,
                        invitation_confirmation: carried.invitation_confirmation.clone(),
                    });
                }
            }
        }
        // Every step lost to another return: that return owns the entry.
        Err(EntryError::Unknown)
    }

    /// End the entry `state` names whose return at `redirect_uri` carried an
    /// error (OpenID Connect Core 1.0 §3.1.2.6: the holder declined or the
    /// issuer refused), to the browser whose `Cookie` header values are
    /// `cookies`: the continuation it was started for. Only an entry whose
    /// code was never exchanged ends; one already exchanged keeps what a
    /// retry of its own return resumes, and is [`EntryError::Unknown`] here.
    pub async fn decline<'a>(
        &self,
        state: &str,
        cookies: impl IntoIterator<Item = &'a str>,
        redirect_uri: &str,
    ) -> Result<String, EntryError> {
        let browser = self
            .correlation(state)
            .secret(cookies)
            .ok_or(EntryError::OtherBrowser)?;
        let key = self.key(state, &browser).into();
        let Some(read) = self.pending.read_versioned(&key).await? else {
            return Err(EntryError::Unknown);
        };
        let Progress::Pending(pending) = &read.value else {
            return Err(EntryError::Unknown);
        };
        if pending.issuer != self.trusted.issuer || pending.client_id != self.trusted.client_id {
            return Err(EntryError::Unknown);
        }
        // Whatever the return names, an unexchanged entry it reached is over,
        // but only as read: a concurrent return that moved it on owns it.
        let pending = pending.clone();
        if self
            .pending
            .replace(&key, &read, &Progress::Ended, pending.deadline)
            .await?
            .is_none()
        {
            return Err(EntryError::Unknown);
        }
        if pending.redirect_uri != redirect_uri {
            return Err(EntryError::RedirectMismatch);
        }
        Ok(pending.continuation)
    }

    /// The subject and evidence of `token`, the ID Token answered for
    /// `pending`, validated against the trusted issuer (OpenID Connect Core
    /// 1.0 §3.1.3.7), with what it carries for the caller, which is only
    /// taken out of the token here.
    async fn validate(
        &self,
        token: &str,
        pending: &Pending,
    ) -> Result<(String, AcceptedEvidence, Carried), EntryError> {
        let (metadata, keys) = published_keys(self.issuers.as_ref(), &self.trusted.issuer)
            .await
            .map_err(EntryError::Issuer)?;
        let claims = validate_id_token(
            token,
            &keys,
            &IdTokenExpectation {
                issuer: &self.trusted.issuer,
                client_id: &self.trusted.client_id,
                nonce: &pending.nonce,
                algorithms: &metadata.id_token_algorithms,
                now: jsonwebtoken::get_current_timestamp(),
            },
        )
        .map_err(|e| EntryError::Token(e.to_string()))?;
        let subject = claims
            .get("sub")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| EntryError::Token("no subject".into()))?
            .to_owned();
        // The accepted authentication is bounded from when it happened, so an
        // ID Token that does not say when is refused, with or without max_age
        // (OpenID Connect Core 1.0 §2 makes it optional only for the issuer).
        let auth_time = claims
            .get("auth_time")
            .ok_or_else(|| EntryError::Token("no auth_time".into()))?
            .as_i64()
            .and_then(|t| Timestamp::from_second(t).ok())
            .ok_or_else(|| EntryError::Token("a malformed auth_time".into()))?;
        let amr = claims
            .get("amr")
            .and_then(serde_json::Value::as_array)
            .map(|methods| {
                methods
                    .iter()
                    .filter_map(|m| m.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let evidence = AcceptedEvidence::new(
            claims.get("acr").and_then(serde_json::Value::as_str),
            amr,
            auth_time,
        );
        // The presentation is a JSON object (a JWS in General JSON
        // Serialization, RFC 7515 §7.2.1). Its signed members are text, so
        // writing the object out again changes none of the signed bytes.
        let presentation = match claims.get(PRESENTATION_CLAIM) {
            None => None,
            Some(value @ serde_json::Value::Object(_)) => Some(
                serde_json::to_vec(value)
                    .map_err(|_| EntryError::Token("a malformed Binding presentation".into()))?,
            ),
            Some(_) => {
                return Err(EntryError::Token(
                    "a Binding presentation that is not an object".into(),
                ));
            }
        };
        let invitation_confirmation = claims
            .get(INVITATION_CONFIRMATION_CLAIM)
            .map(|claim| {
                InvitationConfirmation::from_claim(claim)
                    .ok_or_else(|| EntryError::Token("a malformed invitation confirmation".into()))
            })
            .transpose()?;
        Ok((
            subject,
            evidence,
            Carried {
                presentation,
                issuer_site: issuer_site(claims.get(ISSUER_SITE_CLAIM))?,
                invitation_confirmation,
            },
        ))
    }

    /// The store key of `state` started in the browser holding `browser`:
    /// partitioned by this relying party's issuer and client, so relying
    /// parties of other issuers sharing the store neither find nor consume
    /// its entries (the mix-up attack class, RFC 9207 §1), and by the
    /// browser's secret hash, so a return to another browser takes nothing.
    fn key(&self, state: &str, browser: &BrowserSecret) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        let mut partition = Sha256::new();
        partition.update(self.trusted.issuer.as_bytes());
        partition.update([0]);
        partition.update(self.trusted.client_id.as_bytes());
        // The two digests have a fixed length, so the state after them is
        // unambiguous.
        let partition = partition.finalize();
        [
            partition.as_slice(),
            browser.hash().as_bytes(),
            state.as_bytes(),
        ]
        .concat()
    }

    /// Redeem `code` at the issuer within [`EXCHANGE_TIMEOUT`], the entry's
    /// deadline and the lease recorded at `leased_at`, whichever ends first.
    /// With none of that time left the code is not sent; an attempt abandoned
    /// after sending may have spent it.
    async fn redeem(
        &self,
        code: &str,
        pending: &Pending,
        leased_at: tokio::time::Instant,
    ) -> Redemption {
        let now = tokio::time::Instant::now();
        // An entry past its deadline leaves no time.
        let entry_left = Duration::try_from(pending.deadline.duration_since(Timestamp::now()))
            .unwrap_or_default();
        let until = (now + EXCHANGE_TIMEOUT)
            .min(now + entry_left)
            .min(leased_at + EXCHANGE_LEASE - EXCHANGE_RECORDING);
        if until <= now {
            return Redemption::NotSent("no time was left to exchange the code".into());
        }
        let code = EntryCode {
            code,
            redirect_uri: &pending.redirect_uri,
            code_verifier: &pending.code_verifier,
        };
        tokio::time::timeout_at(until, self.issuers.redeem(&self.trusted, &code))
            .await
            .unwrap_or_else(|_| Redemption::Unknown("no answer in time".into()))
    }
}

#[cfg(test)]
mod tests;
