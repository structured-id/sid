// SPDX-License-Identifier: AGPL-3.0-only
//! Whether the fields a recipient was given still hold, asked between
//! sign-ins.
//!
//! In plain words: installation B keeps the answer it verified at a sign-in.
//! Later it asks the source of that identity "does what I hold still
//! stand?", without involving the holder. B signs the question with its
//! site's key and names its copy by the same digest a repeat entry uses
//! ([`crate::held_disclosure`]), derived for this one question. The source
//! derives the digest from the answer the holder approved. When they are the
//! same it says of each fact B already has whether it stands: the value, the
//! source's confirmation, or both. It says nothing of a field B was refused
//! or never given, and sends no new value.
//!
//! A digest that does not match says only that the copies differ: B may hold
//! an incomplete or replaced one. It never means that something changed.
//!
//! The question proves who asks and what B holds. Whether that client may
//! still ask is decided by whoever registered it, apart from this
//! signature. The answer about facts is no new confirmation, consent or
//! passport.

use std::time::SystemTime;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use sid_core::models::admitted_disclosure::SourceAuthority;
use sid_core::models::{OAuth2Client, OidcIssuer};
use sid_plugin::claim_freshness::{FreshnessRefused, refused};
use uuid::Uuid;

use crate::admission::Admission;
use crate::disclosure_request::{DisclosureRequestError, MAX_CLAIMS, RequestedClaim};
use crate::field_attestation::FieldSource;
use crate::held_disclosure::{
    ApprovedAnswer, ClaimAnswer, CommittedField, ConditionRequest, HeldAnswer,
};
use crate::participant::Participant;
use crate::presentation::{
    ES256, Envelope, MAX_EXACT_INTEGER, PresentationError, PresentedAttestation, Strict,
    canonical_uuid, exactly, signing_input,
};

/// The `typ` of the protected header of a site's question.
pub const REQUEST_TYP: &str = "sid-claim-freshness-request+jws";

/// The `typ` of the protected header of a source's signed answer.
pub const RESULT_TYP: &str = "sid-claim-freshness-result+jws";

/// The `type` of the question.
pub const REQUEST_TYPE: &str = "SIDClaimFreshnessRequest";

/// The `type` of the answer.
pub const RESULT_TYPE: &str = "SIDClaimFreshnessResult";

/// The purpose both state, and the verifier context a copy is named in:
/// where an entry's condition has its return address, which is an absolute
/// URL, so neither digest can stand for the other.
pub const CLAIM_FRESHNESS: &str = "claim-freshness";

/// The longest time a question may stand, in seconds. It is answered at
/// once; reading it again within that time changes nothing.
pub const MAX_WINDOW_SECS: i64 = 5 * 60;

/// Why a question or an answer was not accepted.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FreshnessError {
    /// The envelope or its signature.
    #[error(transparent)]
    Envelope(#[from] PresentationError),
    /// The signed statement is not a version 1 one of its type.
    #[error("the claim freshness statement is {0}")]
    Statement(&'static str),
    /// A claim asked about is malformed.
    #[error(transparent)]
    Claim(#[from] DisclosureRequestError),
    /// The question speaks for another organization or site than its
    /// certificate enrolls.
    #[error("the claim freshness request is for another {0}")]
    Scope(&'static str),
    /// The statement is not in its time.
    #[error("the claim freshness statement is not valid at that time")]
    Time,
    /// The answer is not one to this question.
    #[error("the claim freshness result answers another {0}")]
    OtherQuestion(&'static str),
    /// The copy the question named is no longer the one held: the answer
    /// says nothing of the one that replaced it.
    #[error("the copy the claim freshness request named is no longer held")]
    CopyReplaced,
}

/// What a site asks about the copy it holds for one Binding. Parsed is not
/// verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreshnessRequest {
    /// The asking organization and its site that signs.
    pub organization: Uuid,
    pub site: Uuid,
    /// The issuer the Binding is known at, and the client registered there.
    pub issuer: String,
    pub client_id: String,
    pub binding: Uuid,
    /// Who issued the passport of the copy asked about, as the site verified
    /// it; none for the platform, whose answer a Personal Binding takes. An
    /// issuer that relays the question finds the one installation to ask
    /// from it: an organization may run several. It grants nothing.
    pub source: Option<SourceAuthority>,
    /// Fresh for each question.
    pub nonce: String,
    /// The last second the question stands.
    pub not_after: i64,
    /// The claims asked about with their terms, by name, each once.
    pub claims: Vec<RequestedClaim>,
    /// The digest naming the copy held, derived in this question's context.
    pub held_disclosure: [u8; 32],
    /// The site's participant certificate (DER): `x5c[0]`. A source that
    /// did not register the client learns the asking site from it.
    pub certificate: Vec<u8>,
    /// The certificates presented above it (DER), its issuer first.
    pub chain: Vec<Vec<u8>>,
}

fn second(statement: &Map<String, Value>, name: &str) -> Result<i64, FreshnessError> {
    statement[name]
        .as_i64()
        .filter(|second| (0..=MAX_EXACT_INTEGER).contains(second))
        .ok_or(FreshnessError::Statement("without an exact integer time"))
}

fn digest_member(statement: &Map<String, Value>, name: &str) -> Result<[u8; 32], FreshnessError> {
    statement[name]
        .as_str()
        .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or(FreshnessError::Statement(
            "with a digest that is not 32 bytes",
        ))
}

/// The source a question names: the platform, or an organization with the
/// authority certificate its passport was issued under.
fn asked_source(value: &Value) -> Result<Option<SourceAuthority>, FreshnessError> {
    if value.as_str().and_then(FieldSource::read) == Some(FieldSource::Platform) {
        return Ok(None);
    }
    let malformed = || FreshnessError::Statement("without the source of its copy");
    let source = exactly(value, &["authority", "organization"]).ok_or_else(malformed)?;
    let organization = source["organization"]
        .as_str()
        .and_then(canonical_uuid)
        .ok_or_else(malformed)?;
    Ok(Some(SourceAuthority {
        organization,
        certificate: digest_member(source, "authority")?,
    }))
}

/// That `statement` is a version 1 statement of `kind` for this purpose.
fn of_kind(statement: &Map<String, Value>, kind: &str) -> Result<(), FreshnessError> {
    let malformed = FreshnessError::Statement;
    if statement["type"].as_str() != Some(kind) {
        return Err(malformed("of another type"));
    }
    if statement["version"].as_u64() != Some(1) {
        return Err(malformed("of another version"));
    }
    if statement["purpose"].as_str() != Some(CLAIM_FRESHNESS) {
        return Err(malformed("for another purpose"));
    }
    Ok(())
}

impl FreshnessRequest {
    /// The context the copy is named in.
    pub fn context(&self) -> ConditionRequest {
        ConditionRequest {
            organization: self.organization,
            site: self.site,
            issuer: self.issuer.clone(),
            client_id: self.client_id.clone(),
            redirect_uri: CLAIM_FRESHNESS.to_owned(),
            nonce: self.nonce.clone(),
            claims: self.claims.clone(),
        }
    }

    /// This question about the copy `held`, allocated for `recipient`, and to
    /// that copy's source; none when the copy is another Binding's or its
    /// evidence cannot be read.
    pub fn about(mut self, held: &HeldAnswer, recipient: Uuid) -> Option<Self> {
        self.held_disclosure = self.naming(held, recipient)?;
        self.source = held.source;
        Some(self)
    }

    /// The digest naming `held` in this question's context.
    fn naming(&self, held: &HeldAnswer, recipient: Uuid) -> Option<[u8; 32]> {
        if held.binding != self.binding {
            return None;
        }
        held.prepare_on(&self.claims)?
            .condition_in(&self.context(), recipient)
    }

    /// Whether the copy this question names is the answer the holder
    /// `approved` for these claims at `recipient`. The digest identifies a
    /// copy of the addressed Binding; it grants nothing.
    pub fn names(&self, approved: &ApprovedAnswer<'_>, recipient: Uuid) -> bool {
        approved.binding == self.binding
            && approved.condition(&self.context(), recipient) == Some(self.held_disclosure)
    }

    /// The question's bytes, as they are signed: members in the order of
    /// their names. [`Self::read`] accepts only these bytes for it.
    pub fn payload(&self) -> Vec<u8> {
        let mut statement = Map::new();
        let mut put = |name: &str, value: Value| {
            statement.insert(name.to_owned(), value);
        };
        put("binding", json!(self.binding.to_string()));
        put(
            "claims",
            Value::Array(self.claims.iter().map(RequestedClaim::value).collect()),
        );
        put("client_id", json!(self.client_id));
        put(
            "held_disclosure",
            json!(URL_SAFE_NO_PAD.encode(self.held_disclosure)),
        );
        put("issuer", json!(self.issuer));
        put("nonce", json!(self.nonce));
        put("not_after", json!(self.not_after));
        put("organization", json!(self.organization.to_string()));
        put("purpose", json!(CLAIM_FRESHNESS));
        put("site", json!(self.site.to_string()));
        put(
            "source",
            self.source.map_or_else(
                || json!(FieldSource::Platform.text()),
                |source| {
                    json!({
                        "authority": URL_SAFE_NO_PAD.encode(source.certificate),
                        "organization": source.organization.to_string(),
                    })
                },
            ),
        );
        put("type", json!(REQUEST_TYPE));
        put("version", json!(1));
        // Certificates in `x5c` are base64, not base64url (RFC 7515 §4.1.6).
        put(
            "x5c",
            Value::Array(
                std::iter::once(&self.certificate)
                    .chain(&self.chain)
                    .map(|certificate| json!(STANDARD.encode(certificate)))
                    .collect(),
            ),
        );
        // A map of text names and plain values always serializes.
        serde_json::to_vec(&Value::Object(statement)).unwrap_or_default()
    }

    /// Parse the payload: exactly the members of a version 1 question, in
    /// the one spelling [`Self::payload`] writes.
    pub fn read(payload: &[u8]) -> Result<Self, FreshnessError> {
        let malformed = FreshnessError::Statement;
        let Strict(document) = serde_json::from_slice(payload)
            .map_err(|_| malformed("not JSON without duplicate names"))?;
        let statement = exactly(
            &document,
            &[
                "type",
                "version",
                "purpose",
                "organization",
                "site",
                "issuer",
                "client_id",
                "binding",
                "source",
                "nonce",
                "not_after",
                "claims",
                "held_disclosure",
                "x5c",
            ],
        )
        .ok_or(malformed("not exactly the version 1 members"))?;
        of_kind(statement, REQUEST_TYPE)?;
        let identifier = |name: &str| {
            statement[name]
                .as_str()
                .and_then(canonical_uuid)
                .ok_or(malformed("without a canonical identifier"))
        };
        let text = |name: &str| {
            statement[name]
                .as_str()
                .filter(|text| !text.is_empty())
                .map(str::to_owned)
                .ok_or(malformed("without its context"))
        };
        let claims = statement["claims"]
            .as_array()
            .filter(|claims| !claims.is_empty() && claims.len() <= MAX_CLAIMS)
            .ok_or(malformed("without a bounded list of claims"))?
            .iter()
            .map(RequestedClaim::read)
            .collect::<Result<Vec<_>, _>>()?;
        if claims.windows(2).any(|pair| pair[0].name >= pair[1].name) {
            return Err(malformed("not each claim once in name order"));
        }
        let mut certificates = statement["x5c"]
            .as_array()
            .ok_or(malformed("without certificates"))?
            .iter()
            .map(|certificate| {
                certificate
                    .as_str()
                    .and_then(|text| STANDARD.decode(text).ok())
                    .ok_or(malformed("with a certificate that is not base64"))
            })
            .collect::<Result<Vec<_>, _>>()?
            .into_iter();
        let certificate = certificates
            .next()
            .ok_or(malformed("without a site certificate"))?;
        let read = Self {
            organization: identifier("organization")?,
            site: identifier("site")?,
            issuer: text("issuer")?,
            client_id: text("client_id")?,
            binding: identifier("binding")?,
            source: asked_source(&statement["source"])?,
            nonce: text("nonce")?,
            not_after: second(statement, "not_after")?,
            claims,
            held_disclosure: digest_member(statement, "held_disclosure")?,
            certificate,
            chain: certificates.collect(),
        };
        if read.payload() != payload {
            return Err(malformed("not in its one spelling"));
        }
        Ok(read)
    }

    /// The question speaks for exactly the organization and site
    /// `participant` enrolls, and `at` is within its time.
    pub fn within(&self, participant: &Participant, at: SystemTime) -> Result<(), FreshnessError> {
        if self.organization != participant.organization.into_uuid() {
            return Err(FreshnessError::Scope("organization"));
        }
        if self.site != participant.site.into_uuid() {
            return Err(FreshnessError::Scope("site"));
        }
        let now = at
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
            .ok_or(FreshnessError::Time)?;
        if now > self.not_after || self.not_after - now > MAX_WINDOW_SECS {
            return Err(FreshnessError::Time);
        }
        Ok(())
    }
}

/// The digest of a signed question, over the exact bytes received: what an
/// answer, and a registration owner's admission of a relayed question, bind
/// to.
pub fn request_digest(jws: &[u8]) -> [u8; 32] {
    Sha256::digest(jws).into()
}

/// The question `payload` under the site's ES256 signature: `sign` gets the
/// bytes to sign (RFC 7515 §5.1) and answers 64 bytes `R || S` (RFC 7518
/// §3.4). The key stays with the caller.
pub fn sealed_request<E>(
    payload: &[u8],
    sign: impl FnOnce(&[u8]) -> Result<[u8; 64], E>,
) -> Result<Vec<u8>, E> {
    let protected = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({ "alg": ES256, "typ": REQUEST_TYP })).unwrap_or_default(),
    );
    let encoded_payload = URL_SAFE_NO_PAD.encode(payload);
    let signature = sign(&signing_input(&protected, &encoded_payload))?;
    Ok(serde_json::to_vec(&json!({
        "payload": encoded_payload,
        "signatures": [{
            "protected": protected,
            "signature": URL_SAFE_NO_PAD.encode(signature),
        }],
    }))
    .unwrap_or_default())
}

/// A question verified as its site's own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedFreshnessRequest {
    pub request: FreshnessRequest,
    /// The site that signed, as its certificate enrolls it.
    pub participant: Participant,
    /// The digest of the bytes received.
    pub digest: [u8; 32],
}

impl VerifiedFreshnessRequest {
    /// Whether `client`, as registered at `issuer` now, may ask this
    /// question there: the one rule of every issuer asked. The question is
    /// to this issuer about a copy of the organization it serves, and the
    /// client is an active one of that organization, registered for exactly
    /// the site that signed. A site keeps its key after its client is
    /// withdrawn, so the signature never stands for the registration. What
    /// else must stand, the holder's consent or the site's stated entry, is
    /// the registration owner's to check.
    pub fn check_client(
        &self,
        issuer: &OidcIssuer,
        client: &OAuth2Client,
    ) -> Result<(), FreshnessRefused> {
        let organization = self.participant.organization.into_uuid();
        if self.request.issuer != issuer.canonical_url
            || issuer.recipient_org.into_uuid() != organization
        {
            return Err(refused("issuer"));
        }
        if client.client_id != self.request.client_id
            || !client.active
            || !issuer.serves(client.org_id)
        {
            return Err(refused("client"));
        }
        let registered = client
            .participant_admission
            .as_deref()
            .and_then(Admission::registered);
        if registered.is_none_or(|admission| {
            (admission.recipient_org, admission.site)
                != (organization, self.participant.site.into_uuid())
        }) {
            return Err(refused("site"));
        }
        Ok(())
    }
}

/// One fact a recipient holds, as the source checks it.
#[derive(Clone, Copy)]
pub enum DisclosedFact<'a> {
    /// The value committed there.
    Value(&'a CommittedField),
    /// The source's confirmation, as signed.
    Confirmation(&'a PresentedAttestation),
}

/// Whether the facts of one claim still hold; a fact that was not disclosed
/// has no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactFreshness {
    pub name: String,
    /// The disclosed value is still the field's.
    pub value: Option<bool>,
    /// The disclosed confirmation still stands.
    pub confirmation: Option<bool>,
}

/// The value and the confirmation an answer discloses; none for a claim
/// refused or absent.
fn disclosed(
    answer: ClaimAnswer<'_>,
) -> Option<(Option<&CommittedField>, Option<&PresentedAttestation>)> {
    match answer {
        ClaimAnswer::Absent | ClaimAnswer::Refused => None,
        ClaimAnswer::Value(field) => Some((Some(field), None)),
        ClaimAnswer::Confirmation(evidence) => Some((None, Some(evidence))),
        ClaimAnswer::VerifiedValue(field, evidence) => Some((Some(field), Some(evidence))),
    }
}

/// Decide each fact `answers` disclosed for `claims`, `holds` telling
/// whether that fact is still the source's now: the one rule every source
/// and every way of asking applies. It is asked only about disclosed facts:
/// a claim refused or absent is left out, so nothing tells whether that
/// field exists. An error of `holds` leaves the whole answer unknown.
///
/// A confirmation stands only while the very statement disclosed is within
/// its own time `at` that moment
/// ([`crate::field_attestation::FieldAttestation::holds_at`]): the source
/// having confirmed the same value again does not extend it.
pub fn assess<E>(
    claims: &[RequestedClaim],
    answers: &[ClaimAnswer<'_>],
    at: SystemTime,
    mut holds: impl FnMut(&str, DisclosedFact<'_>) -> Result<bool, E>,
) -> Result<Vec<FactFreshness>, E> {
    let mut facts = Vec::new();
    for (claim, answer) in claims.iter().zip(answers) {
        let Some((value, confirmation)) = disclosed(*answer) else {
            continue;
        };
        facts.push(FactFreshness {
            name: claim.name.clone(),
            value: value
                .map(|field| holds(&claim.name, DisclosedFact::Value(field)))
                .transpose()?,
            confirmation: confirmation
                .map(|evidence| {
                    Ok(evidence.attestation.holds_at(at).is_ok()
                        && holds(&claim.name, DisclosedFact::Confirmation(evidence))?)
                })
                .transpose()?,
        });
    }
    Ok(facts)
}

/// What a source answers about the named copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CopyFreshness {
    /// The copy is not the approved answer. It says nothing of the source's
    /// fields.
    NotTheApprovedCopy,
    /// The copy is the approved answer; each disclosed fact in it, in the
    /// question's order.
    Facts(Vec<FactFreshness>),
}

/// The answer a source gives for itself, unsigned: the authenticated
/// connection to it tells whose it is.
impl From<CopyFreshness> for sid_plugin::claim_freshness::FreshnessAnswer {
    fn from(copy: CopyFreshness) -> Self {
        match copy {
            CopyFreshness::NotTheApprovedCopy => Self::NotTheApprovedCopy,
            CopyFreshness::Facts(facts) => Self::Facts(
                facts
                    .into_iter()
                    .map(|fact| sid_plugin::claim_freshness::ClaimFact {
                        name: fact.name,
                        value_current: fact.value,
                        confirmation_current: fact.confirmation,
                    })
                    .collect(),
            ),
        }
    }
}

/// A source's answer to one question. Parsed is not verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreshnessResult {
    /// Whose facts were checked.
    pub source: FieldSource,
    /// The [`request_digest`] of the question answered.
    pub request: [u8; 32],
    /// When the source checked, in Unix seconds.
    pub checked_at: i64,
    pub copy: CopyFreshness,
}

impl FactFreshness {
    fn value(&self) -> Value {
        let mut fact = Map::new();
        // Written only for a fact that was disclosed.
        if let Some(confirmation) = self.confirmation {
            fact.insert("confirmation".into(), json!(confirmation));
        }
        fact.insert("name".into(), json!(self.name));
        if let Some(value) = self.value {
            fact.insert("value".into(), json!(value));
        }
        Value::Object(fact)
    }

    fn read(fact: &Value) -> Option<Self> {
        let mut members = vec!["name"];
        members.extend(
            ["confirmation", "value"]
                .into_iter()
                .filter(|member| fact.get(member).is_some()),
        );
        let fact = exactly(fact, &members).filter(|fact| fact.len() > 1)?;
        let holds = |member: &str| match fact.get(member) {
            None => Some(None),
            Some(holds) => holds.as_bool().map(Some),
        };
        Some(Self {
            name: fact["name"].as_str()?.to_owned(),
            value: holds("value")?,
            confirmation: holds("confirmation")?,
        })
    }
}

impl FreshnessResult {
    /// The answer's bytes, as a source signs them: members in the order of
    /// their names. [`Self::read`] accepts only these bytes for it.
    pub fn payload(&self) -> Vec<u8> {
        let mut statement = Map::new();
        let mut put = |name: &str, value: Value| {
            statement.insert(name.to_owned(), value);
        };
        put("checked_at", json!(self.checked_at));
        put(
            "facts",
            match &self.copy {
                CopyFreshness::NotTheApprovedCopy => Value::Null,
                CopyFreshness::Facts(facts) => {
                    Value::Array(facts.iter().map(FactFreshness::value).collect())
                }
            },
        );
        put("purpose", json!(CLAIM_FRESHNESS));
        put("request", json!(URL_SAFE_NO_PAD.encode(self.request)));
        put("source", json!(self.source.text()));
        put("type", json!(RESULT_TYPE));
        put("version", json!(1));
        // A map of text names and plain values always serializes.
        serde_json::to_vec(&Value::Object(statement)).unwrap_or_default()
    }

    /// Parse the payload: exactly the members of a version 1 answer, in the
    /// one spelling [`Self::payload`] writes.
    pub fn read(payload: &[u8]) -> Result<Self, FreshnessError> {
        let malformed = FreshnessError::Statement;
        let Strict(document) = serde_json::from_slice(payload)
            .map_err(|_| malformed("not JSON without duplicate names"))?;
        let statement = exactly(
            &document,
            &[
                "type",
                "version",
                "purpose",
                "source",
                "request",
                "checked_at",
                "facts",
            ],
        )
        .ok_or(malformed("not exactly the version 1 members"))?;
        of_kind(statement, RESULT_TYPE)?;
        let copy = match &statement["facts"] {
            Value::Null => CopyFreshness::NotTheApprovedCopy,
            facts => CopyFreshness::Facts(
                facts
                    .as_array()
                    .filter(|facts| facts.len() <= MAX_CLAIMS)
                    .and_then(|facts| facts.iter().map(FactFreshness::read).collect())
                    .ok_or(malformed("without a bounded list of facts"))?,
            ),
        };
        let read = Self {
            source: statement["source"]
                .as_str()
                .and_then(FieldSource::read)
                .ok_or(malformed("without its source"))?,
            request: digest_member(statement, "request")?,
            checked_at: second(statement, "checked_at")?,
            copy,
        };
        if read.payload() != payload {
            return Err(malformed("not in its one spelling"));
        }
        Ok(read)
    }

    /// Parse the signed answer `jws` with its envelope. Nothing is verified.
    pub fn read_signed(jws: &[u8]) -> Result<(Envelope, Self), FreshnessError> {
        let envelope = Envelope::parse_typed(jws, RESULT_TYP)?;
        let result = Self::read(&envelope.payload)?;
        Ok((envelope, result))
    }
}

/// A question an installation sent, kept until its answer is applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingCheck {
    pub request: FreshnessRequest,
    /// The [`request_digest`] of the bytes sent.
    pub digest: [u8; 32],
    /// The recipient the Binding was allocated for.
    pub recipient: Uuid,
}

impl PendingCheck {
    /// The authenticated answer `result`, once it is one about the copy
    /// `held` now: it answers exactly this question, was checked within its
    /// time, comes from the copy's own source, and that copy is still the
    /// one the question named. Its facts are exactly those the copy
    /// discloses. A late answer about a copy replaced meanwhile is refused,
    /// never applied to the replacement; one about the same copy keeps the
    /// time of its check, however long it was on its way.
    pub fn apply(
        &self,
        result: FreshnessResult,
        held: &HeldAnswer,
    ) -> Result<FreshnessResult, FreshnessError> {
        let other = FreshnessError::OtherQuestion;
        if result.request != self.digest {
            return Err(other("request"));
        }
        let source = held.source.map_or(FieldSource::Platform, |source| {
            FieldSource::Organization(source.organization)
        });
        if result.source != source {
            return Err(other("source"));
        }
        // Both are exact non-negative integers: the difference stays in range.
        if !(0..=MAX_WINDOW_SECS).contains(&(self.request.not_after - result.checked_at)) {
            return Err(FreshnessError::Time);
        }
        if self.request.naming(held, self.recipient) != Some(self.request.held_disclosure) {
            return Err(FreshnessError::CopyReplaced);
        }
        if let CopyFreshness::Facts(facts) = &result.copy {
            let prepared = held
                .prepare_on(&self.request.claims)
                .ok_or(FreshnessError::CopyReplaced)?;
            let answers = prepared.answers(&self.request.claims);
            let held = self
                .request
                .claims
                .iter()
                .zip(&answers)
                .filter_map(|(claim, answer)| {
                    let (value, confirmation) = disclosed(*answer)?;
                    Some((claim.name.as_str(), value.is_some(), confirmation.is_some()))
                });
            let told = facts.iter().map(|fact| {
                (
                    fact.name.as_str(),
                    fact.value.is_some(),
                    fact.confirmation.is_some(),
                )
            });
            if !held.eq(told) {
                return Err(other("set of facts"));
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests;
