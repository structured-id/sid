// SPDX-License-Identifier: AGPL-3.0-only
//! Verification of a `SIDBindingPresentation`: the proof that the holder of
//! a Binding is present at this very sign-in.
//!
//! In plain words: a Binding Passport is a certificate, and a certificate
//! can be copied. So at every sign-in the holder also signs a short
//! statement with the key the passport certifies: "this is my connection,
//! for this organization, answering this one-time challenge". A recipient
//! that checks the passport's path and this signature knows the holder was
//! there for this request and not for another one.
//!
//! The statement travels as a General JWS JSON Serialization (RFC 7515
//! §7.2.1): one `payload` and a `signatures` array. Each signature covers
//! `ASCII(BASE64URL(protected) || "." || BASE64URL(payload))` (RFC 7515
//! §5.1), over the bytes as they were received; nothing is re-serialized.
//! The classical proof is `ES256`: ECDSA P-256 with SHA-256, the signature
//! 64 bytes `R || S` (RFC 7518 §3.4).
//!
//! This module VERIFIES, in this order: the envelope's form, the passport's
//! path (through [`crate::passport_path`]), the holder's signature with the
//! key of that exact passport, and that the statement names this recipient,
//! this pending challenge and this verifier context.
//!
//! Which signatures it relies on is the recipient's verdict
//! ([`crate::recipient::Verdict`]): the classical one checks the `ES256`
//! proof; another composition supplies its own, through the same sequence.
//!
//! What it leaves to its caller: revocation and status, consuming the
//! challenge once, and whether the recipient admits this identity at all.

use std::time::SystemTime;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use der::{Decode, Encode};
use serde_json::{Map, Value};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::binding_passport::{Passport, PassportProfile};
use crate::disclosure::{DisclosedField, verify_disclosed};
use crate::passport_path::{AcceptedPassport, PathError, accept_passport};
use crate::purpose::PurposeProfile;
use crate::recipient::Verdict;

/// The `typ` of a version 1 protected header: the profile's discriminator.
pub const PRESENTATION_TYP: &str = "sid-binding-presentation+jws";

/// The classical proof's algorithm (RFC 7518 §3.4).
pub const ES256: &str = "ES256";

/// The `type` of the statement.
pub const STATEMENT_TYPE: &str = "SIDBindingPresentation";

/// The statement's purpose at a sign-in.
pub const AUTHENTICATION: &str = "authentication";

/// The largest integer JSON carries exactly (RFC 8259 §6).
pub(crate) const MAX_EXACT_INTEGER: i64 = (1 << 53) - 1;

/// Why a presentation was not accepted.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PresentationError {
    /// The envelope is not this profile's General JWS JSON Serialization.
    #[error("the presentation envelope is {0}")]
    Envelope(&'static str),
    /// The envelope carries no proof of the required algorithm.
    #[error("the presentation carries no {0} proof")]
    NoRequiredProof(&'static str),
    /// The envelope carries the required algorithm more than once.
    #[error("the presentation carries more than one {0} proof")]
    AmbiguousProof(&'static str),
    /// The signed statement is not a version 1 authentication statement.
    #[error("the presentation statement is {0}")]
    Statement(&'static str),
    /// A disclosed field is not proven part of the certified Profile.
    #[error(transparent)]
    Disclosure(#[from] crate::disclosure::DisclosureError),
    /// The passport the statement presents was not accepted.
    #[error(transparent)]
    Path(#[from] PathError),
    /// The passport's key is not certified to sign (RFC 5280 §4.2.1.3).
    #[error("the passport's key is not certified to sign")]
    KeyUsage,
    /// The holder's signature does not verify with the passport's key.
    #[error("the holder's signature does not verify")]
    Signature,
    /// The statement is for another request, recipient or connection.
    #[error("the presentation is for another {0}")]
    Context(&'static str),
    /// A claim the pending request requires is not disclosed.
    #[error("the required claim {0} is not disclosed")]
    RequiredNotDisclosed(String),
    /// The statement discloses, decides or declines what the pending
    /// request did not ask for.
    #[error("the presentation answers beyond the pending request")]
    BeyondRequest,
    /// A field's source evidence is malformed, signed by a key that may not
    /// attest it, for another field or source, or not within its time.
    #[error("the evidence for {0} is not accepted: {1}")]
    Attestation(String, String),
    /// A reference to held evidence does not name the answer the recipient
    /// holds under the condition of this request.
    #[error("the reference to held evidence is refused: {0}")]
    Reference(&'static str),
    /// The entry offered a held answer this recipient no longer holds as
    /// offered (lost or replaced since): nothing is decided against the
    /// holder, and a fresh entry receives the ordinary delivery.
    #[error("the held answer the entry offered is no longer held")]
    HeldAnswerChanged,
    /// The statement is another Binding's than the one the issuer's
    /// verified token names for this return.
    #[error("the presentation is another identity's than the token's")]
    AnotherIdentity,
}

/// One field's source evidence as presented: the source's signed statement,
/// the signer's chain apart from the passport's and, for a confirmation
/// alone, the statement's commitment's place at the certified root.
#[derive(Clone, PartialEq, Eq)]
pub struct PresentedAttestation {
    /// The field it attests: the map key and the statement's name.
    pub name: String,
    pub envelope: Envelope,
    pub attestation: crate::field_attestation::FieldAttestation,
    /// The signer certificate (DER): the entry's `x5c[0]`.
    pub signer: Vec<u8>,
    /// The certificates above the signer (DER), its issuer first.
    pub chain: Vec<Vec<u8>>,
    /// For a confirmation alone, the commitment's leaf index and siblings
    /// at the certified root; none for a verified value, which takes the
    /// disclosed field's one path.
    pub inclusion: Option<(u64, Vec<[u8; 32]>)>,
}

impl std::fmt::Debug for PresentedAttestation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PresentedAttestation")
            .field("name", &self.name)
            .field("attestation", &self.attestation)
            .field("alone", &self.inclusion.is_some())
            .finish_non_exhaustive()
    }
}

/// A field's source evidence verified for one presentation: what the
/// recipient may use of it. No value travels in it; a verified value's
/// value is its disclosed field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAttestation {
    pub name: String,
    /// The Profile schema the confirmed field belongs to.
    pub schema_version: String,
    pub source: crate::field_attestation::FieldSource,
    pub method: String,
    pub assurance_level: String,
    pub verified_at: i64,
    pub valid_until: Option<i64>,
    /// Whether it confirms the field without its value.
    pub alone: bool,
}

/// How a signed statement's proof is checked: the composition's verdict for
/// the envelope and the signer certificate (DER).
pub type ProofCheck<'a> = &'a dyn Fn(&Envelope, &[u8]) -> Result<(), PresentationError>;

/// Verify each of `statement`'s attestations at `at`, each signer already
/// accepted on its own path: the source is the passport's own (the platform
/// for a Personal one, its source organization for a Corporate one), the
/// field is one its schema defines, the method, assurance and time hold, the
/// signer's proof verifies under `proof`, the same check the holder's
/// presentation passes, and the signed commitment is the certified field's:
/// at the passport's root on the entry's own path for a confirmation alone,
/// or the disclosed field's commitment, on that field's one path, for a
/// verified value.
pub fn verify_attestations(
    statement: &Statement,
    passport: &Passport,
    proof: ProofCheck<'_>,
    at: SystemTime,
) -> Result<Vec<VerifiedAttestation>, PresentationError> {
    use crate::field_attestation::FieldSource;
    let own_source = match passport.source_org {
        None => FieldSource::Platform,
        Some(organization) => FieldSource::Organization(organization),
    };
    statement
        .attestations
        .iter()
        .map(|presented| {
            let refused =
                |why: &str| PresentationError::Attestation(presented.name.clone(), why.into());
            let attestation = &presented.attestation;
            if attestation.source != own_source {
                return Err(refused("from another source than the passport's"));
            }
            if !sid_crypto::profile_tree::is_field(&attestation.schema_version, &attestation.name) {
                return Err(refused("for a field its schema does not define"));
            }
            attestation
                .holds_at(at)
                .map_err(|e| refused(&e.to_string()))?;
            proof(&presented.envelope, &presented.signer)
                .map_err(|_| refused("its signature does not verify"))?;
            match &presented.inclusion {
                Some((index, siblings)) => {
                    if !sid_crypto::profile_tree::included(
                        &passport.merkle_root,
                        &attestation.commitment,
                        *index,
                        siblings,
                    ) {
                        return Err(refused("its commitment is not at the certified root"));
                    }
                }
                None => {
                    let disclosed = &statement.disclosed_fields[&presented.name];
                    let same = disclosed["schema_version"].as_str()
                        == Some(attestation.schema_version.as_str())
                        && crate::disclosure::hash(&disclosed["hash"])
                            == Some(attestation.commitment);
                    if !same {
                        return Err(refused("for another value than the one disclosed"));
                    }
                }
            }
            Ok(VerifiedAttestation {
                name: presented.name.clone(),
                schema_version: attestation.schema_version.clone(),
                source: attestation.source,
                method: attestation.method.clone(),
                assurance_level: attestation.assurance_level.clone(),
                verified_at: attestation.verified_at,
                valid_until: attestation.valid_until,
                alone: presented.inclusion.is_some(),
            })
        })
        .collect()
}

/// The entries of `credential.attestations` beside the `disclosed` fields
/// and the `declined` claims: evidence for a field disclosed here is the
/// value's verification, proven on that field's one path; any other is a
/// confirmation alone, with its own path and no value. No claim is both
/// declined and attested. Nothing is verified.
pub(crate) fn read_attestations(
    entries: &Map<String, Value>,
    disclosed: &Map<String, Value>,
    declined: &[String],
) -> Result<Vec<PresentedAttestation>, PresentationError> {
    entries
        .iter()
        .map(|(name, entry)| {
            if declined.contains(name) {
                return Err(PresentationError::Statement("declining a claim it attests"));
            }
            read_attestation(name, entry, !disclosed.contains_key(name))
        })
        .collect()
}

impl PresentedAttestation {
    /// The source evidence of field `name` as its owner keeps it: the
    /// signed statement (General JWS JSON), the signer chain (DER, signer
    /// first) and, for a confirmation alone, its place at the root. Read
    /// exactly as a presentation's entry is read; nothing is verified.
    pub fn stored(
        name: &str,
        statement: &Value,
        x5c: &[Vec<u8>],
        inclusion: Option<(u64, Vec<[u8; 32]>)>,
    ) -> Result<Self, PresentationError> {
        let (envelope, attestation) = signed_statement(name, statement)?;
        let (signer, chain) = x5c.split_first().ok_or_else(|| {
            PresentationError::Attestation(name.to_owned(), "without a signer".to_owned())
        })?;
        Ok(Self {
            name: name.to_owned(),
            envelope,
            attestation,
            signer: signer.clone(),
            chain: chain.to_vec(),
            inclusion,
        })
    }
}

/// The source's signed statement of field `name` (General JWS JSON): its
/// envelope and the attestation it signs, which must name that field.
/// Nothing is verified.
fn signed_statement(
    name: &str,
    statement: &Value,
) -> Result<(Envelope, crate::field_attestation::FieldAttestation), PresentationError> {
    let refused = |why: &str| PresentationError::Attestation(name.to_owned(), why.to_owned());
    let jws = serde_json::to_vec(statement).map_err(|_| refused("not JSON"))?;
    let envelope = Envelope::parse_typed(&jws, crate::field_attestation::ATTESTATION_TYP)
        .map_err(|e| refused(&e.to_string()))?;
    let attestation = crate::field_attestation::FieldAttestation::read(&envelope.payload)
        .map_err(|e| refused(&e.to_string()))?;
    if attestation.name != name {
        return Err(refused("signed for another field"));
    }
    Ok((envelope, attestation))
}

/// The entry `name` of `credential.attestations`: exactly a statement and
/// its signer chain, with the commitment's path for a confirmation alone
/// (`alone`) and without it beside a disclosed value. Nothing is verified.
fn read_attestation(
    name: &str,
    entry: &Value,
    alone: bool,
) -> Result<PresentedAttestation, PresentationError> {
    let refused = |why: &str| PresentationError::Attestation(name.to_owned(), why.to_owned());
    let members: &[&str] = if alone {
        &["statement", "x5c", "leaf_index", "merkle_proof"]
    } else {
        &["statement", "x5c"]
    };
    let entry = exactly(entry, members).ok_or_else(|| refused("not exactly its members"))?;
    let (envelope, attestation) = signed_statement(name, &entry["statement"])?;
    // Certificates in `x5c` are base64, not base64url (RFC 7515 §4.1.6).
    let mut certificates = entry["x5c"]
        .as_array()
        .ok_or_else(|| refused("without a signer chain"))?
        .iter()
        .map(|certificate| {
            certificate
                .as_str()
                .and_then(|text| STANDARD.decode(text).ok())
                .ok_or_else(|| refused("a certificate that is not base64"))
        })
        .collect::<Result<Vec<_>, _>>()?
        .into_iter();
    let signer = certificates
        .next()
        .ok_or_else(|| refused("without a signer"))?;
    let inclusion = if alone {
        let index = entry["leaf_index"]
            .as_u64()
            .filter(|index| i64::try_from(*index).is_ok_and(|i| i <= MAX_EXACT_INTEGER))
            .ok_or_else(|| refused("without a leaf index"))?;
        let siblings = entry["merkle_proof"]
            .as_array()
            .filter(|siblings| siblings.len() <= sid_crypto::profile_tree::MAX_DEPTH)
            .ok_or_else(|| refused("without its path"))?
            .iter()
            .map(crate::disclosure::hash)
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| refused("a path that is not 32-byte hashes"))?;
        Some((index, siblings))
    } else {
        None
    };
    Ok(PresentedAttestation {
        name: name.to_owned(),
        envelope,
        attestation,
        signer,
        chain: certificates.collect(),
        inclusion,
    })
}

/// A JSON value read with duplicate property names refused: with a
/// duplicate, two readers of the same bytes can see two different
/// statements (RFC 8259 §4, RFC 7515 §10.12).
pub(crate) struct Strict(pub(crate) Value);

impl<'de> serde::Deserialize<'de> for Strict {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Reader;
        impl<'de> serde::de::Visitor<'de> for Reader {
            type Value = Strict;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON value without duplicate property names")
            }
            fn visit_bool<E>(self, v: bool) -> Result<Strict, E> {
                Ok(Strict(Value::Bool(v)))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Strict, E> {
                Ok(Strict(Value::from(v)))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Strict, E> {
                Ok(Strict(Value::from(v)))
            }
            fn visit_f64<E>(self, v: f64) -> Result<Strict, E> {
                Ok(Strict(Value::from(v)))
            }
            fn visit_str<E>(self, v: &str) -> Result<Strict, E> {
                Ok(Strict(Value::String(v.to_owned())))
            }
            fn visit_string<E>(self, v: String) -> Result<Strict, E> {
                Ok(Strict(Value::String(v)))
            }
            fn visit_unit<E>(self) -> Result<Strict, E> {
                Ok(Strict(Value::Null))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Strict, A::Error> {
                let mut items = Vec::new();
                while let Some(Strict(item)) = seq.next_element()? {
                    items.push(item);
                }
                Ok(Strict(Value::Array(items)))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Strict, A::Error> {
                let mut members = Map::new();
                while let Some(name) = map.next_key::<String>()? {
                    let Strict(value) = map.next_value()?;
                    if members.insert(name, value).is_some() {
                        return Err(serde::de::Error::custom("a duplicate property name"));
                    }
                }
                Ok(Strict(Value::Object(members)))
            }
        }
        deserializer.deserialize_any(Reader)
    }
}

/// The object `value` is, holding exactly the members `names`.
pub(crate) fn exactly<'a>(value: &'a Value, names: &[&str]) -> Option<&'a Map<String, Value>> {
    let object = value.as_object()?;
    (object.len() == names.len() && names.iter().all(|name| object.contains_key(*name)))
        .then_some(object)
}

/// One signature of the envelope, as it was received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// The protected header's `alg`.
    pub algorithm: String,
    /// The protected header as received: `BASE64URL(H)`.
    pub protected: String,
    /// The decoded signature.
    pub signature: Vec<u8>,
}

/// The envelope of a presentation: one payload and its signatures, kept as
/// they were received.
#[derive(Clone, PartialEq, Eq)]
pub struct Envelope {
    /// The payload as received: `BASE64URL(P)`.
    pub encoded_payload: String,
    /// The payload's bytes `P`.
    pub payload: Vec<u8>,
    pub proofs: Vec<Proof>,
}

// The payload carries the disclosed values and the salts that open their
// commitments: a debug print gives its length only.
impl std::fmt::Debug for Envelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Envelope")
            .field("payload_len", &self.payload.len())
            .field("proofs", &self.proofs)
            .finish_non_exhaustive()
    }
}

/// The bytes a signature covers (RFC 7515 §5.1).
pub fn signing_input(protected: &str, encoded_payload: &str) -> Vec<u8> {
    let mut input = Vec::with_capacity(protected.len() + 1 + encoded_payload.len());
    input.extend_from_slice(protected.as_bytes());
    input.push(b'.');
    input.extend_from_slice(encoded_payload.as_bytes());
    input
}

impl Envelope {
    /// Parse `jws`: exactly a `payload` and a non-empty `signatures` array
    /// whose members hold exactly `protected` and `signature`, each
    /// protected header exactly `alg` and this profile's `typ`. An
    /// unprotected header, a key-discovery header or any other option is
    /// refused before the statement is looked at. Nothing is verified here.
    pub fn parse(jws: &[u8]) -> Result<Self, PresentationError> {
        Self::parse_typed(jws, PRESENTATION_TYP)
    }

    /// Parse `jws` as the same envelope of the statement kind `typ`: the
    /// envelope is shared, and the protected type keeps one kind of
    /// statement from being read as another.
    pub fn parse_typed(jws: &[u8], typ: &str) -> Result<Self, PresentationError> {
        let Strict(document) = serde_json::from_slice(jws)
            .map_err(|_| PresentationError::Envelope("not JSON without duplicate names"))?;
        let envelope = exactly(&document, &["payload", "signatures"]).ok_or(
            PresentationError::Envelope("not exactly a payload and signatures"),
        )?;
        let encoded_payload = envelope["payload"]
            .as_str()
            .ok_or(PresentationError::Envelope("without a text payload"))?;
        let payload = URL_SAFE_NO_PAD
            .decode(encoded_payload)
            .map_err(|_| PresentationError::Envelope("not an unpadded base64url payload"))?;
        let signatures = envelope["signatures"]
            .as_array()
            .filter(|signatures| !signatures.is_empty())
            .ok_or(PresentationError::Envelope("without signatures"))?;
        let proofs = signatures
            .iter()
            .map(|entry| Self::proof(entry, typ))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            encoded_payload: encoded_payload.to_owned(),
            payload,
            proofs,
        })
    }

    fn proof(entry: &Value, typ: &str) -> Result<Proof, PresentationError> {
        let entry = exactly(entry, &["protected", "signature"]).ok_or(
            PresentationError::Envelope("a signature with other than protected and signature"),
        )?;
        let text = |name: &str| {
            entry[name].as_str().ok_or(PresentationError::Envelope(
                "a signature member that is not text",
            ))
        };
        let protected = text("protected")?;
        let header = URL_SAFE_NO_PAD
            .decode(protected)
            .map_err(|_| PresentationError::Envelope("not an unpadded base64url header"))?;
        let Strict(header) = serde_json::from_slice(&header)
            .map_err(|_| PresentationError::Envelope("a header with duplicate names"))?;
        let header = exactly(&header, &["alg", "typ"]).ok_or(PresentationError::Envelope(
            "a protected header with other than alg and typ",
        ))?;
        if header["typ"].as_str() != Some(typ) {
            return Err(PresentationError::Envelope("of another type"));
        }
        let algorithm = header["alg"]
            .as_str()
            .ok_or(PresentationError::Envelope("without an algorithm"))?;
        let signature = URL_SAFE_NO_PAD
            .decode(text("signature")?)
            .map_err(|_| PresentationError::Envelope("not an unpadded base64url signature"))?;
        Ok(Proof {
            algorithm: algorithm.to_owned(),
            protected: protected.to_owned(),
            signature,
        })
    }

    /// The one proof of `algorithm`. The required algorithm is the
    /// verifier's, never whichever proof the envelope happens to carry; a
    /// second proof of it is refused, since which one counts would be the
    /// sender's choice.
    pub fn required(&self, algorithm: &'static str) -> Result<&Proof, PresentationError> {
        let mut found = self.proofs.iter().filter(|p| p.algorithm == algorithm);
        let proof = found
            .next()
            .ok_or(PresentationError::NoRequiredProof(algorithm))?;
        if found.next().is_some() {
            return Err(PresentationError::AmbiguousProof(algorithm));
        }
        Ok(proof)
    }

    /// The bytes `proof` covers.
    pub fn signing_input(&self, proof: &Proof) -> Vec<u8> {
        signing_input(&proof.protected, &self.encoded_payload)
    }
}

/// What a version 1 authentication statement says, as parsed from the
/// payload. Parsed is not verified: nothing here is trusted until the
/// passport's path and the holder's signature were checked.
#[derive(Clone, PartialEq, Eq)]
pub struct Statement {
    /// When the holder signed, in Unix seconds. Signed, and not a freshness
    /// rule: the pending challenge is what makes a presentation current.
    pub created: i64,
    pub challenge: String,
    pub domain: String,
    pub recipient_org: Uuid,
    /// The Binding named as holder and as the credential's subject.
    pub binding: Uuid,
    pub merkle_root: [u8; 32],
    /// The presented passport (DER): `x5c[0]`.
    pub certificate: Vec<u8>,
    /// The certificates presented above it (DER), its issuer first.
    pub chain: Vec<Vec<u8>>,
    /// The fields disclosed, as signed and not yet proven: each is checked
    /// against the certified root when the statement is admitted.
    pub disclosed_fields: Map<String, Value>,
    /// The disclosure decision the fields come from; none for an entry by
    /// identity alone, which discloses nothing and changes no snapshot.
    pub disclosure: Option<DisclosureDecision>,
    /// The claims the holder explicitly declined for this request, as
    /// signed: each once, none also disclosed, none without a decision.
    /// Their place in the pending request is checked against it.
    pub declined: Vec<String>,
    /// The source evidence for fields, as signed and not yet verified: each
    /// is checked with its signer and against the certified root when the
    /// statement is admitted.
    pub attestations: Vec<PresentedAttestation>,
    /// `credential.attestations` as received, kept with the evidence a
    /// recipient retains for a later reference to it.
    pub attestation_entries: Map<String, Value>,
}

/// The holder's disclosure decision a presentation's fields come from, as
/// its protected signer states it for the recipient.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisclosureDecision {
    /// The revision of the Binding's approved snapshot the fields belong
    /// to: from 1, rising with every whole replacement of that Binding.
    pub revision: u64,
    /// The presentation transfers that whole approved snapshot (the empty
    /// one included), not only a subset of it: what the recipient holds of
    /// an earlier revision is replaced, and a field absent here is gone.
    pub complete: bool,
    /// The condition of the recipient's request this decision answers by
    /// reference: the source's approved answer is exactly the one the
    /// recipient holds, so no value or proof travels again. Present only on
    /// a matching conditional response (pairwise-binding, conditional
    /// delivery).
    pub reuse: Option<[u8; 32]>,
}

// The disclosed fields hold their values and the salts that open their
// commitments: a debug print names the fields only.
impl std::fmt::Debug for Statement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Statement")
            .field("created", &self.created)
            .field("challenge", &self.challenge)
            .field("domain", &self.domain)
            .field("recipient_org", &self.recipient_org)
            .field("binding", &self.binding)
            .field("merkle_root", &self.merkle_root)
            .field(
                "disclosed",
                &self.disclosed_fields.keys().collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

/// The UUID `text` spells in its canonical form (RFC 9562 §4).
pub(crate) fn canonical_uuid(text: &str) -> Option<Uuid> {
    let uuid = Uuid::parse_str(text).ok()?;
    (uuid.hyphenated().to_string() == text).then_some(uuid)
}

impl Statement {
    /// Parse the payload `P`: exactly the members of a version 1
    /// authentication statement, each in its exact form. A member this
    /// verifier does not know is refused, since it could not check what it
    /// means; so are attestations, whose source evidence it does not check.
    /// Disclosed fields are kept to be proven at admission.
    pub fn read(payload: &[u8]) -> Result<Self, PresentationError> {
        let malformed = PresentationError::Statement;
        let Strict(document) = serde_json::from_slice(payload)
            .map_err(|_| malformed("not JSON without duplicate names"))?;
        let statement = exactly(
            &document,
            &[
                "type",
                "version",
                "purpose",
                "recipient_org",
                "created",
                "challenge",
                "domain",
                "holder",
                "credential",
            ],
        )
        .ok_or(malformed("not exactly the version 1 members"))?;
        if statement["type"].as_str() != Some(STATEMENT_TYPE) {
            return Err(malformed("of another type"));
        }
        if statement["version"].as_u64() != Some(1) {
            return Err(malformed("of another version"));
        }
        if statement["purpose"].as_str() != Some(AUTHENTICATION) {
            return Err(malformed("for another purpose"));
        }
        let text = |object: &Map<String, Value>, name: &str| {
            object[name]
                .as_str()
                .map(str::to_owned)
                .ok_or(malformed("a member that is not text"))
        };
        let created = statement["created"]
            .as_i64()
            .filter(|created| (0..=MAX_EXACT_INTEGER).contains(created))
            .ok_or(malformed("without an exact integer time"))?;
        let recipient_org = canonical_uuid(&text(statement, "recipient_org")?)
            .ok_or(malformed("without a canonical recipient"))?;
        let holder = text(statement, "holder")?;
        let binding = holder
            .strip_prefix("did:sid:")
            .and_then(canonical_uuid)
            .ok_or(malformed("without a holder identifier"))?;

        let credential = exactly(
            &statement["credential"],
            &[
                "subject",
                "disclosure",
                "declined",
                "disclosed_fields",
                "attestations",
                "merkle_root",
                "proof",
            ],
        )
        .ok_or(malformed("without exactly the credential members"))?;
        let disclosure = match &credential["disclosure"] {
            Value::Null => None,
            decision => {
                let decision = exactly(decision, &["revision", "complete"])
                    .or_else(|| exactly(decision, &["revision", "complete", "reuse"]))
                    .ok_or(malformed("with a disclosure decision of other members"))?;
                let reuse = match decision.get("reuse") {
                    None => None,
                    Some(reference) => Some(
                        reference
                            .as_str()
                            .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
                            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                            .ok_or(malformed("with a reference that is not 32 bytes"))?,
                    ),
                };
                Some(DisclosureDecision {
                    reuse,
                    revision: decision["revision"]
                        .as_u64()
                        .filter(|revision| {
                            (1..=MAX_EXACT_INTEGER.unsigned_abs()).contains(revision)
                        })
                        .ok_or(malformed("with a disclosure revision out of range"))?,
                    complete: decision["complete"]
                        .as_bool()
                        .ok_or(malformed("with a disclosure completeness not a boolean"))?,
                })
            }
        };
        if text(credential, "subject")? != holder {
            return Err(malformed("for a subject other than its holder"));
        }
        let disclosed_fields = credential["disclosed_fields"]
            .as_object()
            .ok_or(malformed("without its disclosure maps"))?
            .clone();
        // An entry by identity alone discloses nothing.
        if disclosure.is_none() && !disclosed_fields.is_empty() {
            return Err(malformed("disclosing fields without a disclosure decision"));
        }
        // An explicit refusal belongs to a decision and names a claim once,
        // never one the same statement discloses.
        let declined = credential["declined"]
            .as_array()
            .ok_or(malformed("without its declined claims"))?
            .iter()
            .map(|name| {
                name.as_str()
                    .filter(|name| !name.is_empty())
                    .map(str::to_owned)
                    .ok_or(malformed("declining a claim that is not named"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if disclosure.is_none() && !declined.is_empty() {
            return Err(malformed("declining claims without a disclosure decision"));
        }
        for (at, name) in declined.iter().enumerate() {
            if declined[..at].contains(name) {
                return Err(malformed("declining a claim twice"));
            }
            if disclosed_fields.contains_key(name) {
                return Err(malformed("declining a claim it discloses"));
            }
        }
        let attestation_entries = credential["attestations"]
            .as_object()
            .ok_or(malformed("without its disclosure maps"))?
            .clone();
        let attestations = read_attestations(&attestation_entries, &disclosed_fields, &declined)?;
        if disclosure.is_none() && !attestations.is_empty() {
            return Err(malformed("attesting fields without a disclosure decision"));
        }
        // A reference answers in place of the evidence: never beside it.
        if disclosure.is_some_and(|d| d.reuse.is_some())
            && (!disclosed_fields.is_empty() || !attestations.is_empty())
        {
            return Err(malformed(
                "with evidence beside a reference to held evidence",
            ));
        }
        let merkle_root = text(credential, "merkle_root")?
            .strip_prefix("0x")
            .and_then(|digits| hex::decode(digits).ok())
            .and_then(|root| <[u8; 32]>::try_from(root).ok())
            .ok_or(malformed("without a 32-byte root"))?;

        let proof = exactly(&credential["proof"], &["type", "x5c"])
            .ok_or(malformed("without exactly a certificate chain"))?;
        if proof["type"].as_str() != Some("X509CertificateChain") {
            return Err(malformed("with another credential proof"));
        }
        // Certificates in `x5c` are base64, not base64url (RFC 7515 §4.1.6).
        let mut certificates = proof["x5c"]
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
        let certificate = certificates.next().ok_or(malformed("without a passport"))?;

        Ok(Self {
            created,
            challenge: text(statement, "challenge")?,
            domain: text(statement, "domain")?,
            recipient_org,
            binding,
            merkle_root,
            certificate,
            chain: certificates.collect(),
            disclosed_fields,
            disclosure,
            declined,
            attestations,
            attestation_entries,
        })
    }

    /// The statement whose evidence the recipient checks for `expected`,
    /// for a passport issued by `source` (none for a Personal one): itself,
    /// or, for a decision that answers by reference, the same statement
    /// carrying the evidence the recipient holds under the condition it
    /// sent. The reference is accepted only as the condition derived anew
    /// from that exact held evidence, this entry's verified request, this
    /// recipient and the passport's actual source; the held answer must be
    /// of the same Binding, revision, completeness, refusals and root. Only
    /// the requested fields of a wider held answer are carried. A reference
    /// the recipient did not ask for, or on an entry by identity alone, is
    /// refused. The held evidence is then checked exactly as inline evidence
    /// is, and the holder's signature stays the one over this statement.
    pub fn effective<'s>(
        &'s self,
        expected: &Expected<'_>,
        source: Option<Uuid>,
    ) -> Result<std::borrow::Cow<'s, Self>, PresentationError> {
        let Some(decision) = self.disclosure else {
            return Ok(std::borrow::Cow::Borrowed(self));
        };
        let Some(reference) = decision.reuse else {
            return Ok(std::borrow::Cow::Borrowed(self));
        };
        let refused = PresentationError::Reference;
        if expected.claims.is_empty() {
            return Err(refused("on an entry by identity alone"));
        }
        let condition = expected
            .condition
            .ok_or(refused("that was not asked for"))?;
        let request = &condition.request;
        // The condition this entry actually offered, in the very request
        // whose claims the presentation must answer.
        let offered = request
            .held_disclosure
            .ok_or(refused("that was not asked for"))?;
        if !request.answers_entry(expected) {
            return Err(refused("for another request than the pending one"));
        }
        // The reference names exactly what this entry offered; anything
        // else is a wrong answer whatever is held now.
        if !bool::from(reference.ct_eq(&offered)) {
            return Err(refused("to another answer than the one offered"));
        }
        // The answer held now is still the one offered; otherwise it was
        // lost or replaced here since, which refuses nothing to the holder.
        let Some(held) = condition.held.as_ref() else {
            return Err(PresentationError::HeldAnswerChanged);
        };
        // One projection of the held answer on this request, its evidence
        // read once, decides the match, the decision and the evidence
        // carried. An answer that cannot be read is no longer the one held.
        let Some(prepared) = held.prepare(request) else {
            return Err(PresentationError::HeldAnswerChanged);
        };
        let derived = prepared.condition(&crate::held_disclosure::ConditionContext {
            request,
            recipient: expected.recipient,
        });
        if !derived.is_some_and(|d| bool::from(offered.ct_eq(&d))) {
            return Err(PresentationError::HeldAnswerChanged);
        }
        let (held, attestations) = prepared.into_parts();
        if held.source.map(|held| held.organization) != source
            || held.binding != self.binding
            || held.root != self.merkle_root
            || held.revision != decision.revision
            || held.complete != decision.complete
            || held.declined_names() != self.declined
        {
            return Err(refused("under another decision than the held answer's"));
        }
        let attestation_entries = held.attestation_entries();
        Ok(std::borrow::Cow::Owned(Self {
            disclosed_fields: held.disclosed_fields,
            attestations,
            attestation_entries,
            ..self.clone()
        }))
    }

    /// The statement is the accepted `passport`'s own, for the request the
    /// recipient is holding: the same Binding and root as the certificate,
    /// and the pending recipient, challenge and verifier context exactly;
    /// then every disclosed field is proven at that certified root, and the
    /// proven fields are returned. The challenge is compared in constant
    /// time; the caller consumes it. `passport` is the one read from this
    /// statement's certificate on an accepted path, validated now or kept
    /// from an earlier acceptance: a kept path saves certificate work, never
    /// the proof of this request's fields.
    pub fn admit(
        &self,
        passport: &Passport,
        expected: &Expected<'_>,
        check: (ProofCheck<'_>, SystemTime),
    ) -> Result<Admitted, PresentationError> {
        self.for_request(passport, expected)?;
        let effective = self.effective(expected, passport.source_org)?;
        self.admit_with(&effective, passport, expected, check)
    }

    /// The statement is the `passport`'s own for exactly the pending request
    /// `expected`: the same Binding and root as the certificate, the pending
    /// recipient, the challenge (compared in constant time) and the verifier
    /// context. Decided before any held evidence it refers to is read.
    pub(crate) fn for_request(
        &self,
        passport: &Passport,
        expected: &Expected<'_>,
    ) -> Result<(), PresentationError> {
        if self.binding != passport.binding_id {
            return Err(PresentationError::Context("connection"));
        }
        // The identity the issuer's token already named: another holder's
        // answer is refused here, before any held copy is looked at.
        if expected.binding.is_some_and(|named| named != self.binding) {
            return Err(PresentationError::AnotherIdentity);
        }
        // Whom the use is for is what the holder signed in this presentation,
        // against the recipient's own request; the passport names no recipient.
        if self.recipient_org != expected.recipient {
            return Err(PresentationError::Context("recipient"));
        }
        if self.merkle_root != passport.merkle_root {
            return Err(PresentationError::Context("passport"));
        }
        let pending: bool = self
            .challenge
            .as_bytes()
            .ct_eq(expected.challenge.as_bytes())
            .into();
        if !pending {
            return Err(PresentationError::Context("request"));
        }
        if self.domain != expected.domain {
            return Err(PresentationError::Context("verifier"));
        }
        Ok(())
    }

    /// [`Self::admit`] with the evidence of `effective`, this statement as
    /// [`Self::effective`] resolved it once for the same request, after
    /// [`Self::for_request`] accepted it for that request.
    pub(crate) fn admit_with(
        &self,
        effective: &Self,
        passport: &Passport,
        expected: &Expected<'_>,
        (proof, at): (ProofCheck<'_>, SystemTime),
    ) -> Result<Admitted, PresentationError> {
        // A reference was resolved against the evidence held under this
        // request's condition; that evidence is checked as inline evidence
        // is.
        let disclosed = verify_disclosed(&effective.disclosed_fields, &passport.merkle_root)?;
        let attested = verify_attestations(effective, passport, proof, at)?;
        answers_request(
            expected.claims,
            (&disclosed, &attested),
            self.disclosure.as_ref(),
            &self.declined,
        )?;
        Ok(Admitted {
            disclosed,
            attested,
        })
    }
}

/// What an admitted statement establishes for its request: the disclosed
/// fields proven at the certified root and the fields' verified evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admitted {
    pub disclosed: Vec<DisclosedField>,
    pub attested: Vec<VerifiedAttestation>,
}

/// The request a recipient is holding, which a presentation must answer.
/// All of it comes from the recipient's own pending entry, never from the
/// presentation.
#[derive(Debug, Clone, Copy)]
pub struct Expected<'a> {
    /// This recipient's registered organization.
    pub recipient: Uuid,
    /// The Binding an already verified issuer token names for this return,
    /// which the statement's must be; none for a direct check without one.
    pub binding: Option<Uuid>,
    /// The one-time challenge of the pending entry.
    pub challenge: &'a str,
    /// The verifier context recorded with that entry.
    pub domain: &'a str,
    /// The claims the pending entry asked for, in whatever order it kept
    /// them; none for an entry by identity alone.
    pub claims: &'a [sid_core::models::consent::ClaimRequest],
    /// The condition the entry's signed request carried, with the answer it
    /// names; none when the entry offered no held answer.
    pub condition: Option<&'a crate::held_disclosure::Condition>,
}

/// Whether what a presentation `disclosed` (proven), decided and
/// `declined` answers exactly the pending request's `claims`, the one
/// check every recipient applies to the result it reads. An entry that
/// asked for nothing takes identity alone: no decision, field or refusal,
/// so no signed replacement reaches a recipient that asked for none. Every
/// required value claim is disclosed by its exact name; no proven field
/// answers a verification, or a value asked for only with its verification.
/// Every disclosed field is a value asked for by its exact name, without a
/// verification requirement. Every refusal names a claim asked for that the holder
/// may decline (any but a required one), in the signed request's order,
/// the order of the names; the statement already refused a repeated
/// refusal, one beside a value of the same name and one without a
/// decision.
pub fn answers_request(
    claims: &[sid_core::models::consent::ClaimRequest],
    (disclosed, attested): (&[DisclosedField], &[VerifiedAttestation]),
    disclosure: Option<&DisclosureDecision>,
    declined: &[String],
) -> Result<(), PresentationError> {
    use sid_core::models::consent::{ClaimLevel, ClaimRequest, ClaimType};
    if claims.is_empty() {
        return if disclosure.is_none()
            && disclosed.is_empty()
            && attested.is_empty()
            && declined.is_empty()
        {
            Ok(())
        } else {
            Err(PresentationError::BeyondRequest)
        };
    }
    let has_value = |name: &str| disclosed.iter().any(|field| field.name == name);
    let evidence = |name: &str| attested.iter().find(|a| a.name == name);
    // How each claim is answered (pairwise-binding, the three forms): a
    // value alone by its disclosed field; a confirmation by its source's
    // evidence alone, with no value; a value with its verification by the
    // disclosed field and the source's evidence for that same value. A
    // disclosed field is a self-declared value: it answers no claim that
    // asks for its verification on its own.
    let answered = |claim: &ClaimRequest| match claim.claim_type {
        ClaimType::Attestation => evidence(&claim.claim_name).is_some_and(|a| a.alone),
        ClaimType::Data if claim.requires_verification => {
            has_value(&claim.claim_name) && evidence(&claim.claim_name).is_some_and(|a| !a.alone)
        }
        ClaimType::Data => has_value(&claim.claim_name),
    };
    if let Some(required) = claims
        .iter()
        .filter(|claim| claim.level == ClaimLevel::Required)
        .find(|claim| !answered(claim))
    {
        return Err(PresentationError::RequiredNotDisclosed(
            required.claim_name.clone(),
        ));
    }
    let asked = |name: &str| claims.iter().find(|claim| claim.claim_name == name);
    let values_asked = disclosed.iter().all(|field| {
        asked(&field.name).is_some_and(|claim| {
            claim.claim_type == ClaimType::Data
                && (!claim.requires_verification || evidence(&field.name).is_some())
        })
    }) && attested.iter().all(|evidence| {
        asked(&evidence.name).is_some_and(|claim| match claim.claim_type {
            ClaimType::Attestation => evidence.alone,
            ClaimType::Data => claim.requires_verification && !evidence.alone,
        })
    });
    let refusals_asked = declined.windows(2).all(|pair| pair[0] < pair[1])
        && declined.iter().all(|name| {
            claims
                .iter()
                .any(|claim| claim.claim_name == *name && claim.level != ClaimLevel::Required)
        });
    if values_asked && refusals_asked {
        Ok(())
    } else {
        Err(PresentationError::BeyondRequest)
    }
}

/// A presentation verified for one pending request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPresentation {
    /// The passport and the path it was accepted on.
    pub accepted: AcceptedPassport,
    /// When the holder signed, in Unix seconds.
    pub created: i64,
    /// The fields the holder disclosed, each proven in the certified Profile.
    pub disclosed: Vec<DisclosedField>,
    /// The fields' source evidence, each verified.
    pub attested: Vec<VerifiedAttestation>,
    /// The disclosure decision those fields come from, as signed; none for
    /// an entry by identity alone.
    pub disclosure: Option<DisclosureDecision>,
    /// The claims the holder explicitly declined for this request, as
    /// signed ([`Statement::declined`]).
    pub declined: Vec<String>,
}

/// The passport `certificate` certifies its keys to sign. A stated key usage
/// restricts them (RFC 5280 §4.2.1.3): without digitalSignature they sign no
/// presentation, under any proof algorithm. None stated is no restriction.
pub fn check_signing_usage(certificate: &x509_cert::Certificate) -> Result<(), PresentationError> {
    let usage = certificate
        .tbs_certificate()
        .get_extension::<x509_cert::ext::pkix::KeyUsage>()
        .map_err(|_| PresentationError::KeyUsage)?;
    if usage.is_some_and(|(_, usage)| !usage.digital_signature()) {
        return Err(PresentationError::KeyUsage);
    }
    Ok(())
}

/// The holder's ES256 signature over `input` verifies with the key of the
/// passport `certificate` (DER): 64 bytes `R || S`, not DER (RFC 7518 §3.4).
pub fn verify_es256(
    certificate: &[u8],
    input: &[u8],
    signature: &[u8],
) -> Result<(), PresentationError> {
    use p256::ecdsa::signature::Verifier;
    use p256::pkcs8::DecodePublicKey;
    let certificate =
        x509_cert::Certificate::from_der(certificate).map_err(|_| PresentationError::Signature)?;
    check_signing_usage(&certificate)?;
    let key = certificate
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .ok()
        .and_then(|spki| p256::ecdsa::VerifyingKey::from_public_key_der(&spki).ok())
        .ok_or(PresentationError::Signature)?;
    let signature =
        p256::ecdsa::Signature::from_slice(signature).map_err(|_| PresentationError::Signature)?;
    key.verify(input, &signature)
        .map_err(|_| PresentationError::Signature)
}

/// A presentation as received, read before its passport is accepted: the
/// envelope and the statement it carries. Every recipient completes it the
/// same way once that passport is accepted, by [`Self::complete`].
#[derive(Debug, Clone)]
pub struct Presented {
    pub envelope: Envelope,
    pub statement: Statement,
}

impl Presented {
    /// The envelope `jws` and its statement, in this profile's form.
    pub fn read(jws: &[u8]) -> Result<Self, PresentationError> {
        let envelope = Envelope::parse(jws)?;
        let statement = Statement::read(&envelope.payload)?;
        Ok(Self {
            envelope,
            statement,
        })
    }

    /// Completes it for the pending request `expected` once its `passport`
    /// is accepted: the holder's proof the `verdict` requires, with that
    /// passport's key, then that the statement is the passport's own for
    /// exactly that request, returning the disclosed fields proven at its
    /// certified root and the source evidence, each source's proof checked
    /// under the same verdict. Every evidence signer is the caller's to
    /// accept on its own path first.
    pub fn complete(
        &self,
        verdict: &impl Verdict,
        passport: &Passport,
        expected: &Expected<'_>,
        at: SystemTime,
    ) -> Result<Admitted, PresentationError> {
        self.holder_answers(verdict, passport, expected)?;
        let effective = self.statement.effective(expected, passport.source_org)?;
        self.complete_with(&effective, verdict, passport, expected, at)
    }

    /// The holder's proof the `verdict` requires, over the statement as
    /// received, with the `passport`'s key, and the statement is that
    /// passport's own for exactly the pending request `expected`. Decided
    /// before any held evidence a reference names is read, so an answer
    /// that is not the holder's for this entry is refused, not restarted.
    pub(crate) fn holder_answers(
        &self,
        verdict: &impl Verdict,
        passport: &Passport,
        expected: &Expected<'_>,
    ) -> Result<(), PresentationError> {
        verdict.proof(&self.envelope, &self.statement.certificate)?;
        self.statement.for_request(passport, expected)
    }

    /// [`Self::complete`] with the evidence of `effective`, the statement
    /// as [`Statement::effective`] resolved it once for the same request
    /// and passport, after [`Self::holder_answers`] accepted it.
    pub(crate) fn complete_with(
        &self,
        effective: &Statement,
        verdict: &impl Verdict,
        passport: &Passport,
        expected: &Expected<'_>,
        at: SystemTime,
    ) -> Result<Admitted, PresentationError> {
        self.statement.admit_with(
            effective,
            passport,
            expected,
            (&|envelope, signer| verdict.proof(envelope, signer), at),
        )
    }
}

/// Verify the presentation `jws` for the pending request `expected` at
/// `at`, to one of the `anchors` the recipient admits, under `verdict`: the
/// passport's path by the verdict's path policy, then the presentation
/// completed as [`Presented::complete`] does. Only what the verified payload
/// states is returned. Status is the caller's.
#[allow(clippy::too_many_arguments)]
pub fn verify_presentation(
    verdict: &impl Verdict,
    profile: &PassportProfile,
    purposes: &PurposeProfile,
    jws: &[u8],
    anchors: &[Vec<u8>],
    expected: &Expected<'_>,
    at: SystemTime,
) -> Result<VerifiedPresentation, PresentationError> {
    let presented = Presented::read(jws)?;
    let accepted = accept_passport(
        &verdict.path(),
        profile,
        purposes,
        crate::passport_path::Trust::Platform,
        &presented.statement.certificate,
        &presented.statement.chain,
        anchors,
        at,
    )?;
    // Each attestation's signer on its own path, apart from the passport's,
    // for the source the statement names (checked against the passport's
    // when the statement is admitted): inline or held under a reference.
    presented.holder_answers(verdict, &accepted.passport, expected)?;
    let effective = presented
        .statement
        .effective(expected, accepted.passport.source_org)?;
    for attestation in &effective.attestations {
        crate::passport_path::accept_field_signer(
            &verdict.path(),
            purposes,
            (&attestation.signer, &attestation.chain),
            anchors,
            attestation.attestation.source,
            at,
        )
        .map_err(|e| PresentationError::Attestation(attestation.name.clone(), e.to_string()))?;
    }
    let admitted =
        presented.complete_with(&effective, verdict, &accepted.passport, expected, at)?;
    Ok(VerifiedPresentation {
        accepted,
        created: presented.statement.created,
        disclosed: admitted.disclosed,
        attested: admitted.attested,
        disclosure: presented.statement.disclosure,
        declined: presented.statement.declined,
    })
}

#[cfg(test)]
mod tests;
