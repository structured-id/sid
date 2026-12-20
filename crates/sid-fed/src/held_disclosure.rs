// SPDX-License-Identifier: AGPL-3.0-only
//! The answer a recipient already holds for one Binding, and the condition
//! that names it in a new entry.
//!
//! In plain words: installation B verified a presentation once and kept the
//! exact evidence it accepted. On a later entry for the same Binding, B tells
//! the source "this is what I already hold for this very request", as one
//! digest inside its signed request. If the source's approved answer is the
//! same, the holder signs a fresh presentation that refers to it instead of
//! sending every value and proof again; B then checks the evidence it kept,
//! exactly as it checks inline evidence.
//!
//! Both sides derive the digest independently from the same facts: the
//! request's verified context, the Binding and its source, the approved
//! revision, root and completeness, the refusals, and every requested field's
//! exact evidence. The digest is bound to this entry's verifier context and
//! nonce, so it is no stable fingerprint across entries. It is computed from
//! the parsed facts, never from JSON text, so the order of members in a
//! stored or received object does not change it.

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::disclosure_request::{ClaimKind, ClaimLevel, ClaimSubscription, DisclosureRequest};
use crate::presentation::{DisclosureDecision, PresentationError, PresentedAttestation, Statement};

/// The domain separation tag of a version 1 condition.
const CONDITION_TAG: &[u8] = b"sid-held-disclosure/v1";

/// The answer a recipient holds for one Binding, as it verified it: the
/// presentation's disclosure maps exactly as received, and the decision,
/// refusals and certified root they were accepted under. Stored by the
/// recipient beside the kept disclosure in this serialized form.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HeldAnswer {
    /// The organization that issued the Binding's passport; none for a
    /// Personal one.
    pub source: Option<Uuid>,
    pub binding: Uuid,
    /// The approved revision and whether the answer was the whole snapshot.
    pub revision: u64,
    pub complete: bool,
    /// The certified root the evidence was proven at.
    pub root: [u8; 32],
    /// The claims the holder explicitly declined, in request order.
    pub declined: Vec<String>,
    /// `credential.disclosed_fields` of the verified presentation.
    pub disclosed_fields: Map<String, Value>,
    /// `credential.attestations` of the verified presentation.
    pub attestations: Map<String, Value>,
}

// The maps hold values and salts: a debug print names the fields only.
impl std::fmt::Debug for HeldAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldAnswer")
            .field("binding", &self.binding)
            .field("revision", &self.revision)
            .field("complete", &self.complete)
            .field(
                "disclosed",
                &self.disclosed_fields.keys().collect::<Vec<_>>(),
            )
            .field("attested", &self.attestations.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// What an entry's condition was derived from, kept with the pending entry
/// until its return is verified: the verified request it was signed in and
/// the exact held answer it names. The digest is derived anew from both
/// when a reference is checked, never taken as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Condition {
    pub request: DisclosureRequest,
    pub held: HeldAnswer,
}

/// The request context a condition is derived in: the verified signed
/// request of this entry and the recipient it was registered for. The
/// condition member itself is not part of it.
#[derive(Debug, Clone, Copy)]
pub struct ConditionContext<'a> {
    pub request: &'a DisclosureRequest,
    /// The recipient organization the Binding was allocated for.
    pub recipient: Uuid,
}

/// How a requested field is answered, as the condition distinguishes it.
#[derive(Clone, Copy)]
#[repr(u8)]
enum Answer {
    Absent = 0,
    Value = 1,
    Confirmation = 2,
    VerifiedValue = 3,
    Refused = 4,
}

/// Length-prefixed writer: every variable member is preceded by its length,
/// so no two sequences of members share an encoding.
struct Encoder(Sha256);

impl Encoder {
    fn bytes(&mut self, bytes: &[u8]) {
        // The length of any member written here fits in 64 bits.
        self.0.update((bytes.len() as u64).to_be_bytes());
        self.0.update(bytes);
    }
    fn fixed(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }
    fn byte(&mut self, byte: u8) {
        self.0.update([byte]);
    }
    fn count(&mut self, count: usize) {
        self.0.update((count as u64).to_be_bytes());
    }
}

impl HeldAnswer {
    /// What a verified presentation's `statement` establishes for the
    /// recipient to keep, once its passport from `source` was accepted and
    /// the statement admitted: none for an entry by identity alone or one
    /// answered by reference, which carries no evidence of its own.
    pub fn of(statement: &Statement, source: Option<Uuid>) -> Option<Self> {
        let decision = statement.disclosure?;
        if decision.reuse.is_some() {
            return None;
        }
        Some(Self {
            source,
            binding: statement.binding,
            revision: decision.revision,
            complete: decision.complete,
            root: statement.merkle_root,
            declined: statement.declined.clone(),
            disclosed_fields: statement.disclosed_fields.clone(),
            attestations: statement.attestation_entries.clone(),
        })
    }

    /// This answer as it answers `request` alone: the requested fields'
    /// evidence and refusals, and complete only when the answer was the
    /// whole snapshot and the request names every field and refusal of it.
    /// A narrower request reuses its own subset, never presented as whole.
    /// Both the recipient and the source derive a condition from this
    /// projection, so a refusal or field outside the request neither blocks
    /// a match nor makes a narrow answer look complete.
    ///
    /// Each requested claim keeps only the evidence of its own form: a
    /// value alone its disclosed field; a value with its verification the
    /// field and the verification of that same value; a confirmation alone
    /// only a held confirmation alone. A held verified value does not answer
    /// a request for the confirmation alone: that form needs its own place
    /// at the root, so the claim is projected absent, the condition does not
    /// match the source's answer and the delivery is ordinary.
    pub fn projected(&self, request: &DisclosureRequest) -> Self {
        let asked = |name: &str| request.claims.iter().any(|c| c.name == name);
        let mut disclosed_fields = Map::new();
        let mut attestations = Map::new();
        for claim in &request.claims {
            let name = &claim.name;
            let value = self.disclosed_fields.get(name);
            let evidence = self.attestations.get(name);
            match (claim.kind, claim.requires_verification) {
                (ClaimKind::Attestation, _) => {
                    // Held as a confirmation alone only when no value of
                    // the same name was held: otherwise it is the value's
                    // verification, on the value's path.
                    if let (None, Some(evidence)) = (value, evidence) {
                        attestations.insert(name.clone(), evidence.clone());
                    }
                }
                (ClaimKind::Data, false) => {
                    if let Some(value) = value {
                        disclosed_fields.insert(name.clone(), value.clone());
                    }
                }
                (ClaimKind::Data, true) => {
                    if let (Some(value), Some(evidence)) = (value, evidence) {
                        disclosed_fields.insert(name.clone(), value.clone());
                        attestations.insert(name.clone(), evidence.clone());
                    }
                }
            }
        }
        let covers_all = self
            .disclosed_fields
            .keys()
            .all(|n| disclosed_fields.contains_key(n))
            && self
                .attestations
                .keys()
                .all(|n| attestations.contains_key(n))
            && self.declined.iter().all(|n| asked(n));
        Self {
            source: self.source,
            binding: self.binding,
            revision: self.revision,
            complete: self.complete && covers_all,
            root: self.root,
            declined: self
                .declined
                .iter()
                .filter(|name| asked(name))
                .cloned()
                .collect(),
            disclosed_fields,
            attestations,
        }
    }

    /// The decision this answer was accepted under, without a reference.
    pub fn decision(&self) -> DisclosureDecision {
        DisclosureDecision {
            revision: self.revision,
            complete: self.complete,
            reuse: None,
        }
    }

    /// The attestations of this answer, read as the statement reads them.
    pub fn presented_attestations(&self) -> Result<Vec<PresentedAttestation>, PresentationError> {
        crate::presentation::read_attestations(
            &self.attestations,
            &self.disclosed_fields,
            &self.declined,
        )
    }

    /// The condition naming this answer in the entry `context`, derived
    /// from its projection on that entry's request: a digest
    /// bound to that entry's verifier context and nonce, over the request's
    /// verified context and terms and the exact evidence this answer gives
    /// each requested claim. An answer that cannot be read gives none: its
    /// holder then omits the condition and receives an ordinary delivery.
    pub fn condition(&self, context: &ConditionContext<'_>) -> Option<[u8; 32]> {
        self.projected(context.request).digest(context)
    }

    /// The digest of this answer, already projected on `context`'s request
    /// by [`Self::projected`].
    pub(crate) fn digest(&self, context: &ConditionContext<'_>) -> Option<[u8; 32]> {
        let attestations = self.presented_attestations().ok()?;
        let request = context.request;
        let mut e = Encoder(Sha256::new());
        e.bytes(CONDITION_TAG);
        // The entry it is bound to.
        e.bytes(request.redirect_uri.as_bytes());
        e.bytes(request.nonce.as_bytes());
        // The verified request context and use scope.
        e.fixed(request.organization.as_bytes());
        e.fixed(request.site.as_bytes());
        e.bytes(request.issuer.as_bytes());
        e.bytes(request.client_id.as_bytes());
        e.fixed(context.recipient.as_bytes());
        e.count(request.claims.len());
        for claim in &request.claims {
            e.bytes(claim.name.as_bytes());
            e.byte(match claim.kind {
                ClaimKind::Data => 1,
                ClaimKind::Attestation => 2,
            });
            e.byte(match claim.level {
                ClaimLevel::Required => 1,
                ClaimLevel::Demanded => 2,
                ClaimLevel::Optional => 3,
            });
            e.byte(match claim.subscription {
                ClaimSubscription::None => 1,
                ClaimSubscription::Preferred => 2,
                ClaimSubscription::Required => 3,
            });
            e.byte(u8::from(claim.requires_verification));
            match &claim.justification {
                Some(text) => {
                    e.byte(1);
                    e.bytes(text.as_bytes());
                }
                None => e.byte(0),
            }
        }
        // The Binding and its approved snapshot.
        match self.source {
            Some(source) => {
                e.byte(1);
                e.fixed(source.as_bytes());
            }
            None => e.byte(0),
        }
        e.fixed(self.binding.as_bytes());
        e.fixed(&self.revision.to_be_bytes());
        e.fixed(&self.root);
        e.byte(u8::from(self.complete));
        // Every requested claim's answer, in the request's (name) order.
        for claim in &request.claims {
            let name = claim.name.as_str();
            let value = self.disclosed_fields.get(name);
            let evidence = attestations.iter().find(|a| a.name == name);
            let answer = match (value, evidence) {
                _ if self.declined.iter().any(|d| d == name) => Answer::Refused,
                (Some(_), Some(_)) => Answer::VerifiedValue,
                (Some(_), None) => Answer::Value,
                (None, Some(_)) => Answer::Confirmation,
                (None, None) => Answer::Absent,
            };
            e.byte(answer as u8);
            if let Some(field) = value {
                field_evidence(&mut e, field)?;
            }
            if let Some(evidence) = evidence {
                attestation_evidence(&mut e, evidence);
            }
        }
        Some(e.0.finalize().into())
    }
}

/// A disclosed field's exact evidence: its schema, value, salt, place and
/// path, each as a typed fact.
fn field_evidence(e: &mut Encoder, field: &Value) -> Option<()> {
    let text = |name: &str| field.get(name)?.as_str().map(str::as_bytes);
    e.bytes(text("schema_version")?);
    e.bytes(text("value")?);
    e.bytes(text("salt")?);
    e.fixed(&field.get("leaf_index")?.as_u64()?.to_be_bytes());
    e.fixed(&crate::disclosure::hash(field.get("hash")?)?);
    let path = field.get("merkle_proof")?.as_array()?;
    e.count(path.len());
    for sibling in path {
        e.fixed(&crate::disclosure::hash(sibling)?);
    }
    Some(())
}

/// An attestation's exact evidence: the signed statement as received (its
/// payload and every proof), the signer chain and, for a confirmation
/// alone, its place at the root.
fn attestation_evidence(e: &mut Encoder, evidence: &PresentedAttestation) {
    e.bytes(&evidence.envelope.payload);
    e.count(evidence.envelope.proofs.len());
    for proof in &evidence.envelope.proofs {
        e.bytes(proof.protected.as_bytes());
        e.bytes(proof.algorithm.as_bytes());
        e.bytes(&proof.signature);
    }
    e.bytes(&evidence.signer);
    e.count(evidence.chain.len());
    for certificate in &evidence.chain {
        e.bytes(certificate);
    }
    match &evidence.inclusion {
        Some((index, siblings)) => {
            e.byte(1);
            e.fixed(&index.to_be_bytes());
            e.count(siblings.len());
            for sibling in siblings {
                e.fixed(sibling);
            }
        }
        None => e.byte(0),
    }
}

#[cfg(test)]
mod tests;
