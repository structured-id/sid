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
    /// The claims of the request the answer was delivered for, with their
    /// terms. A whole snapshot can include fields reviewed and absent, so
    /// only a request naming every one of these claims receives it whole;
    /// the count of held evidence says nothing about it.
    pub answered: Vec<ClaimTerms>,
    /// The claims the holder explicitly declined, each with the terms it
    /// was asked under: a refusal of a value is no refusal of its
    /// confirmation.
    pub declined: Vec<ClaimTerms>,
    /// The disclosed fields' openings, as received.
    pub disclosed_fields: Map<String, Value>,
    /// The sources' verifications of disclosed values (statement and signer
    /// chain, on the value's own path), as received.
    pub attestations: Map<String, Value>,
    /// The sources' confirmations of fields alone (with their own place at
    /// the root), as received.
    pub confirmations: Map<String, Value>,
}

/// A claim as it was asked: its name and the terms that decide which form
/// answers it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ClaimTerms {
    pub name: String,
    pub attestation: bool,
    pub requires_verification: bool,
}

impl ClaimTerms {
    fn of(claim: &sid_core::models::consent::ClaimRequest) -> Self {
        Self {
            name: claim.claim_name.clone(),
            attestation: claim.claim_type == sid_core::models::consent::ClaimType::Attestation,
            requires_verification: claim.requires_verification,
        }
    }

    fn asked(claim: &crate::disclosure_request::RequestedClaim) -> Self {
        Self {
            name: claim.name.clone(),
            attestation: claim.kind == ClaimKind::Attestation,
            requires_verification: claim.requires_verification,
        }
    }

    fn answers(&self, claim: &crate::disclosure_request::RequestedClaim) -> bool {
        self.name == claim.name
            && self.attestation == (claim.kind == ClaimKind::Attestation)
            && self.requires_verification == claim.requires_verification
    }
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
            .field("confirmed", &self.confirmations.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// What an entry's condition was derived from, kept with the pending entry
/// until its return is verified: the verified request it was signed in and
/// the held answer the recipient holds for that use when the return is
/// checked, none once it was lost. The offer itself is the request's
/// member; the digest is derived anew from the held answer, never taken as
/// stored, so a lost or replaced answer is told apart from a wrong one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Condition {
    pub request: DisclosureRequest,
    pub held: Option<HeldAnswer>,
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
    /// the statement admitted for the pending `claims`: none for an entry by
    /// identity alone or one answered by reference, which carries no
    /// evidence of its own. Each attestation is kept in the slot of its
    /// form; each refusal with the terms it was asked under.
    pub fn of(
        statement: &Statement,
        source: Option<Uuid>,
        claims: &[sid_core::models::consent::ClaimRequest],
    ) -> Option<Self> {
        let decision = statement.disclosure?;
        if decision.reuse.is_some() {
            return None;
        }
        let mut attestations = Map::new();
        let mut confirmations = Map::new();
        for (name, entry) in &statement.attestation_entries {
            if statement.disclosed_fields.contains_key(name) {
                attestations.insert(name.clone(), entry.clone());
            } else {
                confirmations.insert(name.clone(), entry.clone());
            }
        }
        let declined = statement
            .declined
            .iter()
            .filter_map(|name| {
                // The admitted statement refuses only claims it was asked.
                claims
                    .iter()
                    .find(|c| c.claim_name == *name)
                    .map(ClaimTerms::of)
            })
            .collect();
        Some(Self {
            source,
            binding: statement.binding,
            revision: decision.revision,
            complete: decision.complete,
            root: statement.merkle_root,
            answered: claims.iter().map(ClaimTerms::of).collect(),
            declined,
            disclosed_fields: statement.disclosed_fields.clone(),
            attestations,
            confirmations,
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
        let mut disclosed_fields = Map::new();
        let mut attestations = Map::new();
        let mut confirmations = Map::new();
        let mut declined = Vec::new();
        for claim in &request.claims {
            let name = &claim.name;
            // A refusal answers only the claim asked under the same terms.
            if let Some(refusal) = self.declined.iter().find(|r| r.answers(claim)) {
                declined.push(refusal.clone());
                continue;
            }
            let value = self.disclosed_fields.get(name);
            match (claim.kind, claim.requires_verification) {
                (ClaimKind::Attestation, _) => {
                    if let Some(evidence) = self.confirmations.get(name) {
                        confirmations.insert(name.clone(), evidence.clone());
                    }
                }
                (ClaimKind::Data, false) => {
                    if let Some(value) = value {
                        disclosed_fields.insert(name.clone(), value.clone());
                    }
                }
                (ClaimKind::Data, true) => {
                    if let (Some(value), Some(evidence)) = (value, self.attestations.get(name)) {
                        disclosed_fields.insert(name.clone(), value.clone());
                        attestations.insert(name.clone(), evidence.clone());
                    }
                }
            }
        }
        // Whole only when the answer was whole for a request whose every
        // claim this request asks under the same terms: the signed decision
        // decided absent fields too, so held evidence cannot tell.
        let asks_all = self
            .answered
            .iter()
            .all(|asked| request.claims.iter().any(|claim| asked.answers(claim)));
        Self {
            source: self.source,
            binding: self.binding,
            revision: self.revision,
            complete: self.complete && asks_all,
            root: self.root,
            answered: request
                .claims
                .iter()
                .filter(|claim| self.answered.iter().any(|asked| asked.answers(claim)))
                .map(ClaimTerms::asked)
                .collect(),
            declined,
            disclosed_fields,
            attestations,
            confirmations,
        }
    }

    /// The names of the refusals, in the request's order of names.
    pub fn declined_names(&self) -> Vec<String> {
        self.declined.iter().map(|r| r.name.clone()).collect()
    }

    /// `credential.attestations` of a presentation carrying this answer:
    /// every verification and confirmation, each in its own form.
    pub fn attestation_entries(&self) -> Map<String, Value> {
        let mut entries = self.attestations.clone();
        entries.extend(
            self.confirmations
                .iter()
                .map(|(name, entry)| (name.clone(), entry.clone())),
        );
        entries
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
            &self.attestation_entries(),
            &self.disclosed_fields,
            &self.declined_names(),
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

    /// Whether this answer, projected on `request`, can answer it at all:
    /// every required claim has material in exactly the form asked (a
    /// value, a confirmation alone, or a value with its verification). An
    /// answer that cannot meet a required claim is never offered, since its
    /// reference could only be refused; a voluntary claim left absent or
    /// refused does not stop the offer. Distinct from [`Self::condition`],
    /// which names any answer for comparison.
    pub fn can_answer(&self, request: &DisclosureRequest) -> bool {
        let held = self.projected(request);
        let Ok(attestations) = held.presented_attestations() else {
            return false;
        };
        request
            .claims
            .iter()
            .filter(|claim| claim.level == ClaimLevel::Required)
            .all(|claim| {
                let name = claim.name.as_str();
                let value = held.disclosed_fields.contains_key(name);
                let evidence = attestations.iter().any(|a| a.name == name);
                match claim.kind {
                    ClaimKind::Attestation => evidence,
                    ClaimKind::Data if claim.requires_verification => value && evidence,
                    ClaimKind::Data => value,
                }
            })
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
                _ if self.declined.iter().any(|r| r.answers(claim)) => Answer::Refused,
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

/// What a source is about to sign for one request: the holder's decision
/// and refusals and the two evidence maps exactly as its presentation
/// carries them. Its protected signer derives the condition naming this
/// answer the way the recipient derives it from the copy it holds, and
/// answers by reference only when that is the condition the request
/// offers.
#[derive(Clone, Copy)]
pub struct SignedAnswer<'a> {
    /// The organization that issued the Binding's passport; none for a
    /// Personal one.
    pub source: Option<Uuid>,
    pub binding: Uuid,
    pub revision: u64,
    pub complete: bool,
    /// The root the passport certifies.
    pub root: [u8; 32],
    /// The claims the holder declined for this request.
    pub declined: &'a [String],
    /// `credential.disclosed_fields`, as it would be signed.
    pub disclosed_fields: &'a Map<String, Value>,
    /// `credential.attestations`, as it would be signed.
    pub attestation_entries: &'a Map<String, Value>,
}

impl SignedAnswer<'_> {
    /// The condition naming this answer in the entry of `request` at
    /// `recipient`: the digest the recipient derives from the same evidence
    /// once held. None for an answer that cannot be read, which is then
    /// delivered whole.
    pub fn condition(&self, request: &DisclosureRequest, recipient: Uuid) -> Option<[u8; 32]> {
        let mut attestations = Map::new();
        let mut confirmations = Map::new();
        for (name, entry) in self.attestation_entries {
            if self.disclosed_fields.contains_key(name) {
                attestations.insert(name.clone(), entry.clone());
            } else {
                confirmations.insert(name.clone(), entry.clone());
            }
        }
        let held = HeldAnswer {
            source: self.source,
            binding: self.binding,
            revision: self.revision,
            complete: self.complete,
            root: self.root,
            answered: request.claims.iter().map(ClaimTerms::asked).collect(),
            declined: request
                .claims
                .iter()
                .filter(|claim| self.declined.contains(&claim.name))
                .map(ClaimTerms::asked)
                .collect(),
            disclosed_fields: self.disclosed_fields.clone(),
            attestations,
            confirmations,
        };
        held.condition(&ConditionContext { request, recipient })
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
