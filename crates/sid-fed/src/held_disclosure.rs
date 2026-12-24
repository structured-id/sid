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
use sid_core::models::admitted_disclosure::SourceAuthority;
use uuid::Uuid;

use crate::disclosure_request::{
    ClaimKind, ClaimLevel, ClaimSubscription, DisclosureRequest, RequestedClaim,
};
use crate::presentation::{DisclosureDecision, PresentationError, PresentedAttestation, Statement};

/// The domain separation tag of a version 1 condition.
const CONDITION_TAG: &[u8] = b"sid-held-disclosure/v1";

/// The answer a recipient holds for one Binding, as it verified it: the
/// presentation's disclosure maps exactly as received, and the decision,
/// refusals and certified root they were accepted under. Stored by the
/// recipient beside the kept disclosure in this serialized form.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HeldAnswer {
    /// The organization that issued the Binding's passport, with its
    /// authority; none for a Personal one. A condition names the
    /// organization alone: a renewed authority changes no answer.
    pub source: Option<SourceAuthority>,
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

/// The part of a verified signed request a condition is derived in: the
/// entry it is bound to, the request context and use scope, and the claims
/// with their terms. The request's time and the condition itself are no
/// part of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionRequest {
    pub organization: Uuid,
    pub site: Uuid,
    pub issuer: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub nonce: String,
    /// In the request's (name) order.
    pub claims: Vec<crate::disclosure_request::RequestedClaim>,
}

impl From<&DisclosureRequest> for ConditionRequest {
    fn from(request: &DisclosureRequest) -> Self {
        Self {
            organization: request.organization,
            site: request.site,
            issuer: request.issuer.clone(),
            client_id: request.client_id.clone(),
            redirect_uri: request.redirect_uri.clone(),
            nonce: request.nonce.clone(),
            claims: request.claims.clone(),
        }
    }
}

/// A site's verified request naming the answer it holds: where it was
/// derived and the condition it offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldOffer {
    pub request: ConditionRequest,
    pub condition: [u8; 32],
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
        source: Option<SourceAuthority>,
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
        self.projected_on(&request.claims)
    }

    /// [`Self::projected`] on the requested `claims` alone.
    fn projected_on(&self, claims: &[RequestedClaim]) -> Self {
        let mut disclosed_fields = Map::new();
        let mut attestations = Map::new();
        let mut confirmations = Map::new();
        let mut declined = Vec::new();
        for claim in claims {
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
            .all(|asked| claims.iter().any(|claim| asked.answers(claim)));
        Self {
            source: self.source,
            binding: self.binding,
            revision: self.revision,
            complete: self.complete && asks_all,
            root: self.root,
            answered: claims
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
        self.prepare(context.request)?.condition(context)
    }

    /// Whether this answer can answer `request` at all; see
    /// [`PreparedAnswer::can_answer`].
    pub fn can_answer(&self, request: &DisclosureRequest) -> bool {
        self.prepare(request)
            .is_some_and(|prepared| prepared.can_answer(request))
    }

    /// This answer projected on `request` with its evidence read once:
    /// whether it can answer, its condition and the evidence it carries are
    /// all taken from this one reading. None for an answer whose evidence
    /// cannot be read, which is never offered nor matched.
    pub fn prepare(&self, request: &DisclosureRequest) -> Option<PreparedAnswer> {
        self.prepare_on(&request.claims)
    }

    /// [`Self::prepare`] on the requested `claims` alone.
    pub(crate) fn prepare_on(&self, claims: &[RequestedClaim]) -> Option<PreparedAnswer> {
        let projected = self.projected_on(claims);
        let attestations = projected.presented_attestations().ok()?;
        let mut fields = Vec::with_capacity(claims.len());
        for claim in claims {
            fields.push(match projected.disclosed_fields.get(&claim.name) {
                Some(field) => Some(CommittedField::read(field)?),
                None => None,
            });
        }
        Some(PreparedAnswer {
            projected,
            attestations,
            fields,
        })
    }
}

/// A held answer projected on one request, its evidence read once.
pub struct PreparedAnswer {
    projected: HeldAnswer,
    attestations: Vec<PresentedAttestation>,
    /// Each requested claim's value place, in the request's order.
    fields: Vec<Option<CommittedField>>,
}

impl PreparedAnswer {
    /// Whether the answer can answer `request`, the request it was prepared
    /// on, at all: every required claim has material in exactly the form
    /// asked (a value, a confirmation alone, or a value with its
    /// verification). An answer that cannot meet a required claim is never
    /// offered, since its reference could only be refused; a voluntary claim
    /// left absent or refused does not stop the offer.
    pub fn can_answer(&self, request: &DisclosureRequest) -> bool {
        request
            .claims
            .iter()
            .filter(|claim| claim.level == ClaimLevel::Required)
            .all(|claim| {
                let name = claim.name.as_str();
                let value = self.projected.disclosed_fields.contains_key(name);
                let evidence = self.attestations.iter().any(|a| a.name == name);
                match claim.kind {
                    ClaimKind::Attestation => evidence,
                    ClaimKind::Data if claim.requires_verification => value && evidence,
                    ClaimKind::Data => value,
                }
            })
    }

    /// The condition naming the answer in the entry `context`, whose request
    /// it was prepared on.
    pub fn condition(&self, context: &ConditionContext<'_>) -> Option<[u8; 32]> {
        self.condition_in(&ConditionRequest::from(context.request), context.recipient)
    }

    /// How the answer answers each of the `claims` it was prepared on.
    pub(crate) fn answers(&self, claims: &[RequestedClaim]) -> Vec<ClaimAnswer<'_>> {
        claims
            .iter()
            .zip(&self.fields)
            .map(|(claim, field)| {
                ClaimAnswer::of(
                    claim,
                    self.projected.declined.iter().any(|r| r.answers(claim)),
                    field.as_ref(),
                    self.attestations.iter().find(|a| a.name == claim.name),
                )
            })
            .collect()
    }

    /// The condition naming the answer in the context `request`, whose
    /// claims it was prepared on, at `recipient`.
    pub(crate) fn condition_in(
        &self,
        request: &ConditionRequest,
        recipient: Uuid,
    ) -> Option<[u8; 32]> {
        let answers = self.answers(&request.claims);
        ApprovedAnswer {
            source: self.projected.source.map(|source| source.organization),
            binding: self.projected.binding,
            revision: self.projected.revision,
            complete: self.projected.complete,
            root: self.projected.root,
            answers: &answers,
        }
        .condition(request, recipient)
    }

    /// The projected answer.
    pub fn answer(&self) -> &HeldAnswer {
        &self.projected
    }

    /// The projected answer and its evidence as read, to be carried in place
    /// of a reference.
    pub fn into_parts(self) -> (HeldAnswer, Vec<PresentedAttestation>) {
        (self.projected, self.attestations)
    }
}

/// A requested field's place in the certified snapshot, as a condition
/// names it: its schema, typed commitment and path. The commitment fixes the
/// value and salt it was made from, so neither is needed to compare.
#[derive(Clone, PartialEq, Eq)]
pub struct CommittedField {
    pub schema_version: String,
    pub commitment: [u8; 32],
    pub leaf_index: u64,
    /// The sibling hashes from the leaf up to the root.
    pub siblings: Vec<[u8; 32]>,
}

impl CommittedField {
    /// The place of a disclosed field as a presentation carries it.
    fn read(field: &Value) -> Option<Self> {
        Some(Self {
            schema_version: field.get("schema_version")?.as_str()?.to_owned(),
            commitment: crate::disclosure::hash(field.get("hash")?)?,
            leaf_index: field.get("leaf_index")?.as_u64()?,
            siblings: field
                .get("merkle_proof")?
                .as_array()?
                .iter()
                .map(crate::disclosure::hash)
                .collect::<Option<_>>()?,
        })
    }
}

/// How one requested claim is answered, each form distinct: a value alone,
/// a confirmation alone, a value with its verification, an explicit
/// refusal, or nothing.
#[derive(Clone, Copy)]
pub enum ClaimAnswer<'a> {
    Absent,
    Refused,
    Value(&'a CommittedField),
    Confirmation(&'a PresentedAttestation),
    VerifiedValue(&'a CommittedField, &'a PresentedAttestation),
}

impl<'a> ClaimAnswer<'a> {
    /// How `claim` is answered from what the answer holds for it: refused
    /// under these terms, its value's place, its source statement. Only the
    /// form the claim asks for answers it (a value alone, a confirmation
    /// alone, a value with its verification); anything else is absent. The
    /// one rule a source and a recipient apply to the same facts.
    pub fn of(
        claim: &crate::disclosure_request::RequestedClaim,
        refused: bool,
        field: Option<&'a CommittedField>,
        evidence: Option<&'a PresentedAttestation>,
    ) -> Self {
        if refused {
            return Self::Refused;
        }
        match (claim.kind, claim.requires_verification, field, evidence) {
            (ClaimKind::Attestation, _, None, Some(e)) => Self::Confirmation(e),
            (ClaimKind::Data, false, Some(f), None) => Self::Value(f),
            (ClaimKind::Data, true, Some(f), Some(e)) => Self::VerifiedValue(f, e),
            _ => Self::Absent,
        }
    }
}

/// The answer the holder approved for one request, as the snapshot holds
/// it: the decision, and each requested claim's answer from the stored
/// commitments and signed evidence. The source derives its condition from
/// these before any field is prepared for delivery, and the recipient
/// derives the same one from the copy it holds.
#[derive(Clone, Copy)]
pub struct ApprovedAnswer<'a> {
    /// The organization that issued the Binding's passport; none for a
    /// Personal one.
    pub source: Option<Uuid>,
    pub binding: Uuid,
    pub revision: u64,
    /// Whether the answer is the whole approved snapshot.
    pub complete: bool,
    /// The root the passport certifies.
    pub root: [u8; 32],
    /// One answer per requested claim, in the request's order.
    pub answers: &'a [ClaimAnswer<'a>],
}

impl ApprovedAnswer<'_> {
    /// The condition naming this answer in the entry of `request` at
    /// `recipient`: a digest bound to that entry's verifier context and
    /// nonce. None when the answers do not follow the request's claims.
    pub fn condition(&self, request: &ConditionRequest, recipient: Uuid) -> Option<[u8; 32]> {
        if self.answers.len() != request.claims.len() {
            return None;
        }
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
        e.fixed(recipient.as_bytes());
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
        for answer in self.answers {
            let (form, field, evidence) = match *answer {
                ClaimAnswer::Absent => (Answer::Absent, None, None),
                ClaimAnswer::Refused => (Answer::Refused, None, None),
                ClaimAnswer::Value(field) => (Answer::Value, Some(field), None),
                ClaimAnswer::Confirmation(evidence) => (Answer::Confirmation, None, Some(evidence)),
                ClaimAnswer::VerifiedValue(field, evidence) => {
                    (Answer::VerifiedValue, Some(field), Some(evidence))
                }
            };
            e.byte(form as u8);
            if let Some(field) = field {
                field_evidence(&mut e, field);
            }
            if let Some(evidence) = evidence {
                attestation_evidence(&mut e, evidence);
            }
        }
        Some(e.0.finalize().into())
    }
}

/// A field's exact place: its schema, typed commitment, leaf index and
/// path.
fn field_evidence(e: &mut Encoder, field: &CommittedField) {
    e.bytes(field.schema_version.as_bytes());
    e.fixed(&field.commitment);
    e.fixed(&field.leaf_index.to_be_bytes());
    e.count(field.siblings.len());
    for sibling in &field.siblings {
        e.fixed(sibling);
    }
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
