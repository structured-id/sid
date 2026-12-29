// SPDX-License-Identifier: AGPL-3.0-only
//! What a recipient installation keeps of the disclosure an admitted
//! outside identity presented: the values it proved, the source's
//! verification of a value or of a field alone, the revision of the
//! holder's approved snapshot they come from, the certified root they were
//! proven at and whether the whole snapshot has been received.
//!
//! In plain words: when someone signs in here with an identity another SID
//! installation vouches for and shows some of its fields, this installation
//! keeps those fields with its reference account for the identity, and
//! nothing else: no contact, login or recovery is made of them. A later
//! entry showing only part of what was approved never erases the rest, a
//! late answer never undoes a newer decision, and only a whole snapshot the
//! holder approved replaces what is kept.

use serde::{Deserialize, Serialize};

use super::ProfileId;

/// The most values one snapshot keeps.
pub const MAX_VALUES: usize = 64;

/// The most answered claims one use keeps: every value in each of the four
/// combinations of terms it can be asked under.
const MAX_ANSWERED: usize = 4 * MAX_VALUES;

/// The longest field name, schema version, method or assurance kept, in
/// bytes.
pub const MAX_NAME: usize = 64;

/// The longest value kept, in bytes.
pub const MAX_VALUE: usize = 4096;

/// The source's verification of a field, as its verified evidence states
/// it: how and how strongly the field was confirmed, when, and until when
/// the confirmation stands (Unix seconds, the end exclusive; none for no
/// calendar expiry).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmittedVerification {
    pub method: String,
    pub assurance_level: String,
    pub verified_at: i64,
    pub valid_until: Option<i64>,
}

impl AdmittedVerification {
    /// Whether the confirmation stands at `now` (Unix seconds).
    pub fn holds_at(&self, now: i64) -> bool {
        self.verified_at <= now && self.valid_until.is_none_or(|end| now < end)
    }
}

/// The longest piece of evidence kept for one field, in bytes: a disclosed
/// field's opening or a source's signed statement with its signer chain.
pub const MAX_EVIDENCE: usize = 64 * 1024;

/// The exact evidence a field was proven with, as presentations carried
/// it, one slot per form, each entry as received: the disclosed field's
/// opening, the source's verification of that value (its statement and
/// signer chain, taking the value's own path) and the source's confirmation
/// of the field alone (with its own place at the root). A form is never
/// built from another's evidence. Kept so a later entry can refer to it
/// instead of receiving it again (pairwise-binding, conditional delivery);
/// losing it loses only that reference, never the admitted fact.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldEvidence {
    pub disclosed: Option<Vec<u8>>,
    pub attested: Option<Vec<u8>>,
    pub confirmed: Option<Vec<u8>>,
}

impl FieldEvidence {
    /// This evidence updated by `newer`, verified now for the same facts,
    /// slot by slot: the newer evidence of a form replaces the older (a
    /// signer chain renewed for the same event), and a slot `newer` lacks
    /// keeps what was held. The facts themselves are compared elsewhere.
    fn updated_by(&self, newer: &Self) -> Self {
        Self {
            disclosed: newer.disclosed.clone().or_else(|| self.disclosed.clone()),
            attested: newer.attested.clone().or_else(|| self.attested.clone()),
            confirmed: newer.confirmed.clone().or_else(|| self.confirmed.clone()),
        }
    }

    fn slots(&self) -> [&Option<Vec<u8>>; 3] {
        [&self.disclosed, &self.attested, &self.confirmed]
    }
}

/// One field proven in the presentation it was admitted from: its value,
/// its source's verification, or both. A field without a value was
/// confirmed alone and always carries its verification.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmittedValue {
    /// The Profile schema the field belongs to.
    pub schema_version: String,
    pub name: String,
    pub value: Option<String>,
    pub verification: Option<AdmittedVerification>,
    /// The exact evidence it was proven with; part of no comparison of
    /// what the field establishes.
    pub evidence: FieldEvidence,
}

// The value and its evidence are the holder's: a debug print names the
// field only.
impl std::fmt::Debug for AdmittedValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdmittedValue")
            .field("schema_version", &self.schema_version)
            .field("name", &self.name)
            .field("verification", &self.verification)
            .finish_non_exhaustive()
    }
}

impl AdmittedValue {
    /// What two parts of the same field in one revision establish together:
    /// one field at one root has one commitment and the source reuses one
    /// confirmation event for it, so a value and a confirmation of it join.
    /// None when they differ in schema, value or confirmation event.
    fn joined(&self, other: &Self) -> Option<Self> {
        if self.schema_version != other.schema_version {
            return None;
        }
        let value = match (&self.value, &other.value) {
            (Some(a), Some(b)) if a != b => return None,
            (Some(a), _) | (None, Some(a)) => Some(a.clone()),
            (None, None) => None,
        };
        let verification = match (&self.verification, &other.verification) {
            (Some(a), Some(b)) if a != b => return None,
            (Some(a), _) | (None, Some(a)) => Some(a.clone()),
            (None, None) => None,
        };
        Some(Self {
            schema_version: self.schema_version.clone(),
            name: self.name.clone(),
            value,
            verification,
            evidence: self.evidence.updated_by(&other.evidence),
        })
    }

    /// Whether this field already holds everything `part` proves of it: the
    /// same schema, and its value and confirmation where `part` has them.
    fn covers(&self, part: &Self) -> bool {
        self.schema_version == part.schema_version
            && (part.value.is_none() || self.value == part.value)
            && (part.verification.is_none() || self.verification == part.verification)
    }
}

/// `newer` with the evidence `older` held for the same facts where `newer`
/// lacks it, field by field: a whole set over kept parts keeps their
/// evidence of a form it did not carry.
fn with_older_evidence(newer: &[AdmittedValue], older: &[AdmittedValue]) -> Vec<AdmittedValue> {
    newer
        .iter()
        .map(|field| {
            let evidence = older
                .iter()
                .find(|held| held.name == field.name && field.covers(held))
                .map_or_else(
                    || field.evidence.clone(),
                    |held| held.evidence.updated_by(&field.evidence),
                );
            AdmittedValue {
                evidence,
                ..field.clone()
            }
        })
        .collect()
}

/// `kept` with the evidence of `presented`, field by field, for the fields
/// both hold the same facts of: a delivery of the same revision restores
/// lost evidence and renews held evidence without changing any fact.
fn restored(kept: &[AdmittedValue], presented: &[AdmittedValue]) -> Vec<AdmittedValue> {
    kept.iter()
        .map(|held| {
            let evidence = presented
                .iter()
                .find(|field| field.name == held.name && held.covers(field))
                .map_or_else(
                    || held.evidence.clone(),
                    |field| held.evidence.updated_by(&field.evidence),
                );
            AdmittedValue {
                evidence,
                ..held.clone()
            }
        })
        .collect()
}

/// Every field of `inner` is one of `outer`'s, which holds everything it
/// proves.
fn covered(inner: &[AdmittedValue], outer: &[AdmittedValue]) -> bool {
    inner.iter().all(|field| {
        outer
            .iter()
            .any(|held| held.name == field.name && held.covers(field))
    })
}

/// The organization that issued a Corporate Binding's passport, with the
/// authority certificate directly above it on the path that was verified.
/// The certificate tells which of the organization's installations issued
/// it, to whoever delegated that authority; it is no permission, and a later
/// one of the same installation takes nothing from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceAuthority {
    pub organization: uuid::Uuid,
    /// The SHA-256 of the exact authority certificate (DER).
    pub certificate: [u8; 32],
}

/// The snapshot a recipient keeps for one admitted outside identity, under
/// its reference account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmittedDisclosure {
    /// This installation's own Federated reference record the identity signs
    /// in as: one per issuing authority and received subject, whichever route
    /// brought it. A local id, never sent to
    /// a federation partner; neither the holder's source Profile id at its
    /// issuer nor the subject it received.
    pub local_reference: ProfileId,
    /// The revision of the holder's approved snapshot the values belong to.
    pub revision: u64,
    /// Whether the whole snapshot of that revision has been received: then
    /// a field absent here is not disclosed at all; otherwise absence says
    /// nothing about it.
    pub complete: bool,
    /// The certified Profile root the values were proven at.
    pub root: [u8; 32],
    /// The assurance level the accepted passport stated, in its own
    /// encoding.
    pub assurance: u8,
    /// The proven fields, each once, in name order.
    pub values: Vec<AdmittedValue>,
    /// The holder's decisions of this revision for each use they were
    /// answered for, in scope order: part of the verified answer for that
    /// use alone, never a grant and never another use's.
    pub decisions: Vec<UseDecision>,
    /// The organization and its authority that issued the accepted passport,
    /// as verified with it; none for a Personal Binding. One Binding has one
    /// source organization, whatever issuer relayed it; its authority may be
    /// succeeded by another.
    pub source: Option<SourceAuthority>,
}

/// A claim as it was asked: its name and the terms that decide which form
/// answers it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct KeptClaim {
    pub name: String,
    pub attestation: bool,
    pub requires_verification: bool,
}

impl From<&super::consent::ClaimRequest> for KeptClaim {
    fn from(request: &super::consent::ClaimRequest) -> Self {
        Self {
            name: request.claim_name.clone(),
            attestation: request.claim_type == super::consent::ClaimType::Attestation,
            requires_verification: request.requires_verification,
        }
    }
}

impl KeptClaim {
    /// Whether `field` proves this claim in the form it was asked.
    fn proven_by(&self, field: &AdmittedValue) -> bool {
        field.name == self.name
            && (self.attestation || field.value.is_some())
            && (!(self.attestation || self.requires_verification) || field.verification.is_some())
    }
}

/// What the holder decided for one use of this installation (the client
/// and resource an entry continued), as verified presentations stated it:
/// the claims of the request the whole snapshot was last delivered for, the
/// claims answered and the claims explicitly declined.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UseDecision {
    /// A digest of the use's local client and resource: kept here only.
    pub scope: [u8; 32],
    /// The claims, each once, of the one request a whole delivery of this
    /// revision answered for this use; none while only parts arrived. Never
    /// a union of requests: only that same request receives it whole again.
    pub whole_for: Option<Vec<KeptClaim>>,
    /// Every claim this use asked in this revision and a delivery to it
    /// proved in the form asked, each form once, in name order. What another
    /// use's delivery brought is not among them.
    pub answered: Vec<KeptClaim>,
    pub declined: Vec<KeptClaim>,
}

/// What one admitted presentation brings to the kept snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presented {
    pub revision: u64,
    pub complete: bool,
    pub root: [u8; 32],
    pub assurance: u8,
    pub values: Vec<AdmittedValue>,
    /// The use the entry continued and what its request asked and declined;
    /// none for an entry not bound to one.
    pub decision: Option<PresentedUse>,
    /// The verified source of the accepted passport.
    pub source: Option<SourceAuthority>,
    /// The presentation answered by reference to the answer held for its
    /// revision, carrying no evidence of its own: it joins only that kept
    /// revision, and nothing once it is lost or replaced.
    pub by_reference: bool,
}

/// One delivery's request for a use, as the admission verified it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentedUse {
    pub scope: [u8; 32],
    /// The claims the request asked, each once.
    pub asked: Vec<KeptClaim>,
    /// The claims the holder explicitly declined in it.
    pub declined: Vec<KeptClaim>,
}

impl PresentedUse {
    /// The decision this delivery of `values` states for its use: the
    /// request it answered whole when `complete`, and the claims it proved.
    fn decision(&self, complete: bool, values: &[AdmittedValue]) -> UseDecision {
        let mut answered: Vec<KeptClaim> = self
            .asked
            .iter()
            .filter(|claim| !self.declined.contains(claim))
            .filter(|claim| values.iter().any(|field| claim.proven_by(field)))
            .cloned()
            .collect();
        answered.sort();
        UseDecision {
            scope: self.scope,
            whole_for: complete.then(|| self.asked.clone()),
            answered,
            declined: self.declined.clone(),
        }
    }
}

/// `decisions` with the decision `delivered` states with its `values`
/// joined into the same use's, in scope order. A narrower request of that
/// use erases nothing it did not ask: a whole delivery names its own
/// request, a part leaves the last whole one, an answer stays unless the
/// claim was refused since under the same terms, and a refusal stays unless
/// the claim was asked again under the same terms and not refused.
fn with_decision(
    decisions: &[UseDecision],
    delivered: Option<&PresentedUse>,
    complete: bool,
    values: &[AdmittedValue],
) -> Vec<UseDecision> {
    let mut next: Vec<UseDecision> = decisions.to_vec();
    if let Some(delivered) = delivered {
        let asked = &delivered.asked;
        let decision = &delivered.decision(complete, values);
        match next.iter_mut().find(|held| held.scope == decision.scope) {
            Some(held) => {
                if decision.whole_for.is_some() {
                    held.whole_for = decision.whole_for.clone();
                }
                held.answered
                    .retain(|answer| !decision.declined.contains(answer));
                for answer in &decision.answered {
                    if !held.answered.contains(answer) {
                        held.answered.push(answer.clone());
                    }
                }
                held.answered.sort();
                held.declined.retain(|refusal| {
                    decision.declined.contains(refusal) || !asked.contains(refusal)
                });
                for refusal in &decision.declined {
                    if !held.declined.contains(refusal) {
                        held.declined.push(refusal.clone());
                    }
                }
                held.declined.sort_by(|a, b| a.name.cmp(&b.name));
            }
            None => next.push(decision.clone()),
        }
        next.sort_by_key(|a| a.scope);
    }
    next
}

/// What a presentation does to the kept snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Merged {
    /// Nothing changes: an older revision's late answer, or nothing new.
    Kept,
    /// The kept snapshot becomes this one.
    Replaced(AdmittedDisclosure),
}

/// Why a presentation cannot join the kept snapshot.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MergeError {
    /// The same revision proven at another root, or one of its values
    /// stated differently: revisions are never mixed.
    #[error("the presentation contradicts the kept snapshot of its revision")]
    Contradicts,
    /// Outside what a snapshot keeps.
    #[error("the snapshot is outside what is kept: {0}")]
    Bounds(&'static str),
    /// An answer by reference whose held revision is no longer the kept
    /// one: lost or replaced since it was offered. A fresh entry receives
    /// the ordinary delivery.
    #[error("the referenced answer is no longer kept")]
    ReferenceLost,
}

/// A field's kind in the byte form: its value alone, its value with its
/// verification, or its verification alone.
const VALUE: u8 = 0;
const VERIFIED_VALUE: u8 = 1;
const CONFIRMATION: u8 = 2;

impl AdmittedDisclosure {
    /// Whether the snapshot is within what a store keeps.
    pub fn check(&self) -> Result<(), MergeError> {
        check_values(&self.values)?;
        check_decisions(&self.decisions)?;
        if self.revision == 0 {
            return Err(MergeError::Bounds("a revision from 1"));
        }
        Ok(())
    }

    /// The values as one byte string. Per field: its schema version and
    /// name, then one kind byte, then its value for a kind with one, then
    /// for a kind with a verification its method, assurance level, verified
    /// time (eight bytes) and a flag byte followed by its end when it has
    /// one, then its disclosed, attested and confirmed evidence, each as a
    /// flag byte followed by the bytes when held. Each text and evidence behind
    /// its four-byte big-endian length, each time big-endian.
    pub fn values_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let text = |out: &mut Vec<u8>, part: &str| {
            // Bounded by `check`: far below 2^32.
            out.extend_from_slice(&(part.len() as u32).to_be_bytes());
            out.extend_from_slice(part.as_bytes());
        };
        for field in &self.values {
            text(&mut out, &field.schema_version);
            text(&mut out, &field.name);
            let kind = match (&field.value, &field.verification) {
                (Some(_), None) => VALUE,
                (Some(_), Some(_)) => VERIFIED_VALUE,
                // Bounded by `check`: a field without a value has a
                // verification.
                (None, _) => CONFIRMATION,
            };
            out.push(kind);
            if let Some(value) = &field.value {
                text(&mut out, value);
            }
            if let Some(verification) = &field.verification {
                text(&mut out, &verification.method);
                text(&mut out, &verification.assurance_level);
                out.extend_from_slice(&verification.verified_at.to_be_bytes());
                match verification.valid_until {
                    Some(end) => {
                        out.push(1);
                        out.extend_from_slice(&end.to_be_bytes());
                    }
                    None => out.push(0),
                }
            }
            for evidence in field.evidence.slots() {
                match evidence {
                    Some(bytes) => {
                        out.push(1);
                        // Bounded by `check`: far below 2^32.
                        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                        out.extend_from_slice(bytes);
                    }
                    None => out.push(0),
                }
            }
        }
        out
    }

    /// The values `bytes` spells as [`Self::values_bytes`] writes them; none
    /// for anything else.
    pub fn values_from_bytes(bytes: &[u8]) -> Option<Vec<AdmittedValue>> {
        let mut rest = bytes;
        let mut values = Vec::new();
        while !rest.is_empty() {
            let schema_version = take_text(&mut rest)?;
            let name = take_text(&mut rest)?;
            let (kind, tail) = rest.split_first()?;
            rest = tail;
            let (has_value, has_verification) = match *kind {
                VALUE => (true, false),
                VERIFIED_VALUE => (true, true),
                CONFIRMATION => (false, true),
                _ => return None,
            };
            let value = if has_value {
                Some(take_text(&mut rest)?)
            } else {
                None
            };
            let verification = if has_verification {
                let method = take_text(&mut rest)?;
                let assurance_level = take_text(&mut rest)?;
                let verified_at = take_time(&mut rest)?;
                let (flag, tail) = rest.split_first()?;
                rest = tail;
                let valid_until = match *flag {
                    0 => None,
                    1 => Some(take_time(&mut rest)?),
                    _ => return None,
                };
                Some(AdmittedVerification {
                    method,
                    assurance_level,
                    verified_at,
                    valid_until,
                })
            } else {
                None
            };
            let disclosed = take_evidence(&mut rest)?;
            let attested = take_evidence(&mut rest)?;
            let confirmed = take_evidence(&mut rest)?;
            values.push(AdmittedValue {
                schema_version,
                name,
                value,
                verification,
                evidence: FieldEvidence {
                    disclosed,
                    attested,
                    confirmed,
                },
            });
        }
        // The values within bounds.
        check_values(&values).is_ok().then_some(values)
    }

    /// The decisions as one byte string. Per use: its 32-byte scope, a flag
    /// byte followed, when set, by the claims it was last whole for, then
    /// its answered claims and its declined claims; each list behind its four-byte big-endian count,
    /// each claim its name behind its four-byte big-endian length and one
    /// terms byte (bit 0 an attestation, bit 1 a required verification).
    pub fn decisions_bytes(&self) -> Vec<u8> {
        let list = |out: &mut Vec<u8>, claims: &[KeptClaim]| {
            // Bounded by `check`: far below 2^32.
            out.extend_from_slice(&(claims.len() as u32).to_be_bytes());
            for claim in claims {
                out.extend_from_slice(&(claim.name.len() as u32).to_be_bytes());
                out.extend_from_slice(claim.name.as_bytes());
                out.push(
                    u8::from(claim.attestation) | (u8::from(claim.requires_verification) << 1),
                );
            }
        };
        let mut out = Vec::new();
        for decision in &self.decisions {
            out.extend_from_slice(&decision.scope);
            match &decision.whole_for {
                Some(claims) => {
                    out.push(1);
                    list(&mut out, claims);
                }
                None => out.push(0),
            }
            list(&mut out, &decision.answered);
            list(&mut out, &decision.declined);
        }
        out
    }

    /// The decisions `bytes` spells as [`Self::decisions_bytes`] writes
    /// them; none for anything else.
    pub fn decisions_from_bytes(bytes: &[u8]) -> Option<Vec<UseDecision>> {
        let mut rest = bytes;
        let mut decisions = Vec::new();
        let claims = |rest: &mut &[u8]| -> Option<Vec<KeptClaim>> {
            let (count, tail) = rest.split_first_chunk::<4>()?;
            *rest = tail;
            let count = usize::try_from(u32::from_be_bytes(*count)).ok()?;
            if count > MAX_ANSWERED {
                return None;
            }
            let mut claims = Vec::with_capacity(count);
            for _ in 0..count {
                let name = take_text(rest)?;
                let (terms, tail) = rest.split_first()?;
                *rest = tail;
                if *terms > 0b11 {
                    return None;
                }
                claims.push(KeptClaim {
                    name,
                    attestation: terms & 1 == 1,
                    requires_verification: terms & 0b10 == 0b10,
                });
            }
            Some(claims)
        };
        while !rest.is_empty() {
            let (scope, tail) = rest.split_first_chunk::<32>()?;
            rest = tail;
            let (flag, tail) = rest.split_first()?;
            rest = tail;
            let whole_for = match *flag {
                0 => None,
                1 => Some(claims(&mut rest)?),
                _ => return None,
            };
            let answered = claims(&mut rest)?;
            let declined = claims(&mut rest)?;
            decisions.push(UseDecision {
                scope: *scope,
                whole_for,
                answered,
                declined,
            });
        }
        check_decisions(&decisions).is_ok().then_some(decisions)
    }

    /// What `presented`, admitted for the local Federated reference
    /// `local_reference`, does to `kept`:
    ///
    /// - An older revision's answer changes nothing: it never rolls back a
    ///   newer decision.
    /// - The same revision must be at the same root. A kept whole set is the
    ///   revision's whole decision, each field with its evidence: a part
    ///   within it, or the same whole set again, changes nothing, and
    ///   anything else (a field, a value or another confirmation event it
    ///   does not hold) contradicts it. A whole set completing kept parts (a
    ///   lost whole answer) must hold everything they proved and is then
    ///   kept as stated. Parts of the revision join field by field: the same
    ///   schema, value and confirmation event where both state one, a value
    ///   and its confirmation together; a part erases nothing.
    /// - A newer revision replaces what is kept: wholly when it transfers
    ///   the whole snapshot, else with only what it proves, never taking a
    ///   value from the older revision and stating nothing about the rest.
    pub fn merge(
        local_reference: ProfileId,
        kept: Option<&Self>,
        presented: Presented,
    ) -> Result<Merged, MergeError> {
        check_values(&presented.values)?;
        if presented.revision == 0 {
            return Err(MergeError::Bounds("a revision from 1"));
        }
        let delivered = presented.decision.clone();
        let delivered = delivered.as_ref();
        let complete = presented.complete;
        let initial = with_decision(&[], delivered, complete, &presented.values);
        check_decisions(&initial)?;
        // A newer revision inherits no decision of an older one.
        let fresh = |presented: Presented| Self {
            local_reference,
            revision: presented.revision,
            complete: presented.complete,
            root: presented.root,
            assurance: presented.assurance,
            values: presented.values,
            decisions: initial,
            source: presented.source,
        };
        // An answer by reference names exactly the kept revision it was
        // offered for: it never creates, restores or replaces a snapshot.
        if presented.by_reference
            && kept.is_none_or(|kept| {
                kept.revision != presented.revision || kept.root != presented.root
            })
        {
            return Err(MergeError::ReferenceLost);
        }
        let Some(kept) = kept else {
            return Ok(Merged::Replaced(fresh(presented)));
        };
        // One Binding, one source: an authority that succeeded the kept one
        // is the same organization's.
        let organization = |source: Option<SourceAuthority>| source.map(|s| s.organization);
        if organization(presented.source) != organization(kept.source) {
            return Err(MergeError::Contradicts);
        }
        // A reference establishes nothing the kept revision does not hold
        // in the same form: with a form lost since it was offered, it cannot
        // rebuild it by joining parts.
        if presented.by_reference && !covered(&presented.values, &kept.values) {
            return Err(MergeError::ReferenceLost);
        }
        if presented.revision < kept.revision {
            return Ok(Merged::Kept);
        }
        if presented.revision > kept.revision {
            return Ok(Merged::Replaced(fresh(presented)));
        }
        if presented.root != kept.root {
            return Err(MergeError::Contradicts);
        }
        // A whole set is the revision's whole decision, each field with its
        // evidence: a part cannot add a field, a value or another event to
        // it, and another whole set is the same one; a whole set over kept
        // parts holds everything they proved, and is then kept as stated.
        if kept.complete {
            let same = !presented.complete || covered(&kept.values, &presented.values);
            if !(covered(&presented.values, &kept.values) && same) {
                return Err(MergeError::Contradicts);
            }
            // Nothing new is established; evidence the store lost is
            // restored from this delivery of the same revision, and the
            // use it was delivered for keeps this delivery's decision.
            let values = restored(&kept.values, &presented.values);
            let decisions = with_decision(&kept.decisions, delivered, complete, &presented.values);
            check_decisions(&decisions)?;
            return Ok(if values == kept.values && decisions == kept.decisions {
                Merged::Kept
            } else {
                Merged::Replaced(Self {
                    values,
                    decisions,
                    ..kept.clone()
                })
            });
        }
        if presented.complete {
            if !covered(&kept.values, &presented.values) {
                return Err(MergeError::Contradicts);
            }
            // The whole set as stated, with the evidence kept parts held
            // for the same facts where this delivery lacks it, and every
            // use's decision of the same revision.
            let decisions = with_decision(&kept.decisions, delivered, complete, &presented.values);
            check_decisions(&decisions)?;
            let values = with_older_evidence(&presented.values, &kept.values);
            return Ok(Merged::Replaced(Self {
                values,
                decisions,
                ..fresh(presented)
            }));
        }
        let decisions = with_decision(&kept.decisions, delivered, complete, &presented.values);
        check_decisions(&decisions)?;
        let mut values = kept.values.clone();
        for field in &presented.values {
            match values.iter_mut().find(|held| held.name == field.name) {
                Some(held) => *held = held.joined(field).ok_or(MergeError::Contradicts)?,
                None => values.push(field.clone()),
            }
        }
        values.sort_by(|a, b| a.name.cmp(&b.name));
        if values == kept.values && decisions == kept.decisions {
            return Ok(Merged::Kept);
        }
        // Parts joined are one snapshot, within its bound.
        check_values(&values)?;
        Ok(Merged::Replaced(Self {
            values,
            decisions,
            ..kept.clone()
        }))
    }
}

/// The next text of `rest` behind its four-byte big-endian length.
fn take_text(rest: &mut &[u8]) -> Option<String> {
    let (len, tail) = rest.split_first_chunk::<4>()?;
    let len = usize::try_from(u32::from_be_bytes(*len)).ok()?;
    let (text, tail) = (tail.get(..len)?, tail.get(len..)?);
    *rest = tail;
    String::from_utf8(text.to_vec()).ok()
}

/// The next evidence of `rest`: a flag byte, then, when held, its bytes
/// behind their four-byte big-endian length; `Some(None)` when not held.
fn take_evidence(rest: &mut &[u8]) -> Option<Option<Vec<u8>>> {
    let (flag, tail) = rest.split_first()?;
    *rest = tail;
    match *flag {
        0 => Some(None),
        1 => {
            let (len, tail) = rest.split_first_chunk::<4>()?;
            let len = usize::try_from(u32::from_be_bytes(*len)).ok()?;
            let (bytes, tail) = (tail.get(..len)?, tail.get(len..)?);
            *rest = tail;
            Some(Some(bytes.to_vec()))
        }
        _ => None,
    }
}

/// The next eight-byte big-endian time of `rest`.
fn take_time(rest: &mut &[u8]) -> Option<i64> {
    let (time, tail) = rest.split_first_chunk::<8>()?;
    *rest = tail;
    Some(i64::from_be_bytes(*time))
}

/// `decisions` are within what a snapshot keeps: each use once in scope
/// order, each claim named within its bound and at most [`MAX_VALUES`] of
/// each kind per use. The number of uses is not bounded here: it is no
/// reason to refuse an entry.
fn check_decisions(decisions: &[UseDecision]) -> Result<(), MergeError> {
    if decisions
        .windows(2)
        .any(|pair| pair[0].scope >= pair[1].scope)
    {
        return Err(MergeError::Bounds("each use once in scope order"));
    }
    let named = |claims: &[KeptClaim], most: usize| {
        claims.len() <= most
            && claims
                .iter()
                .all(|c| !c.name.is_empty() && c.name.len() <= MAX_NAME)
    };
    if decisions.iter().all(|d| {
        d.whole_for
            .as_deref()
            .is_none_or(|whole| named(whole, MAX_VALUES))
            && named(&d.answered, MAX_ANSWERED)
            && named(&d.declined, MAX_VALUES)
    }) {
        Ok(())
    } else {
        Err(MergeError::Bounds("a decision outside its bounds"))
    }
}

/// `values` are within what a snapshot keeps: at most [`MAX_VALUES`], each
/// field once in name order, texts within their bounds, and a field without
/// a value carrying its verification.
fn check_values(values: &[AdmittedValue]) -> Result<(), MergeError> {
    if values.len() > MAX_VALUES {
        return Err(MergeError::Bounds("too many values"));
    }
    if values.windows(2).any(|pair| pair[0].name >= pair[1].name) {
        return Err(MergeError::Bounds("each field once in name order"));
    }
    let text = |text: &str| !text.is_empty() && text.len() <= MAX_NAME;
    for field in values {
        if !text(&field.name)
            || !text(&field.schema_version)
            || field.value.as_ref().is_some_and(|v| v.len() > MAX_VALUE)
            || (field.value.is_none() && field.verification.is_none())
            || field.verification.as_ref().is_some_and(|v| {
                !text(&v.method)
                    || !text(&v.assurance_level)
                    || v.valid_until.is_some_and(|end| end <= v.verified_at)
            })
            || field
                .evidence
                .slots()
                .into_iter()
                .flatten()
                .any(|bytes| bytes.is_empty() || bytes.len() > MAX_EVIDENCE)
        {
            return Err(MergeError::Bounds("a field outside its bounds"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
