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
}

// The value is the holder's: a debug print names the field only.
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

/// Every field of `inner` is one of `outer`'s, which holds everything it
/// proves.
fn covered(inner: &[AdmittedValue], outer: &[AdmittedValue]) -> bool {
    inner.iter().all(|field| {
        outer
            .iter()
            .any(|held| held.name == field.name && held.covers(field))
    })
}

/// The snapshot a recipient keeps for one admitted outside identity, under
/// its reference account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmittedDisclosure {
    /// This installation's own Federated reference record the identity signs
    /// in as: one per issuer and received subject. A local id, never sent to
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
}

/// What one admitted presentation brings to the kept snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presented {
    pub revision: u64,
    pub complete: bool,
    pub root: [u8; 32],
    pub assurance: u8,
    pub values: Vec<AdmittedValue>,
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
        if self.revision == 0 {
            return Err(MergeError::Bounds("a revision from 1"));
        }
        Ok(())
    }

    /// The values as one byte string. Per field: its schema version and
    /// name, then one kind byte, then its value for a kind with one, then
    /// for a kind with a verification its method, assurance level, verified
    /// time (eight bytes) and a flag byte followed by its end when it has
    /// one. Each text behind its four-byte big-endian length, each time
    /// big-endian.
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
            values.push(AdmittedValue {
                schema_version,
                name,
                value,
                verification,
            });
        }
        // The values within bounds.
        check_values(&values).is_ok().then_some(values)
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
        let fresh = |presented: Presented| Self {
            local_reference,
            revision: presented.revision,
            complete: presented.complete,
            root: presented.root,
            assurance: presented.assurance,
            values: presented.values,
        };
        let Some(kept) = kept else {
            return Ok(Merged::Replaced(fresh(presented)));
        };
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
            return if covered(&presented.values, &kept.values) && same {
                Ok(Merged::Kept)
            } else {
                Err(MergeError::Contradicts)
            };
        }
        if presented.complete {
            if !covered(&kept.values, &presented.values) {
                return Err(MergeError::Contradicts);
            }
            return Ok(Merged::Replaced(fresh(presented)));
        }
        let mut values = kept.values.clone();
        for field in &presented.values {
            match values.iter_mut().find(|held| held.name == field.name) {
                Some(held) => *held = held.joined(field).ok_or(MergeError::Contradicts)?,
                None => values.push(field.clone()),
            }
        }
        values.sort_by(|a, b| a.name.cmp(&b.name));
        if values == kept.values {
            return Ok(Merged::Kept);
        }
        // Parts joined are one snapshot, within its bound.
        check_values(&values)?;
        Ok(Merged::Replaced(Self {
            values,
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

/// The next eight-byte big-endian time of `rest`.
fn take_time(rest: &mut &[u8]) -> Option<i64> {
    let (time, tail) = rest.split_first_chunk::<8>()?;
    *rest = tail;
    Some(i64::from_be_bytes(*time))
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
        {
            return Err(MergeError::Bounds("a field outside its bounds"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
