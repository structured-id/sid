// SPDX-License-Identifier: AGPL-3.0-only
//! What a recipient installation keeps of the disclosure an admitted
//! outside identity presented: the values it proved, the revision of the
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

/// The longest field name or schema version kept, in bytes.
pub const MAX_NAME: usize = 64;

/// The longest value kept, in bytes.
pub const MAX_VALUE: usize = 4096;

/// One value proven in the presentation it was admitted from.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmittedValue {
    /// The Profile schema the field belongs to.
    pub schema_version: String,
    pub name: String,
    pub value: String,
}

// The value is the holder's: a debug print names the field only.
impl std::fmt::Debug for AdmittedValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdmittedValue")
            .field("schema_version", &self.schema_version)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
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
    /// The proven values, each field once, in name order.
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

impl AdmittedDisclosure {
    /// Whether the snapshot is within what a store keeps.
    pub fn check(&self) -> Result<(), MergeError> {
        check_values(&self.values)?;
        if self.revision == 0 {
            return Err(MergeError::Bounds("a revision from 1"));
        }
        Ok(())
    }

    /// The values as one byte string: per value its schema version, name and
    /// value, each behind its four-byte big-endian length.
    pub fn values_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for value in &self.values {
            for part in [&value.schema_version, &value.name, &value.value] {
                // Bounded by `check`: far below 2^32.
                out.extend_from_slice(&(part.len() as u32).to_be_bytes());
                out.extend_from_slice(part.as_bytes());
            }
        }
        out
    }

    /// The values `bytes` spells as [`Self::values_bytes`] writes them; none
    /// for anything else.
    pub fn values_from_bytes(bytes: &[u8]) -> Option<Vec<AdmittedValue>> {
        let mut rest = bytes;
        let mut part = || -> Option<String> {
            let (len, tail) = rest.split_first_chunk::<4>()?;
            let len = usize::try_from(u32::from_be_bytes(*len)).ok()?;
            let (text, tail) = (tail.get(..len)?, tail.get(len..)?);
            rest = tail;
            String::from_utf8(text.to_vec()).ok()
        };
        let mut values = Vec::new();
        loop {
            let Some(schema_version) = part() else {
                break;
            };
            values.push(AdmittedValue {
                schema_version,
                name: part()?,
                value: part()?,
            });
        }
        // Every byte read as whole values, and the values within bounds.
        (rest.is_empty() && check_values(&values).is_ok()).then_some(values)
    }

    /// What `presented`, admitted for the local Federated reference
    /// `local_reference`, does to `kept`:
    ///
    /// - An older revision's answer changes nothing: it never rolls back a
    ///   newer decision.
    /// - The same revision must be at the same root with the same value for
    ///   every field both state. A kept whole set is never changed within
    ///   its revision: a part inside it or the same whole set again changes
    ///   nothing, anything else contradicts it. A whole set completing kept
    ///   parts (a lost whole answer) replaces them when it holds every value
    ///   they proved; a part adds what it proves and erases nothing.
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
        for value in &presented.values {
            if kept
                .values
                .iter()
                .any(|held| held.name == value.name && held != value)
            {
                return Err(MergeError::Contradicts);
            }
        }
        // A whole set is the revision's whole decision: once one is kept, a
        // part of that revision proves nothing new and another whole set
        // must be the same one.
        if kept.complete {
            let within = presented
                .values
                .iter()
                .all(|value| kept.values.contains(value));
            return if within && (!presented.complete || presented.values == kept.values) {
                Ok(Merged::Kept)
            } else {
                Err(MergeError::Contradicts)
            };
        }
        // The whole set completing kept parts (a lost whole answer) holds
        // every value the parts proved.
        if presented.complete {
            if !kept
                .values
                .iter()
                .all(|held| presented.values.contains(held))
            {
                return Err(MergeError::Contradicts);
            }
            return Ok(Merged::Replaced(fresh(presented)));
        }
        let mut values = kept.values.clone();
        for value in presented.values {
            if !values.iter().any(|held| held.name == value.name) {
                values.push(value);
            }
        }
        if values.len() == kept.values.len() {
            return Ok(Merged::Kept);
        }
        values.sort_by(|a, b| a.name.cmp(&b.name));
        // Parts joined are one snapshot, within its bound.
        check_values(&values)?;
        Ok(Merged::Replaced(Self {
            values,
            ..kept.clone()
        }))
    }
}

/// `values` are within what a snapshot keeps: at most [`MAX_VALUES`], each
/// field once in name order, names and values within their bounds.
fn check_values(values: &[AdmittedValue]) -> Result<(), MergeError> {
    if values.len() > MAX_VALUES {
        return Err(MergeError::Bounds("too many values"));
    }
    if values.windows(2).any(|pair| pair[0].name >= pair[1].name) {
        return Err(MergeError::Bounds("each field once in name order"));
    }
    for value in values {
        if value.name.is_empty()
            || value.name.len() > MAX_NAME
            || value.schema_version.is_empty()
            || value.schema_version.len() > MAX_NAME
            || value.value.len() > MAX_VALUE
        {
            return Err(MergeError::Bounds("a field outside its bounds"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
