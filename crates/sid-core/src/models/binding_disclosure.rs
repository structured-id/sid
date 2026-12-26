// SPDX-License-Identifier: AGPL-3.0-only
//! A Binding's one approved disclosure, as its source owner commits it with
//! the holder's consent decision.
//!
//! In plain words: when the holder confirms what a recipient organization
//! may see of one of their Profiles, that confirmation is the recipient
//! relationship's current disclosure, whichever application of that
//! organization asked. It is kept with the decision, sealed by the owner of
//! the Profile's evidence, and serves every later presentation to that
//! recipient until the holder confirms another one. A Profile edit alone
//! changes nothing here. When the Profile passes to another holder, the
//! confirmation ends and only its revision stays.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use uuid::Uuid;

use super::consent::ClaimRequest;
use super::{AuthorizationOperationId, BindingScope, ProfileId};

/// A field value opened at a Profile version's root, as the holder's client
/// built and checked it: its schema, name, value, salt, leaf index and path.
/// The owner of the Profile's evidence compares it with its own opening of
/// the same value before it presents it; it supplies none itself.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldOpening {
    pub name: String,
    pub schema_version: String,
    /// The value in the schema's canonical representation.
    pub value: Vec<u8>,
    pub salt: [u8; 32],
    pub leaf_index: u32,
    /// The sibling hashes from the leaf up to the root.
    pub siblings: Vec<[u8; 32]>,
}

// The value and salt are the holder's: only the field is printed.
impl std::fmt::Debug for FieldOpening {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FieldOpening")
            .field("name", &self.name)
            .field("leaf_index", &self.leaf_index)
            .finish_non_exhaustive()
    }
}

/// A field's place at a Profile version's root without its value or salt,
/// as the holder's client built and checked it: what a confirmation of the
/// field without its value is presented with. Its commitment is the typed
/// field commitment the source's statement names; the owner compares it
/// with its own opening of the field before it presents anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldInclusion {
    pub name: String,
    pub schema_version: String,
    /// The field's typed commitment: its leaf before the tree's leaf node
    /// hashing.
    pub commitment: [u8; 32],
    pub leaf_index: u32,
    /// The sibling hashes from the leaf up to the root.
    pub siblings: Vec<[u8; 32]>,
}

/// The holder's decision that committed a disclosure revision, as the
/// operation that made it names it: an authorization operation of this
/// issuer, or another decision its owner verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BindingDisclosureDecisionId(pub Uuid);

impl From<AuthorizationOperationId> for BindingDisclosureDecisionId {
    fn from(operation: AuthorizationOperationId) -> Self {
        Self(operation.into_uuid())
    }
}

/// What a replacement reviewed over revision `reviewed` and decided by `by`
/// meets when the relationship holds `held` (its revision and the decision
/// in force, none for an ended approval; nothing before any approval):
/// `None` while it may commit, else the outcome that writes nothing:
/// replayed when `by` itself committed exactly the next revision and is
/// still in force, stale otherwise.
pub fn commit_standing(
    reviewed: u64,
    held: Option<(u64, Option<BindingDisclosureDecisionId>)>,
    by: BindingDisclosureDecisionId,
) -> Option<DisclosureCommit> {
    let current = held.map_or(0, |(revision, _)| revision);
    if current == reviewed {
        return None;
    }
    let own = held.is_some_and(|(revision, decided)| {
        Some(revision) == reviewed.checked_add(1) && decided == Some(by)
    });
    Some(if own {
        DisclosureCommit::Replayed
    } else {
        DisclosureCommit::Stale
    })
}

/// What committing a replacement did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisclosureCommit {
    /// Committed, one revision on.
    Committed,
    /// The same decision already committed exactly this replacement's
    /// revision: nothing written.
    Replayed,
    /// The disclosure moved on under another decision since the review:
    /// nothing written.
    Stale,
}

/// The largest sealed snapshot kept, in bytes: the values, decisions and
/// openings of one disclosure, a few kilobytes.
pub const MAX_SEALED: usize = 1 << 18;

/// The largest reference to the reviewed source version kept, in bytes.
pub const MAX_SOURCE: usize = 256;

/// The most claims one revision keeps as reviewed without a value.
pub const MAX_ABSENT: usize = 256;

/// What a Profile's relationship with one recipient holds of its disclosure
/// since the first approval. The revision outlives the approval: a recipient
/// never replaces what it admitted by an older one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingDisclosure {
    /// The holder's approval is in force.
    Approved(ApprovedBindingDisclosure),
    /// The approval ended with the access of the holder who gave it: nothing
    /// is presented until the next holder approves the next revision.
    Ended(EndedBindingDisclosure),
}

/// The revision of an ended approval, without anything it approved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndedBindingDisclosure {
    pub profile_id: ProfileId,
    pub recipient: BindingScope,
    /// The last revision approved; the next approval commits the one after.
    pub revision: u64,
    pub ended_at: Timestamp,
}

impl BindingDisclosure {
    pub fn profile_id(&self) -> ProfileId {
        match self {
            Self::Approved(approved) => approved.profile_id,
            Self::Ended(ended) => ended.profile_id,
        }
    }

    pub fn recipient(&self) -> &BindingScope {
        match self {
            Self::Approved(approved) => &approved.recipient,
            Self::Ended(ended) => &ended.recipient,
        }
    }

    /// The last revision approved, in force or not: what a new review is
    /// built on.
    pub fn revision(&self) -> u64 {
        match self {
            Self::Approved(approved) => approved.revision,
            Self::Ended(ended) => ended.revision,
        }
    }

    /// The approval in force, if one is.
    pub fn approved(&self) -> Option<&ApprovedBindingDisclosure> {
        match self {
            Self::Approved(approved) => Some(approved),
            Self::Ended(_) => None,
        }
    }

    /// The approval in force, if one is.
    pub fn into_approved(self) -> Option<ApprovedBindingDisclosure> {
        match self {
            Self::Approved(approved) => Some(approved),
            Self::Ended(_) => None,
        }
    }
}

/// The disclosure a Profile's relationship with one recipient has approved
/// and in force.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedBindingDisclosure {
    pub profile_id: ProfileId,
    /// The recipient organization (or contour) the relationship is with.
    pub recipient: BindingScope,
    /// Counts the committed replacements from 1: a Profile edit, a narrower
    /// request, a retry or a renewal does not advance it.
    pub revision: u64,
    /// The source version the holder reviewed, as its owner names it.
    pub source: Vec<u8>,
    /// The approved snapshot, sealed by the owner of the Profile's
    /// evidence: values, decisions and their proof material. Opaque here.
    pub sealed: Vec<u8>,
    /// The claims the review showed without a value, with the conditions
    /// they were requested under and no value: absent in this revision for
    /// a request under the same conditions, a value added since included.
    pub absent: Vec<ClaimRequest>,
    /// The holder's decision that committed it.
    pub decided_by: BindingDisclosureDecisionId,
    pub updated_at: Timestamp,
}

/// Source evidence signed for an approved revision since it was committed:
/// the same snapshot sealed again with it, kept only over exactly the
/// revision, decision and sealed bytes it was signed from.
#[derive(Debug, Clone, Copy)]
pub struct DisclosureEvidence<'a> {
    pub revision: u64,
    pub decided_by: BindingDisclosureDecisionId,
    /// The sealed snapshot as read when the evidence was signed.
    pub expected: &'a [u8],
    /// The same snapshot with the evidence.
    pub sealed: &'a [u8],
}

/// Whether a revision's `absent` claims hold `request`'s claim as reviewed
/// without a value under the same type, level, subscription and
/// verification requirement: an unchanged request that owes no new review
/// for it.
pub fn holds_absent(absent: &[ClaimRequest], request: &ClaimRequest) -> bool {
    absent.iter().any(|absent| {
        absent.claim_name == request.claim_name
            && absent.claim_type == request.claim_type
            && absent.level == request.level
            && absent.subscription == request.subscription
            && absent.requires_verification == request.requires_verification
    })
}

// The sealed snapshot is the owner's protected material.
impl std::fmt::Debug for ApprovedBindingDisclosure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovedBindingDisclosure")
            .field("profile_id", &self.profile_id)
            .field("recipient", &self.recipient)
            .field("revision", &self.revision)
            .field("decided_by", &self.decided_by)
            .finish_non_exhaustive()
    }
}

/// The replacement an approval commits for the relationship with
/// `recipient`, over the disclosure revision the holder reviewed.
#[derive(Clone, PartialEq, Eq)]
pub struct BindingDisclosureReplacement {
    pub recipient: BindingScope,
    /// The revision the review was built on; 0 when none was held. The
    /// approval is stale when another replacement committed since.
    pub reviewed_revision: u64,
    /// The source version the holder reviewed.
    pub source: Vec<u8>,
    /// The approved snapshot, sealed by its owner.
    pub sealed: Vec<u8>,
    /// The reviewed claims shown without a value, with their conditions.
    pub absent: Vec<ClaimRequest>,
}

impl std::fmt::Debug for BindingDisclosureReplacement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BindingDisclosureReplacement")
            .field("recipient", &self.recipient)
            .field("reviewed_revision", &self.reviewed_revision)
            .finish_non_exhaustive()
    }
}

impl BindingDisclosureReplacement {
    /// Whether it is within what a store keeps.
    pub fn check(&self) -> crate::Result<()> {
        if self.sealed.is_empty() || self.sealed.len() > MAX_SEALED {
            return Err(crate::Error::Validation(
                "a sealed disclosure of 1 to 256 KiB".into(),
            ));
        }
        if self.source.is_empty() || self.source.len() > MAX_SOURCE {
            return Err(crate::Error::Validation(
                "a source version reference of 1 to 256 bytes".into(),
            ));
        }
        if self.absent.len() > MAX_ABSENT {
            return Err(crate::Error::Validation(
                "at most 256 claims reviewed without a value".into(),
            ));
        }
        Ok(())
    }
}

/// What an approval does with the recipient's approved disclosure, in the
/// commit of its decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalDisclosure {
    /// The holder reviewed the disclosure and approved its replacement.
    Replaced(BindingDisclosureReplacement),
    /// The holder was shown the approved `revision` for `recipient` and
    /// decided about the client alone: that revision is left as it is, and
    /// the approval is stale once it is replaced or ended.
    Unchanged {
        recipient: BindingScope,
        revision: u64,
    },
}

#[cfg(test)]
mod tests;
