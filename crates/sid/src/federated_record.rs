// SPDX-License-Identifier: AGPL-3.0-only
//! The local record of an identity admitted through federation.
//!
//! In plain words: when someone signs in here with an identity that another
//! SID installation vouches for, this installation needs something of its
//! own to attach that visitor's sessions and permissions to. That is a
//! Profile record of type [`ProfileType::Federated`]: a reference to the
//! outside identity, with no password, passkey, login name or key here. It
//! is found by what the identity's accepted passport establishes: the
//! authority that issued it and the Binding it names for this installation.
//! The issuer a return came through is not part of it: one identity can come
//! through its own organization or through the platform, and it is the same
//! visitor.
//!
//! The record comes into being on the first admitted entry and is the same
//! one on every later entry. Creating it grants nothing: roles and access
//! are given separately.
//!
//! This module does not decide whether an identity is admitted. Its caller
//! has already verified the issuer's evidence and applied the installation's
//! incoming login settings; an identity of the installation's own
//! organization never comes here, it resolves through the assignment its
//! organization confirmed beforehand.

use sid_core::models::{
    MutationContext, NewRegistration, Origin, Principal, PrincipalAssignmentFence, PrincipalEntity,
    PrincipalType, Profile, ProfileId, ProfileType, RegistrationTarget, SourceRecording,
    federated_subject_value, issued_subject_of,
};
use sid_plugin::storage::StorageBackend;
use uuid::Uuid;

/// Why an admitted identity got no record.
#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    /// The issuer's subject is assigned to one of this installation's own
    /// Profiles: it is not an outside identity, and is never turned into a
    /// reference.
    #[error("the subject is assigned to one of the installation's own Profiles")]
    OwnProfile,
    /// The issuer's subject is known here and routes to no Profile at this
    /// moment: its assignment is being released or its record is gone
    /// while the subject is still held. Nothing is created over it; the
    /// entry can be made again.
    #[error("the identity's assignment routes to no record")]
    Released,
    /// The received subject is the one a local account here is issued under:
    /// the record is not created and nothing is written.
    #[error("the received subject is already issued for another account")]
    SubjectHeld,
    /// The subject's record was admitted from another origin than the
    /// accepted passport names now, so it is another identity's: nothing is
    /// linked and the origin is never rewritten.
    #[error("the identity was admitted from another origin")]
    AnotherOrigin,
    #[error(transparent)]
    Storage(#[from] sid_core::Error),
}

/// The record of one admitted identity and the assignment a session of it
/// commits under.
#[derive(Debug, Clone)]
pub struct Record {
    pub profile: Profile,
    pub assignment: PrincipalAssignmentFence,
    /// The origin the identity was admitted from, as its assignment keeps it.
    pub origin: Origin,
    /// Whether this call created the record.
    pub created: bool,
}

impl Record {
    /// This record, when it was admitted from `origin`.
    pub fn of_origin(self, origin: Origin) -> Result<Self, RecordError> {
        if self.origin == origin {
            Ok(self)
        } else {
            Err(RecordError::AnotherOrigin)
        }
    }
}

/// The record of the identity whose accepted passport names the Binding
/// `subject` and `origin` as its issuing authority, whichever `issuer` its
/// return came through. It is created with its assignment and that origin in
/// one transaction the first time; the assignment then keeps the issuer it
/// was first admitted through, as registration context only. Two first
/// entries at once, over one route or two, end at one record: the subject's
/// single owner decides, and the one that lost reads the winner's. A record
/// admitted from another origin is refused, never rewritten.
pub async fn record_of(
    storage: &dyn StorageBackend,
    issuer: &str,
    subject: Uuid,
    origin: Origin,
    ctx: MutationContext,
) -> Result<Record, RecordError> {
    if let Some(found) = existing_record(storage, subject).await? {
        return found.of_origin(origin);
    }
    let mut profile = Profile::new(None::<&str>);
    profile.profile_type = ProfileType::Federated;
    let principal =
        Principal::new_admitted_subject(profile.id, issuer, &subject.to_string(), origin);
    let registration = NewRegistration {
        profile: profile.clone(),
        principal,
        email: None,
        phone: None,
        credential: None,
        source: None,
        target: RegistrationTarget::NewProfile,
        history: None,
        enrollment: None,
        source_recording: SourceRecording::AsGiven,
        webauthn_user_handle: None,
    };
    match storage.register_profile(&registration, ctx).await {
        Ok(()) => {}
        // Another entry of the same identity created it first, or this
        // issuer's subject is assigned already: an own Profile's confirmed
        // assignment does not make it the subject's owner.
        Err(sid_core::Error::Conflict(_)) => {
            if let Some(found) = existing_record(storage, subject).await? {
                return found.of_origin(origin);
            }
            let assigned = storage
                .get_profile_by_principal(
                    PrincipalType::FederatedSubject,
                    &federated_subject_value(issuer, &subject.to_string()),
                )
                .await?;
            return Err(match assigned {
                Some(profile) if profile.profile_type != ProfileType::Federated => {
                    RecordError::OwnProfile
                }
                _ => RecordError::Released,
            });
        }
        Err(e) => return Err(e.into()),
    }
    let mut created = existing_record(storage, subject)
        .await?
        .ok_or(RecordError::Released)?
        .of_origin(origin)?;
    created.created = true;
    Ok(created)
}

/// The existing record issued under the Binding `subject`, never created:
/// none when the subject is issued for nobody. A bare subject proves no
/// identity: the caller holds the record to the origin of the accepted
/// passport ([`Record::of_origin`]) before anything is done as it.
pub async fn existing_record(
    storage: &dyn StorageBackend,
    subject: Uuid,
) -> Result<Option<Record>, RecordError> {
    let Some(owner) = storage.issued_subject_owner(subject).await? else {
        return Ok(None);
    };
    let profile = storage
        .get_profile(owner)
        .await?
        .ok_or(RecordError::Released)?;
    if profile.profile_type != ProfileType::Federated {
        return Err(RecordError::SubjectHeld);
    }
    let principal = storage
        .get_principals_by_profile(owner)
        .await?
        .iter()
        .find(|principal| assigned_binding(principal, owner) == Some(subject))
        .map(PrincipalEntity::from)
        .ok_or(RecordError::Released)?;
    let assignment = PrincipalAssignmentFence::of(&principal).ok_or(RecordError::Released)?;
    Ok(Some(Record {
        profile,
        assignment,
        origin: principal.admitted_origin()?,
        created: false,
    }))
}

/// The Binding `principal` signs `profile` in by; none for a principal of
/// another kind or not assigned to it.
pub(crate) fn assigned_binding(principal: &Principal, profile: ProfileId) -> Option<Uuid> {
    (principal.assigned_profile_id == Some(profile))
        .then(|| issued_subject_of(principal.principal_type, &principal.value))
        .flatten()
}

#[cfg(test)]
mod tests;
