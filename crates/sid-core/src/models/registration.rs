// SPDX-License-Identifier: AGPL-3.0-only
//! New-account unit committed by the storage layer in one transaction.

use super::{
    Credential, EmailLabel, HistoryCommit, InviteId, PhoneLabel, Principal, PrincipalId,
    PrincipalType, Profile, ProfileEmail, ProfileEmailId, ProfilePhone, ProfilePhoneId,
    RegistrationSource, WebAuthnUserHandle,
};
use super::{EnrollmentMode, EnrollmentPolicy, SecurityPolicy};
use crate::enrollment::{EnrollmentDecision, EnrollmentDenialReason, evaluate_enrollment};
use crate::{Error, Result};

/// The identifier a new account signs up with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignupIdentifier<'a> {
    /// An email: `key` is the resolution key the principal stores, derived
    /// under the email policy `revision`; `address` the validated mailbox in
    /// the spelling given, which the contact stores and mail goes to.
    Email {
        key: &'a str,
        address: &'a str,
        revision: i64,
    },
    /// An E.164 phone number.
    Phone(&'a str),
    /// A username, global or federated.
    Username(&'a str),
}

impl SignupIdentifier<'_> {
    /// The principal type this identifier signs up.
    pub fn principal_type(&self) -> PrincipalType {
        match self {
            Self::Email { .. } => PrincipalType::Email,
            Self::Phone(_) => PrincipalType::Phone,
            Self::Username(_) => PrincipalType::Username,
        }
    }

    /// The value the principal stores: the resolution key.
    pub fn key(&self) -> &str {
        match self {
            Self::Email { key, .. } => key,
            Self::Phone(value) | Self::Username(value) => value,
        }
    }
}

/// The admission of a self-registration under the enrollment policy, which
/// the storage applies in the account's own transaction, so a policy changed
/// meanwhile applies to it: what the registrant presented.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentGate {
    /// The registrant's email address, for a domain-restricted policy.
    pub email: Option<String>,
    /// The invitation presented, for an invite-only policy.
    pub invite: Option<PresentedInvite>,
    /// The invitation whose mailed link confirmed the account's address,
    /// under any policy: that confirmation is used up in the account's
    /// transaction, and a used or ended one refuses the registration.
    pub mailbox_confirmed_by: Option<InviteId>,
}

/// How a registrant showed the invitation it registers by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PresentedInvite {
    /// By its bearer code, whoever holds it.
    Code(String),
    /// By being the holder it was delivered to, which the authority that
    /// received it confirmed for this very registration. Its identifier
    /// alone, which is no secret, never makes one of these.
    ConfirmedHolder(InviteId),
}

impl EnrollmentGate {
    /// Admit the registration under `stored` (`None`: the defaults), or say
    /// why it is refused.
    pub fn admit(
        &self,
        stored: Option<EnrollmentPolicy>,
    ) -> core::result::Result<Admission<'_>, EnrollmentDenialReason> {
        let policy = stored.unwrap_or_else(|| SecurityPolicy::ce_default().enrollment);
        match evaluate_enrollment(&policy, self.email.as_deref(), self.invite.is_some()) {
            EnrollmentDecision::Deny(reason) => Err(reason),
            EnrollmentDecision::Allow => Ok(Admission {
                invite: self
                    .invite
                    .as_ref()
                    .filter(|_| policy.mode == EnrollmentMode::InviteOnly),
                track_source: policy.track_source,
            }),
        }
    }
}

/// An admitted self-registration, decided by one policy snapshot: the
/// invite it spends and whether its source is recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Admission<'a> {
    /// The invitation to spend with the account (invite-only mode).
    pub invite: Option<&'a PresentedInvite>,
    /// Whether the policy records where accounts come from.
    pub track_source: bool,
}

impl Admission<'_> {
    /// The source the account records, none when the policy does not track
    /// sources: the one the registration was `given` (the authority that
    /// vouches for an outside identity, whose invitation its redemption
    /// keeps), else the invitation it `spent`, else itself.
    pub fn source(
        &self,
        given: Option<&RegistrationSource>,
        spent: Option<InviteId>,
    ) -> Option<RegistrationSource> {
        self.track_source.then(|| match (given, spent) {
            (Some(given), _) => given.clone(),
            (None, Some(invite)) => RegistrationSource::from_invite(invite, None),
            (None, None) => RegistrationSource::self_signup(None),
        })
    }
}

/// Everything a new account starts with: the profile, its single signup
/// principal, the contact rows, the first credential (absent when an
/// administrator provisions the account and its owner sets one up later) and
/// where the account came from, when the site tracks it.
///
/// Stored all-or-nothing; the principal must not exist yet, so a registration can
/// never attach a credential to an account that already holds the identifier.
#[derive(Debug, Clone)]
pub struct NewRegistration {
    pub profile: Profile,
    pub principal: Principal,
    pub email: Option<ProfileEmail>,
    pub phone: Option<ProfilePhone>,
    pub credential: Option<Credential>,
    pub source: Option<RegistrationSource>,
    /// Which account the registration writes: a new one, the prepared
    /// administrative account by the instance claim, or the first factor of
    /// an account assigned before.
    pub target: RegistrationTarget,
    /// The first history epoch and entry of a password registered with an
    /// accepted proof, written with the account. Absent for an unproven
    /// password (D018: no trusted history) or no password.
    pub history: Option<HistoryCommit>,
    /// A self-registration's admission under the enrollment policy, checked
    /// and its invite spent in the account's transaction. Absent for an
    /// administrator's provisioning and for the instance claim, which the
    /// policy does not govern.
    pub enrollment: Option<EnrollmentGate>,
    /// Whether `source` is recorded as given or only while the enrollment
    /// policy, read in the account's transaction, tracks sources. A gated
    /// self-registration records what its admission decides instead
    /// ([`Admission::source`]).
    pub source_recording: SourceRecording,
    /// The account's WebAuthn user handle at the relying party its first
    /// passkey registered with, written with the account so the passkey
    /// signs in as a discoverable credential from its first use.
    pub webauthn_user_handle: Option<NewUserHandle>,
}

/// Which account a registration writes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum RegistrationTarget {
    /// A new account: its Profile is written with it.
    #[default]
    NewProfile,
    /// The administrative account the installation prepared, by the sealed
    /// instance claim the registrant proved: the claim is consumed and the
    /// account becomes the first administrator in the same transaction,
    /// which fails if that claim is no longer stored or an administrator
    /// exists.
    InstanceClaim(Vec<u8>),
    /// The first sign-in factor of the existing account the registration's
    /// Profile names, assigned before (a centrally managed installation's
    /// administrative account): only the principal, its contact and the
    /// first credential are written, no Profile, role or account-created
    /// event. The transaction fails unless that account is local and holds
    /// no principal and no credential yet, so concurrent attempts commit one.
    AssignedAccount,
}

/// A new account's WebAuthn user handle at one relying party.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewUserHandle {
    /// The relying party ID the handle is scoped to (WebAuthn §4).
    pub rp_id: String,
    pub handle: WebAuthnUserHandle,
}

/// How a registration's given source is recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SourceRecording {
    /// Recorded as given.
    #[default]
    AsGiven,
    /// Recorded only while the policy in force when the account commits
    /// tracks sources.
    WhilePolicyTracks,
}

impl NewRegistration {
    /// A federated reference registers bare: reached by its issuer's
    /// subject alone, with no user name, contact or credential of its own
    /// (it authenticates at its issuer). Every store checks this before it
    /// writes anything of the registration; any other Profile passes.
    pub fn check_reference(&self) -> Result<()> {
        if self.profile.profile_type.is_local() {
            return Ok(());
        }
        self.profile.check_reference()?;
        let bare = self.principal.principal_type == super::PrincipalType::FederatedSubject
            && self.email.is_none()
            && self.phone.is_none()
            && self.credential.is_none()
            && self.history.is_none()
            && self.webauthn_user_handle.is_none();
        if bare {
            Ok(())
        } else {
            Err(crate::Error::InvalidState(
                "a federated reference registers with its issuer's subject only".into(),
            ))
        }
    }

    /// The subject a federated reference's trusted issuer named for this
    /// installation, which the reference owns as the subject the
    /// installation's own applications get for it.
    pub fn received_subject(&self) -> Result<uuid::Uuid> {
        super::issued_subject_of(self.principal.principal_type, &self.principal.value).ok_or_else(
            || {
                crate::Error::InvalidState(
                    "the received subject is not an opaque identifier".into(),
                )
            },
        )
    }

    /// Admit this self-registration through `gate` when it is committed.
    pub fn admitted_by(mut self, gate: EnrollmentGate) -> Self {
        self.enrollment = Some(gate);
        self
    }

    /// Record the given source only while the policy in force when the
    /// account commits tracks sources.
    pub fn recording_source_while_tracked(mut self) -> Self {
        self.source_recording = SourceRecording::WhilePolicyTracks;
        self
    }

    /// Attach the history the registered password's accepted proof writes;
    /// it must be the new profile's.
    pub fn with_history(mut self, history: HistoryCommit) -> Result<Self> {
        if history.owner != self.profile.id {
            return Err(Error::Validation(
                "a registration writes history only for its own profile".into(),
            ));
        }
        history.validate()?;
        self.history = Some(history);
        Ok(self)
    }

    /// A new account whose single signup principal is `identifier`. An email
    /// or phone identifier gets its contact row, linked to the principal and
    /// unverified until delivered to; a username is chosen, not delivered to,
    /// so it is verified by construction.
    pub fn new(
        profile: Profile,
        identifier: SignupIdentifier<'_>,
        credential: Option<Credential>,
    ) -> Result<Self> {
        let profile_id = profile.id;
        let now = profile.created_at;
        let mut registration = Self {
            principal: Principal {
                id: PrincipalId::new(),
                profile_id,
                principal_type: identifier.principal_type(),
                value: identifier.key().to_string(),
                verified: false,
                verified_at: None,
                verification_expires: None,
                assigned_profile_id: None,
                assignment_revision: 0,
                email_policy_revision: match identifier {
                    SignupIdentifier::Email { revision, .. } => Some(revision),
                    SignupIdentifier::Phone(_) | SignupIdentifier::Username(_) => None,
                },
                issuing_organization: None,
                is_primary: true,
                source_field: None,
                source_email_id: None,
                source_phone_id: None,
                created_at: now,
                updated_at: now,
            },
            profile,
            email: None,
            phone: None,
            credential,
            source: None,
            target: RegistrationTarget::NewProfile,
            history: None,
            enrollment: None,
            source_recording: SourceRecording::AsGiven,
            webauthn_user_handle: None,
        };
        match identifier {
            SignupIdentifier::Username(_) => {
                registration.principal.verified = true;
                registration.principal.verified_at = Some(now);
                registration.principal.assigned_profile_id = Some(profile_id);
                registration.principal.source_field = Some("username".into());
            }
            SignupIdentifier::Email { address, .. } => {
                registration = registration.with_email(address);
                registration.principal.source_field = Some("email".into());
                registration.principal.source_email_id = registration.email.as_ref().map(|e| e.id);
            }
            SignupIdentifier::Phone(value) => {
                registration = registration.with_phone(parse_e164(value)?);
                registration.principal.source_field = Some("phone".into());
                registration.principal.source_phone_id = registration.phone.as_ref().map(|p| p.id);
            }
        }
        Ok(registration)
    }

    /// Add the primary email contact (unverified).
    pub fn with_email(mut self, email: &str) -> Self {
        let now = self.profile.created_at;
        self.email = Some(ProfileEmail {
            id: ProfileEmailId::new(),
            profile_id: self.profile.id,
            email: email.to_string(),
            label: EmailLabel::Personal,
            custom_label: None,
            is_primary: true,
            verified: false,
            verified_at: None,
            code_confirmed_at: None,
            created_at: now,
            updated_at: now,
        });
        self
    }

    /// The signup email was confirmed before the account is committed: a code,
    /// or an invitation's proof, was delivered to it and returned at
    /// `accepted_at`. The principal
    /// and its contact are written verified at that time, which a later step
    /// of the registration (its passkey) does not move. Only an email signup
    /// has an address to confirm.
    pub fn with_confirmed_email(mut self, accepted_at: jiff::Timestamp) -> Result<Self> {
        let now = accepted_at;
        let Some(email) = self
            .email
            .as_mut()
            .filter(|_| self.principal.principal_type == super::PrincipalType::Email)
        else {
            return Err(Error::Validation(
                "only an email signup has an address to confirm".into(),
            ));
        };
        email.verified = true;
        email.verified_at = Some(now);
        email.code_confirmed_at = Some(now);
        self.principal.verified = true;
        self.principal.verified_at = Some(now);
        Ok(self)
    }

    /// Write the account's WebAuthn user handle at `rp_id` with it, for the
    /// first passkey the registration commits.
    pub fn with_webauthn_user_handle(
        mut self,
        rp_id: impl Into<String>,
        handle: WebAuthnUserHandle,
    ) -> Self {
        self.webauthn_user_handle = Some(NewUserHandle {
            rp_id: rp_id.into(),
            handle,
        });
        self
    }

    /// Record where the account came from, stored with it.
    pub fn with_source(mut self, source: RegistrationSource) -> Self {
        self.source = Some(source);
        self
    }

    /// Register the installation's first administrator with the sealed claim
    /// value the registrant proved (see [`RegistrationTarget::InstanceClaim`]):
    /// the store consumes the claim and assigns the installation administrator
    /// role in the registration's commit.
    pub fn claiming_instance(mut self, sealed_claim: Vec<u8>) -> Self {
        self.target = RegistrationTarget::InstanceClaim(sealed_claim);
        self
    }

    /// Write this registration as the first sign-in factor of the existing
    /// account its Profile names (see [`RegistrationTarget::AssignedAccount`]).
    pub fn enrolling_assigned_account(mut self) -> Self {
        self.target = RegistrationTarget::AssignedAccount;
        self
    }

    /// Add the primary phone contact (unverified).
    pub fn with_phone(mut self, e164: u64) -> Self {
        let now = self.profile.created_at;
        self.phone = Some(ProfilePhone {
            id: ProfilePhoneId::new(),
            profile_id: self.profile.id,
            e164,
            extension: None,
            label: PhoneLabel::Mobile,
            custom_label: None,
            is_primary: true,
            can_receive_sms: true,
            can_receive_fax: false,
            can_receive_voice: true,
            verified: false,
            verified_at: None,
            created_at: now,
            updated_at: now,
        });
        self
    }
}

#[cfg(test)]
mod tests;

/// An E.164 number (`+` and digits) as its digits.
pub fn parse_e164(value: &str) -> Result<u64> {
    value
        .trim_start_matches('+')
        .parse::<u64>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| Error::Validation("invalid phone number".into()))
}
