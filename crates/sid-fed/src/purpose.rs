// SPDX-License-Identifier: AGPL-3.0-only
//! The SID identity purposes a certificate's key is bound to, as explicit
//! extended key usages: the issuer roles of the platform intermediate and of
//! an organization's authority, and the leaf purposes, read under one
//! explicit allocation. Production has none until its allocation is
//! registered, so it accepts no SID purpose, and a development purpose is
//! refused under any other allocation, on an intermediate or anchor as on a
//! leaf.
//!
//! In plain words: every certificate authority in a SID chain is marked
//! with what it is for (the platform's issuing authority, one organization's
//! authority), and each kind may sign only certain things. A verifier uses
//! these marks to refuse a certificate signed by an authority that had no
//! business signing it, even when every signature on the way is genuine.
//!
//! This module PARSES the marks and states the rule. It verifies no
//! signature: the roles it returns mean something only for a certificate
//! whose path was verified. Reading a role tells a verifier what that
//! authority may have issued; it gives the reader no authority or key to
//! issue.

use der::Decode;
use der::asn1::ObjectIdentifier;
use der::oid::AssociatedOid;
use x509_cert::Certificate;
use x509_cert::ext::pkix::ExtendedKeyUsage;

use crate::allocation::ContextAllocation;

/// The identifiers the SID purposes are written and read under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PurposeProfile {
    /// `id-sid-platform-intermediate`: the platform's issuing intermediate.
    pub platform_intermediate: ObjectIdentifier,
    /// `id-sid-organization-ca`: an organization's delegated authority.
    pub organization_ca: ObjectIdentifier,
    /// `id-sid-agent-member-issuer`: an agent candidate authority.
    pub agent_member_issuer: ObjectIdentifier,
    /// `id-sid-key-association`: an authorized key-association signer.
    pub key_association: ObjectIdentifier,
    /// `id-sid-agent-part`: an agent part's credential.
    pub agent_part: ObjectIdentifier,
    /// `id-sid-federation-participant`: an enrolled site's own statements
    /// about whom it admits; it issues no certificate.
    pub federation_participant: ObjectIdentifier,
    /// `id-sid-field-attestation`: a source's signer of its statements that
    /// it verified a field. None until the allocation assigns it: then no
    /// such signer is issued or accepted under it.
    pub field_attestation: Option<ObjectIdentifier>,
}

/// The temporary allocation of development installations, continuing the
/// Binding Passport's documentation arc (RFC 5612).
pub const DEVELOPMENT_PURPOSES: PurposeProfile = PurposeProfile {
    platform_intermediate: ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.2.6"),
    organization_ca: ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.2.7"),
    agent_member_issuer: ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.2.8"),
    key_association: ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.2.9"),
    agent_part: ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.2.10"),
    federation_participant: ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.2.11"),
    // Not assigned in this allocation yet: field attestation is unavailable
    // until it is, and no number is assumed for it.
    field_attestation: None,
};

/// The registered structured.id allocation: none until the enterprise number
/// is assigned.
pub const SID_PURPOSES: Option<PurposeProfile> = None;

/// Why a purpose was not accepted.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PurposeError {
    /// Production has no registered allocation yet.
    #[error("no registered SID purpose identifier allocation")]
    NoAllocation,
    /// A certificate carries a development purpose read under another
    /// allocation.
    #[error("a development SID purpose is not accepted under this allocation")]
    DevelopmentPurpose,
    /// The certificate's extended key usage does not decode.
    #[error("the extended key usage is malformed")]
    Malformed,
}

/// The SID role a certificate's key holds as an issuer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuerRole {
    PlatformIntermediate,
    OrganizationCa,
    AgentMemberIssuer,
}

/// What a SID issuer issues: an authority in an issuer role, or a Binding
/// Passport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Issued {
    Ca(IssuerRole),
    /// A Personal passport: no source organization.
    PersonalPassport,
    /// A Corporate passport: issued for a source organization.
    CorporatePassport,
    /// An enrolled site's participant certificate.
    FederationParticipant,
    /// The platform's signer of Personal field attestations.
    PersonalFieldSigner,
    /// An organization's signer of its Work field attestations.
    WorkFieldSigner,
}

impl IssuerRole {
    /// The SID issuance transitions: the platform intermediate issues
    /// organization authorities, Personal passports and the participant
    /// certificates of enrolled sites; an organization's authority issues
    /// its Corporate passports and an agent candidate authority. Nothing
    /// else: an organization cannot confer platform membership.
    pub fn may_issue(self, issued: Issued) -> bool {
        matches!(
            (self, issued),
            (
                Self::PlatformIntermediate,
                Issued::Ca(Self::OrganizationCa)
                    | Issued::PersonalPassport
                    | Issued::FederationParticipant
                    | Issued::PersonalFieldSigner
            ) | (
                Self::OrganizationCa,
                Issued::CorporatePassport
                    | Issued::Ca(Self::AgentMemberIssuer)
                    | Issued::WorkFieldSigner
            )
        )
    }
}

impl PurposeProfile {
    /// The profile of `allocation`; production refuses without its
    /// registered allocation, and never takes the development one.
    pub fn of(allocation: ContextAllocation) -> Result<Self, PurposeError> {
        match allocation {
            ContextAllocation::Development => Ok(DEVELOPMENT_PURPOSES),
            ContextAllocation::Production => SID_PURPOSES
                .filter(|p| !p.shares_identifiers_with(&DEVELOPMENT_PURPOSES))
                .ok_or(PurposeError::NoAllocation),
        }
    }

    fn identifiers(&self) -> Vec<ObjectIdentifier> {
        [
            self.platform_intermediate,
            self.organization_ca,
            self.agent_member_issuer,
            self.key_association,
            self.agent_part,
            self.federation_participant,
        ]
        .into_iter()
        .chain(self.field_attestation)
        .collect()
    }

    /// The extended key usage of a field attestation signer; none while the
    /// allocation assigns no such purpose.
    pub fn field_signer_usage(&self) -> Option<ExtendedKeyUsage> {
        self.field_attestation
            .map(|oid| ExtendedKeyUsage(vec![oid]))
    }

    /// Whether `certificate` is a field attestation signer and nothing else:
    /// exactly that one extended key usage. Without that purpose in this
    /// allocation, no certificate is one ([`PurposeError::NoAllocation`]).
    pub fn is_field_signer(&self, certificate: &Certificate) -> Result<bool, PurposeError> {
        let purpose = self.field_attestation.ok_or(PurposeError::NoAllocation)?;
        let usages = usages(certificate)?;
        self.refuse_development(&usages)?;
        Ok(usages == [purpose])
    }

    /// The extended key usage of an enrolled site's participant certificate.
    pub fn participant_usage(&self) -> ExtendedKeyUsage {
        ExtendedKeyUsage(vec![self.federation_participant])
    }

    /// Whether `certificate` is for the participant purpose and no other:
    /// exactly that one extended key usage. An absent usage, another SID
    /// purpose or a general one beside it is not a participant certificate.
    /// A development purpose read under another profile is refused.
    pub fn is_participant(&self, certificate: &Certificate) -> Result<bool, PurposeError> {
        let usages = usages(certificate)?;
        self.refuse_development(&usages)?;
        Ok(usages == [self.federation_participant])
    }

    fn refuse_development(&self, usages: &[ObjectIdentifier]) -> Result<(), PurposeError> {
        // The development allocation, whatever field attestation purpose
        // either side names: the selected environment is decided by the
        // allocation's issuing purposes, not by that field's presence.
        let development = Self {
            field_attestation: None,
            ..*self
        } == Self {
            field_attestation: None,
            ..DEVELOPMENT_PURPOSES
        };
        if !development
            && usages
                .iter()
                .any(|oid| DEVELOPMENT_PURPOSES.identifiers().contains(oid))
        {
            return Err(PurposeError::DevelopmentPurpose);
        }
        Ok(())
    }

    fn shares_identifiers_with(&self, other: &Self) -> bool {
        self.identifiers()
            .iter()
            .any(|oid| other.identifiers().contains(oid))
    }

    /// The extended key usage that names `role`.
    pub fn issuer_usage(&self, role: IssuerRole) -> ExtendedKeyUsage {
        ExtendedKeyUsage(vec![match role {
            IssuerRole::PlatformIntermediate => self.platform_intermediate,
            IssuerRole::OrganizationCa => self.organization_ca,
            IssuerRole::AgentMemberIssuer => self.agent_member_issuer,
        }])
    }

    /// `issuer` holds a role that may issue `issued`.
    pub fn may_issue(&self, issuer: &Certificate, issued: Issued) -> Result<bool, PurposeError> {
        Ok(self
            .issuer_roles(issuer)?
            .into_iter()
            .any(|role| role.may_issue(issued)))
    }

    /// The issuer roles `certificate` holds under this profile: none when it
    /// names no extended key usage, which is no SID authority. A development
    /// purpose read under another profile is refused.
    pub fn issuer_roles(&self, certificate: &Certificate) -> Result<Vec<IssuerRole>, PurposeError> {
        let usages = usages(certificate)?;
        self.refuse_development(&usages)?;
        Ok(usages
            .iter()
            .filter_map(|oid| {
                if *oid == self.platform_intermediate {
                    Some(IssuerRole::PlatformIntermediate)
                } else if *oid == self.organization_ca {
                    Some(IssuerRole::OrganizationCa)
                } else if *oid == self.agent_member_issuer {
                    Some(IssuerRole::AgentMemberIssuer)
                } else {
                    None
                }
            })
            .collect())
    }
}

/// The extended key usages `certificate` names; none when it has no such
/// extension. More than one such extension is malformed (RFC 5280 §4.2).
fn usages(certificate: &Certificate) -> Result<Vec<ObjectIdentifier>, PurposeError> {
    let Some(extensions) = certificate.tbs_certificate().extensions() else {
        return Ok(Vec::new());
    };
    let mut found = extensions
        .iter()
        .filter(|e| e.extn_id == ExtendedKeyUsage::OID);
    let Some(extension) = found.next() else {
        return Ok(Vec::new());
    };
    if found.next().is_some() {
        return Err(PurposeError::Malformed);
    }
    ExtendedKeyUsage::from_der(extension.extn_value.as_bytes())
        .map(|usage| usage.0)
        .map_err(|_| PurposeError::Malformed)
}

#[cfg(test)]
mod tests;
