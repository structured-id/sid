// SPDX-License-Identifier: AGPL-3.0-only
//! A source's signed statement that it verified one field of a Profile, and
//! the certificate of the key that signs it.
//!
//! In plain words: when a site asks that an email be confirmed, the owner of
//! the Profile (the platform for a Personal Profile, the organization for a
//! Work one) signs a short statement: this field, committed in the snapshot
//! the site holds, was confirmed this way at this time. The statement names
//! the field's commitment, never the address or the salt, so it can confirm
//! a field the site does not see. A separate key with its own purpose signs
//! it; no authority or Binding key does.
//!
//! This module READS a statement's payload and a signer certificate's
//! content under the field attestation profile, and builds the payload an
//! issuer signs. It verifies no signature and no path.

use std::time::SystemTime;

use serde_json::{Map, Value};
use uuid::Uuid;
use x509_cert::Certificate;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages};

use crate::presentation::{Strict, canonical_uuid, exactly};
use crate::purpose::{PurposeError, PurposeProfile};

/// The protected `typ` of every signature on a field attestation.
pub const ATTESTATION_TYP: &str = "sid-field-attestation+jws";

/// The largest integer JSON carries exactly (RFC 8259 §6).
const MAX_EXACT_INTEGER: i64 = (1 << 53) - 1;

/// The confirmation methods a field is attested under, with the assurance
/// each gives: a channel confirmation of an email address by a code.
const ADMITTED: [(&str, &str, &str); 1] = [("email", "email_code", "basic")];

/// Whose scope a statement is made in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FieldSource {
    /// The admitted platform of this environment, for a Personal Profile.
    Platform,
    /// The organization that owns a Work Profile.
    Organization(Uuid),
}

impl FieldSource {
    pub(crate) fn read(text: &str) -> Option<Self> {
        match text {
            "platform" => Some(Self::Platform),
            other => canonical_uuid(other).map(Self::Organization),
        }
    }

    pub(crate) fn text(&self) -> String {
        match self {
            Self::Platform => "platform".into(),
            Self::Organization(organization) => organization.hyphenated().to_string(),
        }
    }
}

/// Why a field attestation is not accepted.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AttestationError {
    /// The payload is not exactly a field attestation's.
    #[error("the field attestation is malformed: {0}")]
    Malformed(&'static str),
    /// The signer certificate is not a critical end entity.
    #[error("the signer is not a critical end entity")]
    Constraints,
    /// The signer's key usage is not signing alone.
    #[error("the signer's key usage is not signing alone")]
    KeyUsage,
    /// The signer is not for field attestation alone.
    #[error("the signer is not a field attestation signer")]
    Purpose,
    /// The purpose cannot be read under this allocation.
    #[error(transparent)]
    Allocation(#[from] PurposeError),
    /// The method or assurance is not one admitted for the field.
    #[error("the confirmation method is not admitted for this field")]
    Method,
    /// The confirmation lies in the future, the interval is empty or the
    /// statement has expired.
    #[error("the confirmation is not within its time")]
    Time,
}

/// What a source states it verified of one field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldAttestation {
    pub source: FieldSource,
    /// The field's name in its schema.
    pub name: String,
    pub schema_version: String,
    /// The field's typed commitment: its leaf, before the tree's leaf node
    /// hashing.
    pub commitment: [u8; 32],
    pub method: String,
    pub assurance_level: String,
    /// When the confirmation was accepted, in Unix seconds.
    pub verified_at: i64,
    /// When it stops holding (exclusive), in Unix seconds; none without a
    /// calendar expiry.
    pub valid_until: Option<i64>,
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

impl FieldAttestation {
    /// Parse the payload: exactly the members of a field attestation, each
    /// in its exact form.
    pub fn read(payload: &[u8]) -> Result<Self, AttestationError> {
        let malformed = AttestationError::Malformed;
        let Strict(document) = serde_json::from_slice(payload)
            .map_err(|_| malformed("not JSON without duplicate names"))?;
        let statement = exactly(
            &document,
            &[
                "source",
                "name",
                "schema_version",
                "commitment",
                "method",
                "assurance_level",
                "verified_at",
                "valid_until",
            ],
        )
        .ok_or(malformed("not exactly the attestation members"))?;
        let text = |object: &Map<String, Value>, name: &str| {
            object[name]
                .as_str()
                .filter(|text| !text.is_empty())
                .map(str::to_owned)
                .ok_or(malformed("a member that is not text"))
        };
        let source = FieldSource::read(&text(statement, "source")?).ok_or(malformed(
            "a source that is neither the platform nor an organization",
        ))?;
        let commitment = text(statement, "commitment")?;
        let commitment = commitment
            .strip_prefix("0x")
            .filter(|digits| {
                digits
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
            .and_then(|digits| hex::decode(digits).ok())
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .ok_or(malformed(
                "a commitment that is not 32 bytes in lowercase hex",
            ))?;
        let time = |value: &Value| {
            value
                .as_i64()
                .filter(|seconds| (0..=MAX_EXACT_INTEGER).contains(seconds))
        };
        let verified_at = time(&statement["verified_at"]).ok_or(malformed(
            "a confirmation time that is not an exact integer",
        ))?;
        let valid_until = match &statement["valid_until"] {
            Value::Null => None,
            value => Some(time(value).ok_or(malformed("an expiry that is not an exact integer"))?),
        };
        Ok(Self {
            source,
            name: text(statement, "name")?,
            schema_version: text(statement, "schema_version")?,
            commitment,
            method: text(statement, "method")?,
            assurance_level: text(statement, "assurance_level")?,
            verified_at,
            valid_until,
        })
    }

    /// The payload an issuer signs: exactly these members.
    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "source": self.source.text(),
            "name": self.name,
            "schema_version": self.schema_version,
            "commitment": hex(&self.commitment),
            "method": self.method,
            "assurance_level": self.assurance_level,
            "verified_at": self.verified_at,
            "valid_until": self.valid_until,
        }))
        .expect("an attestation serializes")
    }

    /// The method and assurance are those admitted for the field, and the
    /// confirmation holds at `at`: not in the future, a non-empty interval,
    /// not expired. Signing or renewal never resets its age.
    pub fn holds_at(&self, at: SystemTime) -> Result<(), AttestationError> {
        if !ADMITTED.iter().any(|(name, method, assurance)| {
            *name == self.name && *method == self.method && *assurance == self.assurance_level
        }) {
            return Err(AttestationError::Method);
        }
        let now = at
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .ok_or(AttestationError::Time)?;
        let within = self.verified_at <= now
            && self
                .valid_until
                .is_none_or(|until| self.verified_at < until && now < until);
        if within {
            Ok(())
        } else {
            Err(AttestationError::Time)
        }
    }
}

/// That `certificate` is a field attestation signer under `profile`: a
/// critical end entity (RFC 5280 §4.2.1.9) whose critical key usage is
/// `digitalSignature` alone (§4.2.1.3) and whose extended key usage is the
/// field attestation purpose and nothing else (§4.2.1.12).
pub fn read_field_signer(
    profile: &PurposeProfile,
    certificate: &Certificate,
) -> Result<(), AttestationError> {
    let tbs = certificate.tbs_certificate();
    let end_entity = tbs
        .get_extension::<BasicConstraints>()
        .map_err(|_| AttestationError::Constraints)?
        .is_some_and(|(critical, c)| critical && !c.ca && c.path_len_constraint.is_none());
    if !end_entity {
        return Err(AttestationError::Constraints);
    }
    let signs_only = tbs
        .get_extension::<KeyUsage>()
        .map_err(|_| AttestationError::KeyUsage)?
        .is_some_and(|(critical, usage)| critical && usage.0 == KeyUsages::DigitalSignature);
    if !signs_only {
        return Err(AttestationError::KeyUsage);
    }
    if !profile.is_field_signer(certificate)? {
        return Err(AttestationError::Purpose);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
