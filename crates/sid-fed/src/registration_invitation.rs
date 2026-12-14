// SPDX-License-Identifier: AGPL-3.0-only
//! A site's signed invitation of one visitor to register an account with the
//! platform.
//!
//! In plain words: a platform can keep its own registration closed and let
//! only the organizations it permits invite new people from their own sites.
//! The inviting site draws a single-use code for one visitor, writes it down
//! with the entry the visitor came through and a short validity window, and
//! signs that with the key the platform enrolled its site with. The platform
//! learns from the signature alone which organization and site invited the
//! visitor; nothing the browser carries can name another inviter.
//!
//! The statement proves that the named site invited someone with this code.
//! It is not an account, grants no role and says nothing about who the
//! visitor is. Whether the organization may invite now, and whether the code
//! was already used, are the platform's to decide.
//!
//! This module VERIFIES: the site's participant certificate on its path to
//! an admitted platform intermediate, the site's signature over the exact
//! statement bytes, that the statement speaks for that certificate's
//! organization and site at an entry the certificate lists, and its time
//! bounds. The certificate's status is the caller's.

use std::time::SystemTime;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::admission::verify_site_signature;
use crate::participant::Mount;
use crate::passport_path::{AcceptedParticipant, PathError, PathPolicy, accept_participant};
use crate::presentation::{
    ES256, Envelope, MAX_EXACT_INTEGER, PresentationError, Strict, canonical_uuid, exactly,
    signing_input,
};
use crate::purpose::PurposeProfile;

/// The `typ` of the protected header: the statement kind's discriminator.
pub const INVITATION_TYP: &str = "sid-registration-invitation+jws";

/// The `type` of the statement.
pub const STATEMENT_TYPE: &str = "SIDRegistrationInvitation";

/// The statement's purpose: registering an account with the platform.
pub const ACCOUNT_REGISTRATION: &str = "account-registration";

/// The bytes of an invitation code: 32, unique to the visitor the site
/// invites; it identifies the invitation and is no secret by itself.
pub const CODE_LEN: usize = 32;

/// The longest validity window a statement may state, in seconds: an
/// invitation is handed over at once, not kept.
pub const MAX_WINDOW_SECS: i64 = 15 * 60;

/// Why an invitation was not accepted.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum InvitationError {
    /// The envelope or the site's signature.
    #[error(transparent)]
    Envelope(#[from] PresentationError),
    /// The signed statement is not a version 1 registration invitation.
    #[error("the invitation is {0}")]
    Statement(&'static str),
    /// The site's participant certificate was not accepted.
    #[error(transparent)]
    Path(#[from] PathError),
    /// The statement speaks for another organization, site or entry than
    /// its certificate enrolls.
    #[error("the invitation is outside its site's {0}")]
    Scope(&'static str),
    /// The statement is not in its time.
    #[error("the invitation is not valid at that time")]
    Time,
}

/// What a site states when it invites one visitor. Parsed is not verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invitation {
    /// The inviting organization.
    pub organization: Uuid,
    /// Its site that signs.
    pub site: Uuid,
    /// The entry the visitor came through.
    pub mount: Mount,
    /// The single-use code the site drew for this visitor.
    pub code: [u8; CODE_LEN],
    /// The first and last second the invitation speaks for.
    pub not_before: i64,
    pub not_after: i64,
    /// The site's participant certificate (DER): `x5c[0]`.
    pub certificate: Vec<u8>,
    /// The certificates presented above it (DER), its issuer first.
    pub chain: Vec<Vec<u8>>,
}

impl Invitation {
    /// The statement's bytes, as they are signed. One statement has one
    /// spelling: [`Invitation::read`] accepts only these bytes for it. Its
    /// members stand in the order of their names, inserted in that order, so
    /// serde_json with or without `preserve_order` spells it alike.
    pub fn payload(&self) -> Vec<u8> {
        let mut statement = Map::new();
        let mut put = |name: &str, value: Value| {
            statement.insert(name.to_owned(), value);
        };
        put("code", json!(URL_SAFE_NO_PAD.encode(self.code)));
        put("mount", json!(self.mount.as_str()));
        put("not_after", json!(self.not_after));
        put("not_before", json!(self.not_before));
        put("organization", json!(self.organization.to_string()));
        put("purpose", json!(ACCOUNT_REGISTRATION));
        put("site", json!(self.site.to_string()));
        put("type", json!(STATEMENT_TYPE));
        put("version", json!(1));
        // Certificates in `x5c` are base64, not base64url (RFC 7515 §4.1.6).
        put(
            "x5c",
            Value::Array(
                std::iter::once(&self.certificate)
                    .chain(&self.chain)
                    .map(|certificate| json!(STANDARD.encode(certificate)))
                    .collect(),
            ),
        );
        // A map of text names and plain values always serializes.
        serde_json::to_vec(&Value::Object(statement)).unwrap_or_default()
    }

    /// Parse the payload `P`: exactly the members of a version 1
    /// registration invitation, each in its exact form, and in the one
    /// spelling [`Invitation::payload`] writes. A member this verifier does
    /// not know is refused, since it could not check what it means.
    pub fn read(payload: &[u8]) -> Result<Self, InvitationError> {
        let malformed = InvitationError::Statement;
        let Strict(document) = serde_json::from_slice(payload)
            .map_err(|_| malformed("not JSON without duplicate names"))?;
        let statement = exactly(
            &document,
            &[
                "type",
                "version",
                "purpose",
                "organization",
                "site",
                "mount",
                "code",
                "not_before",
                "not_after",
                "x5c",
            ],
        )
        .ok_or(malformed("not exactly the version 1 members"))?;
        if statement["type"].as_str() != Some(STATEMENT_TYPE) {
            return Err(malformed("of another type"));
        }
        if statement["version"].as_u64() != Some(1) {
            return Err(malformed("of another version"));
        }
        if statement["purpose"].as_str() != Some(ACCOUNT_REGISTRATION) {
            return Err(malformed("for another purpose"));
        }
        let identifier = |name: &str| {
            statement[name]
                .as_str()
                .and_then(canonical_uuid)
                .ok_or(malformed("without a canonical identifier"))
        };
        let second = |name: &str| {
            statement[name]
                .as_i64()
                .filter(|second| (0..=MAX_EXACT_INTEGER).contains(second))
                .ok_or(malformed("without exact integer times"))
        };
        let mount = statement["mount"]
            .as_str()
            .and_then(Mount::parse)
            .ok_or(malformed("without an entry mount"))?;
        let code = statement["code"]
            .as_str()
            .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
            .and_then(|bytes| <[u8; CODE_LEN]>::try_from(bytes).ok())
            .ok_or(malformed("without a 256-bit code"))?;
        let (not_before, not_after) = (second("not_before")?, second("not_after")?);
        if not_before > not_after {
            return Err(malformed("with an empty time"));
        }
        if not_after - not_before > MAX_WINDOW_SECS {
            return Err(malformed("valid for longer than an invitation is"));
        }
        let mut certificates = statement["x5c"]
            .as_array()
            .ok_or(malformed("without certificates"))?
            .iter()
            .map(|certificate| {
                certificate
                    .as_str()
                    .and_then(|text| STANDARD.decode(text).ok())
                    .ok_or(malformed("with a certificate that is not base64"))
            })
            .collect::<Result<Vec<_>, _>>()?
            .into_iter();
        let certificate = certificates
            .next()
            .ok_or(malformed("without a site certificate"))?;
        let read = Self {
            organization: identifier("organization")?,
            site: identifier("site")?,
            mount,
            code,
            not_before,
            not_after,
            certificate,
            chain: certificates.collect(),
        };
        // One statement, one spelling: two documents that differ only in
        // spacing, member order or number form are not both this statement.
        if read.payload() != payload {
            return Err(malformed("not in its one spelling"));
        }
        Ok(read)
    }

    /// The statement speaks for exactly the organization and site
    /// `participant` enrolls, at an entry its certificate lists, and `at` is
    /// within its time. `participant` is the one read from this statement's
    /// certificate on an accepted path.
    pub fn within(
        &self,
        participant: &crate::participant::Participant,
        at: SystemTime,
    ) -> Result<(), InvitationError> {
        if self.organization != participant.organization {
            return Err(InvitationError::Scope("organization"));
        }
        if self.site != participant.site {
            return Err(InvitationError::Scope("site"));
        }
        // Exactly a listed entry: the same host with another port or path
        // is another site's.
        if !participant.admits(&self.mount) {
            return Err(InvitationError::Scope("entry mounts"));
        }
        let now = at
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
            .ok_or(InvitationError::Time)?;
        if now < self.not_before || now > self.not_after {
            return Err(InvitationError::Time);
        }
        Ok(())
    }
}

/// The envelope carrying `payload` under one ES256 proof: `sign` gets the
/// bytes to sign (RFC 7515 §5.1) and answers the signature, 64 bytes
/// `R || S` (RFC 7518 §3.4). The key stays with the caller.
pub fn sealed<E>(
    payload: &[u8],
    sign: impl FnOnce(&[u8]) -> Result<[u8; 64], E>,
) -> Result<Vec<u8>, E> {
    let protected = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({ "alg": ES256, "typ": INVITATION_TYP })).unwrap_or_default(),
    );
    let encoded_payload = URL_SAFE_NO_PAD.encode(payload);
    let signature = sign(&signing_input(&protected, &encoded_payload))?;
    Ok(serde_json::to_vec(&json!({
        "payload": encoded_payload,
        "signatures": [{
            "protected": protected,
            "signature": URL_SAFE_NO_PAD.encode(signature),
        }],
    }))
    .unwrap_or_default())
}

/// An invitation verified as its site's own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedInvitation {
    pub invitation: Invitation,
    /// The site that signed, and the path it was accepted on.
    pub participant: AcceptedParticipant,
}

/// Verify the invitation `jws` at `at`, to one of the platform intermediates
/// `anchors` the verifier admits: the site's participant certificate on its
/// path under `policy`, the site's ES256 signature with that certificate's
/// key, that the statement speaks for exactly that organization and site at
/// an entry the certificate lists, and its time.
pub fn verify_invitation(
    policy: &impl PathPolicy,
    purposes: &PurposeProfile,
    jws: &[u8],
    anchors: &[Vec<u8>],
    at: SystemTime,
) -> Result<VerifiedInvitation, InvitationError> {
    let envelope = Envelope::parse_typed(jws, INVITATION_TYP)?;
    let invitation = Invitation::read(&envelope.payload)?;
    let participant = accept_participant(
        policy,
        purposes,
        &invitation.certificate,
        &invitation.chain,
        anchors,
        at,
    )?;
    verify_site_signature(&envelope, &invitation.certificate)?;
    invitation.within(&participant.participant, at)?;
    Ok(VerifiedInvitation {
        invitation,
        participant,
    })
}

#[cfg(test)]
mod tests;
