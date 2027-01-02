// SPDX-License-Identifier: AGPL-3.0-only
//! What every short-lived statement an enrolled site signs has in common.
//!
//! In plain words: a site speaks to another installation by signing a small
//! document with the key the platform enrolled it with. Whatever it says,
//! the document names the site, one of the addresses its certificate lists
//! and the moment it stops standing, and carries the certificate itself.
//! This module writes, reads and checks that part once; each kind of
//! statement adds its own members, type and purpose, so that none can be
//! read as another.

use std::time::SystemTime;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::participant::{Mount, Participant};
use crate::presentation::{
    ES256, MAX_EXACT_INTEGER, PresentationError, Strict, canonical_uuid, signing_input,
};

/// The longest time such a statement may stand, in seconds: it is handed
/// over at once, and a later attempt signs a new one.
pub const MAX_WINDOW_SECS: i64 = 15 * 60;

/// Why a site's statement was not accepted.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SiteStatementError {
    /// The envelope or the site's signature.
    #[error(transparent)]
    Envelope(#[from] PresentationError),
    /// The signed statement is not a version 1 one of its kind.
    #[error("the site's statement is {0}")]
    Statement(&'static str),
    /// The statement speaks for another organization, site or entry than its
    /// certificate enrolls.
    #[error("the site's statement is outside its site's {0}")]
    Scope(&'static str),
    /// The statement is not in its time.
    #[error("the site's statement is not valid at that time")]
    Time,
    /// The statement is genuine and about something else than asked.
    #[error("the site's statement is about another {0}")]
    About(&'static str),
}

/// One kind of statement: its envelope's `typ`, its `type` and its `purpose`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kind {
    pub typ: &'static str,
    pub statement: &'static str,
    pub purpose: &'static str,
}

/// The site a statement speaks for. Parsed is not verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatedBy {
    pub organization: Uuid,
    pub site: Uuid,
    /// The entry of the site the statement is about.
    pub mount: Mount,
    /// The last second the statement stands, in Unix seconds.
    pub not_after: i64,
    /// The site's participant certificate (DER): `x5c[0]`.
    pub certificate: Vec<u8>,
    /// The certificates presented above it (DER), its issuer first.
    pub chain: Vec<Vec<u8>>,
}

/// The members every statement has.
const COMMON: [&str; 8] = [
    "mount",
    "not_after",
    "organization",
    "purpose",
    "site",
    "type",
    "version",
    "x5c",
];

/// The bytes of the statement of `kind` by `by` with its `own` members, as
/// they are signed: every member once, in the order of the names, whether or
/// not serde_json keeps the order of insertion.
pub(crate) fn payload(kind: Kind, by: &StatedBy, own: Vec<(&'static str, Value)>) -> Vec<u8> {
    let mut members = own;
    members.extend([
        ("mount", json!(by.mount.as_str())),
        ("not_after", json!(by.not_after)),
        ("organization", json!(by.organization.to_string())),
        ("purpose", json!(kind.purpose)),
        ("site", json!(by.site.to_string())),
        ("type", json!(kind.statement)),
        ("version", json!(1)),
        // Certificates in `x5c` are base64, not base64url (RFC 7515 §4.1.6).
        (
            "x5c",
            Value::Array(
                std::iter::once(&by.certificate)
                    .chain(&by.chain)
                    .map(|certificate| json!(STANDARD.encode(certificate)))
                    .collect(),
            ),
        ),
    ]);
    members.sort_unstable_by_key(|(name, _)| *name);
    let statement: Map<String, Value> = members
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value))
        .collect();
    // A map of text names and plain values always serializes.
    serde_json::to_vec(&Value::Object(statement)).unwrap_or_default()
}

/// Parse `payload` as a statement of `kind`: whose it is, and all its
/// members, which are exactly the common ones, `required` and any of
/// `optional`. The caller reads its own and compares the spelling.
pub(crate) fn read(
    kind: Kind,
    payload: &[u8],
    required: &[&str],
    optional: &[&str],
) -> Result<(StatedBy, Map<String, Value>), SiteStatementError> {
    let malformed = SiteStatementError::Statement;
    let Ok(Strict(Value::Object(statement))) = serde_json::from_slice(payload) else {
        return Err(malformed("not a JSON object without duplicate names"));
    };
    let known =
        |name: &str| COMMON.contains(&name) || required.contains(&name) || optional.contains(&name);
    if !COMMON
        .iter()
        .chain(required)
        .all(|name| statement.contains_key(*name))
        || !statement.keys().all(|name| known(name))
    {
        return Err(malformed("not exactly the version 1 members"));
    }
    if statement["type"].as_str() != Some(kind.statement) {
        return Err(malformed("of another type"));
    }
    if statement["version"].as_u64() != Some(1) {
        return Err(malformed("of another version"));
    }
    if statement["purpose"].as_str() != Some(kind.purpose) {
        return Err(malformed("for another purpose"));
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
    let by = StatedBy {
        organization: identifier(&statement["organization"])?,
        site: identifier(&statement["site"])?,
        mount: statement["mount"]
            .as_str()
            .and_then(Mount::parse)
            .ok_or(malformed("without an entry mount"))?,
        not_after: second(&statement["not_after"])?,
        certificate: certificates
            .next()
            .ok_or(malformed("without a site certificate"))?,
        chain: certificates.collect(),
    };
    Ok((by, statement))
}

/// `value` as an identifier in its canonical form.
pub(crate) fn identifier(value: &Value) -> Result<Uuid, SiteStatementError> {
    value
        .as_str()
        .and_then(canonical_uuid)
        .ok_or(SiteStatementError::Statement(
            "without a canonical identifier",
        ))
}

/// `value` as a moment in Unix seconds.
pub(crate) fn second(value: &Value) -> Result<i64, SiteStatementError> {
    value
        .as_i64()
        .filter(|second| (0..=MAX_EXACT_INTEGER).contains(second))
        .ok_or(SiteStatementError::Statement("without exact integer times"))
}

/// `value` as a SHA-256 digest in base64url.
pub(crate) fn digest(value: &Value) -> Result<[u8; 32], SiteStatementError> {
    value
        .as_str()
        .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or(SiteStatementError::Statement(
            "with a digest that is not 32 bytes",
        ))
}

/// `at` in Unix seconds.
pub(crate) fn seconds(at: SystemTime) -> Result<i64, SiteStatementError> {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .ok_or(SiteStatementError::Time)
}

impl StatedBy {
    /// The statement speaks for exactly the organization and site
    /// `participant` enrolls, at an entry its certificate lists, and `at` is
    /// within its time. `participant` is the one read from this statement's
    /// certificate on an accepted path.
    pub fn within(
        &self,
        participant: &Participant,
        at: SystemTime,
    ) -> Result<(), SiteStatementError> {
        if self.organization != participant.organization.into_uuid() {
            return Err(SiteStatementError::Scope("organization"));
        }
        if self.site != participant.site.into_uuid() {
            return Err(SiteStatementError::Scope("site"));
        }
        // Exactly a listed entry: the same host with another port or path is
        // another site's.
        if !participant.admits(&self.mount) {
            return Err(SiteStatementError::Scope("entry mounts"));
        }
        let now = seconds(at)?;
        if now > self.not_after || self.not_after - now > MAX_WINDOW_SECS {
            return Err(SiteStatementError::Time);
        }
        Ok(())
    }
}

/// The envelope carrying the statement `payload` of `kind` under one ES256
/// proof: `sign` gets the bytes to sign (RFC 7515 §5.1) and answers the
/// signature, 64 bytes `R || S` (RFC 7518 §3.4). The key stays with the
/// caller.
pub fn sealed<E>(
    kind: Kind,
    payload: &[u8],
    sign: impl FnOnce(&[u8]) -> Result<[u8; 64], E>,
) -> Result<Vec<u8>, E> {
    let protected = URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&json!({ "alg": ES256, "typ": kind.typ })).unwrap_or_default());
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
