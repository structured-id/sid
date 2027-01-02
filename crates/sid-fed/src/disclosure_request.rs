// SPDX-License-Identifier: AGPL-3.0-only
//! A registered installation's signed statement of what one federated entry
//! requires the selected Profile to disclose.
//!
//! In plain words: installation B sends a visitor to the issuer of their
//! identity and needs certain fields of it to let them in. B writes down
//! exactly which fields, at which level and with which use terms, for this
//! one entry (its issuer, B's client, the return address, the entry's nonce,
//! state and PKCE challenge, and its end), and signs that with the key the
//! platform enrolled its site with. The issuer learns from the signature
//! that B asked for this, and nothing the browser carries can relax it. An
//! empty set is signed too: removing the statement never turns a required
//! disclosure into identity alone.
//!
//! The statement proves only B's request. It is no consent, no grant and no
//! passport. Whether B is enrolled now, and the key its signature is checked
//! with, come from the verifier's own admission of B's site; the statement
//! repeats no certificate.

use std::time::SystemTime;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::admission::verify_site_signature;
use crate::presentation::{
    ES256, Envelope, MAX_EXACT_INTEGER, PresentationError, Strict, canonical_uuid, exactly,
    signing_input,
};

/// The `typ` of the protected header: the statement kind's discriminator.
pub const DISCLOSURE_REQUEST_TYP: &str = "application/sid-disclosure-request+jws";

/// The `type` of the statement.
pub const STATEMENT_TYPE: &str = "SIDDisclosureRequest";

/// The statement's purpose: signing a visitor in at the requesting site.
pub const AUTHENTICATION: &str = "authentication";

/// The member of the presentation claim's request (OpenID Connect Core 1.0
/// §5.5.1 permits members beyond `essential`, `value` and `values`) that
/// carries this statement.
pub const REQUEST_MEMBER: &str = "sid_disclosure";

/// The most claims one statement asks for.
pub const MAX_CLAIMS: usize = 64;

/// The longest claim name, in bytes.
pub const MAX_NAME: usize = 64;

/// The longest justification of a demanded claim, in bytes.
pub const MAX_JUSTIFICATION: usize = 1024;

/// The longest time a statement may stand, in seconds: it lives with one
/// entry, never longer.
pub const MAX_WINDOW_SECS: i64 = 15 * 60;

/// Why a disclosure request was not accepted.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DisclosureRequestError {
    /// The envelope or the site's signature.
    #[error(transparent)]
    Envelope(#[from] PresentationError),
    /// The signed statement is not a version 1 disclosure request.
    #[error("the disclosure request is {0}")]
    Statement(&'static str),
    /// The statement speaks for another site, or another entry, than the
    /// one it arrived with.
    #[error("the disclosure request is for another {0}")]
    Context(&'static str),
    /// The statement is not in its time.
    #[error("the disclosure request is not valid at that time")]
    Time,
}

/// Whether a claim asks for a value or for its verification only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimKind {
    Data,
    Attestation,
}

/// How strongly a claim is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimLevel {
    Required,
    Demanded,
    Optional,
}

/// Whether the requester asks for later updates of the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimSubscription {
    None,
    Preferred,
    Required,
}

/// One claim the entry asks for, exactly as the requester registered it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestedClaim {
    pub name: String,
    pub kind: ClaimKind,
    pub level: ClaimLevel,
    pub subscription: ClaimSubscription,
    /// Why a demanded claim is asked for; present exactly for one.
    pub justification: Option<String>,
    /// For a data claim, whether the value is accepted only with its
    /// source's verification of that very value; never for an attestation.
    pub requires_verification: bool,
}

/// The entry a statement belongs to, as the issuer received its
/// authorization request: each must equal the statement's.
#[derive(Debug, Clone, Copy)]
pub struct EntryContext<'a> {
    /// The issuer identifier the request was sent to.
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub nonce: &'a str,
    pub state: &'a str,
    /// The PKCE S256 challenge (RFC 7636 §4.2).
    pub code_challenge: &'a str,
}

/// What a site states when it asks for a disclosure. Parsed is not verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisclosureRequest {
    /// The requesting organization and its site that signs.
    pub organization: Uuid,
    pub site: Uuid,
    pub issuer: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub nonce: String,
    pub state: String,
    pub code_challenge: String,
    /// The last second the statement speaks for: the entry's end.
    pub not_after: i64,
    /// The claims asked for, by name, each once; empty for identity alone.
    pub claims: Vec<RequestedClaim>,
    /// The condition naming the answer the requester already holds for a
    /// known, confirmed Binding, bound to this entry (pairwise-binding,
    /// conditional delivery); none for an unknown Binding and for identity
    /// alone. It is no part of the context the condition is derived in.
    pub held_disclosure: Option<[u8; 32]>,
    /// The requester's invitation the visitor arrived with, by its reference;
    /// none for any other entry. It asks the issuer nothing about the claims
    /// and is no claim of the visitor's: what it is worth is for the
    /// authority the invitation was delivered through to confirm.
    pub invitation: Option<Uuid>,
}

fn kind_name(kind: ClaimKind) -> &'static str {
    match kind {
        ClaimKind::Data => "data",
        ClaimKind::Attestation => "attestation",
    }
}

fn level_name(level: ClaimLevel) -> &'static str {
    match level {
        ClaimLevel::Required => "required",
        ClaimLevel::Demanded => "demanded",
        ClaimLevel::Optional => "optional",
    }
}

fn subscription_name(subscription: ClaimSubscription) -> &'static str {
    match subscription {
        ClaimSubscription::None => "none",
        ClaimSubscription::Preferred => "preferred",
        ClaimSubscription::Required => "required",
    }
}

/// A registered claim request as a site signs it.
impl From<&sid_core::models::consent::ClaimRequest> for RequestedClaim {
    fn from(claim: &sid_core::models::consent::ClaimRequest) -> Self {
        use sid_core::models::consent::{ClaimLevel as Level, ClaimSubscription as Sub, ClaimType};
        Self {
            name: claim.claim_name.clone(),
            kind: match claim.claim_type {
                ClaimType::Data => ClaimKind::Data,
                ClaimType::Attestation => ClaimKind::Attestation,
            },
            level: match claim.level {
                Level::Required => ClaimLevel::Required,
                Level::Demanded => ClaimLevel::Demanded,
                Level::Optional => ClaimLevel::Optional,
            },
            subscription: match claim.subscription {
                Sub::None => ClaimSubscription::None,
                Sub::Preferred => ClaimSubscription::Preferred,
                Sub::Required => ClaimSubscription::Required,
            },
            justification: claim.justification.clone(),
            requires_verification: claim.requires_verification,
        }
    }
}

/// A signed claim as the issuer reviews, requires and presents it.
impl From<&RequestedClaim> for sid_core::models::consent::ClaimRequest {
    fn from(claim: &RequestedClaim) -> Self {
        use sid_core::models::consent::{ClaimLevel as Level, ClaimSubscription as Sub, ClaimType};
        Self {
            claim_name: claim.name.clone(),
            claim_type: match claim.kind {
                ClaimKind::Data => ClaimType::Data,
                ClaimKind::Attestation => ClaimType::Attestation,
            },
            level: match claim.level {
                ClaimLevel::Required => Level::Required,
                ClaimLevel::Demanded => Level::Demanded,
                ClaimLevel::Optional => Level::Optional,
            },
            subscription: match claim.subscription {
                ClaimSubscription::None => Sub::None,
                ClaimSubscription::Preferred => Sub::Preferred,
                ClaimSubscription::Required => Sub::Required,
            },
            justification: claim.justification.clone(),
            requires_verification: claim.requires_verification,
        }
    }
}

impl RequestedClaim {
    pub(crate) fn value(&self) -> Value {
        let mut claim = Map::new();
        // Members in the order of their names.
        if let Some(justification) = &self.justification {
            claim.insert("justification".into(), json!(justification));
        }
        claim.insert("level".into(), json!(level_name(self.level)));
        claim.insert("name".into(), json!(self.name));
        // Written only when required: one statement has one encoding.
        if self.requires_verification {
            claim.insert("requires_verification".into(), json!(true));
        }
        claim.insert(
            "subscription".into(),
            json!(subscription_name(self.subscription)),
        );
        claim.insert("type".into(), json!(kind_name(self.kind)));
        Value::Object(claim)
    }

    pub(crate) fn read(value: &Value) -> Result<Self, DisclosureRequestError> {
        let malformed = DisclosureRequestError::Statement;
        let mut members = Vec::with_capacity(6);
        if value.get("justification").is_some() {
            members.push("justification");
        }
        members.extend(["level", "name"]);
        if value.get("requires_verification").is_some() {
            members.push("requires_verification");
        }
        members.extend(["subscription", "type"]);
        let claim = exactly(value, &members).ok_or(malformed("a claim of unknown members"))?;
        let name = claim["name"]
            .as_str()
            .filter(|name| !name.is_empty() && name.len() <= MAX_NAME)
            .ok_or(malformed("a claim without a name"))?
            .to_owned();
        let kind = match claim["type"].as_str() {
            Some("data") => ClaimKind::Data,
            Some("attestation") => ClaimKind::Attestation,
            _ => return Err(malformed("a claim of unknown type")),
        };
        let level = match claim["level"].as_str() {
            Some("required") => ClaimLevel::Required,
            Some("demanded") => ClaimLevel::Demanded,
            Some("optional") => ClaimLevel::Optional,
            _ => return Err(malformed("a claim of unknown level")),
        };
        let subscription = match claim["subscription"].as_str() {
            Some("none") => ClaimSubscription::None,
            Some("preferred") => ClaimSubscription::Preferred,
            Some("required") => ClaimSubscription::Required,
            _ => return Err(malformed("a claim of unknown subscription")),
        };
        let justification = match claim.get("justification") {
            None => None,
            Some(text) => Some(
                text.as_str()
                    .filter(|text| !text.is_empty() && text.len() <= MAX_JUSTIFICATION)
                    .ok_or(malformed("a claim with an empty justification"))?
                    .to_owned(),
            ),
        };
        // A demanded claim states why; no other one carries a reason.
        if (level == ClaimLevel::Demanded) != justification.is_some() {
            return Err(malformed(
                "a claim whose justification does not fit its level",
            ));
        }
        // Present only as `true`, and only for a value: an attestation is a
        // verification already, and `false` is written by leaving it out.
        let requires_verification = match claim.get("requires_verification") {
            None => false,
            Some(Value::Bool(true)) if kind == ClaimKind::Data => true,
            Some(_) => {
                return Err(malformed(
                    "a claim whose verification requirement does not fit its type",
                ));
            }
        };
        Ok(Self {
            name,
            kind,
            level,
            subscription,
            justification,
            requires_verification,
        })
    }
}

impl DisclosureRequest {
    /// The statement's bytes, as they are signed: members in the order of
    /// their names, claims in the order of theirs. [`Self::read`] accepts
    /// only these bytes for it.
    pub fn payload(&self) -> Vec<u8> {
        let mut statement = Map::new();
        let mut put = |name: &str, value: Value| {
            statement.insert(name.to_owned(), value);
        };
        put(
            "claims",
            Value::Array(self.claims.iter().map(RequestedClaim::value).collect()),
        );
        put("client_id", json!(self.client_id));
        put("code_challenge", json!(self.code_challenge));
        // Written only when offered: one statement has one encoding.
        if let Some(held) = &self.held_disclosure {
            put("held_disclosure", json!(URL_SAFE_NO_PAD.encode(held)));
        }
        if let Some(invitation) = self.invitation {
            put("invitation", json!(invitation.to_string()));
        }
        put("issuer", json!(self.issuer));
        put("nonce", json!(self.nonce));
        put("not_after", json!(self.not_after));
        put("organization", json!(self.organization.to_string()));
        put("purpose", json!(AUTHENTICATION));
        put("redirect_uri", json!(self.redirect_uri));
        put("site", json!(self.site.to_string()));
        put("state", json!(self.state));
        put("type", json!(STATEMENT_TYPE));
        put("version", json!(1));
        // A map of text names and plain values always serializes.
        serde_json::to_vec(&Value::Object(statement)).unwrap_or_default()
    }

    /// The SHA-256 digest of [`Self::payload`], what a statement made for
    /// this one sign-in names it by. Over the payload and not the envelope,
    /// which an authorization request carries as JSON and may write out
    /// again on the way.
    pub fn digest(&self) -> [u8; 32] {
        use sha2::Digest;
        sha2::Sha256::digest(self.payload()).into()
    }

    /// Parse the payload: exactly the members of a version 1 disclosure
    /// request, each in its exact form, in the one spelling
    /// [`Self::payload`] writes. An unknown member is refused.
    pub fn read(payload: &[u8]) -> Result<Self, DisclosureRequestError> {
        let malformed = DisclosureRequestError::Statement;
        let Strict(document) = serde_json::from_slice(payload)
            .map_err(|_| malformed("not JSON without duplicate names"))?;
        let mut members = vec![
            "type",
            "version",
            "purpose",
            "organization",
            "site",
            "issuer",
            "client_id",
            "redirect_uri",
            "nonce",
            "state",
            "code_challenge",
            "not_after",
            "claims",
        ];
        members.extend(
            ["held_disclosure", "invitation"]
                .into_iter()
                .filter(|member| document.get(member).is_some()),
        );
        let statement =
            exactly(&document, &members).ok_or(malformed("not exactly the version 1 members"))?;
        if statement["type"].as_str() != Some(STATEMENT_TYPE) {
            return Err(malformed("of another type"));
        }
        if statement["version"].as_u64() != Some(1) {
            return Err(malformed("of another version"));
        }
        if statement["purpose"].as_str() != Some(AUTHENTICATION) {
            return Err(malformed("for another purpose"));
        }
        let identifier = |name: &str| {
            statement[name]
                .as_str()
                .and_then(canonical_uuid)
                .ok_or(malformed("without a canonical identifier"))
        };
        let text = |name: &str| {
            statement[name]
                .as_str()
                .filter(|text| !text.is_empty())
                .map(str::to_owned)
                .ok_or(malformed("without its entry parameters"))
        };
        let not_after = statement["not_after"]
            .as_i64()
            .filter(|second| (0..=MAX_EXACT_INTEGER).contains(second))
            .ok_or(malformed("without an exact integer end"))?;
        let listed = statement["claims"]
            .as_array()
            .ok_or(malformed("without its claims"))?;
        if listed.len() > MAX_CLAIMS {
            return Err(malformed("asking for too many claims"));
        }
        let claims = listed
            .iter()
            .map(RequestedClaim::read)
            .collect::<Result<Vec<_>, _>>()?;
        // Each claim once, in the order of its name: one spelling.
        if claims.windows(2).any(|pair| pair[0].name >= pair[1].name) {
            return Err(malformed("not each claim once in name order"));
        }
        let held_disclosure = match statement.get("held_disclosure") {
            None => None,
            Some(held) => Some(
                held.as_str()
                    .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
                    .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                    .ok_or(malformed(
                        "with a held answer condition that is not 32 bytes",
                    ))?,
            ),
        };
        // Identity alone names no answer to hold.
        if held_disclosure.is_some() && claims.is_empty() {
            return Err(malformed("offering a held answer for identity alone"));
        }
        let read = Self {
            organization: identifier("organization")?,
            site: identifier("site")?,
            issuer: text("issuer")?,
            client_id: text("client_id")?,
            redirect_uri: text("redirect_uri")?,
            nonce: text("nonce")?,
            state: text("state")?,
            code_challenge: text("code_challenge")?,
            not_after,
            claims,
            held_disclosure,
            invitation: statement
                .contains_key("invitation")
                .then(|| identifier("invitation"))
                .transpose()?,
        };
        if read.payload() != payload {
            return Err(malformed("not in its one spelling"));
        }
        Ok(read)
    }

    /// The statement speaks for exactly `participant`'s organization and
    /// site, for exactly the entry `entry`, and `at` is within its time,
    /// which is no longer than an entry stands.
    pub fn within(
        &self,
        participant: &crate::participant::Participant,
        entry: &EntryContext<'_>,
        at: SystemTime,
    ) -> Result<(), DisclosureRequestError> {
        let context = DisclosureRequestError::Context;
        if self.organization != participant.organization.into_uuid() {
            return Err(context("organization"));
        }
        if self.site != participant.site.into_uuid() {
            return Err(context("site"));
        }
        for (stated, received, what) in [
            (self.issuer.as_str(), entry.issuer, "issuer"),
            (self.client_id.as_str(), entry.client_id, "client"),
            (
                self.redirect_uri.as_str(),
                entry.redirect_uri,
                "redirect URI",
            ),
            (self.nonce.as_str(), entry.nonce, "nonce"),
            (self.state.as_str(), entry.state, "state"),
            (
                self.code_challenge.as_str(),
                entry.code_challenge,
                "code challenge",
            ),
        ] {
            if stated != received {
                return Err(context(what));
            }
        }
        let now = at
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
            .ok_or(DisclosureRequestError::Time)?;
        if now > self.not_after || self.not_after - now > MAX_WINDOW_SECS {
            return Err(DisclosureRequestError::Time);
        }
        Ok(())
    }
}

impl DisclosureRequest {
    /// Whether this verified request is the one the pending entry
    /// `expected` holds: the same nonce and return address as its challenge
    /// and verifier context, and exactly the same claims with every term
    /// (type, level, subscription, verification requirement, justification).
    pub fn answers_entry(&self, expected: &crate::presentation::Expected<'_>) -> bool {
        self.nonce == expected.challenge
            && self.redirect_uri == expected.domain
            && self.claims.len() == expected.claims.len()
            && self.claims.iter().all(|claim| {
                expected.claims.iter().any(|pending| {
                    pending.claim_name == claim.name
                        && pending.claim_type.as_str() == kind_name(claim.kind)
                        && pending.level.as_str() == level_name(claim.level)
                        && pending.subscription.as_str() == subscription_name(claim.subscription)
                        && pending.requires_verification == claim.requires_verification
                        && pending.justification == claim.justification
                })
            })
    }
}

/// The longest `claims` request parameter read, in bytes: a statement for
/// the most claims fits well within it.
pub const MAX_CLAIMS_PARAMETER: usize = 32 * 1024;

/// The signed statement the OpenID Connect `claims` request parameter
/// `claims` (Core 1.0 §5.5) carries in the presentation claim
/// `presentation_claim`'s request, as JSON bytes; none when it carries
/// none. A parameter too long, not JSON or naming any member twice at any
/// depth is refused before anything is read from it: a second
/// `sid_disclosure` or JWS member never silently replaces the first.
pub fn carried(
    claims: &str,
    presentation_claim: &str,
) -> Result<Option<Vec<u8>>, DisclosureRequestError> {
    let malformed = DisclosureRequestError::Statement;
    if claims.len() > MAX_CLAIMS_PARAMETER {
        return Err(malformed("carried in a claims request too long"));
    }
    let Strict(parsed) = serde_json::from_str(claims).map_err(|_| {
        malformed("carried in a claims request that is not JSON without duplicate names")
    })?;
    parsed
        .get("id_token")
        .and_then(|members| members.get(presentation_claim))
        .and_then(|presentation| presentation.get(REQUEST_MEMBER))
        .map(|statement| serde_json::to_vec(statement).map_err(|_| malformed("not a JSON object")))
        .transpose()
}

/// The envelope carrying `payload` under one ES256 proof: `sign` gets the
/// bytes to sign (RFC 7515 §5.1) and answers the signature, 64 bytes
/// `R || S` (RFC 7518 §3.4). The key stays with the caller.
pub fn sealed<E>(
    payload: &[u8],
    sign: impl FnOnce(&[u8]) -> Result<[u8; 64], E>,
) -> Result<Vec<u8>, E> {
    let protected = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({ "alg": ES256, "typ": DISCLOSURE_REQUEST_TYP }))
            .unwrap_or_default(),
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

/// Verify the disclosure request `jws` of the site `participant`, enrolled
/// under the participant `certificate` (DER) the verifier already accepted,
/// for the entry `entry` at `at`: the site's ES256 signature with that
/// certificate's key over the exact statement, that it speaks for that
/// site and exactly this entry, and its time.
pub fn verify_disclosure_request(
    jws: &[u8],
    certificate: &[u8],
    participant: &crate::participant::Participant,
    entry: &EntryContext<'_>,
    at: SystemTime,
) -> Result<DisclosureRequest, DisclosureRequestError> {
    let envelope = Envelope::parse_typed(jws, DISCLOSURE_REQUEST_TYP)?;
    let request = DisclosureRequest::read(&envelope.payload)?;
    verify_site_signature(&envelope, certificate)?;
    request.within(participant, entry, at)?;
    Ok(request)
}

#[cfg(test)]
mod tests;
