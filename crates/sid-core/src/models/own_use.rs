// SPDX-License-Identifier: AGPL-3.0-only
//! What an authorization of the organization's own application covers
//! without a decision of the holder.
//!
//! In plain words: an application the installation's organization operates
//! itself reads the profile fields its sign-in asked for, with no consent
//! page in between. The authorization records which fields, each in the form
//! it was asked, and never their values: a value is read when it is
//! released. The record only narrows. Whether the organization still
//! operates the application is judged again at every use, so a record alone
//! releases nothing, and an authorization made without one never gains it.

use serde::{Deserialize, Serialize};

use super::admitted_disclosure::KeptClaim;
use super::consent::{
    ClaimLevel, ClaimRequest, ClaimType, ClaimValues, DisclosedValue, ReleasedClaim, disclosed_for,
    review_requests,
};

/// The scopes own use covers: sign-in and the standard profile claims (OIDC
/// Core 1.0 §5.4). Any other one, `offline_access` (§11) included, is a
/// permission of its own and stays the holder's decision.
const COVERED_SCOPES: [&str; 5] = ["openid", "profile", "email", "address", "phone"];

/// The claims a Profile releases. A stored record names a claim by its
/// position here: positions never change.
const CLAIMS: [&str; 7] = [
    "name",
    "given_name",
    "family_name",
    "middle_name",
    "preferred_username",
    "email",
    "phone_number",
];

/// The forms a claim is asked in, by their position in a stored record: its
/// value, its value only with its source's verification, its verification
/// alone.
const FORMS: usize = 3;

/// A required claim the application's sign-in has no answer for.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the application requires {0}, which is not available")]
pub struct RequiredClaimMissing(pub String);

/// The claims an authorization covers as own use, each in the form it was
/// asked: one bit per claim and form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct OwnUse(u32);

impl OwnUse {
    /// The scopes of `scopes` that own use does not cover.
    pub fn beyond(scopes: &[String]) -> Vec<String> {
        scopes
            .iter()
            .filter(|scope| !COVERED_SCOPES.contains(&scope.as_str()))
            .cloned()
            .collect()
    }

    /// What an authorization for `scopes` covers of a Profile whose current
    /// claims are `values`, for a client registered with `requests`,
    /// continuing the use `scope` of an admitted outside identity.
    ///
    /// A Profile this installation manages is covered for the registered
    /// requests, each in its form, and for the values of the other claims
    /// the scopes ask for. An outside identity is covered only for the
    /// client's registered requests its own entry for this use answered, in
    /// the form they were asked: neither an ordinary scope nor what another
    /// application's entry brought adds to them.
    pub fn of(
        requests: &[ClaimRequest],
        scopes: &[String],
        values: &ClaimValues,
        scope: [u8; 32],
    ) -> Result<Self, RequiredClaimMissing> {
        if let Some(missing) = requests.iter().find(|request| {
            request.level == ClaimLevel::Required && answer(request, values, scope).is_none()
        }) {
            return Err(RequiredClaimMissing(missing.claim_name.clone()));
        }
        let covered = if values.uses.is_some() {
            requests
                .iter()
                .filter(|request| answer(request, values, scope).is_some())
                .cloned()
                .collect()
        } else {
            // A claim without a value yet is covered too: it is read when
            // it is released.
            review_requests(requests, scopes, &[])
        };
        Ok(Self(
            covered
                .iter()
                .filter_map(bit)
                .fold(0, |bits, bit| bits | bit),
        ))
    }

    /// The covered claims as `values` answers them now for the use `scope`;
    /// one without an answer is left out.
    pub fn released(self, values: &ClaimValues, scope: [u8; 32]) -> Vec<ReleasedClaim> {
        CLAIMS
            .iter()
            .enumerate()
            .flat_map(|(claim, name)| (0..FORMS).map(move |form| (claim, *name, form)))
            .filter(|(claim, _, form)| self.0 & position(*claim, *form) != 0)
            .filter_map(|(_, name, form)| {
                let request = asked_as(name, form);
                Some(ReleasedClaim {
                    disclosed: answer(&request, values, scope)?,
                    claim_name: request.claim_name,
                    claim_type: request.claim_type,
                })
            })
            .collect()
    }
}

/// What `values` answers `request` with for the use `scope`: for an outside
/// identity only a claim an entry for exactly this use answered in this
/// form, whatever the kept snapshot holds for others.
fn answer(request: &ClaimRequest, values: &ClaimValues, scope: [u8; 32]) -> Option<DisclosedValue> {
    if let Some(uses) = &values.uses {
        let asked = KeptClaim::from(request);
        uses.iter()
            .find(|decision| decision.scope == scope)
            .filter(|decision| decision.answered.contains(&asked))?;
    }
    disclosed_for(request, values)
}

/// The bit of claim `claim` in form `form`, both by position.
const fn position(claim: usize, form: usize) -> u32 {
    1 << (claim * FORMS + form)
}

/// The request for claim `name` in form `form`.
fn asked_as(name: &str, form: usize) -> ClaimRequest {
    let claim_type = if form == 2 {
        ClaimType::Attestation
    } else {
        ClaimType::Data
    };
    ClaimRequest {
        requires_verification: form == 1,
        ..ClaimRequest::optional(name, claim_type)
    }
}

/// The bit recording `request`; none for a claim no Profile releases.
fn bit(request: &ClaimRequest) -> Option<u32> {
    let claim = CLAIMS.iter().position(|name| *name == request.claim_name)?;
    let form = match (request.claim_type, request.requires_verification) {
        (ClaimType::Data, false) => 0,
        (ClaimType::Data, true) => 1,
        (ClaimType::Attestation, _) => 2,
    };
    Some(position(claim, form))
}

impl From<OwnUse> for u32 {
    fn from(own: OwnUse) -> Self {
        own.0
    }
}

impl TryFrom<u32> for OwnUse {
    type Error = String;

    /// The record a store holds; one naming a claim or form not defined here
    /// is refused, never narrowed.
    fn try_from(bits: u32) -> Result<Self, String> {
        if bits >> (CLAIMS.len() * FORMS) != 0 {
            return Err(format!("own use record {bits:#x} names an unknown claim"));
        }
        Ok(Self(bits))
    }
}

/// How the stores keep the record: a nullable integer column.
impl OwnUse {
    pub fn stored(self) -> i32 {
        // At most CLAIMS × FORMS = 21 bits.
        self.0 as i32
    }

    pub fn from_stored(stored: i64) -> Result<Self, String> {
        u32::try_from(stored)
            .map_err(|e| format!("own use record {stored}: {e}"))
            .and_then(Self::try_from)
    }
}

#[cfg(test)]
mod tests;
