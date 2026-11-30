// SPDX-License-Identifier: AGPL-3.0-only
//! A client's DPoP policy (RFC 9449): what its issuer set for it and what
//! the client registered for itself, kept apart.

use serde::{Deserialize, Serialize};

use crate::models::dpop::DPopProof;

/// How an issuer treats DPoP proofs at the token endpoint for one client.
/// It governs new issuance: a refresh token already bound to a key keeps
/// requiring that key whatever the mode becomes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DpopMode {
    /// A token request carrying a proof is refused.
    Off,
    /// A request without a proof gets Bearer tokens, one with a valid proof
    /// gets tokens bound to its key.
    #[default]
    Accepted,
    /// A token request without a proof is refused.
    Required,
}

impl DpopMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Accepted => "accepted",
            Self::Required => "required",
        }
    }
}

parse_stored!(DpopMode, "DPoP mode", [Off, Accepted, Required]);

/// The oldest proof an issuer accepts from one client, in whole seconds
/// since the proof's `iat`: at least one second and never longer than the
/// issuer's own acceptance window, which it only shortens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct ProofMaxAge(u32);

impl ProofMaxAge {
    /// The age limit in seconds.
    pub fn seconds(self) -> u32 {
        self.0
    }
}

/// A proof age limit outside one second to the issuer's window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a proof age limit is 1 to {} seconds", DPopProof::MAX_AGE_SECONDS)]
pub struct ProofMaxAgeOutOfRange;

impl TryFrom<u32> for ProofMaxAge {
    type Error = ProofMaxAgeOutOfRange;

    fn try_from(seconds: u32) -> Result<Self, Self::Error> {
        if (1..=DPopProof::MAX_AGE_SECONDS).contains(&seconds) {
            Ok(Self(seconds))
        } else {
            Err(ProofMaxAgeOutOfRange)
        }
    }
}

impl From<ProofMaxAge> for u32 {
    fn from(age: ProofMaxAge) -> Self {
        age.0
    }
}

/// Why a token request is refused before its proof is looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DpopRefusal {
    /// The client must send a DPoP proof and the request carries none.
    #[error("the client must send a DPoP proof")]
    ProofRequired,
    /// DPoP is turned off for the client and the request carries a proof.
    #[error("DPoP is turned off for the client")]
    ProofNotAccepted,
}

/// The client registered that it always sends a proof while its issuer
/// turned DPoP off for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the issuer turned DPoP off for this client")]
pub struct DeclaredWhileOff;

/// A client's DPoP policy. `mode` and `proof_max_age` are the issuer's, set
/// through administration; `client_bound` is the client's own registered
/// `dpop_bound_access_tokens` (RFC 9449 §5.2). Neither side edits the other's.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DpopPolicy {
    /// The mode the issuer set for the client.
    #[serde(default)]
    pub mode: DpopMode,
    /// The issuer's proof age limit for the client; None is its own window.
    #[serde(default)]
    pub proof_max_age: Option<ProofMaxAge>,
    /// Whether the client registered that it always sends a proof.
    #[serde(default)]
    pub client_bound: bool,
}

impl DpopPolicy {
    /// The mode in effect: the issuer's, made required by a client that
    /// registered it always sends a proof. Off stays off: a client cannot
    /// declare itself bound while the issuer turned DPoP off for it.
    pub fn effective(&self) -> DpopMode {
        match self.mode {
            DpopMode::Accepted if self.client_bound => DpopMode::Required,
            mode => mode,
        }
    }

    /// RFC 9449 §5.2 `dpop_bound_access_tokens` as it is in effect.
    pub fn bound_access_tokens(&self) -> bool {
        self.effective() == DpopMode::Required
    }

    /// Whether a token request that does (`with_proof`) or does not carry a
    /// DPoP proof may go on to have that proof validated.
    pub fn admits(&self, with_proof: bool) -> Result<(), DpopRefusal> {
        match (self.effective(), with_proof) {
            (DpopMode::Required, false) => Err(DpopRefusal::ProofRequired),
            (DpopMode::Off, true) => Err(DpopRefusal::ProofNotAccepted),
            _ => Ok(()),
        }
    }

    /// The oldest proof accepted from the client, in seconds.
    pub fn max_proof_age_seconds(&self) -> u32 {
        self.proof_max_age
            .map_or(DPopProof::MAX_AGE_SECONDS, ProofMaxAge::seconds)
    }

    /// Replace what the client registered for itself with `bound`, as a
    /// registration or its update does. The issuer's settings are untouched.
    /// Under a mode the issuer requires, a `true` is what the issuer already
    /// demands, read back by the client, not a requirement of the client's
    /// own: what it declared before stays. `true` while the issuer turned
    /// DPoP off is refused and nothing changes.
    pub fn declare(&mut self, bound: bool) -> Result<(), DeclaredWhileOff> {
        match (self.mode, bound) {
            (DpopMode::Off, true) => Err(DeclaredWhileOff),
            (DpopMode::Required, true) => Ok(()),
            _ => {
                self.client_bound = bound;
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests;
