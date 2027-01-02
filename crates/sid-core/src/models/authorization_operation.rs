// SPDX-License-Identifier: AGPL-3.0-only
//! A browser authorization that needs the user's consent, kept in the owning
//! store from the review to the issuer's one code issuance
//! (authz/consent-flow.md, browser consent transaction).
//!
//! The operation pins everything the issuer validated: issuer, client,
//! redirect and response parameters, resource, scopes, the IdP session and
//! the Profile it authenticated. A decision only ever names the operation,
//! its revision and its CSRF value; it cannot nominate any of these. The
//! CSRF value is derived from session, operation and revision under an
//! installation key, so nothing about it is stored.

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

pub use sid_ids::AuthorizationOperationId;

use super::consent::{
    ClaimGrant, ClaimRequest, ClaimType, ConsentMode, ConsentRecord, DisclosedValue,
};
use super::{IssuerId, ProfileId, ResourceId, SessionId};

/// How long an operation waits for a decision and, once decided, for the
/// browser to continue at the issuer.
pub const AUTHORIZATION_OPERATION_LIFETIME_SECS: i64 = 600;

/// Where an authorization operation stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizationStatus {
    /// Waiting for the user's decision.
    AwaitingConsent,
    /// The user's consent stands; waiting only for the browser to present
    /// the held disclosure's values it opened and checked.
    AwaitingPresentation,
    /// Approved; the issuer issues the code when the browser continues.
    Approved,
    /// The held disclosure presented; the issuer issues the code when the
    /// browser continues. Nothing was decided or granted.
    Presented,
    /// Denied; the issuer returns `access_denied` when the browser continues.
    Denied,
    /// The issuer issued the one code or delivered the denial.
    Completed,
    /// Expired or superseded before completing.
    Expired,
}

impl AuthorizationStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AwaitingConsent => "awaiting_consent",
            Self::AwaitingPresentation => "awaiting_presentation",
            Self::Approved => "approved",
            Self::Presented => "presented",
            Self::Denied => "denied",
            Self::Completed => "completed",
            Self::Expired => "expired",
        }
    }
}

parse_stored!(
    AuthorizationStatus,
    "authorization status",
    [
        AwaitingConsent,
        AwaitingPresentation,
        Approved,
        Presented,
        Denied,
        Completed,
        Expired
    ]
);

impl std::fmt::Display for AuthorizationStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How a claim is shared with the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimSharing {
    /// Not shared.
    None,
    /// The current value only.
    Static,
    /// The current value and its later changes.
    Subscribed,
}

impl ClaimSharing {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Static => "static",
            Self::Subscribed => "subscribed",
        }
    }
}

parse_stored!(ClaimSharing, "claim sharing", [None, Static, Subscribed]);

/// The user's choice for one reviewed claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimChoice {
    pub name: String,
    /// Data or attestation, as the client registered the claim: resolved by
    /// the issuer from the registration, never taken from the browser.
    pub claim_type: ClaimType,
    pub sharing: ClaimSharing,
    /// The value this choice discloses, as the holder reviewed it: resolved
    /// by the issuer from the selected Profile, never taken from the browser.
    #[serde(default)]
    pub disclosed: Option<DisclosedValue>,
    /// For a data claim, whether the reviewed request asked for the value
    /// together with its verification: the form the holder decided, kept so
    /// a refusal of one form is not read as a refusal of the other.
    #[serde(default)]
    pub requires_verification: bool,
}

impl ClaimChoice {
    /// The consent mode this choice grants, or `None` when it shares nothing.
    pub fn mode(&self) -> Option<ConsentMode> {
        match self.sharing {
            ClaimSharing::None => None,
            ClaimSharing::Static => Some(ConsentMode::Static),
            ClaimSharing::Subscribed => Some(ConsentMode::Subscribed),
        }
    }
}

/// What an approval leaves of the invitation the site's request named.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvitationDecision {
    /// The review found none to confirm.
    NotDelivered,
    /// Confirmed without a question: the site learns nothing new by it.
    Settled,
    /// The holder was asked and accepts it as this account.
    Accepted,
    /// The holder was asked and declined: the site is told nothing of it.
    Declined,
}

impl AuthorizationDecision {
    /// Whether the invitation the operation keeps is confirmed to its site.
    /// An operation awaiting a presentation keeps only one that is.
    pub fn confirms_invitation(&self) -> bool {
        match self {
            Self::Approve { invitation, .. } => matches!(
                invitation,
                InvitationDecision::Settled | InvitationDecision::Accepted
            ),
            Self::Present { .. } => true,
            Self::Deny => false,
        }
    }
}

/// The user's decision on an operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthorizationDecision {
    /// Grant the reviewed scopes with these claim choices.
    Approve {
        /// The choices on the claims the client asked for: what it is
        /// granted.
        choices: Vec<ClaimChoice>,
        /// The choices on the claims only the recipient's approved
        /// disclosure decided, which the review showed as part of that
        /// disclosure's whole replacement: they replace the disclosure,
        /// never grant the client. Kept with the decision so a repeat is
        /// judged on the whole decision.
        disclosed_only: Vec<ClaimChoice>,
        /// The claims the review showed without a value, by name: no
        /// choice, no grant and no refusal, but part of what was reviewed,
        /// so a repeat must name them as unshared and a replacement records
        /// them as absent in the reviewed revision.
        absent: Vec<String>,
        /// The openings of the chosen values the presentation discloses to
        /// a federation site, as the holder's client checked them; none
        /// for any other client.
        #[serde(default)]
        presented: Vec<super::binding_disclosure::FieldOpening>,
        /// The places of the fields the presentation confirms without their
        /// value, as the holder's client checked them; none for any other
        /// client. No value or salt. Required: storage holds only decisions
        /// of the current schema, and an incompatible schema starts from an
        /// empty store, so no earlier shape is read.
        attested: Vec<super::binding_disclosure::FieldInclusion>,
        /// What was decided of the invitation the site's request named.
        invitation: InvitationDecision,
    },
    /// Refuse this request; earlier grants are not affected.
    Deny,
    /// No decision: present the held disclosure with these openings of its
    /// values and places of its confirmations without value, as the
    /// holder's client checked them. Grants nothing.
    Present {
        presented: Vec<super::binding_disclosure::FieldOpening>,
        attested: Vec<super::binding_disclosure::FieldInclusion>,
    },
}

/// One browser authorization operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationOperation {
    pub id: AuthorizationOperationId,
    /// The issuer whose endpoint validated the request.
    pub issuer_id: IssuerId,
    /// The registered client (RFC 6749 §2.2).
    pub client_id: String,
    /// The validated, registered redirect URI, exactly as requested.
    pub redirect_uri: String,
    pub response_type: String,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
    /// The resource the code's tokens will be for (RFC 8707).
    pub resource_id: ResourceId,
    /// The scopes granted on approval, in the requested order.
    pub scopes: Vec<String>,
    /// The assurance the relying party asked for (OIDC Core 1.0 §3.1.2.1
    /// `acr_values`), judged again when the issuer continues: a session whose
    /// elevation lapsed during the review gets no code below it.
    pub acr_values: Option<String>,
    /// The client's claim requests as the user reviews them, pinned when the
    /// operation is created: a decision is read against exactly these, so a
    /// registration changed during the review never turns an approval of
    /// one disclosure into a grant of another.
    pub claim_requests: Vec<ClaimRequest>,
    /// What a federation site signed for this request, verified when the
    /// operation was created; none for any other client. It is what the
    /// proof presents, while `claim_requests` is the whole disclosure the
    /// holder confirms as the replacement (the site's request with every
    /// claim disclosed to that site before).
    pub site_request: Option<Vec<ClaimRequest>>,
    /// The condition naming the answer the site already holds, as its signed
    /// request offered it; none when it offered none. The rest of what the
    /// condition is derived in is the request itself and the admission its
    /// client was registered on.
    pub held_disclosure: Option<[u8; 32]>,
    /// The invitation the site's signed request named, when it was delivered
    /// to this Profile; an operation awaiting a presentation keeps it only
    /// once nothing of it is left to decide.
    pub requested_invitation: Option<super::RequestedInvitation>,
    /// The invite of this installation the request named for the client's
    /// application, when it is for this Profile; kept as
    /// `requested_invitation` is. A client has one of the two at most: a
    /// federation site's request names its own.
    pub invitation: Option<super::InviteId>,
    /// The IdP session that authenticated the review; only it reads and
    /// decides the operation.
    pub session_id: SessionId,
    /// The Profile that session authenticated: the selected identity.
    pub profile_id: ProfileId,
    pub status: AuthorizationStatus,
    /// Moves on with every decision; a decision names the revision reviewed.
    pub revision: u64,
    /// The recorded decision, once made.
    pub decision: Option<AuthorizationDecision>,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub decided_at: Option<Timestamp>,
}

impl AuthorizationOperation {
    /// Whether it has outlived its lifetime at `now`.
    pub fn is_expired_at(&self, now: Timestamp) -> bool {
        now >= self.expires_at
    }

    /// The lifetime of an operation created at `now`.
    pub fn expiry_from(now: Timestamp) -> Timestamp {
        now + SignedDuration::from_secs(AUTHORIZATION_OPERATION_LIFETIME_SECS)
    }

    /// What recording `decision` through `session` for `revision` at `now`
    /// does to this operation as stored. Every store applies this one rule
    /// over the state it holds locked.
    pub fn decide(
        &self,
        session: SessionId,
        revision: u64,
        decision: &AuthorizationDecision,
        now: Timestamp,
    ) -> DecisionStep {
        if self.session_id != session || self.is_expired_at(now) {
            return DecisionStep::NotFound;
        }
        // The step decides what the operation takes: a decision while it
        // awaits consent, a presentation while it awaits one.
        let presents = matches!(decision, AuthorizationDecision::Present { .. });
        match self.status {
            AuthorizationStatus::AwaitingConsent | AuthorizationStatus::AwaitingPresentation
                if presents != (self.status == AuthorizationStatus::AwaitingPresentation) =>
            {
                DecisionStep::NotThisStep
            }
            AuthorizationStatus::AwaitingConsent | AuthorizationStatus::AwaitingPresentation
                if self.revision == revision =>
            {
                let mut decided = self.clone();
                decided.status = match decision {
                    AuthorizationDecision::Approve { .. } => AuthorizationStatus::Approved,
                    AuthorizationDecision::Deny => AuthorizationStatus::Denied,
                    AuthorizationDecision::Present { .. } => AuthorizationStatus::Presented,
                };
                decided.revision = self.revision + 1;
                decided.decision = Some(decision.clone());
                decided.decided_at = Some(now);
                DecisionStep::Apply(Box::new(decided))
            }
            // The decision recorded for the revision reviewed, repeated: the
            // committed outcome, nothing written again.
            AuthorizationStatus::Approved
            | AuthorizationStatus::Presented
            | AuthorizationStatus::Denied
            | AuthorizationStatus::Completed
                if self.revision == revision + 1 && self.decision.as_ref() == Some(decision) =>
            {
                DecisionStep::Replayed
            }
            AuthorizationStatus::Expired => DecisionStep::NotFound,
            _ => DecisionStep::Conflict,
        }
    }

    /// What this operation's review shows from `values`, the selected
    /// Profile's claim values ([`super::consent::claim_values`]): each
    /// reviewed claim with the value it discloses, in the review's order.
    pub fn shown(
        &self,
        values: &super::consent::ClaimValues,
    ) -> Vec<(String, Option<DisclosedValue>)> {
        self.claim_requests
            .iter()
            .map(|request| {
                (
                    request.claim_name.clone(),
                    super::consent::disclosed_for(request, values),
                )
            })
            .collect()
    }

    /// What a review that showed `shown` shows from `values` now, claim by
    /// claim: one of this operation's requests as [`Self::shown`] reads it,
    /// and any other reviewed claim (a field of the recipient's approved
    /// disclosure a review of its replacement includes) as its value. A
    /// commit compares it with `shown`: equal only while every value the
    /// holder saw still holds.
    pub fn reshown(
        &self,
        shown: &[(String, Option<DisclosedValue>)],
        values: &super::consent::ClaimValues,
    ) -> Vec<(String, Option<DisclosedValue>)> {
        super::consent::reshown(&self.claim_requests, shown, values)
    }

    /// Whether the issuer may complete this operation at `now`: decided,
    /// not completed, not expired.
    pub fn completable_at(&self, now: Timestamp) -> bool {
        matches!(
            self.status,
            AuthorizationStatus::Approved
                | AuthorizationStatus::Presented
                | AuthorizationStatus::Denied
        ) && !self.is_expired_at(now)
    }

    /// The consent an approval with `choices` leaves for this operation's
    /// Profile and client, from `held`, the consent stored for that pair if
    /// any: active, with the operation's scopes for its resource added, and
    /// its disclosure to this client replaced as a whole by the reviewed one:
    /// every shared claim with its reviewed value in its chosen mode, an
    /// omitted one recorded as refused and no longer disclosed.
    pub fn approved_consent(
        &self,
        held: Option<ConsentRecord>,
        choices: &[ClaimChoice],
        absent: &[String],
    ) -> ConsentRecord {
        let mut consent =
            held.unwrap_or_else(|| ConsentRecord::new(self.profile_id, self.client_id.clone()));
        // A revoked consent approved again grants what this approval grants,
        // nothing it held before its revocation.
        if !consent.status.is_active() {
            consent.clear_grants();
            consent.status = super::consent::ConsentStatus::Active;
            consent.revoked_at = None;
        }
        consent.grant_scopes(self.resource_id, &self.scopes);
        // An operation that reviewed no claim (an entry by identity alone)
        // decides no disclosure: the grants stand as they are. A review of
        // claims replaces them even when no choice is left (every value
        // absent): a field gone from it is no longer granted.
        if self.claim_requests.is_empty() && choices.is_empty() {
            consent.updated_at = jiff::Timestamp::now();
            return consent;
        }
        let id = consent.id;
        let now = jiff::Timestamp::now();
        // A refusal of a claim this review did not ask about stands: an
        // unrelated approval does not erase the holder's earlier decision. A
        // claim the review showed absent (no value now, or a verification
        // its source cannot prove) was reviewed: its earlier refusal does not
        // outlive the review.
        let kept: Vec<ClaimGrant> = consent
            .grants
            .iter()
            .filter(|g| {
                !g.is_active()
                    && !choices.iter().any(|c| c.name == g.claim_name)
                    && !absent.contains(&g.claim_name)
            })
            .cloned()
            .collect();
        consent.grants = choices
            .iter()
            .map(|choice| {
                let mut grant = ClaimGrant::new(
                    id,
                    choice.name.clone(),
                    choice.claim_type,
                    choice.mode().unwrap_or_default(),
                );
                grant.requires_verification = choice.requires_verification;
                match choice.mode() {
                    Some(_) => grant.disclosed = choice.disclosed.clone(),
                    // A refusal is recorded as a withdrawn grant without a
                    // value: it discloses nothing, and the same request is
                    // not asked again.
                    None => grant.revoked_at = Some(now),
                }
                grant
            })
            .chain(kept)
            .collect();
        consent.updated_at = now;
        consent
    }
}

/// What [`AuthorizationOperation::decide`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisionStep {
    /// Store this operation, the decision recorded.
    Apply(Box<AuthorizationOperation>),
    /// Already recorded as asked: write nothing.
    Replayed,
    /// Another decision, or another revision: write nothing.
    Conflict,
    /// A decision on an operation awaiting a presentation, or a presentation
    /// on one awaiting consent: write nothing.
    NotThisStep,
    /// Not this session's, expired: write nothing.
    NotFound,
}

/// What recording a decision did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisionOutcome {
    /// This call recorded the decision; the operation as now stored.
    Recorded(AuthorizationOperation),
    /// The same decision was already recorded for that revision: nothing was
    /// written again.
    Replayed(AuthorizationOperation),
    /// Another decision was recorded for that revision, or the revision is
    /// not the current one: nothing written.
    Conflict,
    /// What was submitted is not what the operation's step takes (see
    /// [`DecisionStep::NotThisStep`]): nothing written.
    NotThisStep,
    /// An approval whose reviewed values no longer match the selected
    /// Profile when it would commit: nothing written, the holder reviews
    /// again (identity-model.md, recipient disclosure).
    Stale,
    /// The operation is gone, expired, or not this session's.
    NotFound,
}

/// What completing an operation at the issuer did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompletionOutcome {
    /// This call completed it (and, for an approval, stored the code).
    Completed,
    /// It was already completed, expired, or never decided: nothing written.
    NotDecided,
}

#[cfg(test)]
mod tests;
