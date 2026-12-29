// SPDX-License-Identifier: AGPL-3.0-only
//! Consent and Claim Grant domain models.
//!
//! Tracks user consent for data sharing with external sites/services.
//! Every claim shared requires explicit consent; users can revoke at any time.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{ClaimSharing, ProfileId, ResourceId};

/// Unique identifier for a consent record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ConsentId(pub Uuid);

impl core::fmt::Display for ConsentId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

impl ConsentId {
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }
}

impl Default for ConsentId {
    fn default() -> Self {
        Self::new()
    }
}

/// Unique identifier for a claim grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ClaimGrantId(pub Uuid);

impl core::fmt::Display for ClaimGrantId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

impl ClaimGrantId {
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }
}

impl Default for ClaimGrantId {
    fn default() -> Self {
        Self::new()
    }
}

/// How critical a claim is for login (authz/consent-flow.md, request level).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimLevel {
    /// Login fails without this claim.
    Required,
    /// The site justifies it; the user may deny it and still log in.
    Demanded,
    /// The user may skip it freely.
    Optional,
}

impl ClaimLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Demanded => "demanded",
            Self::Optional => "optional",
        }
    }
}

parse_stored!(ClaimLevel, "claim level", [Required, Demanded, Optional]);

/// Whether the site needs a claim's later changes (authz/consent-flow.md,
/// subscription).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimSubscription {
    /// Shared only with updates, or not at all.
    Required,
    /// Updates recommended; a snapshot is accepted.
    Preferred,
    /// The current value only.
    None,
}

impl ClaimSubscription {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Preferred => "preferred",
            Self::None => "none",
        }
    }
}

parse_stored!(
    ClaimSubscription,
    "claim subscription",
    [Required, Preferred, None]
);

impl std::fmt::Display for ClaimLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether the site requests the actual data or just an attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimType {
    /// Site receives the actual value (e.g., `email: alice@example.com`).
    Data,
    /// Site receives only verification status (e.g., `passport_verified: true`).
    Attestation,
}

impl ClaimType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Data => "data",
            Self::Attestation => "attestation",
        }
    }
}

impl std::str::FromStr for ClaimType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "data" => Ok(Self::Data),
            "attestation" => Ok(Self::Attestation),
            other => Err(format!("unknown claim type: {other}")),
        }
    }
}

impl std::fmt::Display for ClaimType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How a granted claim reaches the client (authz/consent-flow.md, claim
/// update propagation): the user's choice within the site's subscription.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsentMode {
    /// The value at grant time; a later edit shows as stale.
    #[default]
    Static,
    /// The value and its later changes.
    Subscribed,
}

impl ConsentMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Subscribed => "subscribed",
        }
    }

    /// The sharing choice this mode was granted as.
    pub fn sharing(self) -> ClaimSharing {
        match self {
            Self::Static => ClaimSharing::Static,
            Self::Subscribed => ClaimSharing::Subscribed,
        }
    }
}

parse_stored!(ConsentMode, "consent mode", [Static, Subscribed]);

impl std::fmt::Display for ConsentMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The scopes a consent grants its client for one protected resource
/// (authz/consent-flow.md: authorization of the exact client for its
/// resource/scopes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeGrant {
    pub resource_id: ResourceId,
    /// Granted scope values, each once.
    pub scopes: Vec<String>,
    /// When a scope was last added.
    pub granted_at: Timestamp,
}

/// Consent status.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsentStatus {
    /// Consent requested by site — awaiting user decision.
    #[default]
    Requested,
    /// User granted consent — claims are being shared.
    Active,
    /// User revoked consent — site must delete data.
    Revoked,
    /// Consent expired (TTL-based).
    Expired,
}

impl ConsentStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Active => "active",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
        }
    }

    pub fn is_active(&self) -> bool {
        matches!(self, Self::Active)
    }

    pub fn is_requested(&self) -> bool {
        matches!(self, Self::Requested)
    }
}

impl std::str::FromStr for ConsentStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "requested" => Ok(Self::Requested),
            "active" => Ok(Self::Active),
            "revoked" => Ok(Self::Revoked),
            "expired" => Ok(Self::Expired),
            other => Err(format!("unknown consent status: {other}")),
        }
    }
}

impl std::fmt::Display for ConsentStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Claim request: what a site asks for at client registration, along the two
/// orthogonal dimensions of authz/consent-flow.md (structured claim requests).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimRequest {
    /// Claim name (e.g., "email", "phone", "passport_verified").
    pub claim_name: String,

    /// How critical the claim is for login.
    pub level: ClaimLevel,

    /// Whether the site needs the claim's later changes.
    pub subscription: ClaimSubscription,

    /// Whether this is a data request or attestation request.
    pub claim_type: ClaimType,

    /// The site's reason, shown to the user; required for a demanded claim.
    pub justification: Option<String>,

    /// For a data claim, whether the site accepts the value only together
    /// with its source's verification of that very value
    /// (`arch/identity/identity-model.md`, site claim requirements). Never
    /// set for an attestation claim, which is a verification alone.
    pub requires_verification: bool,
}

impl ClaimRequest {
    pub fn required(name: impl Into<String>, claim_type: ClaimType) -> Self {
        Self {
            claim_name: name.into(),
            level: ClaimLevel::Required,
            subscription: ClaimSubscription::None,
            claim_type,
            justification: None,
            requires_verification: false,
        }
    }

    pub fn optional(name: impl Into<String>, claim_type: ClaimType) -> Self {
        Self {
            claim_name: name.into(),
            level: ClaimLevel::Optional,
            subscription: ClaimSubscription::None,
            claim_type,
            justification: None,
            requires_verification: false,
        }
    }

    pub fn demanded(
        name: impl Into<String>,
        claim_type: ClaimType,
        justification: impl Into<String>,
    ) -> Self {
        Self {
            claim_name: name.into(),
            level: ClaimLevel::Demanded,
            subscription: ClaimSubscription::None,
            claim_type,
            justification: Some(justification.into()),
            requires_verification: false,
        }
    }

    /// This data claim, its value accepted only with its source's
    /// verification of that value.
    pub fn verified(mut self) -> Self {
        self.requires_verification = true;
        self
    }

    /// Whether the request is one a site may state: a verification is
    /// required only of a data claim's value.
    pub fn is_coherent(&self) -> bool {
        !(self.requires_verification && self.claim_type == ClaimType::Attestation)
    }

    /// Whether an approval may share this claim as `sharing`: a required
    /// subscription admits only updates, none admits no updates, and a
    /// required claim cannot be left unshared in an approval (the user denies
    /// instead).
    pub fn admits(&self, sharing: ClaimSharing) -> bool {
        match sharing {
            ClaimSharing::None => self.level != ClaimLevel::Required,
            ClaimSharing::Static => self.subscription != ClaimSubscription::Required,
            ClaimSharing::Subscribed => self.subscription != ClaimSubscription::None,
        }
    }
}

/// Claim grant — user's decision to share a specific claim with a site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimGrant {
    pub id: ClaimGrantId,

    /// Consent record this grant belongs to.
    pub consent_id: ConsentId,

    /// Claim name being granted.
    pub claim_name: String,

    /// Whether this grants data or attestation access.
    pub claim_type: ClaimType,

    /// Whether later changes of the claim reach the client.
    pub mode: ConsentMode,

    /// When this grant was given.
    pub granted_at: Timestamp,

    /// When this grant was revoked (if revoked).
    pub revoked_at: Option<Timestamp>,

    /// What the recipient receives for this claim: the value the holder
    /// reviewed and approved, from one version of the selected Profile
    /// (identity-model.md, recipient disclosure). Delivery reads it, never
    /// the current Profile. Absent for a grant recorded without a reviewed
    /// value, which then discloses nothing.
    #[serde(default)]
    pub disclosed: Option<DisclosedValue>,

    /// For a data claim, whether the holder decided the value together with
    /// its verification: the reviewed form, so a refusal of a bare value is
    /// not a refusal of the verified one, nor the other way round.
    #[serde(default)]
    pub requires_verification: bool,
}

/// A claim value as disclosed to a recipient.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DisclosedValue {
    /// The value itself; for an attestation grant, empty: only the
    /// verification is disclosed.
    pub value: String,
    /// Whether the value was verified when it was approved, for a claim the
    /// protocol pairs with a verification flag (`email_verified`,
    /// `phone_number_verified`, OIDC Core 1.0 §5.1).
    pub verified: Option<bool>,
}

/// A profile field released to an application: the value, or for an
/// attestation only its verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleasedClaim {
    pub claim_name: String,
    pub claim_type: ClaimType,
    pub disclosed: DisclosedValue,
}

/// The claims an OIDC request asks for through its scopes, OIDC Core 1.0
/// §5.4: those of the `profile`, `email` and `phone` scopes. `openid` alone
/// asks for none.
pub fn scope_claims(scopes: &[String]) -> Vec<&'static str> {
    let mut claims = Vec::new();
    for scope in scopes {
        claims.extend_from_slice(match scope.as_str() {
            "profile" => &[
                "name",
                "given_name",
                "family_name",
                "middle_name",
                "preferred_username",
            ][..],
            "email" => &["email"][..],
            "phone" => &["phone_number"][..],
            _ => &[][..],
        });
    }
    claims
}

/// The claims a disclosure review covers for a client that registered
/// `registered` and asks for `scopes`, with `held` the grants of the
/// disclosure the recipient holds now: the registered requests, then each
/// claim the scopes ask for that it did not register, as voluntary and
/// without updates (consent-flow.md, OIDC scope requests), then every claim
/// disclosed before, so the whole disclosure is reviewed (identity-model.md,
/// recipient disclosure). Each claim once.
pub fn review_requests(
    registered: &[ClaimRequest],
    scopes: &[String],
    held: &[ClaimGrant],
) -> Vec<ClaimRequest> {
    let mut requests = registered.to_vec();
    let mut add = |request: ClaimRequest| {
        if !requests.iter().any(|r| r.claim_name == request.claim_name) {
            requests.push(request);
        }
    };
    for name in scope_claims(scopes) {
        add(ClaimRequest::optional(name, ClaimType::Data));
    }
    // In the form the holder decided it in, a subscribed one offered to
    // stay subscribed; a refusal is not offered again as a disclosure.
    for grant in held.iter().filter(|g| g.is_active()) {
        add(grant.kept_request());
    }
    requests
}

/// The sharing choices a claim request admits, in the order shown, when the
/// Profile holds a value for it; without one, only not sharing.
pub fn allowed_sharing(request: &ClaimRequest, has_value: bool) -> Vec<ClaimSharing> {
    [
        ClaimSharing::None,
        ClaimSharing::Static,
        ClaimSharing::Subscribed,
    ]
    .into_iter()
    .filter(|sharing| request.admits(*sharing))
    .filter(|sharing| has_value || *sharing == ClaimSharing::None)
    .collect()
}

/// The claims an admitted outside identity's kept disclosure can answer, by
/// the field name its presentation proved. The formatted `name` is no
/// proven field: it is never answered from a disclosure.
const ADMITTED_CLAIMS: [&str; 6] = [
    "given_name",
    "family_name",
    "middle_name",
    "preferred_username",
    "email",
    "phone_number",
];

/// What a recipient knows of a Profile's claim values now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimValues {
    /// Each claim with its value; a claim without one is absent.
    pub values: Vec<(&'static str, DisclosedValue)>,
    /// Each claim its source confirmed without disclosing the value, with
    /// whether the confirmation stands now: it answers a request for the
    /// claim's verification, never one for its value.
    pub confirmed: Vec<(&'static str, bool)>,
    /// Whether an absent claim is known to have no value. False for an
    /// admitted outside identity whose kept disclosure is only part of its
    /// revision: a claim it does not show may still hold one.
    pub whole: bool,
    /// For an admitted outside identity, the holder's decisions of the kept
    /// revision per use: a revision received whole for one use is whole for
    /// another only where that use's own request was answered whole. None
    /// for a local Profile, whose values are its own.
    pub uses: Option<Vec<super::admitted_disclosure::UseDecision>>,
}

impl ClaimValues {
    /// Whether an absent claim is known to have no value for the use of
    /// one of `scopes` asking `asked`: always for a local Profile; for an
    /// admitted outside identity only when its revision was received whole
    /// and the last whole delivery for one of those uses named every one of
    /// `asked` under the same terms. A whole delivery to another use proves
    /// nothing about what this use's request was answered with.
    pub fn whole_for(&self, scopes: &[[u8; 32]], asked: &[ClaimRequest]) -> bool {
        let Some(uses) = &self.uses else {
            return self.whole;
        };
        self.whole
            && uses.iter().any(|decision| {
                scopes.contains(&decision.scope)
                    && decision.whole_for.as_ref().is_some_and(|whole| {
                        asked.iter().all(|claim| whole.contains(&claim.into()))
                    })
            })
    }
}

/// The value each claim this issuer discloses has in `profile` at `now`.
///
/// A local Profile answers from its own names, username and primary `email`
/// and `phone` (OIDC Core 1.0 §5.1). A Federated reference answers only from
/// `admitted`, the disclosure its identity proved and this installation
/// kept: never from local contacts or names, which the reference does not
/// hold. Its values are self-declared by the source Profile; a value states
/// a verification only by its source's verified evidence, and only while
/// that confirmation stands at `now`.
pub fn claim_values(
    profile: &super::Profile,
    email: Option<&super::ProfileEmail>,
    phone: Option<&super::ProfilePhone>,
    admitted: Option<&super::admitted_disclosure::AdmittedDisclosure>,
    now: jiff::Timestamp,
) -> ClaimValues {
    if profile.profile_type == super::ProfileType::Federated {
        let Some(admitted) = admitted else {
            // Nothing disclosed yet: nothing is known of any claim.
            return ClaimValues {
                values: Vec::new(),
                confirmed: Vec::new(),
                whole: false,
                uses: Some(Vec::new()),
            };
        };
        let now = now.as_second();
        let (mut values, mut confirmed) = (Vec::new(), Vec::new());
        for field in &admitted.values {
            let Some(name) = ADMITTED_CLAIMS.iter().find(|name| **name == field.name) else {
                continue;
            };
            let verified = field.verification.as_ref().map(|v| v.holds_at(now));
            match (&field.value, verified) {
                (Some(value), verified) => values.push((
                    *name,
                    DisclosedValue {
                        value: value.clone(),
                        verified,
                    },
                )),
                (None, Some(stands)) => confirmed.push((*name, stands)),
                // Kept only with its verification.
                (None, None) => {}
            }
        }
        return ClaimValues {
            values,
            confirmed,
            whole: admitted.complete,
            uses: Some(admitted.decisions.clone()),
        };
    }
    ClaimValues {
        values: local_claim_values(profile, email, phone),
        confirmed: Vec::new(),
        whole: true,
        uses: None,
    }
}

/// The values of a local Profile's own names, username and contacts.
fn local_claim_values(
    profile: &super::Profile,
    email: Option<&super::ProfileEmail>,
    phone: Option<&super::ProfilePhone>,
) -> Vec<(&'static str, DisclosedValue)> {
    let text = |value: Option<String>| {
        value.map(|value| DisclosedValue {
            value,
            verified: None,
        })
    };
    let mut values: Vec<(&'static str, DisclosedValue)> = [
        ("name", text(profile.formatted_name())),
        ("given_name", text(profile.given_name.clone())),
        ("family_name", text(profile.family_name.clone())),
        ("middle_name", text(profile.middle_name.clone())),
        ("preferred_username", text(profile.username.clone())),
    ]
    .into_iter()
    .filter_map(|(name, value)| value.map(|value| (name, value)))
    .collect();
    if let Some(email) = email {
        values.push((
            "email",
            DisclosedValue {
                value: email.email.clone(),
                verified: Some(email.verified),
            },
        ));
    }
    if let Some(phone) = phone {
        values.push((
            "phone_number",
            DisclosedValue {
                value: phone.formatted_e164(),
                verified: Some(phone.verified),
            },
        ));
    }
    values
}

/// What a review that showed `shown` shows from `values` now, claim by
/// claim: a claim of `requests` as its request discloses it, any other
/// reviewed claim as its value. A commit compares it with `shown`: equal
/// only while every value the holder saw still holds.
pub fn reshown(
    requests: &[ClaimRequest],
    shown: &[(String, Option<DisclosedValue>)],
    values: &ClaimValues,
) -> Vec<(String, Option<DisclosedValue>)> {
    shown
        .iter()
        .map(|(name, _)| {
            let value = match requests.iter().find(|r| r.claim_name == *name) {
                Some(request) => disclosed_for(request, values),
                None => disclosed_for(
                    &ClaimRequest::optional(name.clone(), ClaimType::Data),
                    values,
                ),
            };
            (name.clone(), value)
        })
        .collect()
}

/// The value `request` discloses from `values` ([`claim_values`]): the value
/// itself for a data request, only its verification for an attestation.
pub fn disclosed_for(request: &ClaimRequest, values: &ClaimValues) -> Option<DisclosedValue> {
    let Some((_, value)) = values
        .values
        .iter()
        .find(|(name, _)| *name == request.claim_name)
    else {
        // A confirmation without its value answers only a request for the
        // verification.
        let (_, stands) = values
            .confirmed
            .iter()
            .find(|(name, _)| *name == request.claim_name)?;
        return (request.claim_type == ClaimType::Attestation).then(|| DisclosedValue {
            value: String::new(),
            verified: Some(*stands),
        });
    };
    Some(match request.claim_type {
        // A value requested with its verification is answered only by one
        // its source verified; any other is no value for that request.
        ClaimType::Data if request.requires_verification && value.verified != Some(true) => {
            return None;
        }
        ClaimType::Data => value.clone(),
        // A verification is stated only where it is known: a known `false`
        // answers it, a value whose verification nobody stated does not
        // (no answer, never a refusal or `false`).
        ClaimType::Attestation => DisclosedValue {
            value: String::new(),
            verified: Some(value.verified?),
        },
    })
}

/// One subscribed claim's delivered value: `next` replaces `prior` only
/// while the grant still holds `prior`, so a delivery computed from an older
/// Profile version never overwrites a newer one. `next` absent: the field
/// was cleared and is no longer disclosed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisclosureUpdate {
    pub claim_name: String,
    pub prior: Option<DisclosedValue>,
    pub next: Option<DisclosedValue>,
}

impl ClaimGrant {
    pub fn new(
        consent_id: ConsentId,
        claim_name: impl Into<String>,
        claim_type: ClaimType,
        mode: ConsentMode,
    ) -> Self {
        Self {
            id: ClaimGrantId::new(),
            consent_id,
            claim_name: claim_name.into(),
            claim_type,
            mode,
            granted_at: Timestamp::now(),
            revoked_at: None,
            disclosed: None,
            requires_verification: false,
        }
    }

    /// The claim request of the form this grant decided, optional.
    pub fn decided_request(&self) -> ClaimRequest {
        let mut request = ClaimRequest::optional(self.claim_name.clone(), self.claim_type);
        request.requires_verification =
            self.claim_type == ClaimType::Data && self.requires_verification;
        request
    }

    /// The request a review of a whole replacement offers for this claim,
    /// disclosed before and outside the new request: the form decided, a
    /// subscribed value offered to stay subscribed.
    pub fn kept_request(&self) -> ClaimRequest {
        let mut request = self.decided_request();
        if self.mode == ConsentMode::Subscribed {
            request.subscription = ClaimSubscription::Preferred;
        }
        request
    }

    /// Whether this grant decided the form `request` asks: the same claim,
    /// type and verification requirement.
    pub fn decides_form_of(&self, request: &ClaimRequest) -> bool {
        self.claim_name == request.claim_name
            && self.claim_type == request.claim_type
            && self.requires_verification == request.requires_verification
    }

    pub fn is_active(&self) -> bool {
        self.revoked_at.is_none()
    }

    /// What this grant releases: the approved value, none once revoked or
    /// when it was recorded without a reviewed one.
    pub fn released(self) -> Option<ReleasedClaim> {
        if !self.is_active() {
            return None;
        }
        Some(ReleasedClaim {
            disclosed: self.disclosed?,
            claim_name: self.claim_name,
            claim_type: self.claim_type,
        })
    }

    pub fn revoke(&mut self) {
        if self.revoked_at.is_none() {
            self.revoked_at = Some(Timestamp::now());
        }
    }
}

/// Consent record — top-level consent decision for a profile→site relationship.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentRecord {
    pub id: ConsentId,

    /// Profile granting consent.
    pub profile_id: ProfileId,

    /// OIDC client_id of the site receiving data.
    pub client_id: String,

    pub status: ConsentStatus,

    /// Individual claim grants within this consent.
    pub grants: Vec<ClaimGrant>,

    /// The scopes granted to the client, per protected resource.
    pub scope_grants: Vec<ScopeGrant>,

    /// When consent was first given.
    pub consented_at: Timestamp,

    /// When consent was fully revoked (all claims).
    pub revoked_at: Option<Timestamp>,

    /// When consent was last updated (new grants or revocations).
    pub updated_at: Timestamp,
}

impl ConsentRecord {
    pub fn new(profile_id: ProfileId, client_id: impl Into<String>) -> Self {
        let now = Timestamp::now();
        Self {
            id: ConsentId::new(),
            profile_id,
            client_id: client_id.into(),
            status: ConsentStatus::Requested,
            grants: vec![],
            scope_grants: vec![],
            consented_at: now,
            revoked_at: None,
            updated_at: now,
        }
    }

    /// Grant a claim. A claim has one grant: granting a revoked claim again
    /// renews that grant, granting an active one takes the type and mode now
    /// approved.
    pub fn grant_claim(
        &mut self,
        claim_name: impl Into<String>,
        claim_type: ClaimType,
        mode: ConsentMode,
    ) {
        let claim_name = claim_name.into();
        let now = Timestamp::now();
        match self.grants.iter_mut().find(|g| g.claim_name == claim_name) {
            Some(grant)
                if grant.is_active() && grant.mode == mode && grant.claim_type == claim_type =>
            {
                return;
            }
            Some(grant) if grant.is_active() => {
                grant.claim_type = claim_type;
                grant.mode = mode;
            }
            Some(grant) => {
                grant.claim_type = claim_type;
                grant.mode = mode;
                grant.granted_at = now;
                grant.revoked_at = None;
            }
            None => self
                .grants
                .push(ClaimGrant::new(self.id, claim_name, claim_type, mode)),
        }
        self.updated_at = now;
    }

    /// Add `scopes` for `resource` to what the client is granted; scopes
    /// already granted stay as they are.
    pub fn grant_scopes(&mut self, resource: ResourceId, scopes: &[String]) {
        let now = Timestamp::now();
        let grant = match self
            .scope_grants
            .iter_mut()
            .position(|g| g.resource_id == resource)
        {
            Some(i) => &mut self.scope_grants[i],
            None => {
                self.scope_grants.push(ScopeGrant {
                    resource_id: resource,
                    scopes: Vec::new(),
                    granted_at: now,
                });
                let last = self.scope_grants.len() - 1;
                &mut self.scope_grants[last]
            }
        };
        let mut added = false;
        for scope in scopes {
            if !grant.scopes.contains(scope) {
                grant.scopes.push(scope.clone());
                added = true;
            }
        }
        if added {
            grant.granted_at = now;
            self.updated_at = now;
        }
    }

    /// Whether this consent, active, already grants every one of `scopes`
    /// for `resource` and every one of `claims` as requested now: the same
    /// claim type, in a sharing mode the request admits (consent-flow.md:
    /// skip the screen only when current consent covers the request).
    pub fn covers(
        &self,
        resource: ResourceId,
        scopes: &[String],
        claims: &[&ClaimRequest],
    ) -> bool {
        if !self.status.is_active() {
            return false;
        }
        let Some(granted) = self.scope_grants.iter().find(|g| g.resource_id == resource) else {
            return scopes.is_empty() && self.covers_claims(claims);
        };
        scopes.iter().all(|s| granted.scopes.contains(s)) && self.covers_claims(claims)
    }

    /// A grant covers a request only with the value the holder approved: one
    /// re-enabled without a reviewed value discloses nothing yet.
    fn covers_claims(&self, claims: &[&ClaimRequest]) -> bool {
        claims.iter().all(|request| {
            self.grants.iter().any(|g| {
                g.is_active()
                    && g.disclosed
                        .as_ref()
                        .is_some_and(|d| !request.requires_verification || d.verified == Some(true))
                    && g.claim_name == request.claim_name
                    && g.claim_type == request.claim_type
                    && request.admits(g.mode.sharing())
            })
        })
    }

    /// This consent as an outside identity's kept snapshot `current` still
    /// supports it: each grant keeps its approved value only while the
    /// snapshot answers the grant's claim with that same value and form. A
    /// field or proof a replacement removed, a value it changed, or a value
    /// only an earlier revision held is disclosed by no grant, not even one
    /// given before (identity-model.md, recipient account: removed fields
    /// are unavailable to that use through an earlier client grant); a new
    /// value is never filled in for a static grant, and nothing is written.
    pub fn within(&self, current: &ClaimValues) -> Self {
        let mut held = self.clone();
        for grant in held.grants.iter_mut().filter(|g| g.is_active()) {
            let Some(approved) = &grant.disclosed else {
                continue;
            };
            let supported = disclosed_for(
                &ClaimRequest::optional(grant.claim_name.clone(), grant.claim_type),
                current,
            );
            // The same value must still hold. A grant of the verified form
            // also needs its verification to stand; a grant of the bare
            // value keeps that value when its verification merely lapsed or
            // was gained since, stating the verification as it stands now,
            // never a stale one and never one it was approved without.
            let Some(now) = supported.filter(|now| now.value == approved.value) else {
                grant.disclosed = None;
                continue;
            };
            if grant.requires_verification {
                if now.verified != Some(true) {
                    grant.disclosed = None;
                }
                continue;
            }
            grant.disclosed = Some(DisclosedValue {
                value: approved.value.clone(),
                verified: match approved.verified {
                    // Approved without a verification flag: none is added.
                    None => None,
                    // A lapsed verification is stated as not standing.
                    Some(_) => now.verified.map(|_| now.verified == Some(true)),
                },
            });
        }
        held
    }

    /// What this consent's subscriptions deliver from `current`, the claim
    /// values the Profile holds now ([`claim_values`]), for the client's uses
    /// `scopes`. When `current` is not whole for those uses (an outside
    /// identity's partial disclosure, or a revision received whole only for
    /// another use's request), a grant whose claim it does not show leaves
    /// the whole consent as it is: absence there is no deletion, and the
    /// earlier value is no value of the new revision, so nothing is
    /// rewritten until a whole snapshot for this use replaces it.
    pub fn subscribed_delivery_from(
        &self,
        current: &ClaimValues,
        scopes: &[[u8; 32]],
    ) -> Option<Vec<DisclosureUpdate>> {
        // A part answers a grant only in the form the grant decided: an
        // address without its verification answers no grant of the
        // verification or of the verified address, and a confirmation alone
        // only a grant of the verification. What a part leaves unanswered is
        // not removed by it.
        let decided: Vec<ClaimRequest> = self
            .grants
            .iter()
            .filter(|g| g.is_active())
            .map(ClaimGrant::decided_request)
            .collect();
        let unknown = |asked: &ClaimRequest| disclosed_for(asked, current).is_none();
        if !current.whole_for(scopes, &decided) && decided.iter().any(unknown) {
            return None;
        }
        // A subscription delivers the value with its verification as it is
        // now: a replacement that lost verification arrives marked unverified,
        // and the site applies its own verification policy to it (a strict
        // site asks for re-verification). The issuer exposes the fact; it does
        // not withhold the subscribed value (consent-flow.md, verification
        // freshness; identity-model.md, verification lost).
        self.subscribed_delivery(|grant| {
            disclosed_for(
                &ClaimRequest::optional(grant.claim_name.clone(), grant.claim_type),
                current,
            )
        })
    }

    /// What this consent's subscriptions deliver after a Profile edit, with
    /// `next` the value each active grant would disclose from the current
    /// Profile version: the changed grants with their new values, when every
    /// one of them is subscribed; nothing when no value changed or a changed
    /// field is static, whose new value awaits the holder's review, so the
    /// whole snapshot stays and old and new values are never combined
    /// (identity-model.md, recipient disclosure; consent-flow.md, claim
    /// update propagation).
    pub fn subscribed_delivery(
        &self,
        next: impl Fn(&ClaimGrant) -> Option<DisclosedValue>,
    ) -> Option<Vec<DisclosureUpdate>> {
        if !self.status.is_active() {
            return None;
        }
        let mut updates = Vec::new();
        for grant in self.grants.iter().filter(|g| g.is_active()) {
            let value = next(grant);
            if value == grant.disclosed {
                continue;
            }
            if grant.mode != ConsentMode::Subscribed {
                return None;
            }
            updates.push(DisclosureUpdate {
                claim_name: grant.claim_name.clone(),
                prior: grant.disclosed.clone(),
                next: value,
            });
        }
        (!updates.is_empty()).then_some(updates)
    }

    /// Whether `other` is this consent in the same state: the same status,
    /// claim grants (each with its type, mode, revocation and disclosed
    /// value) and scope grants, in any order. Its revision time is not
    /// compared: writers stamp it from different clocks, so equal times do
    /// not prove an unchanged record, and the state itself does.
    pub fn same_state(&self, other: &ConsentRecord) -> bool {
        fn claims(c: &ConsentRecord) -> Vec<&ClaimGrant> {
            let mut grants: Vec<_> = c.grants.iter().collect();
            grants.sort_by(|a, b| a.claim_name.cmp(&b.claim_name));
            grants
        }
        fn scopes(c: &ConsentRecord) -> Vec<&ScopeGrant> {
            let mut grants: Vec<_> = c.scope_grants.iter().collect();
            grants.sort_by_key(|g| g.resource_id);
            grants
        }
        self.id == other.id
            && self.status == other.status
            && self.revoked_at == other.revoked_at
            && claims(self) == claims(other)
            && scopes(self) == scopes(other)
    }

    /// This consent with `updates` delivered: their values on the active
    /// grants, and a revision (`updated_at`) later than this one, in whole
    /// microseconds as every store keeps it, so a store can tell the
    /// delivered record from the one delivered over.
    pub fn with_delivery(&self, updates: &[DisclosureUpdate]) -> ConsentRecord {
        let mut next = self.clone();
        for update in updates {
            if let Some(grant) = next
                .grants
                .iter_mut()
                .find(|g| g.is_active() && g.claim_name == update.claim_name)
            {
                grant.disclosed = update.next.clone();
            }
        }
        let latest = Timestamp::now().max(self.updated_at);
        // Truncation to whole microseconds plus one is always later than
        // `latest`.
        let micros = latest.as_microsecond() + 1;
        next.updated_at = Timestamp::from_microsecond(micros).unwrap_or(latest);
        next
    }

    /// Withdraw every grant: a consent approved again after its revocation
    /// starts from what the new approval grants, never from what was revoked.
    pub fn clear_grants(&mut self) {
        self.grants.clear();
        self.scope_grants.clear();
        self.updated_at = Timestamp::now();
    }

    /// Gateway: obtain typed wrapper if consent is Requested (awaiting user decision).
    pub fn as_requested(&mut self) -> Option<RequestedConsent<'_>> {
        if self.status == ConsentStatus::Requested {
            Some(RequestedConsent(self))
        } else {
            None
        }
    }

    /// Gateway: obtain typed wrapper if consent is Active.
    pub fn as_active(&mut self) -> Option<ActiveConsent<'_>> {
        if self.status == ConsentStatus::Active {
            Some(ActiveConsent(self))
        } else {
            None
        }
    }

    /// Active (non-revoked) grants.
    pub fn active_grants(&self) -> Vec<&ClaimGrant> {
        self.grants.iter().filter(|g| g.is_active()).collect()
    }

    /// Whether this consent has any active grants.
    pub fn has_active_grants(&self) -> bool {
        self.grants.iter().any(|g| g.is_active())
    }

    /// Read-only accessor for status.
    pub fn status(&self) -> ConsentStatus {
        self.status
    }
}

/// A user's decision on one claim of an active consent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimDecision {
    /// Share the claim, as data or as an attestation.
    Grant(ClaimType),
    /// Stop sharing it.
    Revoke,
}

/// Outcome of a [`ClaimDecision`] on a stored consent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimGrantChange {
    /// The claim was granted or revoked.
    Changed,
    /// It already was: nothing written and nothing owed.
    Unchanged,
    /// The consent is gone or not active (awaiting a decision, revoked,
    /// expired): no claim of it changes.
    ConsentNotActive,
}

/// Typed wrapper for a Requested consent record (awaiting user decision).
pub struct RequestedConsent<'a>(&'a mut ConsentRecord);

impl<'a> RequestedConsent<'a> {
    /// User grants consent — transition to Active. Consumes wrapper.
    pub fn grant(self) {
        self.0.status = ConsentStatus::Active;
        self.0.updated_at = Timestamp::now();
    }

    /// User denies consent — transition to Revoked. Consumes wrapper.
    pub fn deny(self) {
        self.0.status = ConsentStatus::Revoked;
        self.0.revoked_at = Some(Timestamp::now());
        self.0.updated_at = Timestamp::now();
    }

    pub fn inner(&self) -> &ConsentRecord {
        self.0
    }
}

/// Typed wrapper for an Active consent record.
pub struct ActiveConsent<'a>(&'a mut ConsentRecord);

impl<'a> ActiveConsent<'a> {
    /// Revoke all claims — fully disconnect from site. Consumes wrapper.
    pub fn revoke_all(self) {
        for grant in &mut self.0.grants {
            grant.revoke();
        }
        self.0.status = ConsentStatus::Revoked;
        self.0.revoked_at = Some(Timestamp::now());
        self.0.updated_at = Timestamp::now();
    }

    /// Revoke a specific claim by name.
    pub fn revoke_claim(&mut self, claim_name: &str) {
        for grant in &mut self.0.grants {
            if grant.claim_name == claim_name && grant.is_active() {
                grant.revoke();
            }
        }
        self.0.updated_at = Timestamp::now();
    }

    pub fn inner(&self) -> &ConsentRecord {
        self.0
    }
}

#[cfg(test)]
mod tests;
