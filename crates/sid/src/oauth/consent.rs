// SPDX-License-Identifier: AGPL-3.0-only
//! The browser authorization consent interaction (authz/consent-flow.md,
//! narrow interaction API authority; ux/branding-theming.md, authorization
//! consent API): the review of one operation, the user's decision on the
//! revision reviewed, and the operation's durable state. Every call is the
//! browser's own IdP session; the operation is read only by the session it is
//! bound to, at the issuer it belongs to. Recording a decision issues no
//! code: the issuer's authorization endpoint does, on the continuation.

use jiff::Timestamp;
use sid_authn::browser_session::BrowserCsrf;
use sid_core::Error as SidError;
use sid_core::models::binding_disclosure::ApprovalDisclosure;
use sid_core::models::{
    AuditEntry, AuthorizationDecision, AuthorizationOperation, AuthorizationOperationId,
    AuthorizationStatus, BrowserCsrfToken, ClaimChoice, ClaimLevel, ClaimRequest, ClaimSharing,
    ClaimSubscription, ClaimType, ConsentRecord, DecisionOutcome, DisclosedValue,
    InvitationDecision, MutationContext, OAuth2Client, OidcIssuer, Session,
};
use sid_proto::sid::v1::common;

use super::OAuth;
use super::authorization::operation_continuation;
use super::invitation_link::InvitationLink;
use crate::account::DeliveredInvitation;
use crate::sign_in::SignIn;

/// Why a consent interaction call is refused.
#[derive(Debug, thiserror::Error)]
pub enum ConsentError {
    /// No operation this session may read: another session's or issuer's,
    /// gone, expired, or no longer under review. The same for every cause.
    #[error("no such authorization operation")]
    NotFound,
    /// The CSRF value is not this session's for this operation and revision.
    #[error("the CSRF value is not this review's")]
    Csrf,
    /// The revision reviewed is not the operation's current one, or another
    /// decision was recorded for it.
    #[error("the operation changed since it was reviewed")]
    Stale,
    /// A claim choice the review did not offer, or one missing.
    #[error("claim {0}: not a choice the review offered")]
    Choice(String),
    /// The presented openings are not exactly the values presented, each
    /// opened as shown.
    #[error("not the presented values: {0}")]
    Presentation(String),
    /// An invitation accepted where the review asked about none.
    #[error("the review asked about no invitation")]
    NoInvitation,
    /// A decision submitted where only a presentation is taken, or the
    /// reverse.
    #[error("the operation does not await what was submitted")]
    NotThisStep,
    #[error(transparent)]
    Store(#[from] SidError),
}

/// Who presents the review and carries the decision (authz/consent-flow.md,
/// narrow interaction API authority).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interaction {
    /// The authority's sign-in page over the browser's IdP cookie: every
    /// value is bound to the session's CSRF token, and a session without one
    /// reviews nothing.
    Browser,
    /// The embedding host in the same process, with the session it
    /// authenticated itself ("native/embedded callers use their explicitly
    /// authenticated ceremony context"). No cookie and no request reaches it
    /// from another site, so there is no request to forge; the review still
    /// binds the revision and the values it showed, keyed by the session.
    InProcess,
}

impl Interaction {
    /// The key the review's values are bound with for `session`.
    fn key(self, session: &Session) -> Option<BrowserCsrfToken> {
        match self {
            Self::Browser => session.browser_csrf,
            Self::InProcess => {
                use sha2::Digest as _;
                let mut hash = sha2::Sha256::new();
                hash.update(b"sid in-process consent binding\0");
                hash.update(session.id.into_uuid().as_bytes());
                Some(BrowserCsrfToken::from_bytes(hash.finalize().into()))
            }
        }
    }
}

/// What the user reviews for one operation.
pub struct ConsentReview {
    pub operation: AuthorizationOperation,
    pub issuer: String,
    pub client: OAuth2Client,
    /// The resource indicator the tokens will be for (RFC 8707 §2).
    pub resource: String,
    /// How the selected identity is shown to the user.
    pub identity: String,
    /// Every claim reviewed: the operation's own, then, for a foreign
    /// recipient, each other claim its approved disclosure decides, which
    /// the review replaces as a whole.
    pub requests: Vec<ClaimRequest>,
    /// Each reviewed claim, in the order of `requests`, with the value
    /// approving discloses; none when the Profile holds no value.
    pub shown: Vec<(String, Option<DisclosedValue>)>,
    /// For a review whose approval presents values or confirmations without
    /// value to a federation site: what the holder's client checks them
    /// against. None otherwise.
    pub presentable: Option<Presentable>,
    /// The reviewed claims asked with a verification its evidence owner
    /// cannot prove (it holds no standing confirmation event of the value):
    /// no sharing of them is offered, and not sharing them is their absence,
    /// never a refusal.
    pub unavailable: Vec<String>,
    /// For an operation awaiting a presentation: the held disclosure the
    /// holder's client presents, and nothing else of the review applies. For
    /// a review of the client alone: what that client receives of it once
    /// approved, shown and not decided again.
    pub presentation: Option<crate::oauth::HeldPresentation>,
    /// The invitation the holder accepts or declines as this account, where
    /// the site would learn from it whose the invited name or address is.
    pub invitation: Option<Box<DeliveredInvitation>>,
    /// The value a decision on this revision and these shown values carries.
    pub csrf: [u8; 64],
}

use sid_core::models::binding_disclosure::{FieldInclusion, FieldOpening};

/// What an approval presents to a federation site is checked against: the
/// reviewed version's root, the opening of each value and the place of each
/// confirmation without value the site's request asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presentable {
    pub root: [u8; 32],
    pub openings: Vec<FieldOpening>,
    /// Built from the owner's opening of each such field, without its value
    /// or salt: the holder's client sees no address it is not sharing.
    pub inclusions: Vec<FieldInclusion>,
}

/// An operation's durable state, with the issuer continuation while its
/// outcome is yet to be delivered.
pub struct FlowView {
    pub operation: AuthorizationOperation,
    pub continuation: Option<url::Url>,
}

/// What was submitted on an operation: the user's decision (per claim, the
/// sharing chosen, with the openings of the values and the places of the
/// confirmations without value presented to a federation site), or, for an
/// operation awaiting a presentation, only those openings and places of the
/// held disclosure.
pub enum SubmittedDecision {
    Approve {
        choices: Vec<(String, ClaimSharing)>,
        presented: Vec<FieldOpening>,
        attested: Vec<FieldInclusion>,
        /// Whether the invitation the review asked about is accepted.
        link_invitation: bool,
    },
    Deny,
    Present {
        presented: Vec<FieldOpening>,
        attested: Vec<FieldInclusion>,
    },
}

/// A decision submitted on one reviewed revision of an operation, with the
/// CSRF value that review returned.
pub struct Submission {
    pub operation: AuthorizationOperationId,
    pub revision: u64,
    pub csrf: Vec<u8>,
    pub decision: SubmittedDecision,
}

/// A client's claim requests as registered: each named once, with a known
/// level, subscription and type, a demanded one with its justification and
/// no other with one.
/// The refusal says which request and why.
pub fn claim_requests_from_wire(
    wire: Vec<common::ClaimRequest>,
) -> Result<Vec<ClaimRequest>, String> {
    let mut requests: Vec<ClaimRequest> = Vec::with_capacity(wire.len());
    for request in wire {
        let name = request.name.trim().to_owned();
        if name.is_empty() {
            return Err("a claim request names no claim".into());
        }
        if requests.iter().any(|r| r.claim_name == name) {
            return Err(format!("claim {name} is requested twice"));
        }
        let level = match common::ClaimRequestLevel::try_from(request.level) {
            Ok(common::ClaimRequestLevel::Required) => ClaimLevel::Required,
            Ok(common::ClaimRequestLevel::Demanded) => ClaimLevel::Demanded,
            Ok(common::ClaimRequestLevel::Optional) => ClaimLevel::Optional,
            _ => return Err(format!("claim {name}: a request level")),
        };
        let subscription = match common::ClaimSubscription::try_from(request.subscription) {
            Ok(common::ClaimSubscription::Required) => ClaimSubscription::Required,
            Ok(common::ClaimSubscription::Preferred) => ClaimSubscription::Preferred,
            Ok(common::ClaimSubscription::None) => ClaimSubscription::None,
            _ => return Err(format!("claim {name}: a subscription")),
        };
        let claim_type = match common::ClaimType::try_from(request.r#type) {
            Ok(common::ClaimType::Data) => ClaimType::Data,
            Ok(common::ClaimType::Attestation) => ClaimType::Attestation,
            _ => return Err(format!("claim {name}: a claim type")),
        };
        let justification = request
            .justification
            .map(|j| j.trim().to_owned())
            .filter(|j| !j.is_empty());
        // A demanded claim states why and no other carries a reason: the
        // site's signed request admits exactly that, so a reason the signed
        // request would refuse is refused here, at registration.
        match (level == ClaimLevel::Demanded, justification.is_some()) {
            (true, false) => return Err(format!("claim {name}: a demanded claim states why")),
            (false, true) => {
                return Err(format!(
                    "claim {name}: only a demanded claim states a reason"
                ));
            }
            _ => {}
        }
        let request = ClaimRequest {
            claim_name: name,
            level,
            subscription,
            claim_type,
            justification,
            requires_verification: request.requires_verification,
        };
        // A verification is required only of a value: an attestation claim
        // is a verification already.
        if !request.is_coherent() {
            return Err(format!(
                "claim {}: only a data claim requires its verification",
                request.claim_name
            ));
        }
        requests.push(request);
    }
    Ok(requests)
}

/// The CSRF context of `id` at `revision`.
fn csrf_context(id: AuthorizationOperationId, revision: u64) -> Vec<u8> {
    format!("authorization-operation:{id}:{revision}").into_bytes()
}

/// What one review showed: the reviewed claims with their values, and for a
/// foreign recipient what they were read over.
struct Reviewed {
    /// Every claim reviewed, the operation's own first, then those only the
    /// recipient's approved disclosure decides.
    requests: Vec<ClaimRequest>,
    shown: Vec<(String, Option<DisclosedValue>)>,
    basis: Option<ReviewBasis>,
    /// For a review of the client alone, what the recipient's approved
    /// disclosure answers its site's request with: the approval leaves that
    /// revision as it is.
    rests_on: Option<crate::oauth::HeldPresentation>,
    /// What an approval presents is checked against.
    presentable: Option<Presentable>,
    /// See [`ConsentReview::unavailable`].
    unavailable: Vec<String>,
}

/// What an approval leaves of the invitation the site named, by what the
/// review found of it and whether the holder `accepted` it.
fn invitation_decision(
    link: &InvitationLink,
    accepted: bool,
) -> Result<InvitationDecision, ConsentError> {
    match (link, accepted) {
        (InvitationLink::NotDelivered, false) => Ok(InvitationDecision::NotDelivered),
        (InvitationLink::Settled, false) => Ok(InvitationDecision::Settled),
        (InvitationLink::Owed(_), true) => Ok(InvitationDecision::Accepted),
        (InvitationLink::Owed(_), false) => Ok(InvitationDecision::Declined),
        (InvitationLink::NotDelivered | InvitationLink::Settled, true) => {
            Err(ConsentError::NoInvitation)
        }
    }
}

/// What the review showed of the site's invitation, as its CSRF value binds
/// it: whether the holder is asked, and about what.
fn link_context(link: &InvitationLink) -> Vec<u8> {
    let invitation = match link {
        InvitationLink::NotDelivered => return vec![0],
        InvitationLink::Settled => return vec![1],
        InvitationLink::Owed(invitation) => invitation,
    };
    let shown = &invitation.shown;
    let display = shown.display.as_ref();
    let mut context = vec![2];
    for part in [
        Some(invitation.sent_to.claim()),
        Some(invitation.sent_to.value()),
        Some(shown.site_name.as_str()),
        shown.application_name.as_deref(),
        display.map(|d| d.inviter_name.as_str()),
        display.map(|d| d.destination_name.as_str()),
    ] {
        let part = part.unwrap_or_default().as_bytes();
        context.extend_from_slice(&(part.len() as u64).to_be_bytes());
        context.extend_from_slice(part);
    }
    context
}

/// The evidence owner's version a foreign recipient's review showed, and the
/// revision of the recipient's approved disclosure it was built on.
struct ReviewBasis {
    source: Vec<u8>,
    revision: u64,
}

/// The context binding a review's CSRF value to what it was built on: the
/// operation and revision, then each reviewed claim with its value, in the
/// review's order, then the holder's consent to the client as it stood
/// (consent-flow.md, decision, persistence and continuation: a delayed
/// submission never undoes a later change), and for a foreign recipient the
/// reviewed version and approved revision, or the approved revision alone
/// where only the client was reviewed, and the `link` to the invitation the
/// site named. A value changed, a disclosure replaced, a consent disconnected
/// or revoked, or an invitation ended, after the review no longer matches.
fn shown_context(
    id: AuthorizationOperationId,
    revision: u64,
    reviewed: &Reviewed,
    held: Option<&ConsentRecord>,
    link: &InvitationLink,
) -> Vec<u8> {
    let mut context = csrf_context(id, revision);
    context.extend_from_slice(&held_context(held));
    context.extend_from_slice(&link_context(link));
    match (&reviewed.basis, &reviewed.rests_on) {
        (None, None) => context.push(0),
        (None, Some(held)) => {
            context.push(2);
            context.extend_from_slice(&held.revision.to_be_bytes());
        }
        (Some(basis), _) => {
            context.push(1);
            context.extend_from_slice(&basis.revision.to_be_bytes());
            context.extend_from_slice(&(basis.source.len() as u64).to_be_bytes());
            context.extend_from_slice(&basis.source);
        }
    }
    let shown = &reviewed.shown;
    for (name, value) in shown {
        context.push(0);
        context.extend_from_slice(name.as_bytes());
        context.push(0);
        match value {
            None => context.push(0),
            Some(value) => {
                context.push(1);
                context.extend_from_slice(value.value.as_bytes());
                context.push(0);
                context.push(match value.verified {
                    None => 0,
                    Some(false) => 1,
                    Some(true) => 2,
                });
            }
        }
    }
    context
}

/// The holder's consent as [`ConsentRecord::same_state`] compares it: none,
/// or its identity, status, revocation and its claim and scope grants in a
/// fixed order.
fn held_context(held: Option<&ConsentRecord>) -> Vec<u8> {
    let Some(consent) = held else {
        return vec![0];
    };
    let mut grants: Vec<_> = consent.grants.iter().collect();
    grants.sort_by(|a, b| a.claim_name.cmp(&b.claim_name));
    let mut scopes: Vec<_> = consent.scope_grants.iter().collect();
    scopes.sort_by_key(|g| g.resource_id);
    let mut context = vec![1];
    context.extend_from_slice(
        &serde_json::to_vec(&(
            consent.id,
            &consent.status,
            consent.revoked_at,
            grants,
            scopes,
        ))
        .expect("a stored consent serializes"),
    );
    context
}

use sid_core::models::consent::allowed_sharing;

/// The interaction's outcome of the evidence owner's refusal to answer from
/// or open the recipient's approved disclosure.
fn refused_presentation(refused: crate::oauth::PresentationRefused) -> ConsentError {
    match refused {
        crate::oauth::PresentationRefused::Denied(reason) => {
            tracing::info!(%reason, "no presentation for this recipient");
            ConsentError::NotFound
        }
        crate::oauth::PresentationRefused::Unavailable(cause) => {
            ConsentError::Store(SidError::Unavailable(cause))
        }
    }
}

/// The grants of `held`, the holder's consent, that a review counts as the
/// disclosure held now: none when it is not active.
pub(crate) fn held_grants(
    held: Option<&sid_core::models::ConsentRecord>,
) -> &[sid_core::models::ClaimGrant] {
    held.filter(|c| c.status.is_active())
        .map(|c| c.grants.as_slice())
        .unwrap_or_default()
}

impl OAuth {
    /// The value each claim this issuer discloses has in Profile `profile`
    /// now, from one version of it: its names, username and primary
    /// contacts are read from one consistent state of the store, so a review
    /// and its commit each see a whole version, never a mix. A Federated
    /// reference answers from the disclosure its identity proved and this
    /// installation kept, never from local contacts; the decision's commit
    /// reads the same source again under its transaction.
    pub(crate) async fn current_values(
        &self,
        profile: sid_core::models::ProfileId,
    ) -> Result<sid_core::models::consent::ClaimValues, SidError> {
        let Some(found) = self
            .storage
            .get_profile_with_primary_contacts(profile)
            .await?
        else {
            return Ok(sid_core::models::consent::ClaimValues {
                values: Vec::new(),
                confirmed: Vec::new(),
                whole: true,
                uses: None,
            });
        };
        let admitted = if found.profile.profile_type == sid_core::models::ProfileType::Federated {
            self.storage.admitted_disclosure(profile).await?
        } else {
            None
        };
        Ok(sid_core::models::consent::claim_values(
            &found.profile,
            found.email.as_ref(),
            found.phone.as_ref(),
            admitted.as_ref(),
            jiff::Timestamp::now(),
        ))
    }

    /// The disclosure Profile `profile` holds for client `client_id` now, as
    /// committed: its consent, with the subscriptions' pull delivery of a
    /// later Profile edit committed first when every changed value is
    /// subscribed, so UserInfo and the tokens read a committed snapshot and
    /// never the live Profile (consent-flow.md, claim update propagation).
    /// A delivery lost to a decision committed meanwhile is retried from
    /// what that one committed. When the Profile values cannot be read, no
    /// delivery is attempted and the consent as read is answered. A failed
    /// delivery write has an unknown outcome (its commit may have landed),
    /// so the consent is read again and that committed state is answered;
    /// when even that read fails, the call fails rather than disclose from
    /// a copy that may no longer be in force.
    pub(crate) async fn held_disclosure(
        &self,
        profile: sid_core::models::ProfileId,
        client_id: &str,
    ) -> Result<Option<sid_core::models::ConsentRecord>, SidError> {
        let held = self.committed_disclosure(profile, client_id).await?;
        self.as_kept(profile, held).await
    }

    /// `held`, the consent of `profile`, as its kept snapshot supports it
    /// now when `profile` is an outside identity's reference: a grant
    /// discloses nothing a replacement removed or changed (see
    /// [`sid_core::models::ConsentRecord::within`]). A local Profile's
    /// consent is answered as committed.
    pub(crate) async fn as_kept(
        &self,
        profile: sid_core::models::ProfileId,
        held: Option<sid_core::models::ConsentRecord>,
    ) -> Result<Option<sid_core::models::ConsentRecord>, SidError> {
        let Some(consent) = held else {
            return Ok(None);
        };
        let federated = self
            .storage
            .get_profile(profile)
            .await?
            .is_some_and(|p| p.profile_type == sid_core::models::ProfileType::Federated);
        if !federated {
            return Ok(Some(consent));
        }
        let current = self.current_values(profile).await?;
        Ok(Some(consent.within(&current)))
    }

    /// [`Self::held_disclosure`] as committed, before its kept snapshot is
    /// applied.
    async fn committed_disclosure(
        &self,
        profile: sid_core::models::ProfileId,
        client_id: &str,
    ) -> Result<Option<sid_core::models::ConsentRecord>, SidError> {
        let mut held = self
            .storage
            .get_consent_by_client(profile, client_id)
            .await?;
        for _ in 0..3 {
            let Some(current) = held.as_ref() else {
                return Ok(None);
            };
            let subscribed = current.status.is_active()
                && current
                    .grants
                    .iter()
                    .any(|g| g.is_active() && g.mode == sid_core::models::ConsentMode::Subscribed);
            if !subscribed {
                return Ok(held);
            }
            let current_values = match self.current_values(profile).await {
                Ok(values) => values,
                Err(e) => {
                    tracing::warn!(error = %e, "subscribed delivery: Profile values unreadable");
                    return Ok(held);
                }
            };
            // The client's uses: one per resource it was granted. A revision
            // received whole by another use proves nothing about this one.
            let scopes: Vec<[u8; 32]> = current
                .scope_grants
                .iter()
                .map(|g| {
                    crate::federated_admission::use_scope(
                        &current.client_id,
                        Some(&g.resource_id.to_string()),
                    )
                })
                .collect();
            let Some(updates) = current.subscribed_delivery_from(&current_values, &scopes) else {
                return Ok(held);
            };
            // Delivered with the token the sign-in issues.
            let ctx = MutationContext::from(AuditEntry::system(
                "consent.deliver",
                current.id.0.to_string(),
            ))
            .for_purpose(sid_core::models::MutationPurpose::SignIn);
            match self
                .storage
                .deliver_subscribed(current, &updates, ctx)
                .await
            {
                Ok(Some(delivered)) => return Ok(Some(delivered)),
                Ok(None) => {
                    held = self
                        .storage
                        .get_consent_by_client(profile, client_id)
                        .await?;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "subscribed delivery outcome unknown");
                    return self.storage.get_consent_by_client(profile, client_id).await;
                }
            }
        }
        Ok(held)
    }

    /// What `operation`'s review for `client` at `issuer` shows: each
    /// reviewed claim with the value it discloses from the Profile now. A
    /// review of claims for a foreign recipient is a replacement of the
    /// recipient's approved disclosure: it is read over the version the
    /// owner of the Profile's evidence holds and the disclosure's committed
    /// revision. One of no claims (an entry by identity alone, even asked
    /// to consent again, or a client asked about alone because the approved
    /// disclosure answers its site's request) replaces nothing: a consent to
    /// the client is no change of what the recipient holds. The latter stands
    /// only while that disclosure answers the request.
    async fn reviewed(
        &self,
        issuer: &OidcIssuer,
        client: &OAuth2Client,
        operation: &AuthorizationOperation,
    ) -> Result<Reviewed, ConsentError> {
        let owner = self.evidence_owner(issuer);
        // No claim is reviewed: what the Profile holds now changes nothing
        // here, so it is not read.
        if operation.claim_requests.is_empty() {
            let rests_on =
                if owner.is_some() && operation.site_request.iter().flatten().next().is_some() {
                    let answer = self.standing_answer(issuer, client, operation).await?;
                    Some(self.opened_answer(issuer, operation, &answer).await?)
                } else {
                    None
                };
            return Ok(Reviewed {
                requests: Vec::new(),
                shown: Vec::new(),
                basis: None,
                rests_on,
                presentable: None,
                unavailable: Vec::new(),
            });
        }
        let values = self.current_values(operation.profile_id).await?;
        let Some(owner) = owner else {
            return Ok(Reviewed {
                requests: operation.claim_requests.clone(),
                shown: operation.shown(&values),
                basis: None,
                rests_on: None,
                presentable: None,
                unavailable: Vec::new(),
            });
        };
        // The composition and the revision come from one read of the
        // approved disclosure: a replacement committed since the operation
        // was held is what this review replaces. An ended approval keeps
        // nothing decided, only the revision the next one is built on.
        let held = self
            .disclosure_held_for(operation.profile_id, client)
            .await?;
        let revision = held.as_ref().map_or(0, |held| held.revision());
        let approved = held.as_ref().and_then(|held| held.approved());
        let version = owner
            .review(operation.profile_id, issuer.recipient_org, approved)
            .await
            .map_err(refused_presentation)?;
        // The client's own requests, then each claim the disclosure decides
        // that the client does not ask about, with its conditions: the
        // holder reviews the whole replacement for the recipient.
        let mut requests = operation.claim_requests.clone();
        for kept in version.kept {
            if !requests.iter().any(|r| r.claim_name == kept.claim_name) {
                requests.push(kept);
            }
        }
        let shown = requests
            .iter()
            .map(|request| {
                (
                    request.claim_name.clone(),
                    sid_core::models::consent::disclosed_for(request, &values),
                )
            })
            .collect();
        // Only the values the site's request asks for are opened for the
        // holder's client; a confirmation without the value is placed with
        // its commitment alone, so no address it does not share reaches it.
        let presented = presented_names(operation, true);
        let attested = attested_names(operation, true);
        let inclusions = version
            .openings
            .iter()
            .filter(|o| attested.contains(&o.name) && version.confirmed.contains(&o.name))
            .map(inclusion_of)
            .collect();
        let openings: Vec<FieldOpening> = version
            .openings
            .into_iter()
            .filter(|o| presented.contains(&o.name))
            .collect();
        // A verification is offered only where the owner holds a standing
        // confirmation event of exactly that value; the values shown stay
        // what the Profile holds, so the commit rereads the same review.
        let unavailable = requests
            .iter()
            .filter(|r| super::authorization::verifies(r))
            .filter(|r| !version.confirmed.contains(&r.claim_name))
            .map(|r| r.claim_name.clone())
            .collect();
        Ok(Reviewed {
            requests,
            shown,
            unavailable,
            basis: Some(ReviewBasis {
                source: version.source,
                revision,
            }),
            rests_on: None,
            presentable: Some(Presentable {
                root: version.root,
                openings,
                inclusions,
            }),
        })
    }

    /// What the invitation of `operation` takes of its holder now: confirming
    /// the one its site named, or accepting the one of this installation its
    /// application named.
    async fn operation_link(
        &self,
        issuer: &OidcIssuer,
        client: &OAuth2Client,
        operation: &AuthorizationOperation,
    ) -> InvitationLink {
        let holder = operation.profile_id;
        match (&operation.requested_invitation, operation.invitation) {
            (Some(requested), _) => {
                self.invitation_link((client, issuer), holder, requested)
                    .await
            }
            (None, Some(id)) => {
                Box::pin(self.kept_invite_link((client, issuer), holder, operation.resource_id, id))
                    .await
            }
            (None, None) => InvitationLink::NotDelivered,
        }
    }

    /// The replacement of the recipient's approved disclosure an approval
    /// with `choices` commits: every reviewed claim as approved or refused,
    /// those the client asked about and those only the disclosure decided,
    /// sealed by the evidence owner over the version the review showed, to
    /// replace the revision that review was built on.
    async fn sealed_replacement(
        &self,
        issuer: &OidcIssuer,
        client: &OAuth2Client,
        operation: &AuthorizationOperation,
        (choices, absent): (&[sid_core::models::ClaimChoice], Vec<ClaimRequest>),
        basis: ReviewBasis,
    ) -> Result<sid_core::models::binding_disclosure::BindingDisclosureReplacement, ConsentError>
    {
        let owner = self.evidence_owner(issuer).ok_or(ConsentError::NotFound)?;
        let absent_names: Vec<String> = absent.iter().map(|r| r.claim_name.clone()).collect();
        let approved: Vec<_> = operation
            .approved_consent(None, choices, &absent_names)
            .grants;
        // The approved claims the site's request asks for with their
        // verification: the owner seals them only over its confirmation of
        // exactly the reviewed value.
        let verified: Vec<String> = operation
            .site_request
            .iter()
            .flatten()
            .filter(|r| super::authorization::verifies(r))
            .filter(|r| {
                choices
                    .iter()
                    .any(|c| c.name == r.claim_name && c.sharing != ClaimSharing::None)
            })
            .map(|r| r.claim_name.clone())
            .collect();
        let sealed = owner
            .seal(crate::oauth::ApprovalToSeal {
                profile: operation.profile_id,
                recipient: issuer.recipient_org,
                source: &basis.source,
                approved: &approved,
                absent: &absent_names,
                verified: &verified,
            })
            .await
            .map_err(|e| match e {
                crate::oauth::SealRefused::Stale(reason) => {
                    tracing::info!(%reason, "the reviewed version changed before the decision");
                    ConsentError::Stale
                }
                crate::oauth::SealRefused::Unavailable(cause) => {
                    ConsentError::Store(SidError::Unavailable(cause))
                }
            })?;
        let replacement = sid_core::models::binding_disclosure::BindingDisclosureReplacement {
            recipient: sid_authn::subject::binding_scope(client)?,
            reviewed_revision: basis.revision,
            source: basis.source,
            sealed,
            absent,
        };
        replacement.check()?;
        Ok(replacement)
    }

    /// What an operation awaiting a presentation presents: the recipient's
    /// approved disclosure as committed, opened by its owner for exactly what
    /// that revision answers the site's request with, and those names in
    /// ascending order. Only for a client the holder still admits; when
    /// nothing is presented any more, there is nothing to present here.
    async fn held_presentation(
        &self,
        issuer: &OidcIssuer,
        client: &OAuth2Client,
        operation: &AuthorizationOperation,
    ) -> Result<(crate::oauth::HeldPresentation, Vec<String>), ConsentError> {
        self.storage
            .get_consent_by_client(operation.profile_id, &operation.client_id)
            .await?
            .filter(|c| c.covers(operation.resource_id, &operation.scopes, &[]))
            .ok_or(ConsentError::NotFound)?;
        let answer = self.standing_answer(issuer, client, operation).await?;
        let names = answer.disclosure.evidenced();
        if names.is_empty() {
            return Err(ConsentError::NotFound);
        }
        let presentation = self.opened_answer(issuer, operation, &answer).await?;
        Ok((presentation, names))
    }

    /// `answer`'s approved revision opened by its owner for exactly what it
    /// answers the site's request of `operation` with.
    async fn opened_answer(
        &self,
        issuer: &OidcIssuer,
        operation: &AuthorizationOperation,
        answer: &crate::oauth::ApprovedAnswer,
    ) -> Result<crate::oauth::HeldPresentation, ConsentError> {
        let owner = self.evidence_owner(issuer).ok_or(ConsentError::NotFound)?;
        let names = answer.disclosure.evidenced();
        let presentation = owner
            .held_presentation(
                operation.profile_id,
                issuer.recipient_org,
                &answer.held,
                &names,
            )
            .await
            .map_err(refused_presentation)?;
        // One revision answered and opened: each value it shares, and the
        // place of each confirmation without one, nothing more or less.
        let shares = |name: &String| answer.disclosure.presented.contains(name);
        if !presentation
            .shared
            .iter()
            .map(|o| &o.name)
            .eq(names.iter().filter(|n| shares(n)))
            || !presentation
                .attested
                .iter()
                .map(|i| &i.name)
                .eq(names.iter().filter(|n| !shares(n)))
        {
            return Err(ConsentError::Presentation(
                "the held disclosure is not opened as it answers the request".into(),
            ));
        }
        Ok(presentation)
    }

    /// The recipient's approved disclosure and how it answers the site's
    /// request of `operation` now; [`ConsentError::NotFound`] when none is
    /// in force or it leaves something of that request for the holder to
    /// decide, which this operation did not review.
    async fn standing_answer(
        &self,
        issuer: &OidcIssuer,
        client: &OAuth2Client,
        operation: &AuthorizationOperation,
    ) -> Result<crate::oauth::ApprovedAnswer, ConsentError> {
        let requested = operation
            .site_request
            .as_deref()
            .ok_or(ConsentError::NotFound)?;
        let answer = self
            .approved_answer((client, issuer), operation.profile_id, requested)
            .await
            .map_err(refused_presentation)?
            .ok_or(ConsentError::NotFound)?;
        if self
            .disclosure_owed(operation.profile_id, requested, &answer.disclosure)
            .await?
        {
            return Err(ConsentError::NotFound);
        }
        Ok(answer)
    }

    /// The operation `id` at `issuer`, for `session`, the browser's IdP
    /// session: live, and the one the operation is bound to.
    async fn session_operation(
        &self,
        sign_in: &SignIn,
        issuer: &OidcIssuer,
        session: Option<&Session>,
        id: AuthorizationOperationId,
        now: Timestamp,
    ) -> Result<(AuthorizationOperation, Session), ConsentError> {
        let session = session
            .filter(|s| sign_in.authorizes(s, now))
            .ok_or(ConsentError::NotFound)?;
        let operation = self
            .storage
            .authorization_operation(id)
            .await?
            .filter(|op| op.issuer_id == issuer.id)
            .filter(|op| op.session_id == session.id && op.profile_id == session.profile_id)
            .ok_or(ConsentError::NotFound)?;
        Ok((operation, session.clone()))
    }

    /// The review of operation `id` for `session` at `issuer`: what the
    /// client asks for and the CSRF value bound to this session, operation
    /// and revision. Only an operation awaiting a decision is reviewed;
    /// reading approves nothing.
    pub async fn review_consent(
        &self,
        sign_in: &SignIn,
        issuer: &OidcIssuer,
        session: Option<&Session>,
        interaction: Interaction,
        id: AuthorizationOperationId,
    ) -> Result<ConsentReview, ConsentError> {
        let now = Timestamp::now();
        let (operation, session) = self
            .session_operation(sign_in, issuer, session, id, now)
            .await?;
        if !matches!(
            operation.status,
            AuthorizationStatus::AwaitingConsent | AuthorizationStatus::AwaitingPresentation
        ) || operation.is_expired_at(now)
        {
            return Err(ConsentError::NotFound);
        }
        let token = interaction.key(&session).ok_or(ConsentError::NotFound)?;
        let client = self
            .storage
            .get_oauth2_client(&operation.client_id)
            .await?
            .filter(|c| c.active)
            .ok_or(ConsentError::NotFound)?;
        let resource = self
            .storage
            .get_protected_resource(operation.resource_id)
            .await?
            .ok_or(ConsentError::NotFound)?;
        let identity = self
            .storage
            .get_profile(operation.profile_id)
            .await?
            .and_then(|p| p.formatted_name().or(p.username.clone()))
            .unwrap_or_default();
        let mut csrf = [0u8; 64];
        csrf[..32].copy_from_slice(&BrowserCsrf::bound(
            &token,
            &csrf_context(operation.id, operation.revision),
        ));
        if operation.status == AuthorizationStatus::AwaitingPresentation {
            // The held disclosure as committed, opened by its owner: the
            // Profile now is not read.
            let (presentation, names) = self.held_presentation(issuer, &client, &operation).await?;
            csrf[32..].copy_from_slice(&BrowserCsrf::bound(
                &token,
                &presentation_context(
                    operation.id,
                    operation.revision,
                    presentation.revision,
                    &names,
                ),
            ));
            return Ok(ConsentReview {
                csrf,
                issuer: issuer.canonical_url.clone(),
                client,
                resource: resource.indicator.to_string(),
                identity,
                requests: Vec::new(),
                shown: Vec::new(),
                presentable: None,
                unavailable: Vec::new(),
                presentation: Some(presentation),
                invitation: None,
                operation,
            });
        }
        let reviewed = self.reviewed(issuer, &client, &operation).await?;
        let held = self
            .storage
            .get_consent_by_client(operation.profile_id, &operation.client_id)
            .await?;
        let link = self.operation_link(issuer, &client, &operation).await;
        // Two values: one authenticates this session, operation and
        // revision; the other also binds what this review showed and the
        // consent it was built on, so a value changed, or a consent
        // disconnected or revoked, before the decision makes it stale rather
        // than approve another disclosure or restore an ended grant. For a
        // foreign recipient it binds the reviewed version and the approved
        // disclosure's revision too.
        csrf[32..].copy_from_slice(&BrowserCsrf::bound(
            &token,
            &shown_context(
                operation.id,
                operation.revision,
                &reviewed,
                held.as_ref(),
                &link,
            ),
        ));
        Ok(ConsentReview {
            csrf,
            issuer: issuer.canonical_url.clone(),
            client,
            resource: resource.indicator.to_string(),
            identity,
            requests: reviewed.requests,
            shown: reviewed.shown,
            presentable: reviewed.presentable,
            unavailable: reviewed.unavailable,
            presentation: reviewed.rests_on,
            invitation: match link {
                InvitationLink::Owed(invitation) => Some(invitation),
                InvitationLink::NotDelivered | InvitationLink::Settled => None,
            },
            operation,
        })
    }

    /// Record the `submission`'s decision on its operation for the revision
    /// reviewed, with the CSRF value that review returned. The client's
    /// registered claim requests decide what each claim is and which sharing
    /// is allowed; the request names only the choices. The same decision
    /// again answers the committed state.
    pub async fn submit_consent(
        &self,
        sign_in: &SignIn,
        issuer: &OidcIssuer,
        session: Option<&Session>,
        interaction: Interaction,
        submission: Submission,
    ) -> Result<FlowView, ConsentError> {
        let Submission {
            operation: id,
            revision,
            csrf,
            decision,
        } = submission;
        let now = Timestamp::now();
        let (operation, session) = self
            .session_operation(sign_in, issuer, session, id, now)
            .await?;
        let token = interaction.key(&session).ok_or(ConsentError::Csrf)?;
        let (authentic, content) = csrf.split_at(csrf.len().min(32));
        if !BrowserCsrf::bound_matches(authentic, &token, &csrf_context(id, revision)) {
            return Err(ConsentError::Csrf);
        }
        // A decision already recorded for this revision, submitted again
        // after a lost reply, answers the committed outcome, even if the
        // Profile changed since: the recorded values stand.
        if operation.revision == revision + 1
            && let Some(recorded) = &operation.decision
            && same_choices(recorded, &decision)
        {
            return Ok(self.view(issuer, operation, now));
        }
        // The issuer decides what an operation takes: a decision while it
        // awaits consent, only a presentation while it awaits one. The store
        // applies the same rule at the commit.
        let presents = matches!(decision, SubmittedDecision::Present { .. });
        if matches!(
            operation.status,
            AuthorizationStatus::AwaitingConsent | AuthorizationStatus::AwaitingPresentation
        ) && presents != (operation.status == AuthorizationStatus::AwaitingPresentation)
        {
            return Err(ConsentError::NotThisStep);
        }
        let (decision, shown, held, disclosure) = match decision {
            SubmittedDecision::Deny => (AuthorizationDecision::Deny, Vec::new(), None, None),
            // The held disclosure, presented as it stands: bound to the same
            // revision and names its review showed, and exactly those values
            // and confirmations. Nothing is granted or replaced.
            SubmittedDecision::Present {
                presented,
                attested,
            } => {
                let client = self
                    .storage
                    .get_oauth2_client(&operation.client_id)
                    .await?
                    .filter(|c| c.active)
                    .ok_or(ConsentError::NotFound)?;
                let (held, names) = self.held_presentation(issuer, &client, &operation).await?;
                if !BrowserCsrf::bound_matches(
                    content,
                    &token,
                    &presentation_context(id, revision, held.revision, &names),
                ) {
                    return Err(ConsentError::Stale);
                }
                let values: Vec<String> = held.shared.iter().map(|o| o.name.clone()).collect();
                let confirmed: Vec<String> = held.attested.iter().map(|i| i.name.clone()).collect();
                check_presented(&presented, &values)?;
                check_attested(&attested, &confirmed)?;
                // Each value opened, and each confirmation placed, exactly as
                // the owner holds the revision: nothing else is presented.
                if presented != held.shared || attested != held.attested {
                    return Err(ConsentError::Presentation(
                        "not presented as the held disclosure holds it".into(),
                    ));
                }
                (
                    AuthorizationDecision::Present {
                        presented,
                        attested,
                    },
                    Vec::new(),
                    None,
                    None,
                )
            }
            // Read against the claim requests pinned on the operation and the
            // values the review showed: a registration or a value changed
            // meanwhile never turns this approval into another disclosure.
            // The store checks the same values again inside the commit, so
            // a change landing after this check is caught there too.
            SubmittedDecision::Approve {
                choices,
                presented,
                attested,
                link_invitation,
            } => {
                let client = self
                    .storage
                    .get_oauth2_client(&operation.client_id)
                    .await?
                    .filter(|c| c.active)
                    .ok_or(ConsentError::NotFound)?;
                let reviewed = self.reviewed(issuer, &client, &operation).await?;
                let held = self
                    .storage
                    .get_consent_by_client(operation.profile_id, &operation.client_id)
                    .await?;
                let link = self.operation_link(issuer, &client, &operation).await;
                if !BrowserCsrf::bound_matches(
                    content,
                    &token,
                    &shown_context(id, revision, &reviewed, held.as_ref(), &link),
                ) {
                    return Err(ConsentError::Stale);
                }
                let invitation = invitation_decision(&link, link_invitation)?;
                let (reviewed_all, absent) = reviewed_choices(
                    &reviewed.requests,
                    &reviewed.shown,
                    &reviewed.unavailable,
                    choices,
                )?;
                // The values and confirmations this approval presents to the
                // site, by the signed request's own type of each claim: each
                // value opened, and each confirmation placed, by the holder's
                // client exactly as the review did.
                let approved_of = |asked: Vec<String>| -> Vec<String> {
                    reviewed_all
                        .iter()
                        .filter(|c| c.sharing != ClaimSharing::None && asked.contains(&c.name))
                        .map(|c| c.name.clone())
                        .collect()
                };
                let (presents, confirms) = match &reviewed.presentable {
                    None => (Vec::new(), Vec::new()),
                    Some(_) => (
                        approved_of(presented_names(&operation, true)),
                        approved_of(attested_names(&operation, true)),
                    ),
                };
                check_presented(&presented, &presents)?;
                check_attested(&attested, &confirms)?;
                if let Some(shown) = &reviewed.presentable {
                    if let Some(other) = presented.iter().find(|o| !shown.openings.contains(o)) {
                        return Err(ConsentError::Presentation(format!(
                            "{} is not opened as the review opened it",
                            other.name
                        )));
                    }
                    if let Some(other) = attested.iter().find(|i| !shown.inclusions.contains(i)) {
                        return Err(ConsentError::Presentation(format!(
                            "{} is not placed as the review placed it",
                            other.name
                        )));
                    }
                }
                let disclosure = match (reviewed.basis, &reviewed.rests_on) {
                    (None, None) => None,
                    // Checked again in the decision's commit: a replacement
                    // landing after the read above makes this stale too.
                    (None, Some(shown)) => Some(ApprovalDisclosure::Unchanged {
                        recipient: sid_authn::subject::binding_scope(&client)?,
                        revision: shown.revision,
                    }),
                    // The absent claims with the conditions the review showed.
                    (Some(basis), _) => Some(ApprovalDisclosure::Replaced(
                        self.sealed_replacement(
                            issuer,
                            &client,
                            &operation,
                            (
                                &reviewed_all,
                                reviewed
                                    .requests
                                    .iter()
                                    .filter(|r| absent.contains(&r.claim_name))
                                    .cloned()
                                    .collect(),
                            ),
                            basis,
                        )
                        .await?,
                    )),
                };
                // The client is granted only what it asked for; the rest of
                // the review replaced the recipient's disclosure alone. Both
                // are kept with the decision.
                let (choices, disclosed_only): (Vec<_>, Vec<_>) =
                    reviewed_all.into_iter().partition(|c| {
                        operation
                            .claim_requests
                            .iter()
                            .any(|r| r.claim_name == c.name)
                    });
                (
                    AuthorizationDecision::Approve {
                        choices,
                        disclosed_only,
                        absent,
                        presented,
                        attested,
                        invitation,
                    },
                    reviewed.shown,
                    held,
                    disclosure,
                )
            }
        };
        let ctx = MutationContext::from(AuditEntry::user(
            session.profile_id.to_string(),
            "authorization_operation.decide",
            operation.client_id.clone(),
        ))
        .for_purpose(sid_core::models::MutationPurpose::SignIn);
        let decided = match self
            .storage
            .decide_authorization_operation(
                id,
                session.id,
                revision,
                &decision,
                &shown,
                held.as_ref(),
                disclosure.as_ref(),
                now,
                ctx,
            )
            .await?
        {
            DecisionOutcome::Recorded(op) | DecisionOutcome::Replayed(op) => op,
            DecisionOutcome::Conflict | DecisionOutcome::Stale => return Err(ConsentError::Stale),
            DecisionOutcome::NotThisStep => return Err(ConsentError::NotThisStep),
            DecisionOutcome::NotFound => return Err(ConsentError::NotFound),
        };
        Ok(self.view(issuer, decided, now))
    }

    /// The durable state of operation `id` for `session` at `issuer`.
    pub async fn flow_state(
        &self,
        sign_in: &SignIn,
        issuer: &OidcIssuer,
        session: Option<&Session>,
        id: AuthorizationOperationId,
    ) -> Result<FlowView, ConsentError> {
        let now = Timestamp::now();
        let (operation, _) = self
            .session_operation(sign_in, issuer, session, id, now)
            .await?;
        Ok(self.view(issuer, operation, now))
    }

    /// `operation` with its continuation, present while it is decided and
    /// its outcome not yet delivered.
    fn view(
        &self,
        issuer: &OidcIssuer,
        operation: AuthorizationOperation,
        now: Timestamp,
    ) -> FlowView {
        let continuation = operation
            .completable_at(now)
            .then(|| {
                operation_continuation(&issuer.canonical_url, &operation.client_id, operation.id)
            })
            .flatten();
        FlowView {
            operation,
            continuation,
        }
    }
}

/// The values of `operation`'s site request an approval may present to the
/// site, each with its opening: every value this source presents
/// ([`super::authorization::provable`] with `verifiable`), a value asked
/// with its verification included.
fn presented_names(operation: &AuthorizationOperation, verifiable: bool) -> Vec<String> {
    operation
        .site_request
        .iter()
        .flatten()
        .filter(|r| r.claim_type == ClaimType::Data)
        .filter(|r| super::authorization::provable(r, verifiable))
        .map(|r| r.claim_name.clone())
        .collect()
}

/// The confirmations without value of `operation`'s site request an
/// approval may present, each with its field's place: none where this
/// source makes no source statement (`verifiable` false).
fn attested_names(operation: &AuthorizationOperation, verifiable: bool) -> Vec<String> {
    operation
        .site_request
        .iter()
        .flatten()
        .filter(|r| r.claim_type == ClaimType::Attestation)
        .filter(|r| super::authorization::provable(r, verifiable))
        .map(|r| r.claim_name.clone())
        .collect()
}

/// `opening`'s place at its root without its value or salt: its typed
/// commitment, leaf index and path.
fn inclusion_of(opening: &FieldOpening) -> FieldInclusion {
    FieldInclusion {
        name: opening.name.clone(),
        schema_version: opening.schema_version.clone(),
        commitment: sid_crypto::profile_tree::field_leaf(
            &opening.schema_version,
            &opening.name,
            &opening.salt,
            &opening.value,
        ),
        leaf_index: opening.leaf_index,
        siblings: opening.siblings.clone(),
    }
}

/// That `inclusions` place exactly `expected`, each once, in ascending
/// order of name: the presentation confirms nothing more and leaves
/// nothing out.
fn check_attested(inclusions: &[FieldInclusion], expected: &[String]) -> Result<(), ConsentError> {
    let mut expected: Vec<&str> = expected.iter().map(String::as_str).collect();
    expected.sort_unstable();
    let named: Vec<&str> = inclusions.iter().map(|i| i.name.as_str()).collect();
    if named != expected {
        return Err(ConsentError::Presentation(format!(
            "the confirmed fields are {named:?}, not {expected:?}"
        )));
    }
    Ok(())
}

/// That `openings` open exactly `expected`, each once, in ascending order
/// of name: the presentation names nothing more and leaves nothing out.
fn check_presented(openings: &[FieldOpening], expected: &[String]) -> Result<(), ConsentError> {
    let mut expected: Vec<&str> = expected.iter().map(String::as_str).collect();
    expected.sort_unstable();
    let named: Vec<&str> = openings.iter().map(|o| o.name.as_str()).collect();
    if named != expected {
        return Err(ConsentError::Presentation(format!(
            "the presented values are {named:?}, not {expected:?}"
        )));
    }
    Ok(())
}

/// The context binding a presentation's CSRF value: the operation and
/// revision, the approved disclosure's revision it presents and the names
/// presented. A disclosure replaced since makes it stale.
fn presentation_context(
    id: AuthorizationOperationId,
    revision: u64,
    held_revision: u64,
    names: &[String],
) -> Vec<u8> {
    let mut context = csrf_context(id, revision);
    context.extend_from_slice(b":present:");
    context.extend_from_slice(&held_revision.to_be_bytes());
    for name in names {
        context.push(0);
        context.extend_from_slice(name.as_bytes());
    }
    context
}

/// Whether `submitted` is the holder's `recorded` decision: both denials, or
/// an approval naming exactly the claims the review decided, each once, with
/// the recorded sharing for a claim with a choice and no sharing for one the
/// review showed without a value, and accepting the invitation exactly when
/// it was accepted. A claim the review did not show, or one it
/// showed left out, makes another decision. Read from the recorded decision
/// alone, never the Profile now.
fn same_choices(recorded: &AuthorizationDecision, submitted: &SubmittedDecision) -> bool {
    match (recorded, submitted) {
        (AuthorizationDecision::Deny, SubmittedDecision::Deny) => true,
        (
            AuthorizationDecision::Present {
                presented,
                attested,
            },
            SubmittedDecision::Present {
                presented: submitted,
                attested: submitted_attested,
            },
        ) => presented == submitted && attested == submitted_attested,
        (
            AuthorizationDecision::Approve {
                choices,
                disclosed_only,
                absent,
                presented,
                attested,
                invitation,
            },
            SubmittedDecision::Approve {
                choices: submitted,
                presented: submitted_presented,
                attested: submitted_attested,
                link_invitation,
            },
        ) => {
            if presented != submitted_presented
                || attested != submitted_attested
                || (*invitation == InvitationDecision::Accepted) != *link_invitation
            {
                return false;
            }
            let decided = choices
                .iter()
                .chain(disclosed_only)
                .map(|c| (c.name.as_str(), c.sharing))
                .chain(
                    absent
                        .iter()
                        .map(|name| (name.as_str(), ClaimSharing::None)),
                );
            let mut count = 0;
            for (name, sharing) in decided {
                count += 1;
                let mut named = submitted.iter().filter(|(n, _)| n == name);
                match (named.next(), named.next()) {
                    (Some((_, given)), None) if *given == sharing => {}
                    _ => return false,
                }
            }
            // Every submitted name is one of them: none beyond the review.
            submitted.len() == count
        }
        _ => false,
    }
}

/// The approval's choices against `requests`, the reviewed claim requests,
/// and `shown`, the values the review showed for them in the same order: one
/// choice per request, each one the request admits, sharing only a claim
/// with a value; nothing else. Each shared choice carries its shown value.
/// Beside them, the names of the claims shown without a value, which offer
/// no choice.
fn reviewed_choices(
    requests: &[ClaimRequest],
    shown: &[(String, Option<DisclosedValue>)],
    unavailable: &[String],
    mut submitted: Vec<(String, ClaimSharing)>,
) -> Result<(Vec<ClaimChoice>, Vec<String>), ConsentError> {
    let mut choices = Vec::with_capacity(requests.len());
    let mut absent = Vec::new();
    for (request, (_, value)) in requests.iter().zip(shown) {
        let at = submitted
            .iter()
            .position(|(name, _)| *name == request.claim_name)
            .ok_or_else(|| ConsentError::Choice(request.claim_name.clone()))?;
        let (name, sharing) = submitted.swap_remove(at);
        // A verification its owner cannot prove offered no choice, as a
        // claim without a value: its absence, never a refusal.
        let value = if unavailable.contains(&name) {
            &None
        } else {
            value
        };
        if !allowed_sharing(request, value.is_some()).contains(&sharing) {
            return Err(ConsentError::Choice(name));
        }
        // A claim the Profile has no value for offered no choice: not
        // sharing it is no refusal, so it records nothing and is reviewed
        // once a value exists (consent-flow.md, OIDC scope requests).
        if value.is_none() {
            absent.push(name);
            continue;
        }
        choices.push(ClaimChoice {
            name,
            claim_type: request.claim_type,
            requires_verification: request.requires_verification,
            sharing,
            disclosed: (sharing != ClaimSharing::None)
                .then(|| value.clone())
                .flatten(),
        });
    }
    if let Some((name, _)) = submitted.into_iter().next() {
        return Err(ConsentError::Choice(name));
    }
    Ok((choices, absent))
}

#[cfg(test)]
mod tests;
