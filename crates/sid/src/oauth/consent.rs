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
use sid_core::models::{
    AuditEntry, AuthorizationDecision, AuthorizationOperation, AuthorizationOperationId,
    AuthorizationStatus, BrowserCsrfToken, ClaimChoice, ClaimLevel, ClaimRequest, ClaimSharing,
    ClaimSubscription, ClaimType, ConsentRecord, DecisionOutcome, DisclosedValue, MutationContext,
    OAuth2Client, OidcIssuer, Session,
};
use sid_proto::sid::v1::common;

use super::OAuth;
use super::authorization::operation_continuation;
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
    /// For a review whose approval presents values to a federation site:
    /// the root of the version reviewed, and the opening of each value the
    /// site's request asks for. None otherwise.
    pub presentable: Option<([u8; 32], Vec<FieldOpening>)>,
    /// For an operation awaiting a presentation: the held disclosure the
    /// holder's client presents. Nothing else of the review applies then.
    pub presentation: Option<crate::oauth::HeldPresentation>,
    /// The value a decision on this revision and these shown values carries.
    pub csrf: [u8; 64],
}

use sid_core::models::binding_disclosure::FieldOpening;

/// An operation's durable state, with the issuer continuation while its
/// outcome is yet to be delivered.
pub struct FlowView {
    pub operation: AuthorizationOperation,
    pub continuation: Option<url::Url>,
}

/// What was submitted on an operation: the user's decision (per claim, the
/// sharing chosen, with the openings of the values presented to a
/// federation site), or, for an operation awaiting a presentation, only the
/// openings of the held values.
pub enum SubmittedDecision {
    Approve {
        choices: Vec<(String, ClaimSharing)>,
        presented: Vec<FieldOpening>,
    },
    Deny,
    Present(Vec<FieldOpening>),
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
    /// The reviewed version's root and the opening of each value of it the
    /// site's request asks for: what an approval presents.
    presentable: Option<([u8; 32], Vec<FieldOpening>)>,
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
/// reviewed version and approved revision. A value changed, or a consent
/// disconnected or revoked, after the review no longer matches.
fn shown_context(
    id: AuthorizationOperationId,
    revision: u64,
    reviewed: &Reviewed,
    held: Option<&ConsentRecord>,
) -> Vec<u8> {
    let mut context = csrf_context(id, revision);
    context.extend_from_slice(&held_context(held));
    match &reviewed.basis {
        None => context.push(0),
        Some(basis) => {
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
            let Some(updates) = current.subscribed_delivery_from(&current_values) else {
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
    /// to consent again) replaces nothing: a consent to the client is no
    /// change of what the recipient holds.
    async fn reviewed(
        &self,
        issuer: &OidcIssuer,
        client: &OAuth2Client,
        operation: &AuthorizationOperation,
    ) -> Result<Reviewed, ConsentError> {
        let values = self.current_values(operation.profile_id).await?;
        let owner = self
            .evidence_owner(issuer)
            .filter(|_| !operation.claim_requests.is_empty());
        let Some(owner) = owner else {
            return Ok(Reviewed {
                requests: operation.claim_requests.clone(),
                shown: operation.shown(&values),
                basis: None,
                presentable: None,
            });
        };
        // The composition and the revision come from one read of the
        // approved disclosure: a replacement committed since the operation
        // was held is what this review replaces.
        let held = self
            .approved_disclosure(operation.profile_id, client)
            .await?;
        let revision = held.as_ref().map_or(0, |held| held.revision);
        let version = owner
            .review(operation.profile_id, issuer.recipient_org, held.as_ref())
            .await
            .map_err(|e| match e {
                crate::oauth::PresentationRefused::Denied(reason) => {
                    tracing::info!(%reason, "no review for this recipient");
                    ConsentError::NotFound
                }
                crate::oauth::PresentationRefused::Unavailable(cause) => {
                    ConsentError::Store(SidError::Unavailable(cause))
                }
            })?;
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
        // Only the values the site's request asks for and this source can
        // present bare are opened for the holder's client.
        let presented = presented_names(operation);
        let openings: Vec<FieldOpening> = version
            .openings
            .into_iter()
            .filter(|o| presented.contains(&o.name))
            .collect();
        Ok(Reviewed {
            requests,
            shown,
            basis: Some(ReviewBasis {
                source: version.source,
                revision,
            }),
            presentable: Some((version.root, openings)),
        })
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
        let approved: Vec<_> = operation.approved_consent(None, choices).grants;
        let absent_names: Vec<String> = absent.iter().map(|r| r.claim_name.clone()).collect();
        let sealed = owner
            .seal(crate::oauth::ApprovalToSeal {
                profile: operation.profile_id,
                recipient: issuer.recipient_org,
                source: &basis.source,
                approved: &approved,
                absent: &absent_names,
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
    /// approved disclosure as committed, opened by its owner for exactly the
    /// values the holder's consent presents to the site's request now, and
    /// those names in ascending order. A consent changed so that nothing is
    /// presented any more leaves nothing to present here.
    async fn held_presentation(
        &self,
        issuer: &OidcIssuer,
        client: &OAuth2Client,
        operation: &AuthorizationOperation,
    ) -> Result<(crate::oauth::HeldPresentation, Vec<String>), ConsentError> {
        let owner = self.evidence_owner(issuer).ok_or(ConsentError::NotFound)?;
        let (held, granted) = self.presented_from(client, operation).await?;
        let presentation = owner
            .held_presentation(operation.profile_id, issuer.recipient_org, &held, &granted)
            .await
            .map_err(|e| match e {
                crate::oauth::PresentationRefused::Denied(reason) => {
                    tracing::info!(%reason, "no presentation for this recipient");
                    ConsentError::NotFound
                }
                crate::oauth::PresentationRefused::Unavailable(cause) => {
                    ConsentError::Store(SidError::Unavailable(cause))
                }
            })?;
        // The recipient's latest disclosure decides what is presented: a value
        // the client's grant still names but a later whole replacement refused
        // is omitted, and a required one refuses the entry. The owner opens
        // nothing beyond what was asked.
        let names: Vec<String> = presentation.shared.iter().map(|o| o.name.clone()).collect();
        if names.iter().any(|name| !granted.contains(name)) {
            return Err(ConsentError::Presentation(
                "the held disclosure opens a value not asked for".into(),
            ));
        }
        let required_refused = operation.site_request.as_deref().is_some_and(|requested| {
            requested.iter().any(|r| {
                r.level == sid_core::models::ClaimLevel::Required
                    && granted.contains(&r.claim_name)
                    && !names.contains(&r.claim_name)
            })
        });
        if required_refused {
            tracing::info!(
                client = %client.client_id,
                "the latest disclosure refuses a required claim of the site's request"
            );
            return Err(ConsentError::NotFound);
        }
        Ok((presentation, names))
    }

    /// The recipient's approved disclosure `operation` presents from and the
    /// names of the values the holder's consent presents to the site's
    /// request now, in ascending order; when none is presented any more,
    /// there is nothing to present.
    async fn presented_from(
        &self,
        client: &OAuth2Client,
        operation: &AuthorizationOperation,
    ) -> Result<
        (
            sid_core::models::binding_disclosure::ApprovedBindingDisclosure,
            Vec<String>,
        ),
        ConsentError,
    > {
        let requested = operation
            .site_request
            .as_deref()
            .ok_or(ConsentError::NotFound)?;
        let consent = self
            .storage
            .get_consent_by_client(operation.profile_id, &operation.client_id)
            .await?;
        let disclosure = Self::site_disclosure(consent.as_ref(), &client.client_id, requested)
            .map_err(|_| ConsentError::NotFound)?
            .ok_or(ConsentError::NotFound)?;
        let mut names: Vec<String> = disclosure
            .presented
            .iter()
            .map(|g| g.claim_name.clone())
            .collect();
        if names.is_empty() {
            return Err(ConsentError::NotFound);
        }
        names.sort_unstable();
        let held = self
            .approved_disclosure(operation.profile_id, client)
            .await?
            .ok_or(ConsentError::NotFound)?;
        Ok((held, names))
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
                presentation: Some(presentation),
                operation,
            });
        }
        let reviewed = self.reviewed(issuer, &client, &operation).await?;
        let held = self
            .storage
            .get_consent_by_client(operation.profile_id, &operation.client_id)
            .await?;
        // Two values: one authenticates this session, operation and
        // revision; the other also binds what this review showed and the
        // consent it was built on, so a value changed, or a consent
        // disconnected or revoked, before the decision makes it stale rather
        // than approve another disclosure or restore an ended grant. For a
        // foreign recipient it binds the reviewed version and the approved
        // disclosure's revision too.
        csrf[32..].copy_from_slice(&BrowserCsrf::bound(
            &token,
            &shown_context(operation.id, operation.revision, &reviewed, held.as_ref()),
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
            presentation: None,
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
        let presents = matches!(decision, SubmittedDecision::Present(_));
        if matches!(
            operation.status,
            AuthorizationStatus::AwaitingConsent | AuthorizationStatus::AwaitingPresentation
        ) && presents != (operation.status == AuthorizationStatus::AwaitingPresentation)
        {
            return Err(ConsentError::NotThisStep);
        }
        let (decision, shown, held, replacement) = match decision {
            SubmittedDecision::Deny => (AuthorizationDecision::Deny, Vec::new(), None, None),
            // The held disclosure, presented as it stands: bound to the same
            // revision and names its review showed, and exactly those
            // values. Nothing is granted or replaced.
            SubmittedDecision::Present(presented) => {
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
                check_presented(&presented, &names)?;
                // Each value opened exactly as the owner opens the held
                // revision: nothing else is presented.
                if presented != held.shared {
                    return Err(ConsentError::Presentation(
                        "a value is not opened as the held disclosure opens it".into(),
                    ));
                }
                (
                    AuthorizationDecision::Present { presented },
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
            SubmittedDecision::Approve { choices, presented } => {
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
                if !BrowserCsrf::bound_matches(
                    content,
                    &token,
                    &shown_context(id, revision, &reviewed, held.as_ref()),
                ) {
                    return Err(ConsentError::Stale);
                }
                let (reviewed_all, absent) =
                    reviewed_choices(&reviewed.requests, &reviewed.shown, choices)?;
                // The values this approval presents to the site, each opened
                // by the holder's client exactly as the review opened it.
                let presents: Vec<String> = match &reviewed.presentable {
                    None => Vec::new(),
                    Some(_) => {
                        let asked = presented_names(&operation);
                        reviewed_all
                            .iter()
                            .filter(|c| c.sharing != ClaimSharing::None && asked.contains(&c.name))
                            .map(|c| c.name.clone())
                            .collect()
                    }
                };
                check_presented(&presented, &presents)?;
                if let Some((_, shown_openings)) = &reviewed.presentable
                    && let Some(other) = presented.iter().find(|o| !shown_openings.contains(o))
                {
                    return Err(ConsentError::Presentation(format!(
                        "{} is not opened as the review opened it",
                        other.name
                    )));
                }
                let replacement = match reviewed.basis {
                    None => None,
                    // The absent claims with the conditions the review showed.
                    Some(basis) => Some(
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
                    ),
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
                    },
                    reviewed.shown,
                    held,
                    replacement,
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
                replacement.as_ref(),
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

/// The claims of `operation`'s site request this source presents bare: the
/// values an approval may present to the site.
fn presented_names(operation: &AuthorizationOperation) -> Vec<String> {
    operation
        .site_request
        .iter()
        .flatten()
        .filter(|r| super::authorization::provable(r))
        .map(|r| r.claim_name.clone())
        .collect()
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
/// review showed without a value. A claim the review did not show, or one it
/// showed left out, makes another decision. Read from the recorded decision
/// alone, never the Profile now.
fn same_choices(recorded: &AuthorizationDecision, submitted: &SubmittedDecision) -> bool {
    match (recorded, submitted) {
        (AuthorizationDecision::Deny, SubmittedDecision::Deny) => true,
        (AuthorizationDecision::Present { presented }, SubmittedDecision::Present(submitted)) => {
            presented == submitted
        }
        (
            AuthorizationDecision::Approve {
                choices,
                disclosed_only,
                absent,
                presented,
            },
            SubmittedDecision::Approve {
                choices: submitted,
                presented: submitted_presented,
            },
        ) => {
            if presented != submitted_presented {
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
