// SPDX-License-Identifier: AGPL-3.0-only
//! The browser authorization consent interaction over gRPC
//! (ux/branding-theming.md, authorization consent API): the typed form of
//! the engine's review, decision and state, called by this authority's
//! sign-in page with the IdP session cookie. Every answer is `no-store`.

use std::sync::Arc;

use sid::account::{DeliveredInvitation, SentTo};
use sid::oauth::consent::{ConsentReview, FlowView, Submission, SubmittedDecision};
use sid_authn::registered_client::{claim_request_to_wire, level_to_wire};
use sid_core::models::binding_disclosure::{FieldInclusion as Inclusion, FieldOpening as Opening};
use sid_core::models::consent::allowed_sharing;
use sid_core::models::{
    AuthorizationOperationId, AuthorizationStatus, ClaimSharing as Sharing, ClaimType,
};
use sid_proto::sid::v1::authn::auth_flow_service_server::AuthFlowService;
use sid_proto::sid::v1::authn::{
    AuthorizationStep, ClaimSharing, ConsentClaim, ConsentDecision, ConsentDetails, FieldInclusion,
    FieldOpening, FlowState, GetConsentRequest, GetFlowStateRequest, HeldPresentation,
    InvitationLink, SubmitConsentRequest, invitation_link::Destination,
};
use sid_proto::sid::v1::ids::AuthorizationOperationId as WireOperationId;
use tonic::{Request, Response, Status};

use super::auth_service::AuthServiceImpl;

pub struct AuthFlowServiceImpl {
    auth: Arc<AuthServiceImpl>,
}

impl AuthFlowServiceImpl {
    pub fn new(auth: Arc<AuthServiceImpl>) -> Self {
        Self { auth }
    }
}

/// The operation a request names; an absent or malformed id names none.
#[allow(clippy::result_large_err)]
fn operation_of(id: Option<&WireOperationId>) -> Result<AuthorizationOperationId, Status> {
    super::convert::wire_id(id, "operation_id")
}

fn wire_operation(id: AuthorizationOperationId) -> WireOperationId {
    WireOperationId::from(id)
}

/// `message` answered with `Cache-Control: no-store` (consent-flow.md: the
/// interaction's answers carry session-bound review data).
fn no_store<T>(message: T) -> Result<Response<T>, Status> {
    let mut response = Response::new(message);
    response.metadata_mut().insert(
        "cache-control",
        tonic::metadata::MetadataValue::from_static("no-store"),
    );
    Ok(response)
}

fn wire_sharing(sharing: Sharing) -> ClaimSharing {
    match sharing {
        Sharing::None => ClaimSharing::None,
        Sharing::Static => ClaimSharing::Static,
        Sharing::Subscribed => ClaimSharing::Subscribed,
    }
}

fn wire_opening(opening: &Opening) -> FieldOpening {
    FieldOpening {
        name: opening.name.clone(),
        schema_version: opening.schema_version.clone(),
        value: opening.value.clone(),
        salt: opening.salt.to_vec(),
        leaf_index: opening.leaf_index,
        siblings: opening.siblings.iter().map(|s| s.to_vec()).collect(),
    }
}

/// An opening as the browser sent it: a salt and every sibling of 32 bytes.
#[allow(clippy::result_large_err)]
fn opening_of(wire: &FieldOpening) -> Result<Opening, Status> {
    let refuse =
        |what: &'static str| sid_infra::grpc_error::refuse::invalid_field("presented", what);
    let hash = |bytes: &[u8]| <[u8; 32]>::try_from(bytes).map_err(|_| refuse("32-byte hashes"));
    Ok(Opening {
        name: wire.name.clone(),
        schema_version: wire.schema_version.clone(),
        value: wire.value.clone(),
        salt: hash(&wire.salt)?,
        leaf_index: wire.leaf_index,
        siblings: wire
            .siblings
            .iter()
            .map(|s| hash(s))
            .collect::<Result<_, _>>()?,
    })
}

fn wire_inclusion(inclusion: &Inclusion) -> FieldInclusion {
    FieldInclusion {
        name: inclusion.name.clone(),
        schema_version: inclusion.schema_version.clone(),
        commitment: inclusion.commitment.to_vec(),
        leaf_index: inclusion.leaf_index,
        siblings: inclusion.siblings.iter().map(|s| s.to_vec()).collect(),
    }
}

/// A field's place as the browser sent it: a commitment and every sibling
/// of 32 bytes.
#[allow(clippy::result_large_err)]
fn inclusion_of(wire: &FieldInclusion) -> Result<Inclusion, Status> {
    let refuse =
        |what: &'static str| sid_infra::grpc_error::refuse::invalid_field("attested", what);
    let hash = |bytes: &[u8]| <[u8; 32]>::try_from(bytes).map_err(|_| refuse("32-byte hashes"));
    Ok(Inclusion {
        name: wire.name.clone(),
        schema_version: wire.schema_version.clone(),
        commitment: hash(&wire.commitment)?,
        leaf_index: wire.leaf_index,
        siblings: wire
            .siblings
            .iter()
            .map(|s| hash(s))
            .collect::<Result<_, _>>()?,
    })
}

fn details(review: ConsentReview) -> ConsentDetails {
    // Only the operation says which it awaits: a review of the client alone
    // shows the held disclosure too.
    let step = match review.operation.status {
        AuthorizationStatus::AwaitingPresentation => AuthorizationStep::AwaitingPresentation,
        _ => AuthorizationStep::AwaitingConsent,
    };
    let (root, openings, inclusions) = review
        .presentable
        .as_ref()
        .map(|p| {
            (
                p.root.to_vec(),
                p.openings.as_slice(),
                p.inclusions.as_slice(),
            )
        })
        .unwrap_or_default();
    // A federation site's review: a confirmation without the value is
    // presented by its place, never by a value, and can be approved only
    // where the source can place it.
    let federated = review.presentable.is_some();
    ConsentDetails {
        step: step as i32,
        root,
        presentation: review.presentation.as_ref().map(|held| HeldPresentation {
            revision: held.revision,
            root: held.root.to_vec(),
            shared: held.shared.iter().map(wire_opening).collect(),
            attested: held.attested.iter().map(wire_inclusion).collect(),
        }),
        operation_id: Some(wire_operation(review.operation.id)),
        revision: review.operation.revision,
        csrf_token: review.csrf.to_vec(),
        issuer: review.issuer,
        client_id: review.client.client_id.clone(),
        client_name: review.client.client_name.clone(),
        resource: review.resource,
        scopes: review.operation.scopes.clone(),
        claims: review
            .requests
            .iter()
            .zip(&review.shown)
            .map(|(request, (_, shown))| {
                let inclusion = inclusions.iter().find(|i| i.name == request.claim_name);
                let placed = federated && request.claim_type == ClaimType::Attestation;
                // A verification its evidence owner cannot prove is offered
                // no sharing, as a claim without a value.
                let provable = !review.unavailable.contains(&request.claim_name);
                ConsentClaim {
                    name: request.claim_name.clone(),
                    level: level_to_wire(request.level) as i32,
                    r#type: claim_request_to_wire(request).r#type,
                    justification: request.justification.clone(),
                    allowed: allowed_sharing(
                        request,
                        provable
                            && if placed {
                                inclusion.is_some()
                            } else {
                                shown.is_some()
                            },
                    )
                    .into_iter()
                    .map(|s| wire_sharing(s) as i32)
                    .collect(),
                    // An ordinary client's attestation discloses only whether
                    // the value was verified: `true` or `false`. A federation
                    // site's carries no value at all.
                    // An unprovable verification shows no value either: the
                    // page reads it as unavailable, not as a value to decide.
                    value: shown.as_ref().filter(|_| !placed && provable).map(
                        |shown| match request.claim_type {
                            ClaimType::Data => shown.value.clone(),
                            ClaimType::Attestation => shown.verified.unwrap_or(false).to_string(),
                        },
                    ),
                    opening: openings
                        .iter()
                        .find(|o| o.name == request.claim_name)
                        .map(wire_opening),
                    inclusion: inclusion.map(wire_inclusion),
                    // What the verified request asks: the value together with
                    // its source's verification. It does not say one exists.
                    requires_verification: request.claim_type == ClaimType::Data
                        && request.requires_verification,
                }
            })
            .collect(),
        identity_display_name: review.identity,
        expires_at: Some(prost_types::Timestamp {
            seconds: review.operation.expires_at.as_second(),
            nanos: review.operation.expires_at.subsec_nanosecond(),
        }),
        invitation: review.invitation.map(|asked| wire_invitation(*asked)),
    }
}

fn wire_invitation(invitation: DeliveredInvitation) -> InvitationLink {
    let shown = invitation.shown;
    InvitationLink {
        site_name: shown.site_name,
        application_name: shown.application_name.unwrap_or_default(),
        display: shown.display.map(sid::account::display_to_proto),
        destination: Some(match invitation.sent_to {
            SentTo::Email(email) => Destination::Email(email),
            SentTo::Username(username) => Destination::Username(username),
        }),
    }
}

fn state(view: FlowView) -> FlowState {
    let step = match view.operation.status {
        AuthorizationStatus::AwaitingConsent => AuthorizationStep::AwaitingConsent,
        AuthorizationStatus::AwaitingPresentation => AuthorizationStep::AwaitingPresentation,
        AuthorizationStatus::Approved => AuthorizationStep::Approved,
        AuthorizationStatus::Presented => AuthorizationStep::Presented,
        AuthorizationStatus::Denied => AuthorizationStep::Denied,
        AuthorizationStatus::Completed => AuthorizationStep::Completed,
        AuthorizationStatus::Expired => AuthorizationStep::Expired,
    };
    // Past its lifetime it waits for nothing, whatever it last recorded.
    let step = if view.continuation.is_none()
        && matches!(
            step,
            AuthorizationStep::AwaitingConsent
                | AuthorizationStep::AwaitingPresentation
                | AuthorizationStep::Approved
                | AuthorizationStep::Presented
                | AuthorizationStep::Denied
        )
        && view.operation.is_expired_at(jiff::Timestamp::now())
    {
        AuthorizationStep::Expired
    } else {
        step
    };
    FlowState {
        operation_id: Some(wire_operation(view.operation.id)),
        step: step as i32,
        continuation_uri: view.continuation.map(String::from),
    }
}

/// What a submission carries: a decision, or, with the decision left
/// unspecified, a presentation of the held disclosure. An unspecified
/// sharing is a malformed request, not a choice.
#[allow(clippy::result_large_err)]
fn submitted(request: &SubmitConsentRequest) -> Result<SubmittedDecision, Status> {
    let refuse = |field: &'static str, what: &'static str| {
        sid_infra::grpc_error::refuse::invalid_field(field, what)
    };
    let presented = request
        .presented
        .iter()
        .map(opening_of)
        .collect::<Result<Vec<_>, _>>()?;
    let attested = request
        .attested
        .iter()
        .map(inclusion_of)
        .collect::<Result<Vec<_>, _>>()?;
    match ConsentDecision::try_from(request.decision) {
        Ok(ConsentDecision::Deny) => Ok(SubmittedDecision::Deny),
        Ok(ConsentDecision::Approve) => {
            let choices = request
                .choices
                .iter()
                .map(|choice| {
                    let sharing = match ClaimSharing::try_from(choice.sharing) {
                        Ok(ClaimSharing::None) => Sharing::None,
                        Ok(ClaimSharing::Static) => Sharing::Static,
                        Ok(ClaimSharing::Subscribed) => Sharing::Subscribed,
                        _ => return Err(refuse("choices.sharing", "a sharing choice")),
                    };
                    Ok((choice.name.clone(), sharing))
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(SubmittedDecision::Approve {
                choices,
                presented,
                attested,
                link_invitation: request.link_invitation,
            })
        }
        Ok(ConsentDecision::Unspecified) => Ok(SubmittedDecision::Present {
            presented,
            attested,
        }),
        Err(_) => Err(refuse("decision", "approve, deny, or a presentation")),
    }
}

#[tonic::async_trait]
impl AuthFlowService for AuthFlowServiceImpl {
    async fn get_consent(
        &self,
        request: Request<GetConsentRequest>,
    ) -> Result<Response<ConsentDetails>, Status> {
        let operation = operation_of(request.get_ref().operation_id.as_ref())?;
        let review = self
            .auth
            .review_consent(request.metadata(), request.extensions().get(), operation)
            .await?;
        no_store(details(review))
    }

    async fn submit_consent(
        &self,
        request: Request<SubmitConsentRequest>,
    ) -> Result<Response<FlowState>, Status> {
        let message = request.get_ref();
        let submission = Submission {
            operation: operation_of(message.operation_id.as_ref())?,
            revision: message.revision,
            csrf: message.csrf_token.clone(),
            decision: submitted(message)?,
        };
        let view = self
            .auth
            .submit_consent(request.metadata(), request.extensions().get(), submission)
            .await?;
        no_store(state(view))
    }

    async fn get_flow_state(
        &self,
        request: Request<GetFlowStateRequest>,
    ) -> Result<Response<FlowState>, Status> {
        let operation = operation_of(request.get_ref().operation_id.as_ref())?;
        let view = self
            .auth
            .flow_state(request.metadata(), request.extensions().get(), operation)
            .await?;
        no_store(state(view))
    }
}
