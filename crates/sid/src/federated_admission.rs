// SPDX-License-Identifier: AGPL-3.0-only
//! Who a returned federated entry signs in, and whether it is let in.
//!
//! In plain words: a browser came back from another SID installation with
//! that installation's word that it signed somebody in. Two kinds of
//! identity can come back.
//!
//! One of this organization's own Profiles, returning through the authority
//! the installation's provisioning set: its organization confirmed
//! beforehand which Profile that subject is, and it signs in as that
//! Profile.
//!
//! An identity this organization did not issue: someone's own (a Personal
//! Profile), or one another organization gave its employee (that
//! organization's Corporate Profile). The organization decides in its login
//! settings whether it admits either kind at all. When it does, the visitor
//! must show that the identity is really theirs for this one sign-in: the
//! issuer's token alone is not that proof. Only then does the installation
//! keep a record of its own for the visitor, and that record grants nothing
//! by itself.

use std::time::SystemTime;

use sid_authn::federated_entry::Returned;
use sid_core::models::admitted_disclosure::{
    AdmittedDisclosure, AdmittedValue, AdmittedVerification, FieldEvidence, KeptClaim, MergeError,
    Merged, Presented, PresentedUse, SourceAuthority,
};
use sid_core::models::consent::ClaimRequest;
use sid_core::models::{
    ActorFence, AuditEntry, ClientRegistration, ConnectionOwner, EnrollmentGate, EntryConnection,
    InvitationConfirmation, InviteId, InviteReceiver, OidcIssuer, OrgId, Origin, PresentedInvite,
    PrincipalAssignmentFence, PrincipalType, Profile, ProfileId, StatusPolicy,
    federated_subject_value,
};
use sid_fed::binding_passport::{AssuranceLevel, Passport};
use sid_fed::invitation_notice::{ExpectedConfirmation, ReceivingSite};
use sid_fed::presentation::Expected;
use sid_fed::recipient::{PresentedIdentities, RecipientError};
use sid_plugin::storage::StorageBackend;
use uuid::Uuid;

use crate::federated_record::{
    Creation, Record, RecordError, assigned_binding, existing_record, record_of,
};

/// The origin of the accepted `passport` at the recipient `organization`,
/// decided by the organization the passport names as its source; `Ok(None)`
/// for a passport the organization's own authority issued, which is not an
/// outside identity. A source that is no organization id names no origin at
/// all.
fn origin(passport: &Passport, organization: OrgId) -> Result<Option<Origin>, Refused> {
    let source = passport
        .source_org
        .map(|uuid| OrgId::from_uuid(uuid).map_err(|_| Refused::NotAdmitted))
        .transpose()?;
    Ok(Origin::of(source, organization))
}

/// Why a returned entry signs nobody in.
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    /// The issuer's subject is not a Binding.
    #[error("the subject the issuer signed in is no Binding")]
    NoBinding,
    /// The organization admits no outside identity of this kind.
    #[error("the organization's login settings do not admit this identity")]
    NotAdmitted,
    /// The issuer returned no presentation: its token alone proves no
    /// holder.
    #[error("the sign-in carried no presentation of the identity")]
    NoPresentation,
    /// The presentation is not its holder's answer to this sign-in, or its
    /// passport is not accepted.
    #[error("the presentation is refused: {0}")]
    Presentation(RecipientError),
    /// The presentation certifies another identity than the one the issuer
    /// signed in.
    #[error("the presentation is of another identity than the one signed in")]
    AnotherIdentity,
    /// The connection is registered for one organization, and the Corporate
    /// Profile presented through it is another's.
    #[error("the Corporate Profile is of another organization than the connection's")]
    AnotherSource,
    /// The passport is the organization's own: its holder signs in through
    /// the assignment the organization confirmed, never as an outside one.
    #[error("the identity is the organization's own")]
    Own,
    /// The presentation does not prove a claim the entry requires: the
    /// holder refused it, the source holds no value, or it came without its
    /// proof.
    #[error("the presentation does not disclose the required claim {0}")]
    RequiredNotDisclosed(String),
    /// The presentation discloses a value the entry did not ask for, or
    /// states a disclosure decision for an entry that asked for nothing.
    #[error("the presentation discloses beyond what the entry asked for")]
    BeyondRequest,
    /// What the presentation discloses contradicts what this identity's
    /// earlier entries proved for the same revision, or is more than a
    /// snapshot keeps.
    #[error("the disclosure does not join the kept snapshot: {0}")]
    Disclosure(MergeError),
    /// The connection the entry went through was disabled, changed or
    /// removed since the entry used it: nothing is completed through it.
    #[error("the entry connection was withdrawn or changed")]
    ConnectionChanged,
    /// The subject the issuer named is already the subject another account
    /// of this installation is issued under: one subject never names two
    /// identities to the installation's applications.
    #[error("the received subject is already issued for another account")]
    SubjectHeld,
    /// The identity has no account here, and the installation's registration
    /// switch or enrollment policy does not let it register by entering.
    #[error("the identity may not register here: {0}")]
    NotEnrolled(RecordError),
    /// A dependency could not answer; the same return may be retried.
    #[error("not decided now: {0}")]
    Unavailable(String),
    /// The holder's own answer referred to the held answer the entry
    /// offered, lost or replaced here since: no field is proven and nothing
    /// is admitted anew. The identity's existing record, still admitted by
    /// the settings in force, lets the host repeat an operation that already
    /// committed; otherwise the host starts a fresh entry.
    #[error("the held answer the entry offered is no longer held")]
    HeldAnswerLost(Option<Box<LostAnswer>>),
}

/// The existing account a return whose held answer was lost names, under
/// the settings in force: only a committed operation is repeated for it.
#[derive(Debug)]
pub struct LostAnswer {
    pub record: Record,
    /// The login-policy epoch the admission was decided under.
    pub fence: Option<ActorFence>,
}

impl Refused {
    /// Whether the same return may be retried: nothing was refused.
    pub const fn retryable(&self) -> bool {
        matches!(self, Self::Unavailable(_))
    }
}

fn unavailable(e: impl std::fmt::Display) -> Refused {
    Refused::Unavailable(e.to_string())
}

/// What a returned entry carries for the admission of an outside identity.
#[derive(Debug, Clone, Copy)]
pub struct Pending<'a> {
    /// The presentation the issuer returned, as received.
    pub presentation: Option<&'a [u8]>,
    /// The issuing installation's participant certificate and its issuers
    /// (DER) the issuer returned beside the presentation, as received; empty
    /// when it returned none.
    pub issuer_site: Option<&'a sid_core::models::SiteEnrollment>,
    /// The entry's one-time challenge.
    pub challenge: &'a str,
    /// The verifier context the entry was started for.
    pub verifier_context: &'a str,
    /// The claims the entry asked the issuer for.
    pub claims: &'a [ClaimRequest],
    /// The signed request of the entry as it offered a held answer (its
    /// payload); none when it offered none.
    pub condition: Option<&'a [u8]>,
    /// The use this installation's entry continued (a digest of its local
    /// client and resource); none when the entry continued no application.
    pub use_scope: Option<[u8; 32]>,
    /// Whether the installation takes registrations now: with the switch
    /// off an identity without an account here gets none.
    pub registration_enabled: bool,
    /// The invitation the entry named, with the confirmation returned for
    /// it; none when the entry named none or nothing was confirmed.
    pub invitation: Option<ReturnedInvitation<'a>>,
}

/// An invitation of this installation an entry named and the confirmation,
/// as received, that it was delivered to the holder signed in.
#[derive(Debug, Clone, Copy)]
pub struct ReturnedInvitation<'a> {
    pub id: InviteId,
    pub confirmation: &'a InvitationConfirmation,
    /// The digest of the request signed for this entry.
    pub request: [u8; 32],
}

impl<'a> From<&'a Returned> for Pending<'a> {
    fn from(returned: &'a Returned) -> Self {
        Self {
            presentation: returned.presentation.as_deref(),
            issuer_site: returned.issuer_site.as_ref(),
            challenge: &returned.challenge,
            verifier_context: &returned.verifier_context,
            claims: &returned.requested.claims,
            condition: returned.condition.as_deref(),
            use_scope: None,
            registration_enabled: false,
            invitation: match (
                returned.requested.invitation,
                &returned.invitation_confirmation,
                returned.signed,
            ) {
                (Some(id), Some(confirmation), Some(request)) => Some(ReturnedInvitation {
                    id,
                    confirmation,
                    request,
                }),
                _ => None,
            },
        }
    }
}

/// `invitation`, as the invitation the registration of the Binding `subject`
/// presents: only when the authority this installation told of it confirmed
/// that this very holder is the one it was delivered to. The platform
/// confirms its own users' Personal Profiles, by the token it signed them in
/// with; an organization's site confirms only that organization's, by its own
/// signature over this sign-in, whoever carried it here. Anything else
/// confirms nothing and the entry goes on without an invitation; whether the
/// invitation still stands is decided where it is used.
async fn confirmed_invite(
    storage: &dyn StorageBackend,
    identities: &dyn PresentedIdentities,
    connection: &EntryConnection,
    (subject, source): (Uuid, Option<SourceAuthority>),
    invitation: ReturnedInvitation<'_>,
    policy: &StatusPolicy,
    at: SystemTime,
) -> Result<Option<PresentedInvite>, Refused> {
    let Some(receiver) = storage
        .get_invite(invitation.id)
        .await
        .map_err(unavailable)?
        .and_then(|invite| invite.receiver)
    else {
        return Ok(None);
    };
    let confirmed = match (receiver, invitation.confirmation, source) {
        (InviteReceiver::Platform, InvitationConfirmation::Issuer(named), None) => {
            // The issuer that signs in identities of more than one origin.
            connection.client_registration == ClientRegistration::FederationSite
                && connection.source.is_none()
                && *named == invitation.id
        }
        (
            InviteReceiver::Site { organization, site },
            InvitationConfirmation::Site(jws),
            Some(source),
        ) if source.organization == organization => {
            let expected = ExpectedConfirmation {
                receiver: ReceivingSite { organization, site },
                invitation: invitation.id.into_uuid(),
                binding: subject,
                request: invitation.request,
            };
            match identities
                .accept_invitation_confirmation(jws, &expected, policy, at)
                .await
            {
                Ok(()) => true,
                // The evidence to decide on is missing now, not refused.
                Err(e) if e.undecided() => return Err(unavailable(e)),
                Err(e) => {
                    tracing::warn!(
                        invitation = %invitation.id,
                        error = %e,
                        "federated entry: the invitation's confirmation is refused"
                    );
                    false
                }
            }
        }
        _ => false,
    };
    Ok(confirmed.then_some(PresentedInvite::ConfirmedHolder(invitation.id)))
}

/// The use scope of an entry continuing the authorization of the local
/// client `client_id` for the resource `resource`: a digest kept only at
/// this installation, never sent.
pub fn use_scope(client_id: &str, resource: Option<&str>) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    digest.update(b"sid-recipient-use/v1");
    digest.update((client_id.len() as u64).to_be_bytes());
    digest.update(client_id.as_bytes());
    match resource {
        Some(resource) => {
            digest.update([1]);
            digest.update((resource.len() as u64).to_be_bytes());
            digest.update(resource.as_bytes());
        }
        None => digest.update([0]),
    }
    digest.finalize().into()
}

/// Whether `connection` leads to the source of a kept answer: `source`, the
/// organization and the authority that issued it, or none for a Personal
/// one. An issuer that signs in identities of more than one origin, the
/// platform, leads to every source: it answers for Personal Profiles, and
/// finds the issuing installation by that authority for an organization's.
/// An organization's own connection leads only to the installation that
/// holds the authority, an earlier generation of it included: neither
/// another organization nor a sibling installation of the same one is told
/// of the copy. The route the answer was first delivered over decides
/// nothing. `Err` when it cannot be established now.
pub(crate) async fn leads_to(
    identities: &dyn PresentedIdentities,
    connection: &EntryConnection,
    source: Option<SourceAuthority>,
) -> Result<bool, String> {
    if connection.client_registration != ClientRegistration::FederationSite {
        return Ok(false);
    }
    match (connection.source, source) {
        (None, _) => Ok(true),
        (Some(registered), Some(source)) if Uuid::from(registered) == source.organization => {
            identities
                .holds_authority(&connection.issuer, &source.certificate)
                .await
        }
        _ => Ok(false),
    }
}

/// The held answer a new entry through `connection` may offer for the use
/// `scope`, handed to the entry signer as it is: only when this
/// installation's session `session`, one the caller found may still
/// authorize an application, is an admitted outside identity's by its
/// confirmed assignment, its kept snapshot holds a decision for that use,
/// and the connection leads to that answer's source. None otherwise (no such
/// session, nothing held, another installation, or one that cannot be told
/// from another now): the delivery is then ordinary. An offer decides
/// nothing: the issuer still authenticates, and the holder may answer in
/// full or choose another permitted Profile.
pub async fn held_offer(
    storage: &dyn StorageBackend,
    identities: &dyn PresentedIdentities,
    connection: &EntryConnection,
    session: Option<&sid_core::models::Session>,
    scope: Option<[u8; 32]>,
) -> Result<Option<sid_fed::held_disclosure::HeldAnswer>, Refused> {
    let (Some(session), Some(scope)) = (session, scope) else {
        return Ok(None);
    };
    let principals = storage
        .get_principals_by_profile(session.profile_id)
        .await
        .map_err(unavailable)?;
    let Some(subject) = principals
        .iter()
        .find_map(|p| assigned_binding(p, session.profile_id))
    else {
        return Ok(None);
    };
    let Some(kept) = storage
        .admitted_disclosure(session.profile_id)
        .await
        .map_err(unavailable)?
    else {
        return Ok(None);
    };
    let Some(held) = held_answer(&kept, subject, scope) else {
        return Ok(None);
    };
    match leads_to(identities, connection, held.source).await {
        Ok(leads) => Ok(leads.then_some(held)),
        Err(reason) => {
            tracing::warn!(
                connection = %connection.handle,
                %reason,
                "the issuing installation is not established, the held answer is not offered"
            );
            Ok(None)
        }
    }
}

/// The answer `kept` holds for the Binding `binding` as the use `scope`
/// received it, rebuilt from its exact evidence: the decision and refusals
/// of that use alone, whole only for the request it was last delivered
/// whole for. None when that use holds no decision of this revision.
pub fn held_answer(
    kept: &AdmittedDisclosure,
    binding: Uuid,
    scope: [u8; 32],
) -> Option<sid_fed::held_disclosure::HeldAnswer> {
    use sid_fed::held_disclosure::{ClaimTerms, HeldAnswer};
    let decision = kept.decisions.iter().find(|d| d.scope == scope)?;
    let terms = |claims: &[sid_core::models::admitted_disclosure::KeptClaim]| {
        claims
            .iter()
            .map(|c| ClaimTerms {
                name: c.name.clone(),
                attestation: c.attestation,
                requires_verification: c.requires_verification,
            })
            .collect::<Vec<_>>()
    };
    let entry = |bytes: &Option<Vec<u8>>| {
        bytes
            .as_deref()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(bytes).ok())
    };
    let mut held = HeldAnswer {
        source: kept.source,
        binding,
        revision: kept.revision,
        complete: kept.complete && decision.whole_for.is_some(),
        root: kept.root,
        answered: decision.whole_for.as_deref().map(terms).unwrap_or_default(),
        declined: terms(&decision.declined),
        disclosed_fields: serde_json::Map::new(),
        attestations: serde_json::Map::new(),
        confirmations: serde_json::Map::new(),
    };
    for field in &kept.values {
        if let Some(opening) = entry(&field.evidence.disclosed) {
            held.disclosed_fields.insert(field.name.clone(), opening);
        }
        if let Some(verification) = entry(&field.evidence.attested) {
            held.attestations.insert(field.name.clone(), verification);
        }
        if let Some(confirmation) = entry(&field.evidence.confirmed) {
            held.confirmations.insert(field.name.clone(), confirmation);
        }
    }
    Some(held)
}

/// Who a returned entry signs in and what its session commits under.
#[derive(Debug, Clone)]
pub struct Resolved {
    pub profile: Profile,
    /// The assignment of the issuer's subject to `profile`.
    pub assignment: PrincipalAssignmentFence,
    /// The login settings an outside identity was admitted under: its
    /// session commits only while no settings write moved them on. None for
    /// the organization's own Profile, which the settings do not decide.
    pub admission: Option<ActorFence>,
    /// The subject resolved one of the organization's own Profiles by its
    /// confirmed assignment, not an admitted outside identity.
    pub own_profile: bool,
    /// What the admitted outside identity's presentation decided to
    /// disclose, kept with its local reference once its session commits
    /// ([`keep_disclosure`]); none for identity alone and for the
    /// organization's own Profile.
    pub disclosure: Option<Presented>,
    /// The claims of the entry the holder explicitly declined, checked
    /// against its request ([`Admitted::declined`]); empty for identity
    /// alone and for the organization's own Profile.
    pub declined: Vec<String>,
    /// The kept snapshot an answer by reference was resolved against
    /// ([`Admitted::held_from`]), which the session's commit holds to.
    pub held_from: Option<AdmittedDisclosure>,
    /// The invite confirmed to be this holder's ([`Admitted::invitation`]),
    /// which the session keeps.
    pub invitation: Option<InviteId>,
}

/// The Profile the entry `returned` through `connection` signs in at the
/// installation issuer `issuer`, with the assignment its session commits
/// under.
///
/// A subject the organization assigned to one of its own Profiles resolves
/// to it on the issuer's evidence alone, and only through the provisioned
/// authority: a connection an administrator registered never reaches those
/// assignments. Any other subject is an identity the organization did not
/// issue, admitted on every entry only through [`admit`], whether or not
/// its record exists yet; its first entry creates that record only while
/// `registration_enabled` and as the enrollment policy allows.
#[allow(clippy::too_many_arguments)] // what one return is decided on
pub async fn resolve(
    storage: &dyn StorageBackend,
    identities: &dyn PresentedIdentities,
    issuer: &OidcIssuer,
    connection: &EntryConnection,
    returned: &Returned,
    use_scope: Option<[u8; 32]>,
    registration_enabled: bool,
    at: SystemTime,
) -> Result<Resolved, Refused> {
    // The subject is the recipient Binding the issuer signs the holder in
    // as, in the canonical form its assignment was recorded under.
    let subject = Uuid::parse_str(&returned.subject).map_err(|_| Refused::NoBinding)?;
    if connection.owner == ConnectionOwner::Provisioning {
        let principal = storage
            .get_principal_by_value(
                PrincipalType::FederatedSubject,
                &federated_subject_value(&connection.issuer, &subject.to_string()),
            )
            .await
            .map_err(unavailable)?;
        // The assignment the session commits under: retired or moved before
        // the commit, nothing is signed in.
        if let Some(assignment) = principal.as_ref().and_then(PrincipalAssignmentFence::of) {
            let profile = storage
                .get_profile(assignment.profile)
                .await
                .map_err(unavailable)?
                .ok_or(Refused::NotAdmitted)?;
            if profile.profile_type.is_local() {
                return Ok(Resolved {
                    profile,
                    assignment,
                    admission: None,
                    own_profile: true,
                    disclosure: None,
                    declined: Vec::new(),
                    held_from: None,
                    invitation: None,
                });
            }
        }
    }
    let admitted = admit(
        storage,
        identities,
        issuer.recipient_org,
        connection,
        subject,
        Pending {
            use_scope,
            registration_enabled,
            ..returned.into()
        },
        at,
    )
    .await?;
    let disclosure = admitted.presented();
    Ok(Resolved {
        profile: admitted.record.profile,
        assignment: admitted.record.assignment,
        admission: admitted.fence,
        own_profile: false,
        disclosure,
        declined: admitted.declined,
        held_from: admitted.held_from,
        invitation: admitted.invitation,
    })
}

/// An admitted outside identity: its record and the login settings it was
/// admitted under.
#[derive(Debug, Clone)]
pub struct Admitted {
    pub record: Record,
    /// The login-policy epoch read before the settings this admission was
    /// decided on; none while no settings were ever written.
    pub fence: Option<ActorFence>,
    /// The fields the holder disclosed in the accepted presentation, each
    /// proven in the Profile its passport certifies; none for identity alone.
    pub disclosed: Vec<sid_fed::disclosure::DisclosedField>,
    /// The fields' source evidence, each verified with its signer: a
    /// confirmation alone or a disclosed value's verification.
    pub attested: Vec<sid_fed::presentation::VerifiedAttestation>,
    /// The disclosure decision those fields come from, as the holder
    /// signed it; none for identity alone.
    pub disclosure: Option<sid_fed::presentation::DisclosureDecision>,
    /// The optional claims the holder explicitly declined for this entry,
    /// in its request's order, checked against it: a refusal, never a
    /// missing value. OIDC claims omit them like any undisclosed field.
    pub declined: Vec<String>,
    /// The Profile root the accepted passport certifies.
    pub root: [u8; 32],
    /// The assurance level the accepted passport states.
    pub assurance: AssuranceLevel,
    /// The organization the accepted passport names as its source, with the
    /// authority it was issued under; none for a Personal Binding.
    pub source: Option<SourceAuthority>,
    /// The exact evidence the presentation carried inline, kept with the
    /// snapshot once the session commits; none for a reference or identity
    /// alone.
    pub held: Option<sid_fed::held_disclosure::HeldAnswer>,
    /// The claims the entry asked, with their terms.
    pub asked: Vec<ClaimRequest>,
    /// The use the entry continued; none when it continued no application.
    pub use_scope: Option<[u8; 32]>,
    /// The kept snapshot an answer by reference was resolved against, which
    /// the session's commit holds to; none for an answer carried inline.
    pub held_from: Option<AdmittedDisclosure>,
    /// The invite the entry named, once the identity's own authority
    /// confirmed that it was delivered to this holder.
    pub invitation: Option<InviteId>,
}

impl Admitted {
    /// What the presentation decided to disclose, as the recipient keeps it:
    /// the proven values, each with its source's verification when one was
    /// verified with it, and the fields confirmed without their value, in
    /// name order under the signed decision; none for identity alone.
    pub fn presented(&self) -> Option<Presented> {
        let decision = self.disclosure.as_ref()?;
        let verification = |a: &sid_fed::presentation::VerifiedAttestation| AdmittedVerification {
            method: a.method.clone(),
            assurance_level: a.assurance_level.clone(),
            verified_at: a.verified_at,
            valid_until: a.valid_until,
        };
        // Each field's exact evidence, in the slot of its form, as the
        // presentation carried it inline.
        let evidence = |name: &str| {
            let bytes = |map: &serde_json::Map<String, serde_json::Value>| {
                map.get(name)
                    .and_then(|entry| serde_json::to_vec(entry).ok())
            };
            self.held
                .as_ref()
                .map(|held| FieldEvidence {
                    disclosed: bytes(&held.disclosed_fields),
                    attested: bytes(&held.attestations),
                    confirmed: bytes(&held.confirmations),
                })
                .unwrap_or_default()
        };
        let mut values: Vec<AdmittedValue> = self
            .disclosed
            .iter()
            .map(|field| AdmittedValue {
                schema_version: field.schema_version.clone(),
                name: field.name.clone(),
                value: Some(field.value.clone()),
                verification: self
                    .attested
                    .iter()
                    .find(|a| !a.alone && a.name == field.name)
                    .map(verification),
                evidence: evidence(&field.name),
            })
            .chain(
                self.attested
                    .iter()
                    .filter(|a| a.alone)
                    .map(|a| AdmittedValue {
                        schema_version: a.schema_version.clone(),
                        name: a.name.clone(),
                        value: None,
                        verification: Some(verification(a)),
                        evidence: evidence(&a.name),
                    }),
            )
            .collect();
        values.sort_by(|a, b| a.name.cmp(&b.name));
        let decided = self.use_scope.map(|scope| PresentedUse {
            scope,
            asked: self.asked.iter().map(KeptClaim::from).collect(),
            declined: self
                .declined
                .iter()
                .filter_map(|name| self.asked.iter().find(|c| c.claim_name == *name))
                .map(KeptClaim::from)
                .collect(),
        });
        Some(Presented {
            revision: decision.revision,
            complete: decision.complete,
            root: self.root,
            assurance: self.assurance as u8,
            values,
            decision: decided,
            source: self.source,
            by_reference: decision.reuse.is_some(),
        })
    }
}

/// Attempts to keep a disclosure while concurrent admissions of the same
/// identity keep theirs: each lost attempt merges again with what won.
const KEEP_ATTEMPTS: usize = 4;

/// Keep `presented`, what an admitted outside identity's committed sign-in
/// disclosed, with its local reference `local_reference`, merged with what
/// is kept by [`AdmittedDisclosure::merge`]. Called only once the session
/// committed: a refused or unfinished sign-in keeps nothing. A repeat of
/// the same completion keeps nothing new, so a lost response repeats it
/// safely.
pub async fn keep_disclosure(
    storage: &dyn StorageBackend,
    local_reference: ProfileId,
    presented: &Presented,
) -> Result<(), Refused> {
    for _ in 0..KEEP_ATTEMPTS {
        let kept = storage
            .admitted_disclosure(local_reference)
            .await
            .map_err(unavailable)?;
        let next =
            match AdmittedDisclosure::merge(local_reference, kept.as_ref(), presented.clone()) {
                Ok(Merged::Kept) => return Ok(()),
                Ok(Merged::Replaced(next)) => next,
                // The session of an answer by reference committed while its
                // snapshot held (the commit is fenced on it); a replacement
                // kept since then stands, and the reference adds nothing to it.
                Err(MergeError::ReferenceLost) if presented.by_reference => return Ok(()),
                Err(e) => return Err(Refused::Disclosure(e)),
            };
        let ctx = AuditEntry::system(
            "federated_entry.keep_disclosure",
            format!("profile/{local_reference}"),
        )
        .with_metadata(serde_json::json!({
            "revision": next.revision,
            "complete": next.complete,
        }))
        .into();
        if storage
            .set_admitted_disclosure(&next, kept.as_ref(), ctx)
            .await
            .map_err(unavailable)?
        {
            return Ok(());
        }
    }
    Err(unavailable("the kept disclosure kept changing"))
}

/// Admit the outside identity the issuer of `connection` signed in as
/// `subject` on the entry `returned`, for the recipient `organization`: its
/// login settings admit some outside identity, the presentation is the
/// holder's answer to exactly this entry, it certifies that same subject,
/// a Corporate Profile is of the organization the connection is registered
/// for, the settings admit its origin, and then its record is found or
/// created.
pub async fn admit(
    storage: &dyn StorageBackend,
    identities: &dyn PresentedIdentities,
    organization: OrgId,
    connection: &EntryConnection,
    subject: Uuid,
    returned: Pending<'_>,
    at: SystemTime,
) -> Result<Admitted, Refused> {
    // Every settings write moves the epoch on: read before the settings, it
    // holds the session commit to them. A write in between moves it past
    // this read, which then fences the commit.
    let fence = storage
        .export_login_policy_epoch()
        .await
        .map_err(unavailable)?
        .map(|epoch| ActorFence::LoginPolicy { epoch });
    // The connection as the entry used it, read again after the epoch: a
    // change or removal that landed meanwhile refuses here, and one landing
    // later moves the epoch past this read and fences the commit.
    let current = storage
        .entry_connection(connection.handle)
        .await
        .map_err(unavailable)?;
    if !current.is_some_and(|c| c.enabled && c.revision == connection.revision) {
        return Err(Refused::ConnectionChanged);
    }
    let settings = crate::login_settings::in_force(storage)
        .await
        .map_err(unavailable)?;
    // Nothing is verified for an organization that admits nobody.
    if !settings.admits_federated_sign_in() {
        return Err(Refused::NotAdmitted);
    }
    let presentation = returned.presentation.ok_or(Refused::NoPresentation)?;
    // The held answer the entry offered, read again now from this identity's
    // kept snapshot for the use it continued: a copy lost or replaced since
    // the offer names no answer, and a reference to it cannot complete.
    let HeldCondition {
        condition,
        assignment: held_under,
        kept: held_from,
    } = match (returned.condition, returned.use_scope) {
        (Some(offered), Some(scope)) => held_condition(storage, subject, offered, scope).await?,
        _ => HeldCondition::default(),
    };
    let expected = Expected {
        recipient: organization.into(),
        // The token's subject and the passport's Binding are one identity,
        // decided before any held copy is looked at.
        binding: Some(subject),
        challenge: returned.challenge,
        domain: returned.verifier_context,
        // The acceptance answers exactly what the entry asked: a missing
        // required value or anything beyond the request is refused there,
        // before any record exists.
        claims: returned.claims,
        condition: condition.as_ref(),
    };
    // Verified under the platform intermediates this installation holds:
    // admitting an outside identity needs no organization authority of its
    // own. What must be known of withdrawals is the installation's stored
    // policy, read with the settings for this completion: an issuer that
    // cannot be reached never makes it more permissive.
    let accepted_presentation = match identities
        .accept_presentation(
            presentation,
            returned.issuer_site,
            &expected,
            &settings.status_policy,
            at,
        )
        .await
    {
        // The held answer the entry offered is lost: the identity stands
        // only where it is already recorded and still admitted, for the
        // host to repeat what committed. No record is created here.
        Err(sid_fed::recipient::RecipientError::HeldAnswerLost(accepted)) => {
            let origin = admitted_origin(&accepted.passport, organization, connection, &settings)?;
            let existing = existing_record(storage, subject)
                .await
                .map_err(record_refusal)?
                .map(|record| record.of_origin(origin))
                .transpose()
                .map_err(record_refusal)?;
            return Err(Refused::HeldAnswerLost(
                existing.map(|record| Box::new(LostAnswer { record, fence })),
            ));
        }
        other => other,
    };
    let sid_fed::recipient::AcceptedPresentation {
        accepted,
        disclosed,
        attested,
        disclosure,
        declined,
        held,
        signers,
    } = accepted_presentation.map_err(|e| {
        use sid_fed::presentation::PresentationError;
        use sid_fed::recipient::RecipientError;
        match e {
            // The evidence to decide on is missing now, not refused.
            e if e.undecided() => unavailable(e),
            RecipientError::Presentation(PresentationError::AnotherIdentity) => {
                Refused::AnotherIdentity
            }
            RecipientError::Presentation(PresentationError::RequiredNotDisclosed(claim)) => {
                Refused::RequiredNotDisclosed(claim)
            }
            RecipientError::Presentation(PresentationError::BeyondRequest) => {
                Refused::BeyondRequest
            }
            e => Refused::Presentation(e),
        }
    })?;
    let origin = admitted_origin(&accepted.passport, organization, connection, &settings)?;
    // The record of the admission says what was known of withdrawals and
    // under which policy: stale or unknown status the policy admitted is
    // never recorded as shown good.
    let ctx = AuditEntry::system("federated_entry.admit", format!("subject/{subject}"))
        .with_metadata(serde_json::json!({
            "status_policy": settings.status_policy,
            "issuer_status": accepted.issuer,
            "authorities_status": accepted.authorities,
            // Each field signer's status as it was known, under the same
            // policy: an offline allowance for a field is recorded too.
            "field_signers": signers
                .iter()
                .map(|(name, standing)| serde_json::json!({
                    "field": name,
                    "issuer_status": standing.issuer,
                    "authorities_status": standing.authorities,
                }))
                .collect::<Vec<_>>(),
        }))
        .into();
    // An answer by reference completes only for the assignment its held
    // answer was read under: one retired or moved since is refused, never
    // recreated as a new account nor taken for a lost copy. Every entry,
    // identity alone included, holds to the origin the record was admitted
    // from.
    let by_reference = disclosure.as_ref().is_some_and(|d| d.reuse.is_some());
    // Also for an identity recorded before: it registers nothing, and may
    // still accept the invitation.
    let invite = match returned.invitation {
        Some(invitation) => {
            confirmed_invite(
                storage,
                identities,
                connection,
                (subject, accepted.source),
                invitation,
                &settings.status_policy,
                at,
            )
            .await?
        }
        None => None,
    };
    let invitation = match &invite {
        Some(PresentedInvite::ConfirmedHolder(id)) => Some(*id),
        _ => None,
    };
    let record = if by_reference {
        existing_record(storage, subject)
            .await
            .map_err(record_refusal)?
            .filter(|record| Some(record.assignment) == held_under)
            .ok_or(Refused::NotAdmitted)?
            .of_origin(origin)
            .map_err(record_refusal)?
    } else {
        let creation = if returned.registration_enabled {
            Creation::SelfRegistration(EnrollmentGate {
                email: verified_email(&disclosed, &attested).map(str::to_owned),
                invite,
            })
        } else {
            Creation::Closed
        };
        record_of(storage, &connection.issuer, subject, origin, creation, ctx)
            .await
            .map_err(record_refusal)?
    };
    let admitted = Admitted {
        // The kept snapshot an answer by reference was resolved against:
        // its session commits only while that snapshot is unchanged.
        held_from: held_from.filter(|_| by_reference),
        record,
        fence,
        disclosed,
        attested,
        disclosure,
        declined,
        root: accepted.passport.merkle_root,
        assurance: accepted.passport.assurance_level,
        source: accepted.source,
        held,
        asked: returned.claims.to_vec(),
        use_scope: returned.use_scope,
        invitation,
    };
    // A presentation contradicting what this identity's earlier entries
    // proved for the same revision signs nothing in; one that only repeats
    // or adds within it goes on, and is kept once its session commits.
    if let Some(presented) = admitted.presented() {
        // An answer by reference is checked against the snapshot it was
        // resolved against, already read; an inline answer reads what is
        // kept now.
        let read;
        let kept = match &admitted.held_from {
            Some(held) => Some(held),
            None => {
                read = storage
                    .admitted_disclosure(admitted.record.profile.id)
                    .await
                    .map_err(unavailable)?;
                read.as_ref()
            }
        };
        match AdmittedDisclosure::merge(admitted.record.profile.id, kept, presented) {
            Ok(_) => {}
            // A reference to a form the kept revision lost since the offer:
            // the identity stands for its existing record, the fields do not.
            Err(MergeError::ReferenceLost) => {
                return Err(Refused::HeldAnswerLost(Some(Box::new(LostAnswer {
                    record: admitted.record,
                    fence: admitted.fence,
                }))));
            }
            Err(e) => return Err(Refused::Disclosure(e)),
        }
    }
    Ok(admitted)
}

/// The email address the presentation disclosed to this installation with its
/// source's verification of that very value: the one evidence a policy that
/// restricts the address's domain accepts. A value nobody verified, or the
/// confirmation that some address is verified, shows no domain.
fn verified_email<'a>(
    disclosed: &'a [sid_fed::disclosure::DisclosedField],
    attested: &[sid_fed::presentation::VerifiedAttestation],
) -> Option<&'a str> {
    let verified = attested.iter().any(|a| !a.alone && a.name == "email");
    disclosed
        .iter()
        .find(|field| verified && field.name == "email")
        .map(|field| field.value.as_str())
}

/// The refusal for a record that cannot be had: another origin than the
/// record keeps is another source, never a rewrite.
fn record_refusal(e: RecordError) -> Refused {
    match e {
        RecordError::OwnProfile => Refused::Own,
        RecordError::SubjectHeld => Refused::SubjectHeld,
        RecordError::AnotherOrigin => Refused::AnotherSource,
        RecordError::RegistrationClosed | RecordError::NotEnrolled(_) => Refused::NotEnrolled(e),
        RecordError::Released | RecordError::Storage(_) => unavailable(e),
    }
}

/// The admission rules the settings in force apply to the accepted
/// `passport`, by the organization it names: a Corporate Profile is admitted
/// only from a source the recipient named, whatever the Personal switch
/// says, and a connection registered for one organization brings in no
/// other organization's Corporate Profile, though the settings name it.
fn admitted_origin(
    passport: &Passport,
    organization: OrgId,
    connection: &EntryConnection,
    settings: &sid_core::models::LoginSettings,
) -> Result<Origin, Refused> {
    let origin = origin(passport, organization)?.ok_or(Refused::Own)?;
    if let (Some(registered), Origin::Corporate(source)) = (connection.source, origin)
        && registered != source
    {
        return Err(Refused::AnotherSource);
    }
    if !settings.admits(origin) {
        return Err(Refused::NotAdmitted);
    }
    Ok(origin)
}

/// The condition the entry offered in `offered` (its signed request's
/// payload), with the answer the identity of the Binding `subject` holds
/// now for the use `scope`. The offer stays when that answer is gone
/// (the reference, snapshot or use decision lost since), so a reference to
/// it is told apart as a lost copy, not as one never asked for.
async fn held_condition(
    storage: &dyn StorageBackend,
    subject: Uuid,
    offered: &[u8],
    scope: [u8; 32],
) -> Result<HeldCondition, Refused> {
    let Ok(request) = sid_fed::disclosure_request::DisclosureRequest::read(offered) else {
        return Ok(HeldCondition::default());
    };
    let (held, assignment, kept) = held_now(storage, subject, scope).await?;
    Ok(HeldCondition {
        condition: Some(sid_fed::held_disclosure::Condition { request, held }),
        assignment,
        kept,
    })
}

/// The offered condition as read for a return, with the assignment and the
/// kept snapshot the held answer was read from: an answer by reference
/// completes only for that same assignment, and its session commits only
/// while that snapshot is unchanged.
#[derive(Default)]
struct HeldCondition {
    condition: Option<sid_fed::held_disclosure::Condition>,
    assignment: Option<PrincipalAssignmentFence>,
    kept: Option<AdmittedDisclosure>,
}

/// The answer the identity of the Binding `subject` holds now for the use
/// `scope`, if any, with the assignment and kept snapshot it was read from:
/// a candidate only, until the entry's presentation is accepted and names
/// the record's own origin.
async fn held_now(
    storage: &dyn StorageBackend,
    subject: Uuid,
    scope: [u8; 32],
) -> Result<
    (
        Option<sid_fed::held_disclosure::HeldAnswer>,
        Option<PrincipalAssignmentFence>,
        Option<AdmittedDisclosure>,
    ),
    Refused,
> {
    let reference = match existing_record(storage, subject).await {
        Ok(Some(record)) => record.assignment,
        Err(RecordError::Storage(e)) => return Err(unavailable(e)),
        // Nothing is held; whether the identity itself is refused is decided
        // once its presentation is accepted.
        Ok(None) | Err(_) => return Ok((None, None, None)),
    };
    let kept = storage
        .admitted_disclosure(reference.profile)
        .await
        .map_err(unavailable)?;
    Ok((
        kept.as_ref()
            .and_then(|kept| held_answer(kept, subject, scope)),
        Some(reference),
        kept,
    ))
}

#[cfg(test)]
mod tests;
