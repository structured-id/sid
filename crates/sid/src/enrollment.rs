// SPDX-License-Identifier: AGPL-3.0-only
//! Enrollment: the policy in force (the one an administrator stored, else the
//! defaults), invite codes and registration statistics. The same operations for the service and an
//! embedding application. The policy is read from the store on every use,
//! so every replica applies a change at once.

use std::sync::Arc;

use prost::Message;
use sid_authn::caller::{Caller, CallerError};
use sid_authn::delegated_auth::DelegatedGrant;
use sid_authn::operation::{CommandError, Effect, KeyedCommand, OperationError};
use sid_core::Error as SidError;
use sid_core::models::{
    ApplicationPayload, AuditEntry, BoundPage, EnrollmentMode, EnrollmentPolicy, Invite,
    InviteAddressee, InviteCreator, InviteDisplay, InviteFilter, InviteId, InviteStatus,
    MAX_APPLICATION_PAYLOAD, MAX_INVITE_LABEL, MachineUserId, MutationContext, NewWork,
    OperationContext, PagePurpose, PrincipalType, ProfileId, SecurityPolicy, generate_invite_code,
    is_full_domain, validate_corporate_login,
};
use sid_plugin::storage::StorageBackend;
use sid_proto::keyed::admin::enrollment_service as keyed;
use sid_proto::sid::v1::admin as v1;
use tracing::info;

use crate::action_pages::{ActionPages, PageError};
use crate::email_provider::MailSettings;
use crate::invitation_notice::InvitationNotices;
use crate::paging::{next_page, page_limit, page_offset};
use crate::wire::{FieldError, stored_id, to_timestamp, wire_id};

/// Invites one bulk request creates at most.
const MAX_BULK_INVITES: u32 = 100;

/// The largest use limit an invite stores (a signed 32-bit column).
pub const MAX_INVITE_USES: u32 = i32::MAX as u32;

/// The stored policy, or the defaults while none is stored.
pub async fn stored_or_default(storage: &dyn StorageBackend) -> sid_core::Result<EnrollmentPolicy> {
    Ok(storage
        .enrollment_policy()
        .await?
        .unwrap_or_else(|| SecurityPolicy::ce_default().enrollment))
}

/// Why an administrator's policy is not stored.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// Domain-restricted enrollment without any domain would admit no one
    /// while looking configured.
    #[error("a domain-restricted policy needs at least one allowed domain")]
    NoDomain,
    /// An allowed domain that is not a domain name.
    #[error("{0:?} is not a domain name")]
    BadDomain(String),
    /// A default use limit above what an invite can store.
    #[error("the default invite use limit is at most {MAX_INVITE_USES}")]
    TooManyUses,
    /// A default expiry later than any representable time.
    #[error("the default invite expiry is too far in the future")]
    ExpiryTooFar,
}

/// When an invite created at `now` expires under a default of `hours`
/// (0: never); `None` when that time cannot be represented.
pub fn default_expiry(now: jiff::Timestamp, hours: u32) -> Option<Option<jiff::Timestamp>> {
    match core::num::NonZeroU32::new(hours) {
        None => Some(None),
        Some(hours) => sid_core::enrollment::expiry_after(now, hours).map(Some),
    }
}

/// `policy` as it is stored: allowed domains trimmed, lowercased and without
/// repeats (registration compares them case-insensitively). Refused when it
/// leaves a domain-restricted mode without a usable domain, or sets a default
/// use limit no invite can hold.
pub fn validated(mut policy: EnrollmentPolicy) -> Result<EnrollmentPolicy, Refusal> {
    if policy.invite.default_max_uses > MAX_INVITE_USES {
        return Err(Refusal::TooManyUses);
    }
    if default_expiry(jiff::Timestamp::now(), policy.invite.default_expiry_hours).is_none() {
        return Err(Refusal::ExpiryTooFar);
    }
    let mut domains = Vec::with_capacity(policy.allowed_domains.len());
    for domain in &policy.allowed_domains {
        let domain = domain.trim().to_ascii_lowercase();
        if !sid_core::models::is_host_name(&domain) {
            return Err(Refusal::BadDomain(domain));
        }
        if !domains.contains(&domain) {
            domains.push(domain);
        }
    }
    if policy.mode == EnrollmentMode::DomainRestricted && domains.is_empty() {
        return Err(Refusal::NoDomain);
    }
    policy.allowed_domains = domains;
    Ok(policy)
}

/// Why an enrollment operation was refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum EnrollmentError {
    /// The caller is not admitted.
    #[error(transparent)]
    Caller(#[from] CallerError),
    /// The keyed command conflicts, is refused its period or its outcome is
    /// unknown.
    #[error(transparent)]
    Operation(#[from] OperationError),
    /// The store failed.
    #[error("store: {0}")]
    Store(#[from] SidError),
    /// A failure of this installation (a broken invariant); its cause is in
    /// the log, not the refusal.
    #[error("internal error")]
    Internal,
    /// A required field is absent.
    #[error("{0} is required")]
    MissingField(&'static str),
    /// A field holds a value the operation does not take.
    #[error("{field}: {reason}")]
    InvalidField { field: &'static str, reason: String },
    #[error("invite {0} not found")]
    InviteNotFound(InviteId),
    /// The sign-in accepted no invitation, or its result is no longer given
    /// back: the same answer for every cause.
    #[error("this sign-in accepted no invitation")]
    NothingAccepted,
    /// The named part of the installation the delivery needs is not set up.
    #[error("{0} is not configured")]
    NotConfigured(&'static str),
    /// No page opens the link of the invite a request asks for.
    #[error(transparent)]
    Page(#[from] PageError),
    /// The installation's federation site could not invite.
    #[error(transparent)]
    Site(#[from] crate::federation_site::FederationSiteError),
}

impl From<EnrollmentError> for Effect<EnrollmentError> {
    fn from(e: EnrollmentError) -> Self {
        Self::Refused(e)
    }
}

impl From<CommandError<EnrollmentError>> for EnrollmentError {
    fn from(e: CommandError<EnrollmentError>) -> Self {
        e.refusal()
    }
}

impl From<FieldError> for EnrollmentError {
    fn from(FieldError { field, reason }: FieldError) -> Self {
        Self::InvalidField { field, reason }
    }
}

fn invalid_field(field: &'static str, reason: impl Into<String>) -> EnrollmentError {
    EnrollmentError::InvalidField {
        field,
        reason: reason.into(),
    }
}

/// An internal failure of `operation`: logged with its cause.
fn internal(operation: &'static str, cause: impl std::fmt::Display) -> EnrollmentError {
    tracing::error!(operation, error = %cause, "internal failure");
    EnrollmentError::Internal
}

/// Who manages an invite: an administrator Profile, or a machine user the
/// host admitted to the invite action (a token for the enrollment API with
/// the action in its scopes and granted on that resource).
#[derive(Debug, Clone, Copy)]
pub enum Inviter {
    Administrator(ProfileId),
    Machine(MachineUserId),
}

impl Inviter {
    /// `caller` as an inviter: only an administrator manages invites.
    pub fn administrator(caller: &Caller) -> Result<Self, EnrollmentError> {
        caller.require_admin()?;
        Ok(Self::Administrator(caller.profile_id))
    }

    fn creator(self) -> InviteCreator {
        match self {
            Self::Administrator(id) => InviteCreator::Profile(id),
            Self::Machine(id) => InviteCreator::MachineUser(id),
        }
    }

    /// The audit entry of `action` on `resource` with this inviter.
    fn audit(self, action: &str, resource: String) -> AuditEntry {
        match self {
            Self::Administrator(id) => AuditEntry::admin(id.to_string(), action, resource),
            Self::Machine(id) => AuditEntry::machine(id.to_string(), action, resource),
        }
    }

    /// This inviter's command `M` of `req` under `context`: an
    /// administrator's in its Profile's namespace, a machine user's in its own.
    fn command<M: sid_proto::KeyedMethod>(
        self,
        context: OperationContext,
        req: &M::Request,
    ) -> KeyedCommand {
        match self {
            Self::Administrator(id) => KeyedCommand::by_profile::<M>(id, context, req),
            Self::Machine(id) => KeyedCommand::of::<M>(format!("machine:{id}"), context, req),
        }
    }
}

/// The data `req` attaches for its application, checked before anything is
/// created: only an application can read it back, and it is bounded.
fn application_payload(
    req: &v1::CreateInviteRequest,
) -> Result<Option<ApplicationPayload>, EnrollmentError> {
    let Some(bytes) = &req.application_payload else {
        return Ok(None);
    };
    if req.application_id.is_none() {
        return Err(invalid_field(
            "application_payload",
            "only an invite to an application carries its data",
        ));
    }
    ApplicationPayload::new(bytes.clone())
        .map(Some)
        .ok_or_else(|| {
            invalid_field(
                "application_payload",
                format!("longer than {MAX_APPLICATION_PAYLOAD} bytes"),
            )
        })
}

/// An invite expiry: a valid timestamp in the future, never replaced by
/// another value.
fn invite_expiry(
    ts: Option<prost_types::Timestamp>,
) -> Result<Option<jiff::Timestamp>, EnrollmentError> {
    ts.map(|ts| {
        crate::wire::from_timestamp(&ts)
            .filter(|at| *at > jiff::Timestamp::now())
            .ok_or_else(|| invalid_field("expires_at", "not a timestamp in the future"))
    })
    .transpose()
}

/// The listing filter of a request: an undefined status value is refused,
/// never read as "any status".
fn invite_filter(status: i32, search: &str) -> Result<InviteFilter, EnrollmentError> {
    use v1::InviteStatus as P;
    let status = match P::try_from(status) {
        Ok(P::Unspecified) => None,
        Ok(P::Active) => Some(InviteStatus::Active),
        Ok(P::Consumed) => Some(InviteStatus::Consumed),
        Ok(P::Revoked) => Some(InviteStatus::Revoked),
        Ok(P::Expired) => Some(InviteStatus::Expired),
        Err(_) => return Err(invalid_field("status", "not an invite status")),
    };
    let search = search.trim();
    Ok(InviteFilter {
        status,
        search: (!search.is_empty()).then(|| search.to_string()),
    })
}

/// The enrollment of one installation.
pub struct Enrollment {
    storage: Arc<dyn StorageBackend>,
    /// The public projection that follows the policy, when the host serves one.
    public: Option<Arc<crate::public_settings::PublicSettings>>,
    /// The pages invite links open; `None` where invites are codes only.
    pages: Option<Arc<ActionPages>>,
    /// What delivers invites to the mailboxes inviters name; `None` where the
    /// host sends no mail.
    mail: Option<InviteMail>,
    /// What notices invites to holders of usernames kept elsewhere, set once
    /// its host is assembled; unset where the build names no platform.
    notices: std::sync::OnceLock<Arc<InvitationNotices>>,
}

/// What an invite mailed to its receiver needs when it is created.
struct InviteMail {
    /// Seals the address until an attempt sends the mail.
    keys: Arc<dyn sid_keys::KeyManager>,
    provider: MailSettings,
}

impl Enrollment {
    pub fn new(storage: Arc<dyn StorageBackend>) -> Self {
        Self {
            storage,
            public: None,
            pages: None,
            mail: None,
            notices: std::sync::OnceLock::new(),
        }
    }

    /// Take invites for usernames other installations hold, noticed through
    /// `notices`; set once, a later call keeps the first. The host's
    /// [`crate::invitation_delivery::InvitationDelivery`] is given them too.
    pub fn notice_through(&self, notices: Arc<InvitationNotices>) {
        if self.notices.set(notices).is_err() {
            tracing::debug!("the invitation notices were already set");
        }
    }

    /// The same enrollment, delivering an invite to whom its inviter names:
    /// a mailbox through `provider`, a username's holder in its account as
    /// well, either sealed with `keys` until then.
    /// The host runs [`crate::invitation_delivery::InvitationDelivery`].
    #[must_use]
    pub fn with_mail(
        mut self,
        keys: Arc<dyn sid_keys::KeyManager>,
        provider: MailSettings,
    ) -> Self {
        self.mail = Some(InviteMail { keys, provider });
        self
    }

    /// The same enrollment, its invites carrying links to `pages`.
    #[must_use]
    pub fn with_pages(mut self, pages: Arc<ActionPages>) -> Self {
        self.pages = Some(pages);
        self
    }

    /// The same enrollment, serving `public` each policy it commits at once
    /// rather than at that projection's next periodic read.
    #[must_use]
    pub fn projected_to(mut self, public: Arc<crate::public_settings::PublicSettings>) -> Self {
        self.public = Some(public);
        self
    }

    /// The policy in force, as the API reports it.
    pub async fn policy_in_force(&self) -> Result<v1::EnrollmentPolicy, EnrollmentError> {
        Ok(policy_to_proto(
            &stored_or_default(self.storage.as_ref()).await?,
        ))
    }

    /// Whether the administrator claim is open: public, since the
    /// registration page asks for the claim token while it is.
    pub async fn instance_status(&self) -> Result<v1::InstanceStatus, EnrollmentError> {
        use sid_authn::admin_claim::ClaimState;
        let claim = match sid_authn::admin_claim::state(self.storage.as_ref()).await? {
            ClaimState::Open => v1::AdministratorClaim::Open,
            ClaimState::Claimed => v1::AdministratorClaim::Claimed,
            ClaimState::Unavailable => v1::AdministratorClaim::Unavailable,
        };
        Ok(v1::InstanceStatus {
            claim: claim.into(),
        })
    }

    /// Store an administrator's policy. A retry of a completed update answers
    /// with the policy it put in force and never writes it over a later
    /// update.
    pub async fn update_policy(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: v1::UpdateEnrollmentPolicyRequest,
    ) -> Result<v1::EnrollmentPolicy, EnrollmentError> {
        caller.require_admin()?;
        let command = KeyedCommand::by_profile::<keyed::UpdateEnrollmentPolicy>(
            caller.profile_id,
            operation,
            &req,
        );
        if let Some(recorded) = command.replay(&*self.storage).await? {
            return Ok(recorded);
        }
        let policy = policy_from_proto(req.policy.ok_or(EnrollmentError::MissingField("policy"))?)?;
        let policy = validated(policy).map_err(|refusal| match refusal {
            Refusal::NoDomain | Refusal::BadDomain(_) => {
                invalid_field("policy.allowed_domains", refusal.to_string())
            }
            Refusal::TooManyUses => {
                invalid_field("policy.invite.default_max_uses", refusal.to_string())
            }
            Refusal::ExpiryTooFar => {
                invalid_field("policy.invite.default_expiry_hours", refusal.to_string())
            }
        })?;
        let response = policy_to_proto(&policy);
        let ctx = MutationContext::from(AuditEntry::admin(
            caller.profile_id.to_string(),
            "enrollment_policy.update",
            "installation".to_string(),
        ))
        .with_operation(command.completion(response.encode_to_vec()));
        match self.storage.set_enrollment_policy(&policy, ctx).await {
            Ok(_) => {}
            Err(SidError::OperationCompleted(_)) => {
                let recorded = command.committed_elsewhere(&*self.storage).await?;
                return v1::EnrollmentPolicy::decode(recorded.as_slice())
                    .map_err(|e| internal("read a recorded policy", e));
            }
            // The stored mode, kept under a pin, is domain-restricted and the
            // update leaves it without a domain.
            Err(SidError::Validation(message)) => {
                return Err(invalid_field("policy.allowed_domains", message));
            }
            Err(e) => return Err(e.into()),
        }
        info!(mode = %policy.mode, "enrollment policy updated");
        if let Some(public) = &self.public
            && let Err(e) = public.refresh().await
        {
            // The policy is committed; the projection's periodic read serves it.
            tracing::warn!("public UI settings not refreshed after the policy update: {e}");
        }
        Ok(response)
    }

    /// The use limit and expiry of a new invite: those the request gives,
    /// else the stored policy's defaults (a default expiry of 0 hours is
    /// none); `never_expires` asks for no expiry and `unlimited_uses` for no
    /// use limit, whatever the defaults.
    async fn invite_terms(
        &self,
        max_uses: u32,
        unlimited_uses: bool,
        expires_at: Option<prost_types::Timestamp>,
        never_expires: bool,
    ) -> Result<(u32, Option<jiff::Timestamp>), EnrollmentError> {
        if unlimited_uses && max_uses != 0 {
            return Err(invalid_field(
                "unlimited_uses",
                "an invite with a use limit cannot also be unlimited",
            ));
        }
        if max_uses > MAX_INVITE_USES {
            return Err(invalid_field(
                "max_uses",
                format!("at most {MAX_INVITE_USES}"),
            ));
        }
        if never_expires && expires_at.is_some() {
            return Err(invalid_field(
                "never_expires",
                "an invite with an expiry cannot also never expire",
            ));
        }
        let expires_at = invite_expiry(expires_at)?;
        let defaults = stored_or_default(self.storage.as_ref()).await?.invite;
        // 0 stores no limit (Invite.max_uses).
        let max_uses = match max_uses {
            0 if unlimited_uses => 0,
            0 => defaults.default_max_uses,
            limit => limit,
        };
        let expires_at = match expires_at {
            Some(at) => Some(at),
            None if never_expires => None,
            // Stored defaults are checked when stored; one that is not
            // representable now is an inconsistency, not a client error.
            None => default_expiry(jiff::Timestamp::now(), defaults.default_expiry_hours)
                .ok_or_else(|| {
                    internal("invite expiry", "the default expiry is not representable")
                })?,
        };
        Ok((max_uses, expires_at))
    }

    /// The display name of an invite's creator, recorded with the invite for
    /// the listing search; empty for one that no longer exists.
    async fn inviter_name(&self, inviter: Inviter) -> Result<String, EnrollmentError> {
        match inviter {
            Inviter::Administrator(id) => self.profile_name(id).await,
            Inviter::Machine(id) => Ok(self
                .storage
                .get_machine_user(id)
                .await?
                .map(|m| m.display_name)
                .unwrap_or_default()),
        }
    }

    /// The display name of `id` (an invite's creator, a referrer); empty for
    /// a profile that no longer exists.
    async fn profile_name(&self, id: ProfileId) -> Result<String, EnrollmentError> {
        Ok(self
            .storage
            .get_profile(id)
            .await?
            .and_then(|p| p.formatted_name().or(p.username))
            .unwrap_or_default())
    }

    /// The stored invite `invite_id` names.
    async fn stored_invite(
        &self,
        invite_id: Option<&sid_proto::sid::v1::ids::InviteId>,
    ) -> Result<Invite, EnrollmentError> {
        let invite_id: InviteId = wire_id(invite_id, "invite_id")?;
        self.storage
            .get_invite(invite_id)
            .await?
            .ok_or(EnrollmentError::InviteNotFound(invite_id))
    }

    /// Create one invite. A retry of a completed creation answers with the
    /// invite it created and creates no second one.
    pub async fn create_invite(
        &self,
        inviter: Inviter,
        operation: OperationContext,
        req: v1::CreateInviteRequest,
    ) -> Result<v1::Invite, EnrollmentError> {
        let payload = application_payload(&req)?;
        let command = inviter.command::<keyed::CreateInvite>(operation, &req);
        let mut created = command
            .execute(&*self.storage, || async {
                let (max_uses, expires_at) = self
                    .invite_terms(
                        req.max_uses,
                        req.unlimited_uses,
                        req.expires_at,
                        req.never_expires,
                    )
                    .await?;
                let mut invite = Invite {
                    id: InviteId::generate(),
                    code: generate_invite_code(),
                    created_by: inviter.creator(),
                    created_by_name: self.inviter_name(inviter).await?,
                    metadata: req.metadata.clone().into_iter().collect(),
                    max_uses,
                    use_count: 0,
                    expires_at,
                    active: true,
                    page: self.invite_page(req.application_id.as_ref()).await?,
                    display: shown_labels(req.display.as_ref())?,
                    receiver: None,
                    addressee: None,
                    created_at: jiff::Timestamp::now(),
                };
                let response = invite_to_proto(&invite, None);
                let mut ctx =
                    MutationContext::from(inviter.audit("invite.create", invite.id.to_string()))
                        .with_operation(command.completion(response.encode_to_vec()));
                if let Some(destination) = &req.destination {
                    let (addressee, delivery) = self.delivery(&invite, destination).await?;
                    invite.addressee = Some(addressee);
                    if let Some(delivery) = delivery {
                        ctx = ctx.with_work(delivery);
                    }
                }
                match &payload {
                    Some(payload) => {
                        self.storage
                            .create_invite_with_payload(&invite, payload, ctx)
                            .await?;
                    }
                    None => {
                        self.storage
                            .create_invites(std::slice::from_ref(&invite), ctx)
                            .await?;
                    }
                }
                info!("Created invite {}", invite.id);
                Ok(response)
            })
            .await
            .map_err(CommandError::refusal)?;
        self.link_created(std::slice::from_mut(&mut created))
            .await?;
        Ok(created)
    }

    /// What the user of `grant` accepted in the sign-in it comes from, with
    /// the data the application attached, as that application knows the user.
    pub async fn accepted_invitation(
        &self,
        grant: &DelegatedGrant,
    ) -> Result<v1::AcceptedInvitation, EnrollmentError> {
        let invitation = self
            .storage
            .get_session(grant.session)
            .await?
            .and_then(|session| session.invitation)
            .ok_or(EnrollmentError::NothingAccepted)?;
        let (accepted, payload) = self
            .storage
            .accepted_invitation(grant.profile, invitation)
            .await?
            .ok_or(EnrollmentError::NothingAccepted)?;
        Ok(v1::AcceptedInvitation {
            invite_id: Some(accepted.invite_id.into()),
            subject: grant.subject.clone(),
            application_payload: payload.map(ApplicationPayload::into_bytes),
        })
    }

    /// Whether this installation is enrolled as a site of the federation: by
    /// its stored enrollment, whatever this process was started to reach.
    async fn is_member(&self) -> Result<bool, EnrollmentError> {
        Ok(self.storage.site_enrollment().await?.is_some())
    }

    /// Whom `destination` addresses `invite` to, and the work delivering it
    /// there; no work when nobody holds the username it names, whose invite
    /// is then used by nobody. Refused for what the request and this
    /// installation alone decide, never for who is or is not reached.
    async fn delivery(
        &self,
        invite: &Invite,
        destination: &v1::InviteDestination,
    ) -> Result<(InviteAddressee, Option<NewWork>), EnrollmentError> {
        use v1::invite_destination::To;
        let to = destination
            .to
            .as_ref()
            .ok_or(EnrollmentError::MissingField("destination.to"))?;
        // An invitation is delivered as its link.
        if invite.page.is_none() {
            return Err(PageError::NotRegistered(PagePurpose::Invitation).into());
        }
        match to {
            To::Email(address) => {
                let refused = |reason: String| invalid_field("destination.email", reason);
                let mailbox = sid_authn::normalize::normalize_principal(address)
                    .map_err(|e| refused(e.to_string()))?
                    .email
                    .ok_or_else(|| refused("not an email address".to_owned()))?
                    .delivery;
                let Some(mail) = &self.mail else {
                    return Err(EnrollmentError::NotConfigured("email_provider"));
                };
                // Decided here for the invitation's whole life: a member of
                // the federation leaves the address to its authority, and
                // never mails it itself when that fails; any other
                // installation mails it and looks nothing up.
                let federated = self.is_member().await?;
                if federated {
                    if !self.notices.get().is_some_and(|n| n.reaches_sites()) {
                        return Err(EnrollmentError::NotConfigured("federation"));
                    }
                    let domain = mailbox.rsplit_once('@').map(|(_, domain)| domain);
                    if !domain.is_some_and(is_full_domain) {
                        return Err(refused("not an address at a full domain".to_owned()));
                    }
                } else if !mail.provider.configured().await? {
                    return Err(EnrollmentError::NotConfigured("email_provider"));
                }
                let sealing = |e| internal("seal an invitation's address", e);
                let sealed =
                    crate::invited_mailbox::sealed(mail.keys.as_ref(), invite.id, &mailbox)
                        .await
                        .map_err(sealing)?;
                // Whose mailbox it is here is settled with the invitation too:
                // no attempt at the delivery resolves it to anyone else.
                let (addressee, holder) = if federated {
                    (InviteAddressee::FederatedMailbox(sealed), None)
                } else {
                    let holder =
                        crate::invitation_delivery::mailbox_holder(self.storage.as_ref(), &mailbox)
                            .await?;
                    (InviteAddressee::Mailbox(sealed), holder)
                };
                let delivery =
                    crate::invitation_delivery::to_mailbox(mail.keys.as_ref(), invite, holder)
                        .await
                        .map_err(sealing)?;
                Ok((addressee, Some(delivery)))
            }
            To::LocalUsername(name) => {
                let refused = |reason: String| invalid_field("destination.local_username", reason);
                let name = sid_authn::normalize::normalize_principal(name)
                    .map_err(|e| refused(e.to_string()))?;
                // A qualified name is another authority's: never guessed
                // to be the local one spelled alike.
                if name.principal_type != sid_authn::normalize::LoginPrincipalType::Username
                    || name.normalized.contains('#')
                {
                    return Err(refused("not a username of this installation".to_owned()));
                }
                let Some(mail) = &self.mail else {
                    return Err(EnrollmentError::NotConfigured("invitation_delivery"));
                };
                let by_mail = mail.provider.configured().await?;
                let holder = self
                    .storage
                    .get_principal_by_value(PrincipalType::Username, &name.normalized)
                    .await?
                    .and_then(|principal| principal.assigned_profile_id);
                let Some(holder) = holder else {
                    // The inviter is answered as for a name someone holds.
                    info!("invite {} names a username nobody holds", invite.id);
                    return Ok((InviteAddressee::LocalHolder, None));
                };
                crate::invitation_delivery::to_holder(
                    mail.keys.as_ref(),
                    invite,
                    holder,
                    name.normalized,
                    by_mail,
                )
                .await
                .map(|delivery| (InviteAddressee::LocalHolder, Some(delivery)))
                .map_err(|e| internal("seal an invitation's receiver", e))
            }
            To::FederatedUsername(name) => {
                let refused =
                    |reason: String| invalid_field("destination.federated_username", reason);
                let name = sid_authn::normalize::normalize_principal(name)
                    .map_err(|e| refused(e.to_string()))?;
                if name.principal_type != sid_authn::normalize::LoginPrincipalType::Username {
                    return Err(refused("not a username".to_owned()));
                }
                let (Some(mail), Some(notices)) = (&self.mail, self.notices.get()) else {
                    return Err(EnrollmentError::NotConfigured("federation"));
                };
                if !self.is_member().await? {
                    return Err(EnrollmentError::NotConfigured("federation"));
                }
                let name = name.normalized;
                // A name with a domain is its domain's own, never the
                // platform's name spelled alike.
                if name.contains('#') {
                    let (_, domain) =
                        validate_corporate_login(&name).map_err(|e| refused(e.to_string()))?;
                    if !is_full_domain(domain) {
                        return Err(refused("not a username of a full domain".to_owned()));
                    }
                    if !notices.reaches_sites() {
                        return Err(EnrollmentError::NotConfigured("federation"));
                    }
                }
                crate::invitation_delivery::to_authority(mail.keys.as_ref(), invite, name)
                    .await
                    .map(|delivery| (InviteAddressee::FederatedHolder, Some(delivery)))
                    .map_err(|e| internal("seal an invitation's receiver", e))
            }
        }
    }

    /// Put into `created`, invites of one creation, the links they have now.
    /// The recorded answer of a creation holds none: a retry must not hand
    /// out the link of a page ended since.
    async fn link_created(&self, created: &mut [v1::Invite]) -> Result<(), EnrollmentError> {
        let Some(first) = created.first() else {
            return Ok(());
        };
        let mut invite = self.stored_invite(first.id.as_ref()).await?;
        if self.link(&invite).await?.is_none() {
            return Ok(());
        }
        // They share the page of the creation and differ in their codes.
        for answered in created {
            invite.code.clone_from(&answered.code);
            answered.link = invite.link().map(String::from);
        }
        Ok(())
    }

    /// The link of `invite` while its page may still receive it.
    async fn link(&self, invite: &Invite) -> Result<Option<url::Url>, EnrollmentError> {
        match &self.pages {
            Some(pages) => Ok(pages.invite_link(invite).await?),
            None => Ok(None),
        }
    }

    /// The page an invite a request creates opens: its application's, or the
    /// installation's own.
    async fn invite_page(
        &self,
        application: Option<&sid_proto::sid::v1::ids::ApplicationId>,
    ) -> Result<Option<BoundPage>, EnrollmentError> {
        let application = match application {
            Some(id) => Some(wire_id(Some(id), "application_id")?),
            None => None,
        };
        match (&self.pages, application) {
            (Some(pages), application) => Ok(pages.for_invite(application).await?),
            (None, None) => Ok(None),
            (None, Some(_)) => Err(PageError::NotRegistered(PagePurpose::Invitation).into()),
        }
    }

    /// Invite one visitor who came through the installation's entry
    /// `req.mount` to register with the platform, for a machine inviter:
    /// the installation's site signs the request and `platform` hands it
    /// over. The request's reference is the identifier bound to the command
    /// and its inputs before anything is handed over: the same key with
    /// another entry conflicts before any request leaves, and a retry of the
    /// same command asks for the same invitation. The platform is asked every
    /// time, a completed command included: only it knows whether the link can
    /// still be used, so no link is kept here.
    pub async fn invite_to_register(
        &self,
        inviter: Inviter,
        operation: OperationContext,
        req: v1::InviteToRegisterRequest,
        site: &crate::federation_site::FederationSite,
        platform: Option<&dyn sid_plugin::registration_invitation::InvitationTransport>,
    ) -> Result<v1::RegistrationInvitation, EnrollmentError> {
        // Only an application's own server invites a visitor.
        if !matches!(inviter, Inviter::Machine(_)) {
            return Err(CallerError::Denied.into());
        }
        let mount = sid_fed::participant::Mount::parse(&req.mount)
            .ok_or_else(|| invalid_field("mount", "an https address without query or fragment"))?;
        let platform = platform.ok_or(crate::federation_site::FederationSiteError::NoPlatform)?;
        let command = inviter.command::<keyed::InviteToRegister>(operation, &req);
        // Bound durably to the command, its inputs and period before the
        // request leaves.
        let request = command.resource_id(&*self.storage).await?;
        let issued = site.invite(platform, &mount, request).await?;
        command
            .record_done(
                &*self.storage,
                inviter.audit("invite.platform_registration", mount.to_string()),
            )
            .await?;
        Ok(v1::RegistrationInvitation {
            link: issued.link.to_string(),
            expires_at: Some(crate::wire::to_timestamp(issued.expires_at)),
        })
    }

    pub async fn get_invite(
        &self,
        req: v1::GetInviteRequest,
    ) -> Result<v1::Invite, EnrollmentError> {
        let invite = self.stored_invite(req.invite_id.as_ref()).await?;
        let link = self.link(&invite).await?;
        Ok(invite_to_proto(&invite, link))
    }

    pub async fn list_invite_redemptions(
        &self,
        req: v1::ListInviteRedemptionsRequest,
    ) -> Result<v1::ListInviteRedemptionsResponse, EnrollmentError> {
        let invite = self.stored_invite(req.invite_id.as_ref()).await?;
        let limit = page_limit(req.page_size);
        let offset = page_offset(&req.page_token)?;
        let redemptions = self
            .storage
            .list_invite_redemptions(invite.id, offset, limit)
            .await?;
        let next_page_token = next_page(offset, limit, redemptions.len());
        Ok(v1::ListInviteRedemptionsResponse {
            redemptions: redemptions
                .into_iter()
                .map(|r| {
                    Ok(v1::InviteRedemption {
                        profile_id: Some(r.profile_id.into()),
                        credential_id: match r.credential_id {
                            Some(c) => stored_id::<sid_ids::CredentialId, _>(c.0)
                                .map_err(|e| internal("stored identifier", e))?,
                            None => None,
                        },
                        redeemed_at: Some(to_timestamp(r.redeemed_at)),
                    })
                })
                .collect::<Result<_, EnrollmentError>>()?,
            next_page_token,
        })
    }

    pub async fn list_invites(
        &self,
        req: v1::ListInvitesRequest,
    ) -> Result<v1::ListInvitesResponse, EnrollmentError> {
        let limit = page_limit(req.page_size);
        let offset = page_offset(&req.page_token)?;
        let filter = invite_filter(req.status, &req.search)?;
        let invites = self.storage.list_invites(&filter, offset, limit).await?;
        let total_count = self.storage.count_invites(&filter).await?;
        // Invites share few pages: each is checked once.
        let mut pages: Vec<(&BoundPage, bool)> = Vec::new();
        let mut answered = Vec::with_capacity(invites.len());
        for invite in &invites {
            let open = match &invite.page {
                None => false,
                Some(page) => match pages.iter().find(|(known, _)| *known == page) {
                    Some((_, open)) => *open,
                    None => {
                        let open = self.link(invite).await?.is_some();
                        pages.push((page, open));
                        open
                    }
                },
            };
            let link = if open { invite.link() } else { None };
            answered.push(invite_to_proto(invite, link));
        }
        Ok(v1::ListInvitesResponse {
            next_page_token: next_page(offset, limit, invites.len()),
            invites: answered,
            // The field is uint32: a larger count is reported as its maximum
            // rather than wrapped to a small number.
            total_count: u32::try_from(total_count).unwrap_or(u32::MAX),
        })
    }

    pub async fn revoke_invite(
        &self,
        inviter: Inviter,
        req: v1::RevokeInviteRequest,
    ) -> Result<(), EnrollmentError> {
        let invite_id = self.stored_invite(req.invite_id.as_ref()).await?.id;
        self.storage
            .revoke_invite(
                invite_id,
                inviter.audit("invite.revoke", invite_id.to_string()).into(),
            )
            .await?;
        info!("Revoked invite {}", invite_id);
        Ok(())
    }

    /// Create `count` invites: all commit together or none do, once per key;
    /// a request for more than the limit is refused, never quietly cut.
    pub async fn bulk_create_invites(
        &self,
        inviter: Inviter,
        operation: OperationContext,
        req: v1::BulkCreateInvitesRequest,
    ) -> Result<v1::BulkCreateInvitesResponse, EnrollmentError> {
        let count = req.count;
        if count == 0 {
            return Err(EnrollmentError::MissingField("count"));
        }
        if count > MAX_BULK_INVITES {
            return Err(invalid_field(
                "count",
                format!("at most {MAX_BULK_INVITES} invites per request"),
            ));
        }
        let command = inviter.command::<keyed::BulkCreateInvites>(operation, &req);
        let mut created = command
            .execute(&*self.storage, || async {
                let (max_uses, expires_at) = self
                    .invite_terms(
                        req.max_uses,
                        req.unlimited_uses,
                        req.expires_at,
                        req.never_expires,
                    )
                    .await?;
                let created_by_name = self.inviter_name(inviter).await?;
                let page = self.invite_page(req.application_id.as_ref()).await?;
                let now = jiff::Timestamp::now();
                let invites: Vec<Invite> = (0..count)
                    .map(|_| Invite {
                        id: InviteId::generate(),
                        code: generate_invite_code(),
                        created_by: inviter.creator(),
                        created_by_name: created_by_name.clone(),
                        metadata: req.metadata.clone().into_iter().collect(),
                        max_uses,
                        use_count: 0,
                        expires_at,
                        active: true,
                        page: page.clone(),
                        display: None,
                        receiver: None,
                        addressee: None,
                        created_at: now,
                    })
                    .collect();
                let response = v1::BulkCreateInvitesResponse {
                    invites: invites.iter().map(|i| invite_to_proto(i, None)).collect(),
                };
                let ids: Vec<String> = invites.iter().map(|i| i.id.to_string()).collect();
                let ctx = MutationContext::from(inviter.audit("invite.bulk_create", ids.join(",")))
                    .with_operation(command.completion(response.encode_to_vec()));
                self.storage.create_invites(&invites, ctx).await?;
                info!("Bulk created {} invites", invites.len());
                Ok(response)
            })
            .await
            .map_err(CommandError::refusal)?;
        self.link_created(&mut created.invites).await?;
        Ok(created)
    }

    /// Registrations by source and the top referrers over the last
    /// `period_days` (30 by default): an administrator's, since they name the
    /// referrers.
    pub async fn registration_stats(
        &self,
        caller: &Caller,
        req: v1::GetRegistrationStatsRequest,
    ) -> Result<v1::RegistrationStats, EnrollmentError> {
        caller.require_admin()?;
        let period_days = if req.period_days == 0 {
            30
        } else {
            req.period_days
        };
        // A period reaching before the representable time is refused rather
        // than overflowing.
        let since = jiff::SignedDuration::try_from_hours(i64::from(period_days) * 24)
            .and_then(|period| jiff::Timestamp::now().checked_sub(period).ok())
            .ok_or_else(|| invalid_field("period_days", "too long"))?;
        let by_source = self.storage.count_registrations_by_source(since).await?;
        let total: u64 = by_source.iter().map(|(_, c)| c).sum();
        let top_referrers = self.storage.top_referrers(since, 10).await?;
        let total_referrals: u64 = top_referrers.iter().map(|(_, c)| c).sum();
        let mut referrers = Vec::with_capacity(top_referrers.len());
        for (pid, count) in &top_referrers {
            referrers.push(v1::ReferrerEntry {
                profile_id: Some((*pid).into()),
                display_name: self.profile_name(*pid).await?,
                referral_count: *count as u32,
            });
        }
        Ok(v1::RegistrationStats {
            total: total as u32,
            by_source: by_source
                .iter()
                .map(|(st, count)| v1::SourceBreakdown {
                    source_type: source_type_to_proto(st) as i32,
                    count: *count as u32,
                    percentage: if total > 0 {
                        (*count as f64 / total as f64) * 100.0
                    } else {
                        0.0
                    },
                })
                .collect(),
            top_referrers: referrers,
            total_referrals: total_referrals as u32,
            unique_referrers: top_referrers.len() as u32,
        })
    }
}

// ── Messages ────────────────────────────────────────────────────────

fn policy_to_proto(ep: &EnrollmentPolicy) -> v1::EnrollmentPolicy {
    v1::EnrollmentPolicy {
        mode: mode_to_proto(&ep.mode) as i32,
        invite: Some(v1::InviteConfig {
            default_max_uses: ep.invite.default_max_uses,
            default_expiry_hours: ep.invite.default_expiry_hours,
        }),
        allowed_domains: ep.allowed_domains.clone(),
        track_source: ep.track_source,
    }
}

/// An administrator's policy as stored. An unspecified or unknown mode and a
/// missing invite configuration are refused, never read as a default.
fn policy_from_proto(p: v1::EnrollmentPolicy) -> Result<EnrollmentPolicy, EnrollmentError> {
    use v1::EnrollmentMode as P;
    let mode = match P::try_from(p.mode) {
        Ok(P::Open) => EnrollmentMode::Open,
        Ok(P::InviteOnly) => EnrollmentMode::InviteOnly,
        Ok(P::AdminOnly) => EnrollmentMode::AdminOnly,
        Ok(P::DomainRestricted) => EnrollmentMode::DomainRestricted,
        Ok(P::Unspecified) => return Err(EnrollmentError::MissingField("policy.mode")),
        Err(_) => return Err(invalid_field("policy.mode", "not an enrollment mode")),
    };
    let invite = p
        .invite
        .ok_or(EnrollmentError::MissingField("policy.invite"))?;
    Ok(EnrollmentPolicy {
        mode,
        invite: sid_core::models::InviteConfig {
            default_max_uses: invite.default_max_uses,
            default_expiry_hours: invite.default_expiry_hours,
        },
        allowed_domains: p.allowed_domains,
        track_source: p.track_source,
    })
}

fn mode_to_proto(m: &EnrollmentMode) -> v1::EnrollmentMode {
    match m {
        EnrollmentMode::Open => v1::EnrollmentMode::Open,
        EnrollmentMode::InviteOnly => v1::EnrollmentMode::InviteOnly,
        EnrollmentMode::AdminOnly => v1::EnrollmentMode::AdminOnly,
        EnrollmentMode::DomainRestricted => v1::EnrollmentMode::DomainRestricted,
    }
}

fn invite_status_to_proto(s: &InviteStatus) -> v1::InviteStatus {
    match s {
        InviteStatus::Active => v1::InviteStatus::Active,
        InviteStatus::Consumed => v1::InviteStatus::Consumed,
        InviteStatus::Revoked => v1::InviteStatus::Revoked,
        InviteStatus::Expired => v1::InviteStatus::Expired,
    }
}

fn source_type_to_proto(
    s: &sid_core::models::RegistrationSourceType,
) -> v1::RegistrationSourceType {
    use sid_core::models::RegistrationSourceType as S;
    match s {
        S::SelfSignup => v1::RegistrationSourceType::SelfSignup,
        S::Invite => v1::RegistrationSourceType::Invite,
        S::AdminCreated => v1::RegistrationSourceType::AdminCreated,
        S::ScimProvisioned => v1::RegistrationSourceType::ScimProvisioned,
        S::Federation => v1::RegistrationSourceType::Federation,
        S::IdentityBrokered => v1::RegistrationSourceType::IdentityBrokered,
    }
}

/// `invite` as the API returns it: `created_by` names only a Profile creator,
/// a machine user creator has its own field. `link` is its link while it has
/// one.
/// The labels a request has the invited user shown.
fn shown_labels(
    display: Option<&sid_proto::sid::v1::common::InviteDisplay>,
) -> Result<Option<InviteDisplay>, EnrollmentError> {
    display
        .map(|labels| {
            InviteDisplay::new(labels.inviter_name.clone(), labels.destination_name.clone())
                .map_err(|label| {
                    let field = match label {
                        "inviter_name" => "display.inviter_name",
                        _ => "display.destination_name",
                    };
                    invalid_field(
                        field,
                        format!("not plain text of 1 to {MAX_INVITE_LABEL} bytes"),
                    )
                })
        })
        .transpose()
}

fn invite_to_proto(invite: &Invite, link: Option<url::Url>) -> v1::Invite {
    use v1::invite::CreatedBy;
    let created_by = match invite.created_by {
        InviteCreator::Profile(id) => CreatedBy::CreatedByProfileId(id.into()),
        InviteCreator::MachineUser(id) => CreatedBy::CreatedByMachineUserId(id.into()),
    };
    v1::Invite {
        id: Some(invite.id.into()),
        code: invite.code.clone(),
        created_by: Some(created_by),
        created_by_name: invite.created_by_name.clone(),
        metadata: invite.metadata.clone().into_iter().collect(),
        max_uses: invite.max_uses,
        use_count: invite.use_count,
        expires_at: invite.expires_at.map(to_timestamp),
        active: invite.active,
        status: invite_status_to_proto(&invite.status()) as i32,
        created_at: Some(to_timestamp(invite.created_at)),
        application_id: invite
            .page
            .as_ref()
            .and_then(BoundPage::application)
            .map(Into::into),
        link: link.map(String::from),
    }
}

#[cfg(test)]
mod tests;
